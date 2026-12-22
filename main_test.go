package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeConn simulates the TrueNAS 25.10 JSON-RPC server: job methods emit
// collection_update notifications before their final response.
type fakeConn struct {
	t       *testing.T
	queue   []json.RawMessage
	calls   []string
	uiCert  int64
	certs   map[int64]Certificate
	nextID  int64
	inUse   map[int64]bool // certs used by other services, delete fails
	restart bool
	// directJobResults makes job methods answer with the final result (as the
	// docs describe) instead of a job ID (what TrueNAS 25.10 actually does).
	directJobResults bool
	jobs             map[int64]Job
	nextJobID        int64
	ftpCert          *int64
	ftpFails         bool
	apps             []App
	appUpdates       map[string]map[string]interface{}
}

func (f *fakeConn) SetReadDeadline(time.Time) error { return nil }
func (f *fakeConn) Close() error                    { return nil }

func (f *fakeConn) push(v interface{}) {
	b, _ := json.Marshal(v)
	f.queue = append(f.queue, b)
}

func (f *fakeConn) notify() {
	f.push(map[string]interface{}{"jsonrpc": "2.0", "method": "collection_update",
		"params": map[string]interface{}{"msg": "changed", "collection": "core.get_jobs"}})
}

func (f *fakeConn) WriteJSON(v interface{}) error {
	req := v.(JSONRPCRequest)
	f.calls = append(f.calls, req.Method)
	var reply func(result interface{}, errMsg string)
	jobReply := func(result interface{}, errMsg string) {
		if f.directJobResults {
			reply(result, errMsg)
			return
		}
		f.nextJobID++
		job := Job{ID: f.nextJobID, Method: req.Method, State: "SUCCESS"}
		if errMsg != "" {
			job.State, job.Error = "FAILED", errMsg
		} else {
			job.Result, _ = json.Marshal(result)
		}
		f.jobs[job.ID] = job
		reply(job.ID, "")
	}
	reply = func(result interface{}, errMsg string) {
		m := map[string]interface{}{"jsonrpc": "2.0", "id": req.ID}
		if errMsg != "" {
			m["error"] = map[string]interface{}{"code": -32001, "message": "Method call error",
				"data": map[string]interface{}{"reason": errMsg}}
		} else {
			m["result"] = result
		}
		f.push(m)
	}
	// A stray response for some other request must be ignored.
	f.push(map[string]interface{}{"jsonrpc": "2.0", "id": "other", "result": 42})

	switch req.Method {
	case "auth.login_with_api_key":
		reply(req.Params[0] == "good", "")
	case "system.general.config":
		reply(map[string]interface{}{"ui_certificate": f.certs[f.uiCert]}, "")
	case "certificate.query":
		var out []Certificate
		for _, c := range f.certs {
			if strings.HasPrefix(c.Name, certNamePrefix) {
				out = append(out, c)
			}
		}
		reply(out, "")
	case "certificate.create":
		f.notify()
		f.notify()
		data := req.Params[0].(map[string]interface{})
		if _, ok := data["passphrase"]; ok {
			jobReply(nil, "passphrase must not be empty")
			return nil
		}
		f.nextID++
		c := Certificate{ID: f.nextID, Name: data["name"].(string), Certificate: data["certificate"].(string)}
		f.certs[c.ID] = c
		jobReply(c, "")
	case "certificate.delete":
		f.notify()
		id := req.Params[0].(int64)
		if id == f.uiCert || f.inUse[id] || f.appUses(id) || (f.ftpCert != nil && *f.ftpCert == id) {
			jobReply(nil, "Certificate is being used")
			return nil
		}
		delete(f.certs, id)
		jobReply(true, "")
	case "system.general.update":
		f.uiCert = req.Params[0].(map[string]interface{})["ui_certificate"].(int64)
		reply(map[string]interface{}{}, "")
	case "core.get_jobs":
		id := req.Params[0].([]interface{})[0].([]interface{})[2].(int64)
		reply([]Job{f.jobs[id]}, "")
	case "ftp.config":
		reply(map[string]interface{}{"id": 1, "tls": f.ftpCert != nil, "ssltls_certificate": f.ftpCert}, "")
	case "ftp.update":
		if f.ftpFails {
			reply(nil, "FTP validation failed")
			return nil
		}
		id := req.Params[0].(map[string]interface{})["ssltls_certificate"].(int64)
		f.ftpCert = &id
		reply(map[string]interface{}{"id": 1, "ssltls_certificate": id}, "")
	case "app.query":
		reply(f.apps, "")
	case "app.update":
		name := req.Params[0].(string)
		values := req.Params[1].(map[string]interface{})["values"].(map[string]interface{})
		// Round-trip through JSON like the real server would see it.
		b, _ := json.Marshal(values)
		var decoded map[string]interface{}
		_ = json.Unmarshal(b, &decoded)
		f.appUpdates[name] = decoded
		for i := range f.apps {
			if f.apps[i].Name == name {
				for k, v := range decoded {
					f.apps[i].Config[k] = v
				}
			}
		}
		jobReply(map[string]interface{}{"name": name}, "")
	case "system.general.ui_restart":
		f.restart = true
		reply(nil, "")
	default:
		return fmt.Errorf("unexpected method %s", req.Method)
	}
	return nil
}

func (f *fakeConn) ReadJSON(v interface{}) error {
	if len(f.queue) == 0 {
		f.t.Fatal("read with empty queue")
	}
	m := f.queue[0]
	f.queue = f.queue[1:]
	return json.Unmarshal(m, v)
}

const pemA = "-----BEGIN CERTIFICATE-----\nQUFBQQ==\n-----END CERTIFICATE-----\n"
const pemB = "-----BEGIN CERTIFICATE-----\nQkJCQg==\n-----END CERTIFICATE-----\n"

func newFake(t *testing.T) *fakeConn {
	return &fakeConn{t: t, certs: map[int64]Certificate{1: {ID: 1, Name: "truenas_default"}}, nextID: 1, uiCert: 1, inUse: map[int64]bool{}, jobs: map[int64]Job{}, appUpdates: map[string]map[string]interface{}{}}
}

func TestReplaceCertificateInUseByUI(t *testing.T) {
	f := newFake(t)
	// Legacy cert currently used by the UI.
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if f.uiCert != 8 || !f.restart {
		t.Fatalf("ui cert = %d, restart = %v", f.uiCert, f.restart)
	}
	if _, ok := f.certs[7]; ok {
		t.Fatal("old certificate not deleted")
	}
}

func TestOldCertStillInUseElsewhereIsNotFatal(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7
	f.inUse[7] = true

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if f.uiCert != 8 || !f.restart {
		t.Fatalf("ui cert = %d, restart = %v", f.uiCert, f.restart)
	}
}

func TestUnchangedCertificateIsNoop(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-x", Certificate: pemA}
	f.uiCert = 7

	if err := updateCertificate(f, pemA, "key"); err != nil {
		t.Fatal(err)
	}
	if f.restart || len(f.certs) != 2 {
		t.Fatal("expected no changes")
	}
}

func TestCallReturnsServerError(t *testing.T) {
	f := newFake(t)
	f.uiCert = 1
	f.certs[1] = Certificate{ID: 1, Name: "go-certdist-x"}
	err := deleteCertificate(f, f.certs[1])
	if err == nil || !strings.Contains(err.Error(), "Certificate is being used") {
		t.Fatalf("got %v", err)
	}
}

func TestFilterSecretsAllKeyTypes(t *testing.T) {
	for _, typ := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY"} {
		in := fmt.Sprintf(`{"k":"-----BEGIN %s-----\nabc\n-----END %s-----\n"}`, typ, typ)
		if strings.Contains(string(filterSecrets([]byte(in))), "abc") {
			t.Errorf("%s not redacted", typ)
		}
	}
}

func TestForeignActiveCertificateMatchingIsNoop(t *testing.T) {
	f := newFake(t)
	f.certs[5] = Certificate{ID: 5, Name: "manually-imported", Certificate: pemA}
	f.uiCert = 5

	if err := updateCertificate(f, pemA, "key"); err != nil {
		t.Fatal(err)
	}
	if f.restart || f.uiCert != 5 {
		t.Fatal("expected no changes")
	}
}

func TestForeignActiveCertificateDifferentIsReplacedButKept(t *testing.T) {
	f := newFake(t)
	f.certs[5] = Certificate{ID: 5, Name: "manually-imported", Certificate: pemA}
	f.nextID, f.uiCert = 5, 5

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if f.uiCert != 6 || !f.restart {
		t.Fatalf("ui cert = %d, restart = %v", f.uiCert, f.restart)
	}
	if _, ok := f.certs[5]; !ok {
		t.Fatal("certificate not created by this tool must not be deleted")
	}
}

func TestInvalidCertificateFileIsRejected(t *testing.T) {
	f := newFake(t)
	if err := updateCertificate(f, "garbage", "key"); err == nil {
		t.Fatal("expected error")
	}
	if len(f.calls) != 0 {
		t.Fatalf("no API calls expected, got %v", f.calls)
	}
}

func TestJobMethodsReturningResultDirectly(t *testing.T) {
	f := newFake(t)
	f.directJobResults = true
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if f.uiCert != 8 || !f.restart {
		t.Fatalf("ui cert = %d, restart = %v", f.uiCert, f.restart)
	}
}

func TestFailedJobReturnsError(t *testing.T) {
	f := newFake(t)
	f.certs[1] = Certificate{ID: 1, Name: "go-certdist-x"}
	err := deleteCertificate(f, f.certs[1])
	if err == nil || !strings.Contains(err.Error(), "failed: Certificate is being used") {
		t.Fatalf("got %v", err)
	}
}

func (f *fakeConn) appUses(id int64) bool {
	var found bool
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch t := v.(type) {
		case map[string]interface{}:
			for k, c := range t {
				if n, ok := c.(float64); ok && k == "certificate_id" && int64(n) == id {
					found = true
				}
				walk(c)
			}
		case []interface{}:
			for _, c := range t {
				walk(c)
			}
		}
	}
	for _, a := range f.apps {
		walk(a.Config)
	}
	return found
}

func appConfig(certID int64) map[string]interface{} {
	var m map[string]interface{}
	_ = json.Unmarshal([]byte(fmt.Sprintf(
		`{"network":{"web_port":{"port_number":30027},"certificate_id":%d},"ix_certificates":{"%d":{}}}`,
		certID, certID)), &m)
	return m
}

func TestAppsUsingOldCertificateAreSwitched(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7
	f.apps = []App{
		{Name: "nextcloud", State: "RUNNING", Config: appConfig(7)},
		{Name: "stopped", State: "STOPPED", Config: appConfig(7)},
		{Name: "other-cert", State: "RUNNING", Config: appConfig(1)},
		{Name: "custom", State: "RUNNING", CustomApp: true, Config: appConfig(7)},
	}

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}

	upd, ok := f.appUpdates["nextcloud"]
	if !ok {
		t.Fatal("nextcloud not updated")
	}
	network := upd["network"].(map[string]interface{})
	if network["certificate_id"].(float64) != 8 {
		t.Fatalf("certificate_id = %v", network["certificate_id"])
	}
	if network["web_port"] == nil {
		t.Fatal("other values of the section must be sent along")
	}
	if _, ok := upd["ix_certificates"]; ok {
		t.Fatal("internal ix_ values must not be sent")
	}
	for _, name := range []string{"stopped", "other-cert", "custom"} {
		if _, ok := f.appUpdates[name]; ok {
			t.Fatalf("%s must not be updated", name)
		}
	}
	// Old cert is still used by the stopped app, so it must be kept.
	if _, ok := f.certs[7]; !ok {
		t.Fatal("old certificate still in use must not be deleted")
	}
}

func TestOldCertificateDeletedAfterAppSwitch(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7
	f.apps = []App{{Name: "nextcloud", State: "RUNNING", Config: appConfig(7)}}

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.certs[7]; ok {
		t.Fatal("old certificate should be deleted once no app uses it")
	}
}

func TestUpToDateRunCatchesUpApps(t *testing.T) {
	f := newFake(t)
	// A previous run switched the UI to cert 8 but failed to switch the app.
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.certs[8] = Certificate{ID: 8, Name: "go-certdist-new", Certificate: pemB}
	f.uiCert = 8
	f.apps = []App{{Name: "nextcloud", State: "RUNNING", Config: appConfig(7)}}

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if f.restart {
		t.Fatal("UI must not be restarted when it is up to date")
	}
	if _, ok := f.appUpdates["nextcloud"]; !ok {
		t.Fatal("app not switched")
	}
	if _, ok := f.certs[7]; ok {
		t.Fatal("old certificate not deleted")
	}
}

func int64p(v int64) *int64 { return &v }

func TestFTPUsingOldCertificateIsSwitched(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7
	f.ftpCert = int64p(7)

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if *f.ftpCert != 8 {
		t.Fatalf("ftp cert = %d", *f.ftpCert)
	}
	if _, ok := f.certs[7]; ok {
		t.Fatal("old certificate not deleted")
	}
}

func TestFTPUsingOtherCertificateIsUntouched(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7
	f.ftpCert = int64p(1)

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if *f.ftpCert != 1 {
		t.Fatalf("ftp cert = %d", *f.ftpCert)
	}
	for _, m := range f.calls {
		if m == "ftp.update" {
			t.Fatal("ftp.update must not be called")
		}
	}
}

func TestFTPFailureIsRetriedOnNextRun(t *testing.T) {
	f := newFake(t)
	f.certs[7] = Certificate{ID: 7, Name: "go-certdist-old", Certificate: pemA}
	f.nextID, f.uiCert = 7, 7
	f.ftpCert = int64p(7)
	f.ftpFails = true

	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if *f.ftpCert != 7 {
		t.Fatal("ftp should still use the old certificate")
	}
	if _, ok := f.certs[7]; !ok {
		t.Fatal("old certificate in use by FTP must be kept")
	}

	// Next run: UI is up to date, FTP update now succeeds.
	f.ftpFails, f.restart = false, false
	if err := updateCertificate(f, pemB, "key"); err != nil {
		t.Fatal(err)
	}
	if *f.ftpCert != 8 || f.restart {
		t.Fatalf("ftp cert = %d, restart = %v", *f.ftpCert, f.restart)
	}
	if _, ok := f.certs[7]; ok {
		t.Fatal("old certificate not deleted on retry")
	}
}
