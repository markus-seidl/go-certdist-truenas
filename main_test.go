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
		if id == f.uiCert || f.inUse[id] {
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
	return &fakeConn{t: t, certs: map[int64]Certificate{1: {ID: 1, Name: "truenas_default"}}, nextID: 1, uiCert: 1, inUse: map[int64]bool{}, jobs: map[int64]Job{}}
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
