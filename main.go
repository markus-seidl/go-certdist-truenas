package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	// certNamePrefix is the prefix of all certificates managed by this tool.
	// Every import gets a unique, timestamped name so that the new certificate
	// can be created and activated before the old one is removed.
	certNamePrefix = "go-certdist"

	// callTimeout bounds a single API call.
	callTimeout = 1 * time.Minute

	// jobTimeout bounds how long we wait for a job (certificate.create/delete) to finish.
	jobTimeout = 5 * time.Minute
)

func main() {
	InitLogger()

	truenasURL := flag.String("truenas_url", os.Getenv("TRUENAS_URL"), "TrueNAS URL (e.g., https://truenas.local)")
	truenasAPIKey := flag.String("api_key", os.Getenv("TRUENAS_API_KEY"), "TrueNAS API Key")
	certPath := flag.String("cert", "", "Path to the fullchain.pem certificate file")
	keyPath := flag.String("key", "", "Path to the privkey.pem file")
	debug := flag.Bool("debug", false, "Enable debug logging (logs API traffic, secrets redacted)")
	flag.Parse()

	if *debug {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	}

	if *certPath == "" || *keyPath == "" {
		log.Fatal().Msg("-cert and -key must be set.")
	}
	if *truenasURL == "" || *truenasAPIKey == "" {
		log.Fatal().Msg("TRUENAS_URL and TRUENAS_API_KEY environment variables (or -truenas_url / -api_key) must be set.")
	}

	log.Info().
		Str("certPath", *certPath).
		Str("keyPath", *keyPath).
		Str("truenasURL", *truenasURL).
		Msg("Configuration loaded")

	cert, err := os.ReadFile(*certPath)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to read certificate file")
	}
	key, err := os.ReadFile(*keyPath)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to read private key file")
	}
	log.Info().Msg("Successfully read certificate and key files.")

	conn, err := newTrueNASClient(*truenasURL, *truenasAPIKey)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to connect to TrueNAS")
	}

	err = updateCertificate(conn, string(cert), string(key))
	if cerr := conn.Close(); cerr != nil {
		log.Warn().Err(cerr).Msg("Can't close TrueNAS connection.")
	}
	if err != nil {
		log.Fatal().Err(err).Msg("Certificate update failed")
	}
}

func InitLogger() {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout, NoColor: true})
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
}

// updateCertificate imports the certificate, activates it for the UI and then
// removes certificates previously imported by this tool.
//
// The order (create -> switch -> delete) means the UI always points at a valid
// certificate, even if any step fails, and no assumption is made about the
// ID of the TrueNAS default certificate.
func updateCertificate(conn TrueNASConnection, cert, key string) error {
	if !sameLeafCertificate(cert, cert) {
		return errors.New("certificate file does not contain a PEM certificate")
	}

	// Compare the downloaded certificate with the one TrueNAS actually serves,
	// regardless of who imported it. Only replace it when they differ.
	current, err := getCurrentUICertificate(conn)
	if err != nil {
		return fmt.Errorf("failed to get current UI certificate: %w", err)
	}
	if current == nil {
		log.Info().Msg("No UI certificate configured.")
	} else if sameLeafCertificate(current.Certificate, cert) {
		log.Info().Int64("id", current.ID).Str("name", current.Name).
			Msg("Active UI certificate matches the downloaded certificate, UI is up to date.")
		// Catch up on apps/old certificates a previous run could not switch or delete.
		if strings.HasPrefix(current.Name, certNamePrefix) {
			managed, err := queryManagedCertificates(conn)
			if err != nil {
				return fmt.Errorf("failed to query certificates: %w", err)
			}
			switchAppsAndDeleteOld(conn, managed, current.ID)
		}
		return nil
	} else {
		log.Info().Int64("id", current.ID).Str("name", current.Name).
			Msg("Active UI certificate differs from the downloaded certificate, replacing it.")
	}

	managed, err := queryManagedCertificates(conn)
	if err != nil {
		return fmt.Errorf("failed to query certificates: %w", err)
	}

	newName := fmt.Sprintf("%s-%s", certNamePrefix, time.Now().UTC().Format("20060102-150405"))
	newCert, err := createCertificate(conn, newName, cert, key)
	if err != nil {
		return fmt.Errorf("failed to create new certificate: %w", err)
	}

	if err := setUICertificate(conn, newCert.ID); err != nil {
		// Don't leave an orphaned certificate behind.
		if derr := deleteCertificate(conn, *newCert); derr != nil {
			log.Warn().Err(derr).Msg("Failed to clean up newly created certificate")
		}
		return fmt.Errorf("failed to set UI certificate: %w", err)
	}

	switchAppsAndDeleteOld(conn, managed, newCert.ID)

	// Must be last: the restart aborts all HTTP connections, including ours
	// when connected through the web UI.
	if err := restartUI(conn); err != nil {
		return fmt.Errorf("failed to restart TrueNAS UI: %w", err)
	}

	log.Info().Msg("Certificate update process completed successfully.")
	return nil
}

// switchAppsAndDeleteOld moves catalog apps from older managed certificates
// to activeID and then deletes the older certificates. Apps are switched
// first, as TrueNAS refuses to delete certificates that are in use. Failures
// are logged, not returned, and retried on the next run.
func switchAppsAndDeleteOld(conn TrueNASConnection, managed []Certificate, activeID int64) {
	var old []Certificate
	oldIDs := map[int64]bool{}
	for _, c := range managed {
		if c.ID != activeID {
			old = append(old, c)
			oldIDs[c.ID] = true
		}
	}
	if len(old) == 0 {
		return
	}

	updateApps(conn, oldIDs, activeID)
	updateFTP(conn, oldIDs, activeID)

	for _, c := range old {
		if err := deleteCertificate(conn, c); err != nil {
			log.Warn().Err(err).Int64("id", c.ID).Str("name", c.Name).
				Msg("Could not delete old certificate (still in use by another service or a stopped app?), leaving it in place")
		}
	}
}

// sameLeafCertificate compares the first certificate of two PEM bundles.
func sameLeafCertificate(a, b string) bool {
	blockA, _ := pem.Decode([]byte(a))
	blockB, _ := pem.Decode([]byte(b))
	if blockA == nil || blockB == nil {
		return false
	}
	return bytes.Equal(blockA.Bytes, blockB.Bytes)
}

func newTrueNASClient(truenasURL, apiKey string) (TrueNASConnection, error) {
	u, err := url.Parse(truenasURL)
	if err != nil {
		return nil, fmt.Errorf("invalid TrueNAS URL: %w", err)
	}

	var wsScheme string
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		wsScheme = "wss"
	case "http", "ws":
		wsScheme = "ws"
		log.Warn().Msg("Using an unencrypted connection: the API key is sent in plain text. " +
			"TrueNAS may revoke API keys used over insecure transport. Use https://.")
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q (use https://)", u.Scheme)
	}
	wsURL := fmt.Sprintf("%s://%s/api/current", wsScheme, u.Host)
	log.Info().Str("url", wsURL).Msg("Connecting to WebSocket")

	// Copy the default dialer instead of mutating the global one. TLS
	// verification is skipped because the certificate being replaced may be
	// expired or self-signed.
	dialer := *websocket.DefaultDialer
	dialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	dialer.HandshakeTimeout = 30 * time.Second

	header := http.Header{}
	header.Add("Origin", fmt.Sprintf("%s://%s", u.Scheme, u.Host))

	wsConn, _, err := dialer.Dial(wsURL, header)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to TrueNAS WebSocket: %w", err)
	}
	tnc := &WebsocketTrueNASConnection{Conn: wsConn}

	// auth.login_with_api_key is deprecated (removed in v28) but still
	// available in 25.10. It returns a boolean, not an error, on bad keys.
	result, err := call(tnc, "auth.login_with_api_key", apiKey)
	if err != nil {
		_ = tnc.Close()
		return nil, fmt.Errorf("authentication request failed: %w", err)
	}
	var ok bool
	if err := json.Unmarshal(result, &ok); err != nil || !ok {
		_ = tnc.Close()
		return nil, errors.New("authentication failed: API key rejected")
	}

	log.Info().Msg("Successfully connected and authenticated with TrueNAS.")
	return tnc, nil
}

// call sends a JSON-RPC request and waits for the response with the matching
// ID. Notifications (e.g. collection_update for job progress) and responses to
// other requests are skipped. For job methods TrueNAS only sends the response
// after the job has finished, with the job's result, so no polling is needed.
func call(conn TrueNASConnection, method string, params ...interface{}) (json.RawMessage, error) {
	if params == nil {
		params = []interface{}{}
	}
	req := JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      uuid.New().String(),
		Method:  method,
		Params:  params,
	}
	wantID, _ := json.Marshal(req.ID)

	if err := conn.SetReadDeadline(time.Now().Add(callTimeout)); err != nil {
		return nil, fmt.Errorf("failed to set read deadline: %w", err)
	}
	defer conn.SetReadDeadline(time.Time{})

	if err := conn.WriteJSON(req); err != nil {
		return nil, fmt.Errorf("failed to send request '%s': %w", method, err)
	}

	for {
		var msg JSONRPCMessage
		if err := conn.ReadJSON(&msg); err != nil {
			return nil, fmt.Errorf("error reading response for '%s': %w", method, err)
		}

		if len(msg.ID) == 0 || string(msg.ID) == "null" {
			if msg.Error != nil {
				// An error without an id means the server could not parse/route our request.
				return nil, fmt.Errorf("'%s': %w", method, msg.Error)
			}
			log.Debug().Str("method", msg.Method).Msg("Skipping notification")
			continue
		}
		if !bytes.Equal(msg.ID, wantID) {
			log.Debug().RawJSON("id", msg.ID).Msg("Skipping response for another request")
			continue
		}

		if msg.Error != nil {
			return nil, fmt.Errorf("'%s': %w", method, msg.Error)
		}
		return msg.Result, nil
	}
}

// callJob calls a job method and waits for the job to finish, returning the
// job's result. TrueNAS 25.10 answers a job method with the job ID right away
// (contrary to the Jobs documentation), so we poll core.get_jobs until the
// job finishes. If the server returns the final result directly instead of a
// job ID, that result is returned as is.
func callJob(conn TrueNASConnection, method string, params ...interface{}) (json.RawMessage, error) {
	result, err := call(conn, method, params...)
	if err != nil {
		return nil, err
	}

	var jobID int64
	if err := json.Unmarshal(result, &jobID); err != nil || jobID <= 0 {
		return result, nil
	}
	log.Info().Str("method", method).Int64("jobID", jobID).Msg("Waiting for job to finish")

	deadline := time.Now().Add(jobTimeout)
	for {
		jobs, err := call(conn, "core.get_jobs", []interface{}{[]interface{}{"id", "=", jobID}})
		if err != nil {
			return nil, fmt.Errorf("failed to query job %d: %w", jobID, err)
		}
		var found []Job
		if err := json.Unmarshal(jobs, &found); err != nil {
			return nil, fmt.Errorf("unexpected core.get_jobs result: %w", err)
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("job %d not found", jobID)
		}

		job := found[0]
		switch job.State {
		case "SUCCESS":
			return job.Result, nil
		case "FAILED", "ABORTED":
			msg := job.Error
			if msg == "" {
				msg = job.Exception
			}
			if msg == "" {
				msg = "no error message"
			}
			return nil, fmt.Errorf("job %d (%s) %s: %s", jobID, method, strings.ToLower(job.State), msg)
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for job %d (%s), last state %s", jobID, method, job.State)
		}
		log.Debug().Int64("jobID", jobID).Str("state", job.State).
			Float64("progress", job.Progress.Percent).Str("description", job.Progress.Description).
			Msg("Job still running")
		time.Sleep(time.Second)
	}
}

// getCurrentUICertificate returns the certificate the UI currently uses, or nil if none is set.
func getCurrentUICertificate(conn TrueNASConnection) (*Certificate, error) {
	result, err := call(conn, "system.general.config")
	if err != nil {
		return nil, err
	}

	var config struct {
		UICertificate *Certificate `json:"ui_certificate"`
	}
	if err := json.Unmarshal(result, &config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal system config: %w", err)
	}
	return config.UICertificate, nil
}

// queryManagedCertificates returns all certificates whose name starts with
// certNamePrefix (this includes the legacy fixed name "go-certdist").
func queryManagedCertificates(conn TrueNASConnection) ([]Certificate, error) {
	result, err := call(conn, "certificate.query",
		[]interface{}{[]interface{}{"name", "^", certNamePrefix}})
	if err != nil {
		return nil, err
	}

	var certs []Certificate
	if err := json.Unmarshal(result, &certs); err != nil {
		return nil, fmt.Errorf("unexpected format for certificate query result: %w", err)
	}
	for _, c := range certs {
		log.Info().Int64("id", c.ID).Str("name", c.Name).Msg("Found managed certificate")
	}
	return certs, nil
}

func createCertificate(conn TrueNASConnection, name, cert, key string) (*Certificate, error) {
	log.Info().Str("name", name).Msg("Creating new certificate")
	// passphrase is omitted: the API requires it to be null or non-empty.
	result, err := callJob(conn, "certificate.create", map[string]interface{}{
		"name":        name,
		"create_type": "CERTIFICATE_CREATE_IMPORTED",
		"certificate": cert,
		"privatekey":  key,
	})
	if err != nil {
		return nil, err
	}

	var created Certificate
	if err := json.Unmarshal(result, &created); err != nil || created.ID <= 0 {
		return nil, fmt.Errorf("unexpected result from certificate.create: %s", filterSecrets(result))
	}

	log.Info().Int64("id", created.ID).Str("name", created.Name).Msg("Successfully created certificate on TrueNAS.")
	return &created, nil
}

func deleteCertificate(conn TrueNASConnection, c Certificate) error {
	log.Info().Str("name", c.Name).Int64("id", c.ID).Msg("Deleting certificate")
	if _, err := callJob(conn, "certificate.delete", c.ID); err != nil {
		return err
	}
	log.Info().Int64("id", c.ID).Msg("Successfully deleted certificate.")
	return nil
}

// setUICertificate sets the UI to use the specified certificate ID. The change
// only takes effect after a UI restart.
func setUICertificate(conn TrueNASConnection, certID int64) error {
	log.Info().Int64("certID", certID).Msg("Setting UI certificate")
	if _, err := callJob(conn, "system.general.update", map[string]interface{}{
		"ui_certificate": certID,
	}); err != nil {
		return err
	}
	log.Info().Msg("Successfully updated UI certificate.")
	return nil
}

// restartUI triggers a restart of the TrueNAS web UI (after the default 3s delay).
func restartUI(conn TrueNASConnection) error {
	log.Info().Msg("Requesting TrueNAS UI restart...")
	if _, err := call(conn, "system.general.ui_restart"); err != nil {
		return err
	}
	log.Info().Msg("UI restart command issued successfully. It may take a minute for the UI to be available again.")
	return nil
}

// updateFTP switches the FTP service's TLS certificate to newID if it uses one
// of oldIDs. Errors are logged, not returned, and retried on the next run.
func updateFTP(conn TrueNASConnection, oldIDs map[int64]bool, newID int64) {
	result, err := call(conn, "ftp.config")
	if err != nil {
		log.Warn().Err(err).Msg("Could not read FTP configuration, not updating FTP certificate")
		return
	}
	var config struct {
		SSLTLSCertificate *int64 `json:"ssltls_certificate"`
	}
	if err := json.Unmarshal(result, &config); err != nil {
		log.Warn().Err(err).Msg("Unexpected ftp.config result, not updating FTP certificate")
		return
	}
	if config.SSLTLSCertificate == nil || !oldIDs[*config.SSLTLSCertificate] {
		return
	}

	log.Info().Int64("certID", newID).Msg("Switching FTP service to new certificate")
	if _, err := callJob(conn, "ftp.update", map[string]interface{}{"ssltls_certificate": newID}); err != nil {
		log.Warn().Err(err).Msg("Failed to switch FTP service to new certificate")
		return
	}
	log.Info().Msg("Successfully switched FTP service to new certificate.")
}

// App is the subset of an app.query entry we care about.
type App struct {
	Name      string                 `json:"name"`
	State     string                 `json:"state"`
	CustomApp bool                   `json:"custom_app"`
	Config    map[string]interface{} `json:"config"`
}

// updateApps switches every catalog app that uses one of oldIDs to newID.
// Catalog apps keep the selected certificate in a "certificate_id" value
// (usually network.certificate_id). Custom (docker compose) apps cannot
// reference TrueNAS certificates and are skipped. Errors are logged, not
// returned: the UI certificate has already been switched at this point.
func updateApps(conn TrueNASConnection, oldIDs map[int64]bool, newID int64) {
	if len(oldIDs) == 0 {
		return
	}

	result, err := call(conn, "app.query", []interface{}{},
		map[string]interface{}{"extra": map[string]interface{}{"retrieve_config": true}})
	if err != nil {
		log.Warn().Err(err).Msg("Could not query apps, not updating app certificates")
		return
	}
	var apps []App
	if err := json.Unmarshal(result, &apps); err != nil {
		log.Warn().Err(err).Msg("Unexpected app.query result, not updating app certificates")
		return
	}

	for _, app := range apps {
		if app.CustomApp {
			continue
		}

		// Send whole top-level sections (e.g. "network") so the update is
		// correct whether TrueNAS merges values shallowly or deeply.
		changed := map[string]interface{}{}
		for key, section := range app.Config {
			if strings.HasPrefix(key, "ix_") { // internal values managed by TrueNAS
				continue
			}
			if replaceCertificateIDs(section, oldIDs, newID) {
				changed[key] = section
			}
		}
		if len(changed) == 0 {
			continue
		}

		if app.State == "STOPPED" {
			// app.update redeploys the app, which would start it.
			log.Warn().Str("app", app.Name).
				Msg("App uses an old certificate but is stopped, not updating it (it keeps the old certificate)")
			continue
		}

		log.Info().Str("app", app.Name).Int64("certID", newID).Msg("Switching app to new certificate (app will be redeployed)")
		if _, err := callJob(conn, "app.update", app.Name, map[string]interface{}{"values": changed}); err != nil {
			log.Warn().Err(err).Str("app", app.Name).Msg("Failed to switch app to new certificate")
			continue
		}
		log.Info().Str("app", app.Name).Msg("Successfully switched app to new certificate.")
	}
}

// replaceCertificateIDs walks v and replaces every "certificate_id" value
// found in oldIDs with newID, in place. Returns true if anything changed.
func replaceCertificateIDs(v interface{}, oldIDs map[int64]bool, newID int64) bool {
	changed := false
	switch t := v.(type) {
	case map[string]interface{}:
		for k, child := range t {
			if id, ok := child.(float64); ok && k == "certificate_id" && oldIDs[int64(id)] {
				t[k] = newID
				changed = true
				continue
			}
			if replaceCertificateIDs(child, oldIDs, newID) {
				changed = true
			}
		}
	case []interface{}:
		for _, child := range t {
			if replaceCertificateIDs(child, oldIDs, newID) {
				changed = true
			}
		}
	}
	return changed
}
