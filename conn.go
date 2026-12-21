package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

var (
	certRegexp = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----`)
	// Matches PKCS#8 ("PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY"), SEC1 ("EC PRIVATE KEY")
	// and encrypted keys.
	privKeyRegexp = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
)

type TrueNASConnection interface {
	WriteJSON(interface{}) error
	ReadJSON(interface{}) error
	SetReadDeadline(time.Time) error
	Close() error
}

// WebsocketTrueNASConnection wraps a websocket connection to provide logging.
type WebsocketTrueNASConnection struct {
	*websocket.Conn
}

func filterSecrets(data []byte) []byte {
	filtered := certRegexp.ReplaceAll(data, []byte(`#REDACTED#CERTIFICATE`))
	filtered = privKeyRegexp.ReplaceAll(filtered, []byte(`#REDACTED#PRIVATE KEY`))
	return filtered
}

func (c *WebsocketTrueNASConnection) WriteJSON(v interface{}) error {
	// Log request before sending
	b, err := json.Marshal(v)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to marshal request for logging")
	} else if !strings.Contains(string(b), "auth.login") {
		log.Debug().RawJSON("request", filterSecrets(b)).Msg("Sending JSON message")
	}

	return c.Conn.WriteJSON(v)
}

func (c *WebsocketTrueNASConnection) ReadJSON(v interface{}) error {
	if err := c.Conn.ReadJSON(v); err != nil {
		return err
	}

	// Log response after receiving
	b, err := json.Marshal(v)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to marshal response for logging")
	} else {
		log.Debug().RawJSON("response", filterSecrets(b)).Msg("Received JSON message")
	}

	return nil
}

// Close closes the underlying websocket connection.
func (c *WebsocketTrueNASConnection) Close() error {
	return c.Conn.Close()
}
