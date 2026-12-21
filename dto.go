package main

import (
	"encoding/json"
	"fmt"
)

// JSONRPCRequest represents a JSON-RPC 2.0 request.
type JSONRPCRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      string        `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

// JSONRPCMessage is anything the server can send us: either a response to one
// of our requests (has an id) or a notification such as collection_update
// (has a method, no id).
type JSONRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object. TrueNAS puts details (reason,
// trace, extra validation errors) into Data.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	var data struct {
		Reason string `json:"reason"`
	}
	if len(e.Data) > 0 && json.Unmarshal(e.Data, &data) == nil && data.Reason != "" {
		return fmt.Sprintf("%s (code %d): %s", e.Message, e.Code, data.Reason)
	}
	return fmt.Sprintf("%s (code %d)", e.Message, e.Code)
}

// Certificate holds the subset of a TrueNAS CertificateEntry we care about.
type Certificate struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
}

// Job is the subset of a core.get_jobs entry we care about.
type Job struct {
	ID        int64           `json:"id"`
	Method    string          `json:"method"`
	State     string          `json:"state"`
	Result    json.RawMessage `json:"result"`
	Error     string          `json:"error"`
	Exception string          `json:"exception"`
	Progress  struct {
		Percent     float64 `json:"percent"`
		Description string  `json:"description"`
	} `json:"progress"`
}
