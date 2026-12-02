// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package job defines the scan-job envelope exchanged between the QSafe agent
// and the ingest service, plus the Ed25519 signing helpers used on it.
package job

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// SchemaVersion is the version of the ScanJob JSON layout.
const SchemaVersion = "qsafe.scanjob/v1"

// HTTP headers used when posting a signed job.
const (
	HeaderAgentID   = "X-QSafe-Agent-Id"
	HeaderSignature = "X-QSafe-Signature" // base64(Ed25519(body bytes))
	// HeaderAgentPublicKey is only consulted by ingest in dev auto-enrol mode.
	HeaderAgentPublicKey = "X-QSafe-Agent-Public-Key"
)

// AssetContext identifies what was scanned and who owns it. It is supplied by
// the operator running the agent and used by the normaliser to link every
// component to a host/application/owner.
type AssetContext struct {
	Organisation string `json:"organisation"`
	Hostname     string `json:"hostname"`
	Application  string `json:"application,omitempty"`
	Owner        string `json:"owner,omitempty"`
	Environment  string `json:"environment,omitempty"`
}

// Finding is a single metadata observation produced by an agent collector.
// It must never carry private key material: every Finding passes through the
// agent's guard before it is placed in a job.
type Finding struct {
	Type      string            `json:"type"`
	Collector string            `json:"collector"`
	Path      string            `json:"path"`
	Algorithm string            `json:"algorithm,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
	Evidence  string            `json:"evidence,omitempty"`
}

// Tool output status values.
const (
	ToolOK          = "ok"
	ToolUnavailable = "unavailable"
	ToolFailed      = "failed"
	ToolSkipped     = "skipped"
)

// Tool names understood by the normaliser.
const (
	ToolSyft      = "syft"
	ToolCBOMKit   = "cbomkit-theia"
	ToolTestSSL   = "testssl"
	ToolZeekSSL   = "zeek-ssl"
	ToolZeekX509  = "zeek-x509"
	ToolGrype     = "grype"
	FormatJSON    = "json"
	FormatRecords = "records" // JSON array of parsed records
)

// ToolOutput carries the raw output of an external scanner.
type ToolOutput struct {
	Tool     string          `json:"tool"`
	Format   string          `json:"format,omitempty"`
	Status   string          `json:"status"`
	Note     string          `json:"note,omitempty"`
	Location string          `json:"location,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
}

// ScanJob is the payload an agent signs and posts to ingest.
type ScanJob struct {
	Schema      string       `json:"schema"`
	JobID       string       `json:"job_id"`
	AgentID     string       `json:"agent_id"`
	CreatedAt   time.Time    `json:"created_at"`
	ScanRoot    string       `json:"scan_root,omitempty"`
	Asset       AssetContext `json:"asset"`
	Findings    []Finding    `json:"findings"`
	ToolOutputs []ToolOutput `json:"tool_outputs"`
	Notes       []string     `json:"notes,omitempty"`
}

// NewJobID returns a random 128-bit identifier.
func NewJobID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "job_" + hex.EncodeToString(b[:])
}

// AgentIDFromPublicKey derives the stable agent identifier from its public key.
func AgentIDFromPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ag_" + hex.EncodeToString(sum[:12])
}

// Sign returns the base64 Ed25519 signature over the exact body bytes.
func Sign(priv ed25519.PrivateKey, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
}

// ErrBadSignature is returned when a signature does not verify.
var ErrBadSignature = errors.New("signature does not verify")

// Verify checks a base64 signature over body with pub.
func Verify(pub ed25519.PublicKey, body []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key length %d", len(pub))
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, body, sig) {
		return ErrBadSignature
	}
	return nil
}

// EncodePublicKey / DecodePublicKey use standard base64 of the raw 32 bytes.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(b))
	}
	return ed25519.PublicKey(b), nil
}
