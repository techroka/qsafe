// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package ingest implements the QSafe ingest HTTP API: it verifies signed scan
// jobs from agents, stores the raw payload, normalises it into a CycloneDX 1.6
// CBOM and writes the result to Postgres.
package ingest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"qsafe/agent/guard"
	"qsafe/job"
	"qsafe/store"
)

// RejectError is a verification failure with an HTTP status.
type RejectError struct {
	Status int
	Reason string
}

func (e *RejectError) Error() string { return fmt.Sprintf("%d: %s", e.Status, e.Reason) }

func reject(status int, format string, a ...any) error {
	return &RejectError{Status: status, Reason: fmt.Sprintf(format, a...)}
}

// AgentRegistry looks up and enrols agent public keys.
type AgentRegistry interface {
	GetAgent(ctx context.Context, id string) (*store.Agent, error)
	RegisterAgent(ctx context.Context, id, name string, pub ed25519.PublicKey, via string) error
}

// ReplayGuard atomically records a job id, failing on duplicates.
type ReplayGuard interface {
	ClaimJob(ctx context.Context, c store.JobClaim) error
}

// Verifier checks signed job submissions.
type Verifier struct {
	Agents       AgentRegistry
	Replay       ReplayGuard
	Now          func() time.Time
	MaxSkew      time.Duration // accepted |now - created_at|; default 5 minutes
	DevAutoEnrol bool          // dev only: trust-on-first-use for loopback agents
}

// Verify authenticates the request body and returns the decoded job. Order:
// headers -> agent lookup -> Ed25519 signature over the exact body bytes ->
// decode -> agent id binding -> timestamp window -> private-key guard ->
// replay claim (job id unique).
func (v *Verifier) Verify(ctx context.Context, r *http.Request, body []byte) (*job.ScanJob, error) {
	agentID := r.Header.Get(job.HeaderAgentID)
	sig := r.Header.Get(job.HeaderSignature)
	if agentID == "" || sig == "" {
		return nil, reject(http.StatusUnauthorized, "missing %s or %s header", job.HeaderAgentID, job.HeaderSignature)
	}
	agent, err := v.Agents.GetAgent(ctx, agentID)
	if errors.Is(err, store.ErrNotFound) {
		agent, err = v.autoEnrol(ctx, r, agentID)
	}
	if err != nil {
		var re *RejectError
		if errors.As(err, &re) {
			return nil, err
		}
		return nil, fmt.Errorf("agent lookup: %w", err)
	}
	if agent.Revoked {
		return nil, reject(http.StatusUnauthorized, "agent %s is revoked", agentID)
	}
	if err := job.Verify(agent.PublicKey, body, sig); err != nil {
		return nil, reject(http.StatusUnauthorized, "bad signature for agent %s", agentID)
	}
	var j job.ScanJob
	if err := json.Unmarshal(body, &j); err != nil {
		return nil, reject(http.StatusBadRequest, "invalid job JSON: %v", err)
	}
	if j.AgentID != agentID {
		return nil, reject(http.StatusUnauthorized, "job agent_id %q does not match signing agent %q", j.AgentID, agentID)
	}
	if j.JobID == "" {
		return nil, reject(http.StatusBadRequest, "job_id is required")
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	skew := v.MaxSkew
	if skew <= 0 {
		skew = 5 * time.Minute
	}
	if d := now().Sub(j.CreatedAt); d > skew || d < -skew {
		return nil, reject(http.StatusUnauthorized, "stale or future timestamp (created_at %s, skew %s)", j.CreatedAt.Format(time.RFC3339), d.Round(time.Second))
	}
	// Defence in depth: never accept (and therefore never store) a payload
	// that contains private key material, even from a trusted agent.
	if err := guard.CheckBytes(body); err != nil {
		return nil, reject(http.StatusUnprocessableEntity, "payload rejected: %v", err)
	}
	sum := sha256.Sum256(body)
	err = v.Replay.ClaimJob(ctx, store.JobClaim{ID: j.JobID, AgentID: agentID, CreatedAt: j.CreatedAt, PayloadSHA256: hex.EncodeToString(sum[:]), PayloadBytes: len(body)})
	if errors.Is(err, store.ErrDuplicateJob) {
		return nil, reject(http.StatusConflict, "replayed job id %s", j.JobID)
	}
	if err != nil {
		return nil, fmt.Errorf("claim job: %w", err)
	}
	return &j, nil
}

func (v *Verifier) autoEnrol(ctx context.Context, r *http.Request, agentID string) (*store.Agent, error) {
	if !v.DevAutoEnrol {
		return nil, reject(http.StatusUnauthorized, "unknown agent %s (register it with 'qsafe ingest register-agent')", agentID)
	}
	if !IsLoopback(r.RemoteAddr) {
		return nil, reject(http.StatusUnauthorized, "dev auto-enrol only accepts loopback clients")
	}
	pub, err := job.DecodePublicKey(r.Header.Get(job.HeaderAgentPublicKey))
	if err != nil {
		return nil, reject(http.StatusUnauthorized, "unknown agent and no valid %s header for dev auto-enrol", job.HeaderAgentPublicKey)
	}
	if job.AgentIDFromPublicKey(pub) != agentID {
		return nil, reject(http.StatusUnauthorized, "agent id does not match the presented public key")
	}
	if err := v.Agents.RegisterAgent(ctx, agentID, "dev-auto-enrolled", pub, "dev-auto-enrol"); err != nil {
		return nil, err
	}
	return v.Agents.GetAgent(ctx, agentID)
}

// IsLoopback reports whether a host:port address is a loopback address.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
