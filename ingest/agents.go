// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"qsafe/job"
	"qsafe/store"
)

// MinAdminTokenLen is the shortest QSAFE_ADMIN_TOKEN ingest accepts.
const MinAdminTokenLen = 16

// AgentAdmin is what the agent management endpoints need from storage.
type AgentAdmin interface {
	ListAgents(ctx context.Context) ([]store.AgentView, error)
	GetAgentView(ctx context.Context, id string) (store.AgentView, error)
	SetAgentRevoked(ctx context.Context, id string, revoked bool) (store.AgentView, error)
	DeleteAgent(ctx context.Context, id string) error
}

// CheckAdminToken refuses a token too short to resist guessing; empty disables the admin API.
func CheckAdminToken(token string) error {
	if token != "" && len(token) < MinAdminTokenLen {
		return fmt.Errorf("QSAFE_ADMIN_TOKEN must be at least %d characters (try: openssl rand -hex 32)", MinAdminTokenLen)
	}
	return nil
}

func isAgentsPath(p string) bool { return p == "/v1/agents" || strings.HasPrefix(p, "/v1/agents/") }

// requireAdmin allows a request only with the configured bearer token.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Cfg.AdminToken == "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "agent management is disabled: start ingest with QSAFE_ADMIN_TOKEN set"})
			return
		}
		if s.mode() == MTLSDevLoopback && !IsLoopback(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "dev-loopback mode: only loopback clients may manage agents"})
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Compare fixed-length digests so the check takes the same time whatever the token length.
		gotSum, wantSum := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(s.Cfg.AdminToken))
		if !ok || subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong admin token"})
			return
		}
		next(w, r)
	}
}

func (s *Server) agentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
	case errors.Is(err, store.ErrKeyMismatch), errors.Is(err, store.ErrAgentHasJobs):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrAgentRevoked):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "agent is revoked; restore it instead of registering it again"})
	default:
		s.Log.Error("agent admin", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	items, err := s.Repo.ListAgents(r.Context())
	if err != nil {
		s.agentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list[store.AgentView]{items})
}

// RegisterAgentRequest is the body of POST /v1/agents.
type RegisterAgentRequest struct {
	PublicKey string `json:"publicKey"`
	Name      string `json:"name"`
}

func (s *Server) registerAgent(w http.ResponseWriter, r *http.Request) {
	var req RegisterAgentRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	pub, err := job.DecodePublicKey(strings.TrimPrefix(strings.TrimSpace(req.PublicKey), "public_key="))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "publicKey: " + err.Error()})
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is longer than 200 characters"})
		return
	}
	id := job.AgentIDFromPublicKey(pub)
	if err := s.Repo.RegisterAgent(r.Context(), id, name, pub, "web"); err != nil {
		s.agentError(w, err)
		return
	}
	v, err := s.Repo.GetAgentView(r.Context(), id)
	if err != nil {
		s.agentError(w, err)
		return
	}
	s.Log.Info("agent registered", "agent", id, "name", name, "via", "web")
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) setRevoked(revoked bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Repo.SetAgentRevoked(r.Context(), r.PathValue("id"), revoked)
		if err != nil {
			s.agentError(w, err)
			return
		}
		s.Log.Info("agent status changed", "agent", v.ID, "revoked", revoked)
		writeJSON(w, http.StatusOK, v)
	}
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Repo.DeleteAgent(r.Context(), id); err != nil {
		s.agentError(w, err)
		return
	}
	s.Log.Info("agent deleted", "agent", id)
	w.WriteHeader(http.StatusNoContent)
}
