// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"qsafe/blob"
	"qsafe/normaliser"
	"qsafe/store"
)

// MTLS modes.
const (
	// MTLSDevLoopback: plain HTTP, only loopback clients may submit jobs.
	MTLSDevLoopback = "dev-loopback"
	// MTLSRequired: TODO(mtls) - not implemented yet. Production must
	// terminate TLS with client-certificate verification and bind each
	// client certificate to a registered agent id. Selecting this mode
	// currently refuses to start rather than silently running without it.
	MTLSRequired = "required"
)

// Config configures the ingest server.
type Config struct {
	Addr         string
	MTLSMode     string
	DevAutoEnrol bool
	MaxSkew      time.Duration
	MaxBodyBytes int64
	CORSOrigins  []string
	// AdminToken guards agent management (register, revoke, restore, delete); empty disables it.
	AdminToken string
}

// Repository is everything the server needs from storage.
type Repository interface {
	AgentRegistry
	AgentAdmin
	ReplayGuard
	SaveResult(ctx context.Context, in store.SaveInput) (store.SaveSummary, error)
	FailJob(ctx context.Context, id, msg string)
	ListAssets(ctx context.Context) ([]store.AssetView, error)
	ListComponents(ctx context.Context, f store.ComponentFilter) ([]store.ComponentView, error)
	ListFindings(ctx context.Context, assetID string) ([]store.FindingView, error)
	Ping(ctx context.Context) error
}

// Server is the ingest HTTP API.
type Server struct {
	Cfg      Config
	Repo     Repository
	Blob     blob.Store
	Verifier *Verifier
	Log      *slog.Logger
}

// New builds a server.
func New(cfg Config, repo Repository, bs blob.Store, log *slog.Logger) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 32 << 20
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{Cfg: cfg, Repo: repo, Blob: bs, Log: log,
		Verifier: &Verifier{Agents: repo, Replay: repo, MaxSkew: cfg.MaxSkew, DevAutoEnrol: cfg.DevAutoEnrol}}
}

// CheckBind refuses unsafe listener configurations.
func (c Config) CheckBind() error {
	switch c.MTLSMode {
	case "", MTLSDevLoopback:
		host, _, err := net.SplitHostPort(c.Addr)
		if err != nil {
			return err
		}
		if !IsLoopback(net.JoinHostPort(host, "0")) {
			return fmt.Errorf("mtls mode %q only allows a loopback bind address, got %s", MTLSDevLoopback, c.Addr)
		}
		return nil
	case MTLSRequired:
		return errors.New("mtls mode 'required' is not implemented yet (TODO: client-cert verification bound to agent ids); use dev-loopback for development")
	}
	return fmt.Errorf("unknown mtls mode %q", c.MTLSMode)
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /v1/jobs", s.postJob)
	mux.HandleFunc("GET /v1/assets", s.listAssets)
	mux.HandleFunc("GET /v1/components", s.listComponents)
	mux.HandleFunc("GET /v1/findings", s.listFindings)
	mux.HandleFunc("GET /v1/agents", s.listAgents)
	mux.HandleFunc("POST /v1/agents", s.requireAdmin(s.registerAgent))
	mux.HandleFunc("POST /v1/agents/{id}/revoke", s.requireAdmin(s.setRevoked(true)))
	mux.HandleFunc("POST /v1/agents/{id}/restore", s.requireAdmin(s.setRevoked(false)))
	mux.HandleFunc("DELETE /v1/agents/{id}", s.requireAdmin(s.deleteAgent))
	return s.cors(mux)
}

func (s *Server) cors(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range s.Cfg.CORSOrigins {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}
	// Browsers may read the GET endpoints and manage agents; job submission
	// (POST /v1/jobs) stays out of reach of web pages.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agents := isAgentsPath(r.URL.Path)
		if o := r.Header.Get("Origin"); o != "" && allowed[o] && (agents || r.Method != http.MethodPost) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			if agents {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization")
			} else {
				w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	db := "ok"
	status := http.StatusOK
	if err := s.Repo.Ping(ctx); err != nil {
		db, status = "error", http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]string{"status": map[bool]string{true: "ok", false: "degraded"}[status == 200], "db": db, "blob": s.Blob.Kind(), "mtls_mode": s.mode()})
}

func (s *Server) mode() string {
	if s.Cfg.MTLSMode == "" {
		return MTLSDevLoopback
	}
	return s.Cfg.MTLSMode
}

// JobResponse is returned for an accepted job.
type JobResponse struct {
	JobID   string            `json:"job_id"`
	Status  string            `json:"status"`
	RawURI  string            `json:"raw_uri"`
	Summary store.SaveSummary `json:"summary"`
	Notes   []string          `json:"notes,omitempty"`
}

func (s *Server) postJob(w http.ResponseWriter, r *http.Request) {
	// TODO(mtls): in 'required' mode the verified client certificate must map
	// to the X-QSafe-Agent-Id. Until then only loopback clients are trusted.
	if s.mode() == MTLSDevLoopback && !IsLoopback(r.RemoteAddr) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "dev-loopback mode: only loopback clients may submit jobs"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.Cfg.MaxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		return
	}
	j, err := s.Verifier.Verify(r.Context(), r, body)
	if err != nil {
		var re *RejectError
		if errors.As(err, &re) {
			s.Log.Warn("job rejected", "status", re.Status, "reason", re.Reason, "remote", r.RemoteAddr)
			writeJSON(w, re.Status, map[string]string{"error": re.Reason})
			return
		}
		s.Log.Error("verify failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	ctx := r.Context()
	key := "jobs/" + j.AgentID + "/" + j.JobID + ".json"
	uri, err := s.Blob.Put(ctx, key, body, "application/json")
	if err != nil {
		s.Repo.FailJob(ctx, j.JobID, "store raw payload: "+err.Error())
		s.Log.Error("blob put failed", "err", err, "job", j.JobID)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not store raw payload"})
		return
	}
	bom, notes, err := normaliser.FromJob(j)
	if err != nil {
		s.Repo.FailJob(ctx, j.JobID, "normalise: "+err.Error())
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	notes = append(append([]string{}, j.Notes...), notes...)
	sum, err := s.Repo.SaveResult(ctx, store.SaveInput{JobID: j.JobID, Asset: j.Asset, BOM: bom, Findings: j.Findings, RawURI: uri, Notes: notes})
	if err != nil {
		s.Repo.FailJob(ctx, j.JobID, "save: "+err.Error())
		s.Log.Error("save failed", "err", err, "job", j.JobID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save result"})
		return
	}
	s.Log.Info("job accepted", "job", j.JobID, "agent", j.AgentID, "components", sum.Components, "findings", sum.Findings, "raw", uri)
	writeJSON(w, http.StatusAccepted, JobResponse{JobID: j.JobID, Status: "processed", RawURI: uri, Summary: sum, Notes: notes})
}

type list[T any] struct {
	Items []T `json:"items"`
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	items, err := s.Repo.ListAssets(r.Context())
	if err != nil {
		s.Log.Error("list assets", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, list[store.AssetView]{items})
}

func (s *Server) listComponents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, err := s.Repo.ListComponents(r.Context(), store.ComponentFilter{
		AssetID: q.Get("asset_id"), Risk: q.Get("risk"), IncludeLibraries: q.Get("include") == "libraries", Limit: limit,
	})
	if err != nil {
		s.Log.Error("list components", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, list[store.ComponentView]{items})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	items, err := s.Repo.ListFindings(r.Context(), r.URL.Query().Get("asset_id"))
	if err != nil {
		s.Log.Error("list findings", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, list[store.FindingView]{items})
}
