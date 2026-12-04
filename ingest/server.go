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
	"qsafe/job"
	"qsafe/normaliser"
	"qsafe/notify"
	"qsafe/store"
)

// MTLS modes.
const (
	// MTLSDevLoopback: plain HTTP, only loopback clients may submit jobs.
	MTLSDevLoopback = "dev-loopback"
	// MTLSRequired: HTTPS (TLS 1.3) on any address. Job submission needs the
	// agent's identity certificate, which must carry the same Ed25519 key as
	// the agent id it submits for (see tls.go). Agent management needs the
	// admin token, over TLS, from any address.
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
	// AdminToken guards the admin API: agent management, exports, CBOM
	// downloads and triage changes; empty disables it.
	AdminToken string
	// Encryption reports (in /healthz) that envelope encryption at rest is on.
	Encryption bool
}

// Repository is everything the server needs from storage.
type Repository interface {
	AgentRegistry
	AgentAdmin
	ReplayGuard
	SaveResult(ctx context.Context, in store.SaveInput) (store.SaveSummary, error)
	FailJob(ctx context.Context, id, msg string)
	RecordRawObject(ctx context.Context, jobID, uri string, kekVersion *int) error
	ListAssets(ctx context.Context, f store.AssetFilter) ([]store.AssetView, error)
	ListComponents(ctx context.Context, f store.ComponentFilter) ([]store.ComponentView, error)
	ListFindings(ctx context.Context, assetID string) ([]store.FindingView, error)
	Ping(ctx context.Context) error
	ReportRepository
}

// Notifier receives a summary of each saved job's new and reopened
// findings. Enqueue must not block (notify.Notifier queues and sends in the
// background; a nil *notify.Notifier is a valid disabled notifier).
type Notifier interface {
	Enqueue(ev notify.Event) bool
}

// Server is the ingest HTTP API.
type Server struct {
	Cfg      Config
	Repo     Repository
	Blob     blob.Store
	Verifier *Verifier
	Log      *slog.Logger
	// Notifier, when set, is told about new findings after each saved job.
	Notifier Notifier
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
		if c.DevAutoEnrol {
			return errors.New("-dev-auto-enrol is for dev-loopback only; register agents explicitly in mtls mode 'required'")
		}
		if c.AdminToken == "" {
			return errors.New("mtls mode 'required' listens on the network, so its data is read with the admin token: set QSAFE_ADMIN_TOKEN (try: openssl rand -hex 32)")
		}
		return nil
	}
	return fmt.Errorf("unknown mtls mode %q", c.MTLSMode)
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /v1/jobs", s.postJob)
	mux.HandleFunc("GET /v1/assets", s.readable(s.listAssets))
	mux.HandleFunc("GET /v1/components", s.readable(s.listComponents))
	mux.HandleFunc("GET /v1/findings", s.readable(s.listFindings))
	mux.HandleFunc("GET /v1/findings/{id}/history", s.readable(s.triageHistory))
	mux.HandleFunc("PATCH /v1/findings/{id}/triage", s.requireAdmin(s.setTriage))
	mux.HandleFunc("GET /v1/export/{what}", s.requireAdmin(s.export))
	mux.HandleFunc("GET /v1/snapshots/{id}/cbom", s.requireAdmin(s.snapshotCBOM))
	mux.HandleFunc("GET /v1/assets/{id}/cbom", s.requireAdmin(s.assetCBOM))
	mux.HandleFunc("GET /v1/agents", s.readable(s.listAgents))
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
	// Browsers may read the GET endpoints and use the admin API (agents,
	// exports, CBOM downloads, triage); job submission (POST /v1/jobs) stays
	// out of reach of web pages.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admin := isAdminPath(r.URL.Path)
		if o := r.Header.Get("Origin"); o != "" && allowed[o] && (admin || r.Method != http.MethodPost) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			if admin {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization, "+ActorHeader)
				w.Header().Set("Access-Control-Expose-Headers", "Content-Disposition")
			} else {
				// Authorization too: in mtls mode 'required' the listings are read with the admin token.
				w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization")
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
	writeJSON(w, status, map[string]string{"status": map[bool]string{true: "ok", false: "degraded"}[status == 200], "db": db, "blob": s.Blob.Kind(),
		"mtls_mode": s.mode(), "encryption": map[bool]string{true: "on", false: "off"}[s.Cfg.Encryption]})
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
	switch s.mode() {
	case MTLSDevLoopback:
		if !IsLoopback(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "dev-loopback mode: only loopback clients may submit jobs"})
			return
		}
	case MTLSRequired:
		// The certificate's key must be the key of the agent the job claims to come from. The job signature
		// is then checked against the registered key for that id, so both have to agree.
		certAgent, err := AgentFromClientCert(r, time.Now())
		if err != nil {
			s.Log.Warn("job rejected", "status", http.StatusUnauthorized, "reason", err.Error(), "remote", r.RemoteAddr)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			return
		}
		if claimed := r.Header.Get(job.HeaderAgentID); claimed != certAgent {
			s.Log.Warn("job rejected", "status", http.StatusForbidden, "reason", "certificate is for another agent", "cert_agent", certAgent, "claimed", claimed, "remote", r.RemoteAddr)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "client certificate belongs to agent " + certAgent + ", not " + claimed})
			return
		}
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unknown mtls mode"})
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
	var uri string
	var rawVer *int
	if vp, ok := s.Blob.(blob.VersionedPutter); ok { // encrypted at rest
		var v int
		uri, v, err = vp.PutVersioned(ctx, key, body, "application/json")
		rawVer = &v
	} else {
		uri, err = s.Blob.Put(ctx, key, body, "application/json")
	}
	if err != nil {
		s.Repo.FailJob(ctx, j.JobID, "store raw payload: "+err.Error())
		s.Log.Error("blob put failed", "err", err, "job", j.JobID)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not store raw payload"})
		return
	}
	if err := s.Repo.RecordRawObject(ctx, j.JobID, uri, rawVer); err != nil {
		s.Repo.FailJob(ctx, j.JobID, "record raw payload: "+err.Error())
		s.Log.Error("record raw payload failed", "err", err, "job", j.JobID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not record raw payload"})
		return
	}
	bom, notes, err := normaliser.FromJob(j)
	if err != nil {
		s.Repo.FailJob(ctx, j.JobID, "normalise: "+err.Error())
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	notes = append(append([]string{}, j.Notes...), notes...)
	sum, err := s.Repo.SaveResult(ctx, store.SaveInput{JobID: j.JobID, Asset: j.Asset, BOM: bom, Findings: j.Findings, RawURI: uri, RawKEKVersion: rawVer, Notes: notes})
	if err != nil {
		s.Repo.FailJob(ctx, j.JobID, "save: "+err.Error())
		s.Log.Error("save failed", "err", err, "job", j.JobID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save result"})
		return
	}
	s.Log.Info("job accepted", "job", j.JobID, "agent", j.AgentID, "components", sum.Components, "findings", sum.Findings,
		"new_findings", sum.NewFindings, "reopened", sum.Reopened, "raw", uri)
	s.notify(j.JobID, j.Asset.Hostname, j.Asset.Application, sum)
	writeJSON(w, http.StatusAccepted, JobResponse{JobID: j.JobID, Status: "processed", RawURI: uri, Summary: sum, Notes: notes})
}

type list[T any] struct {
	Items []T `json:"items"`
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AssetFilter{Name: strings.TrimSpace(q.Get("name")), Kind: q.Get("kind")}
	if f.Kind != "" && f.Kind != "host" && f.Kind != "application" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be host or application"})
		return
	}
	items, err := s.Repo.ListAssets(r.Context(), f)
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
