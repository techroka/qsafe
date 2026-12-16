// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package ingest

// Reporting endpoints: exports (CSV/JSON), CBOM downloads, triage changes
// and history, plus the post-ingest notification hook.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"qsafe/export"
	"qsafe/notify"
	"qsafe/store"
)

// ActorHeader is an optional, self-asserted name recorded with triage
// changes. It is NOT authenticated: anyone with the admin token can send
// any value. The authenticated actor is always store.ActorAdminToken.
const ActorHeader = "X-QSafe-Actor"

// ReportRepository is what the reporting endpoints need from storage.
type ReportRepository interface {
	SetTriage(ctx context.Context, findingID string, in store.TriageInput) (store.TriageView, error)
	TriageHistory(ctx context.Context, findingID string) ([]store.TriageEvent, error)
	SnapshotCBOM(ctx context.Context, snapshotID string) (store.CBOMDoc, error)
	LatestCBOM(ctx context.Context, assetID string) (store.CBOMDoc, error)
}

// TriageRequest is the body of PATCH /v1/findings/{id}/triage. assignee may
// be omitted (keep) or "" (clear).
type TriageRequest struct {
	Status   string  `json:"status"`
	Reason   string  `json:"reason"`
	Assignee *string `json:"assignee"`
}

func (s *Server) internalError(w http.ResponseWriter, what string, err error) {
	s.Log.Error(what, "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}

// claimedActor sanitises the self-asserted X-QSafe-Actor header.
func claimedActor(r *http.Request) string {
	v := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(r.Header.Get(ActorHeader)))
	if rs := []rune(v); len(rs) > store.MaxClaimedActor {
		v = string(rs[:store.MaxClaimedActor])
	}
	return v
}

func (s *Server) setTriage(w http.ResponseWriter, r *http.Request) {
	var req TriageRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": `invalid JSON body: want {"status", "reason", "assignee"}`})
		return
	}
	id := r.PathValue("id")
	in := store.TriageInput{Status: req.Status, Reason: req.Reason, Assignee: req.Assignee, Actor: store.ActorAdminToken, ClaimedActor: claimedActor(r)}
	v, err := s.Repo.SetTriage(r.Context(), id, in)
	switch {
	case errors.Is(err, store.ErrInvalidTriage):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": strings.TrimPrefix(err.Error(), store.ErrInvalidTriage.Error()+": ")})
		return
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
		return
	case err != nil:
		s.internalError(w, "set triage", err)
		return
	}
	// Reason and assignee may be sensitive: log the change, not the text.
	s.Log.Info("finding triaged", "finding", id, "status", v.Status, "actor", store.ActorAdminToken, "claimed_actor", in.ClaimedActor, "remote", r.RemoteAddr)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) triageHistory(w http.ResponseWriter, r *http.Request) {
	items, err := s.Repo.TriageHistory(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
	case err != nil:
		s.internalError(w, "triage history", err)
	default:
		writeJSON(w, http.StatusOK, list[store.TriageEvent]{items})
	}
}

// export serves GET /v1/export/{findings|inventory}?format=csv|json&asset_id=.
// Exports are bulk dumps of decrypted data, so they need the admin token.
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	what, format, assetID := r.PathValue("what"), strings.ToLower(q.Get("format")), q.Get("asset_id")
	if format == "" {
		format = export.JSON
	}
	if err := export.CheckKind(what, format); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if assetID != "" && !store.ValidID(assetID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "asset_id must be an asset id"})
		return
	}
	var findings []store.FindingView
	var components []store.ComponentView
	var err error
	if what == export.Findings {
		findings, err = s.Repo.ListFindings(r.Context(), assetID)
	} else {
		components, err = s.Repo.ListComponents(r.Context(), store.ComponentFilter{AssetID: assetID, IncludeLibraries: q.Get("include") == "libraries", All: true})
	}
	if err != nil {
		s.internalError(w, "export "+what, err)
		return
	}
	now := time.Now()
	var buf bytes.Buffer // render fully first so an error is still a clean 500
	if err := export.Write(&buf, what, format, assetID, now, findings, components); err != nil {
		s.internalError(w, "export "+what, err)
		return
	}
	s.Log.Info("export downloaded", "what", what, "format", format, "asset", assetID, "rows", len(findings)+len(components), "remote", r.RemoteAddr)
	download(w, export.ContentType(format), export.Filename(what, format, assetID, now), buf.Bytes())
}

func download(w http.ResponseWriter, contentType, filename string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) snapshotCBOM(w http.ResponseWriter, r *http.Request) {
	d, err := s.Repo.SnapshotCBOM(r.Context(), r.PathValue("id"))
	s.serveCBOM(w, r, d, err)
}

func (s *Server) assetCBOM(w http.ResponseWriter, r *http.Request) {
	d, err := s.Repo.LatestCBOM(r.Context(), r.PathValue("id"))
	s.serveCBOM(w, r, d, err)
}

func (s *Server) serveCBOM(w http.ResponseWriter, r *http.Request, d store.CBOMDoc, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no CBOM: unknown id or asset never scanned"})
		return
	case err != nil:
		s.internalError(w, "cbom", err)
		return
	}
	ct := export.CycloneDXMediaType
	if d.SpecVersion != "" {
		ct += "; version=" + d.SpecVersion
	}
	s.Log.Info("cbom downloaded", "snapshot", d.SnapshotID, "asset", d.AssetID, "remote", r.RemoteAddr)
	download(w, ct, export.CBOMFilename(d), d.JSON)
}

// notify hands the job's new and reopened findings to the notifier. It
// never blocks or fails ingest.
func (s *Server) notify(jobID, host, app string, sum store.SaveSummary) {
	if s.Notifier == nil || len(sum.Changes) == 0 {
		return
	}
	if host == "" {
		host = "unknown-host" // as stored (store.prepareSave)
	}
	asset := notify.Asset{ID: sum.AssetID, Name: host, Kind: "host"}
	if app != "" {
		asset = notify.Asset{ID: sum.AssetID, Name: app, Kind: "application", Host: host}
	}
	ev := notify.Event{JobID: jobID, Asset: asset, At: time.Now()}
	for _, c := range sum.Changes {
		ev.Findings = append(ev.Findings, notify.Finding{ID: c.ID, Type: c.Type, Collector: c.Collector, Algorithm: c.Algorithm,
			QuantumRisk: c.QuantumRisk, Severity: c.Severity, Reopened: c.Reopened})
	}
	s.Notifier.Enqueue(ev)
}
