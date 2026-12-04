// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

// Post-scan triage: a status, reason and assignee per stable finding identity
// (asset_id, finding_key), with an append-only audit history. See
// docs/ARCHITECTURE.md "Triage".

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Triage statuses.
const (
	TriageOpen         = "open"
	TriageAcknowledged = "acknowledged"
	TriageInProgress   = "in_progress"
	TriageResolved     = "resolved"
	TriageSuppressed   = "suppressed"
)

// TriageStatuses lists the valid statuses in workflow order.
var TriageStatuses = []string{TriageOpen, TriageAcknowledged, TriageInProgress, TriageResolved, TriageSuppressed}

// Triage actors recorded in the audit history. There is no per-user
// authentication: HTTP writes are authorised by the shared admin token.
const (
	ActorAdminToken = "admin-token" // HTTP API with QSAFE_ADMIN_TOKEN
	ActorCLI        = "cli"         // qsafe report triage (direct database access)
	ActorSystem     = "system"      // a scan reopened a resolved finding
)

// Limits on triage text.
const (
	MaxTriageReason   = 2000
	MaxTriageAssignee = 200
	MaxClaimedActor   = 100
)

// ErrInvalidTriage wraps triage validation errors (HTTP 400).
var ErrInvalidTriage = errors.New("invalid triage")

// TriageView is the triage state shown with a finding.
type TriageView struct {
	Status    string     `json:"status"`
	Reason    string     `json:"reason,omitempty"`
	Assignee  string     `json:"assignee,omitempty"`
	CreatedAt *time.Time `json:"createdAt,omitempty"`
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
	UpdatedBy string     `json:"updatedBy,omitempty"`
}

// TriageEvent is one audit history entry (newest first in listings).
type TriageEvent struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Actor      string    `json:"actor"`
	FromStatus string    `json:"fromStatus"`
	ToStatus   string    `json:"toStatus"`
	Reason     string    `json:"reason,omitempty"`
	// FromAssignee / ToAssignee are set when the assignee changed.
	FromAssignee string `json:"fromAssignee,omitempty"`
	ToAssignee   string `json:"toAssignee,omitempty"`
	// ClaimedActor is self-asserted (X-QSafe-Actor header, CLI -actor flag)
	// and NOT authenticated.
	ClaimedActor string `json:"claimedActor,omitempty"`
	FindingID    string `json:"findingId,omitempty"`
	ScanJobID    string `json:"scanJobId,omitempty"`
}

// eventDetail is the (possibly encrypted) JSON detail of an event.
type eventDetail struct {
	Reason       string `json:"reason,omitempty"`
	FromAssignee string `json:"fromAssignee,omitempty"`
	ToAssignee   string `json:"toAssignee,omitempty"`
	ClaimedActor string `json:"claimedActor,omitempty"`
}

// TriageInput is one triage change.
type TriageInput struct {
	Status string
	// Reason explains the new status; required for resolved and suppressed.
	// It replaces the previous reason ("" clears it).
	Reason string
	// Assignee replaces the assignee; nil keeps the current one, "" clears it.
	Assignee *string
	// Actor is the authenticated principal (ActorAdminToken, ActorCLI).
	Actor string
	// ClaimedActor is a self-asserted name, recorded but not authenticated.
	ClaimedActor string
}

// ValidStatus reports whether s is a triage status.
func ValidStatus(s string) bool {
	for _, v := range TriageStatuses {
		if s == v {
			return true
		}
	}
	return false
}

func checkText(field, v string, max int, multiline bool) error {
	if !utf8.ValidString(v) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidTriage, field)
	}
	if n := utf8.RuneCountInString(v); n > max {
		return fmt.Errorf("%w: %s is longer than %d characters", ErrInvalidTriage, field, max)
	}
	for _, r := range v {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t')) {
			return fmt.Errorf("%w: %s contains control characters", ErrInvalidTriage, field)
		}
	}
	return nil
}

// ValidateTriage checks a change and trims its text in place.
func ValidateTriage(in *TriageInput) error {
	in.Status = strings.TrimSpace(in.Status)
	in.Reason = strings.TrimSpace(strings.ReplaceAll(in.Reason, "\r\n", "\n"))
	in.ClaimedActor = strings.TrimSpace(in.ClaimedActor)
	if !ValidStatus(in.Status) {
		return fmt.Errorf("%w: status must be one of %s", ErrInvalidTriage, strings.Join(TriageStatuses, ", "))
	}
	if (in.Status == TriageResolved || in.Status == TriageSuppressed) && in.Reason == "" {
		return fmt.Errorf("%w: a reason is required to mark a finding %s", ErrInvalidTriage, in.Status)
	}
	if err := checkText("reason", in.Reason, MaxTriageReason, true); err != nil {
		return err
	}
	if in.Assignee != nil {
		a := strings.TrimSpace(*in.Assignee)
		in.Assignee = &a
		if err := checkText("assignee", a, MaxTriageAssignee, false); err != nil {
			return err
		}
	}
	if err := checkText("actor", in.ClaimedActor, MaxClaimedActor, false); err != nil {
		return err
	}
	if in.Actor == "" {
		return fmt.Errorf("%w: actor is required", ErrInvalidTriage)
	}
	return nil
}

// triageCols selects alias t (finding_triage) for triageRow.dest.
const triageCols = `t.id::text, t.status, t.reason, t.reason_enc, t.assignee, t.assignee_enc, t.created_at, t.updated_at, t.updated_by`

// triageRow is a LEFT JOINed finding_triage row (all NULL when untriaged).
type triageRow struct {
	id, status, reason, assignee, by *string
	reasonEnc, assigneeEnc           []byte
	created, updated                 *time.Time
}

func (r *triageRow) dest() []any {
	return []any{&r.id, &r.status, &r.reason, &r.reasonEnc, &r.assignee, &r.assigneeEnc, &r.created, &r.updated, &r.by}
}

// resolve fills dst; encrypted values are set when op is opened.
func (r *triageRow) resolve(op *opener, dst *TriageView) {
	dst.Status = TriageOpen
	if r.id == nil {
		return
	}
	dst.Status, dst.CreatedAt, dst.UpdatedAt = *r.status, r.created, r.updated
	if r.by != nil {
		dst.UpdatedBy = *r.by
	}
	op.text("finding_triage", "reason", *r.id, r.reason, r.reasonEnc, &dst.Reason)
	op.text("finding_triage", "assignee", *r.id, r.assignee, r.assigneeEnc, &dst.Assignee)
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ValidID reports whether id looks like a row id (UUID).
func ValidID(id string) bool { return uuidRE.MatchString(id) }

// findingRef is a finding or vulnerability row and its stable identity.
type findingRef struct {
	id, assetID, key string
	vulnerability    bool
	stale            bool // key missing or from the other scheme: recomputed, not yet stored
}

// lookupFinding finds an agent finding or vulnerability row by id and makes
// sure its key uses the current scheme (recomputing it from the decrypted
// values when the row predates 0003 or encryption was switched since).
func (s *Store) lookupFinding(ctx context.Context, id string) (findingRef, error) {
	ref := findingRef{id: id}
	if !ValidID(id) {
		return ref, ErrNotFound
	}
	var typ, collector, algorithm string
	var path *string
	var pathEnc, params, paramsEnc []byte
	err := s.Pool.QueryRow(ctx, `SELECT asset_id::text, coalesce(finding_key,''), type, collector, coalesce(algorithm,''), path, path_enc, params, params_enc
		FROM findings WHERE id = $1`, id).Scan(&ref.assetID, &ref.key, &typ, &collector, &algorithm, &path, &pathEnc, &params, &paramsEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		var vulnID, pkg, bomRef string
		err = s.Pool.QueryRow(ctx, `SELECT asset_id::text, coalesce(finding_key,''), vuln_id, coalesce(package,''), coalesce(component_bom_ref,'')
			FROM vulnerabilities WHERE id = $1`, id).Scan(&ref.assetID, &ref.key, &vulnID, &pkg, &bomRef)
		if errors.Is(err, pgx.ErrNoRows) {
			return ref, ErrNotFound
		}
		if err != nil {
			return ref, err
		}
		ref.vulnerability = true
		if ref.key == "" || !strings.HasPrefix(ref.key, s.keyScheme()) {
			k, err := s.findingKeys(ctx, []string{vulnIdentity(vulnID, pkg, bomRef)})
			if err != nil {
				return ref, err
			}
			ref.key, ref.stale = k[0], true
		}
		return ref, nil
	}
	if err != nil {
		return ref, err
	}
	if ref.key != "" && strings.HasPrefix(ref.key, s.keyScheme()) {
		return ref, nil
	}
	var p string
	var pj []byte
	op := s.newOpener()
	op.text("findings", "path", id, path, pathEnc, &p)
	op.raw("findings", "params", id, params, paramsEnc, &pj)
	if err := op.open(ctx); err != nil {
		return ref, err
	}
	k, err := s.findingKeys(ctx, []string{storedFindingIdentity(typ, collector, algorithm, p, pj)})
	if err != nil {
		return ref, err
	}
	ref.key, ref.stale = k[0], true
	return ref, nil
}

// SetTriage records a triage change for the finding (or vulnerability) with
// row id findingID. The state attaches to the finding's stable identity, so
// it applies to the same finding in later scans; every change appends an
// audit event. Returns ErrNotFound for unknown ids and ErrInvalidTriage
// for bad input.
func (s *Store) SetTriage(ctx context.Context, findingID string, in TriageInput) (TriageView, error) {
	if err := ValidateTriage(&in); err != nil {
		return TriageView{}, err
	}
	ref, err := s.lookupFinding(ctx, findingID)
	if err != nil {
		return TriageView{}, err
	}
	var out TriageView
	for attempt := 0; ; attempt++ {
		out, err = s.setTriage(ctx, ref, in)
		var pgErr *pgconn.PgError
		if attempt == 0 && errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue // a concurrent first triage of the same finding won; apply ours on top
		}
		return out, err
	}
}

func (s *Store) setTriage(ctx context.Context, ref findingRef, in TriageInput) (TriageView, error) {
	var out TriageView
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if ref.stale {
			table := "findings"
			if ref.vulnerability {
				table = "vulnerabilities"
			}
			if _, err := tx.Exec(ctx, `UPDATE `+table+` SET finding_key = $2 WHERE id = $1`, ref.id, ref.key); err != nil {
				return err
			}
		}
		var id, from string
		var prevAssignee *string
		var prevAssigneeEnc []byte
		err := tx.QueryRow(ctx, `SELECT id::text, status, assignee, assignee_enc FROM finding_triage WHERE asset_id = $1 AND finding_key = $2 FOR UPDATE`,
			ref.assetID, ref.key).Scan(&id, &from, &prevAssignee, &prevAssigneeEnc)
		isNew := errors.Is(err, pgx.ErrNoRows)
		switch {
		case isNew:
			id, from = newUUID(), TriageOpen
		case err != nil:
			return err
		}
		var prev string
		op := s.newOpener()
		op.text("finding_triage", "assignee", id, prevAssignee, prevAssigneeEnc, &prev)
		if err := op.open(ctx); err != nil {
			return err
		}
		assignee := prev
		if in.Assignee != nil {
			assignee = *in.Assignee
		}
		detail := eventDetail{Reason: in.Reason, ClaimedActor: in.ClaimedActor}
		if assignee != prev {
			detail.FromAssignee, detail.ToAssignee = prev, assignee
		}
		dj, _ := json.Marshal(detail)
		evID := newUUID()
		sl := s.newSealer()
		reasonF := sl.text("finding_triage", "reason", id, in.Reason)
		assigneeF := sl.text("finding_triage", "assignee", id, assignee)
		detailF := sl.json("finding_triage_events", "detail", evID, dj)
		if err := sl.seal(ctx); err != nil {
			return err
		}
		var created, updated time.Time
		if isNew {
			err = tx.QueryRow(ctx, `INSERT INTO finding_triage (id, asset_id, finding_key, status, reason, reason_enc, assignee, assignee_enc, updated_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at, updated_at`,
				id, ref.assetID, ref.key, in.Status, reasonF.Plain(), reasonF.Enc(), assigneeF.Plain(), assigneeF.Enc(), in.Actor).Scan(&created, &updated)
		} else {
			err = tx.QueryRow(ctx, `UPDATE finding_triage SET status = $2, reason = $3, reason_enc = $4, assignee = $5, assignee_enc = $6,
				updated_at = now(), updated_by = $7 WHERE id = $1 RETURNING created_at, updated_at`,
				id, in.Status, reasonF.Plain(), reasonF.Enc(), assigneeF.Plain(), assigneeF.Enc(), in.Actor).Scan(&created, &updated)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO finding_triage_events (id, triage_id, finding_id, actor, from_status, to_status, detail, detail_enc)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, evID, id, ref.id, in.Actor, from, in.Status, detailF.Plain(), detailF.Enc()); err != nil {
			return err
		}
		out = TriageView{Status: in.Status, Reason: in.Reason, Assignee: assignee, CreatedAt: &created, UpdatedAt: &updated, UpdatedBy: in.Actor}
		return nil
	})
	return out, err
}

// TriageHistory returns the audit history (newest first) of the finding's
// stable identity; empty when it was never triaged.
func (s *Store) TriageHistory(ctx context.Context, findingID string) ([]TriageEvent, error) {
	ref, err := s.lookupFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT e.id::text, e.created_at, e.actor, coalesce(e.from_status,''), e.to_status, e.detail, e.detail_enc,
		  coalesce(e.finding_id::text,''), coalesce(e.scan_job_id,'')
		FROM finding_triage_events e JOIN finding_triage t ON t.id = e.triage_id
		WHERE t.asset_id = $1 AND t.finding_key = $2 ORDER BY e.created_at DESC, e.id`, ref.assetID, ref.key)
	if err != nil {
		return nil, err
	}
	type sealed struct{ detail, enc []byte }
	out := []TriageEvent{}
	var raw []sealed
	for rows.Next() {
		var e TriageEvent
		var sv sealed
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.FromStatus, &e.ToStatus, &sv.detail, &sv.enc, &e.FindingID, &e.ScanJobID); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, e)
		raw = append(raw, sv)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	details := make([][]byte, len(out))
	op := s.newOpener()
	for i := range out {
		op.raw("finding_triage_events", "detail", out[i].ID, raw[i].detail, raw[i].enc, &details[i])
	}
	if err := op.open(ctx); err != nil {
		return nil, err
	}
	for i := range out {
		var d eventDetail
		if len(details[i]) > 0 {
			if err := json.Unmarshal(details[i], &d); err != nil {
				return nil, fmt.Errorf("triage event %s: %w", out[i].ID, err)
			}
		}
		e := &out[i]
		e.Reason, e.FromAssignee, e.ToAssignee, e.ClaimedActor = d.Reason, d.FromAssignee, d.ToAssignee, d.ClaimedActor
		if e.Actor == ActorSystem && e.Reason == "" && e.ScanJobID != "" {
			e.Reason = "Reappeared in scan job " + e.ScanJobID + "; reopened automatically."
		}
	}
	return out, nil
}
