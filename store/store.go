// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"qsafe/crypto/envelope"
	"qsafe/job"
	"qsafe/normaliser"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrDuplicateJob = errors.New("job id already received")
	ErrKeyMismatch  = errors.New("agent already registered with a different public key")
)

// Store is the Postgres repository.
type Store struct {
	Pool *pgxpool.Pool
	// Enc enables envelope encryption of sensitive fields (nil: disabled,
	// values are stored in plaintext as before).
	Enc *envelope.Encryptor
}

// Open connects to Postgres.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{Pool: pool}, nil
}

func (s *Store) Close() { s.Pool.Close() }

// Agent is a registered agent identity.
type Agent struct {
	ID        string
	Name      string
	PublicKey ed25519.PublicKey
	Revoked   bool
}

// GetAgent returns ErrNotFound for unknown agents.
func (s *Store) GetAgent(ctx context.Context, id string) (*Agent, error) {
	var a Agent
	var pub []byte
	var revoked *time.Time
	err := s.Pool.QueryRow(ctx, `SELECT id, name, public_key, revoked_at FROM agents WHERE id = $1`, id).Scan(&a.ID, &a.Name, &pub, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.PublicKey, a.Revoked = ed25519.PublicKey(pub), revoked != nil
	return &a, nil
}

// RegisterAgent stores an agent's public key. Re-registering the same key is
// a no-op; a different key for the same id is rejected, and a revoked agent
// returns ErrAgentRevoked so it is restored explicitly, never by accident.
func (s *Store) RegisterAgent(ctx context.Context, id, name string, pub ed25519.PublicKey, via string) error {
	tag, err := s.Pool.Exec(ctx, `INSERT INTO agents (id, name, public_key, enrolled_via) VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO NOTHING`, id, name, []byte(pub), via)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	existing, err := s.GetAgent(ctx, id)
	if err != nil {
		return err
	}
	if !existing.PublicKey.Equal(pub) {
		return ErrKeyMismatch
	}
	if existing.Revoked {
		return ErrAgentRevoked
	}
	return nil
}

// JobClaim records receipt of a job; the job id primary key provides replay protection.
type JobClaim struct {
	ID, AgentID   string
	CreatedAt     time.Time
	PayloadSHA256 string
	PayloadBytes  int
}

// ClaimJob inserts the job row or returns ErrDuplicateJob.
func (s *Store) ClaimJob(ctx context.Context, c JobClaim) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO scan_jobs (id, agent_id, agent_created_at, payload_sha256, payload_bytes) VALUES ($1,$2,$3,$4,$5)`,
		c.ID, c.AgentID, c.CreatedAt, c.PayloadSHA256, c.PayloadBytes)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrDuplicateJob
	}
	if err == nil {
		_, _ = s.Pool.Exec(ctx, `UPDATE agents SET last_seen_at = now() WHERE id = $1`, c.AgentID)
	}
	return err
}

// FailJob marks a job as failed.
func (s *Store) FailJob(ctx context.Context, id, msg string) {
	_, _ = s.Pool.Exec(ctx, `UPDATE scan_jobs SET status='failed', error=$2, processed_at=now() WHERE id=$1`, id, msg)
}

// SaveInput is everything persisted for one accepted job.
type SaveInput struct {
	JobID    string
	Asset    job.AssetContext
	BOM      *normaliser.BOM
	Findings []job.Finding
	RawURI   string
	// RawKEKVersion is the KEK version of the encrypted raw payload; nil
	// when the payload was stored in plaintext.
	RawKEKVersion *int
	Notes         []string
}

// SaveSummary reports what was written.
type SaveSummary struct {
	AssetID         string `json:"asset_id"`
	SnapshotID      string `json:"snapshot_id"`
	Components      int    `json:"components"`
	Occurrences     int    `json:"occurrences"`
	Findings        int    `json:"findings"`
	Vulnerabilities int    `json:"vulnerabilities"`
	// NewFindings counts findings whose stable identity (finding_key) was
	// never seen on this asset before; Reopened counts resolved findings
	// (and vulnerabilities) that reappeared and were set back to open.
	NewFindings int `json:"new_findings"`
	Reopened    int `json:"reopened"`
	// Baseline is set when the asset's previous scan has no comparable
	// finding keys (it predates migration 0003, or encryption at rest was
	// switched on or off since): nothing is reported as new for this job.
	Baseline bool `json:"baseline,omitempty"`
	// Changes lists the new and reopened agent findings, for notifications.
	Changes []FindingChange `json:"-"`
}

// FindingChange is an agent finding that is new on its asset or reappeared
// after being resolved. It carries classification only: no path, params or
// evidence.
type FindingChange struct {
	ID          string
	Type        string
	Collector   string
	Algorithm   string
	QuantumRisk string
	RiskReason  string
	Severity    string
	Reopened    bool
}

// assetRow is a host or application asset ready to upsert.
type assetRow struct {
	id, kind, name string // id is used only if the row is new
	enc            *field
	bidx           *string
}

type occurrenceRow struct {
	id                string
	location, context *field
	line              *int
}

type componentRow struct {
	id          string
	props       *field
	occurrences []occurrenceRow
}

type findingRow struct {
	id                     string
	key                    string
	path, params, evidence *field
}

// preparedSave holds every id and (possibly sealed) sensitive value of one
// job, computed before the transaction so OpenBao is not called while rows
// are locked.
type preparedSave struct {
	host, app  *assetRow
	snapshotID string
	cbom       *field
	components []componentRow
	findings   []findingRow
	vulnKeys   []string
	notes      *field
}

func (s *Store) prepareSave(ctx context.Context, in SaveInput) (*preparedSave, error) {
	sl := s.newSealer()
	p := &preparedSave{snapshotID: newUUID()}
	host := in.Asset.Hostname
	if host == "" {
		host = "unknown-host"
	}
	p.host = &assetRow{id: newUUID(), kind: "host", name: host}
	if in.Asset.Application != "" {
		p.app = &assetRow{id: newUUID(), kind: "application", name: in.Asset.Application}
	}
	for _, a := range []*assetRow{p.host, p.app} {
		if a == nil || s.Enc == nil {
			continue
		}
		a.enc = sl.text("assets", "name", a.id, a.name)
		domain, norm := assetIndexInput(a.kind, a.name)
		h, err := s.Enc.BlindIndex(ctx, domain, norm)
		if err != nil {
			return nil, err
		}
		a.bidx = &h[0]
	}
	cbom, err := json.Marshal(in.BOM)
	if err != nil {
		return nil, err
	}
	p.cbom = sl.json("snapshots", "cbom", p.snapshotID, cbom)
	for _, c := range in.BOM.Components {
		props := map[string]string{}
		for _, pr := range c.Properties {
			props[pr.Name] = pr.Value
		}
		pj, _ := json.Marshal(props)
		cr := componentRow{id: newUUID()}
		cr.props = sl.json("crypto_components", "properties", cr.id, pj)
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				or := occurrenceRow{id: newUUID()}
				if o.Line > 0 {
					l := o.Line
					or.line = &l
				}
				// location is NOT NULL in the legacy schema: "" is kept as a value.
				or.location = sl.textAlways("component_occurrences", "location", or.id, o.Location)
				or.context = sl.text("component_occurrences", "context", or.id, o.AdditionalContext)
				cr.occurrences = append(cr.occurrences, or)
			}
		}
		p.components = append(p.components, cr)
	}
	identities := make([]string, 0, len(in.Findings)+len(in.BOM.Vulnerabilities))
	for _, f := range in.Findings {
		identities = append(identities, findingIdentity(f.Type, f.Collector, f.Algorithm, f.Path, f.Params))
	}
	for _, v := range in.BOM.Vulnerabilities {
		pkg, ref := vulnPackageRef(v)
		identities = append(identities, vulnIdentity(v.ID, pkg, ref))
	}
	keys, err := s.findingKeys(ctx, identities)
	if err != nil {
		return nil, fmt.Errorf("finding keys: %w", err)
	}
	p.vulnKeys = keys[len(in.Findings):]
	for i, f := range in.Findings {
		fr := findingRow{id: newUUID(), key: keys[i]}
		pj, _ := json.Marshal(f.Params)
		fr.path = sl.textAlways("findings", "path", fr.id, f.Path)
		fr.params = sl.json("findings", "params", fr.id, pj)
		fr.evidence = sl.text("findings", "evidence", fr.id, f.Evidence)
		p.findings = append(p.findings, fr)
	}
	notes, _ := json.Marshal(nonNil(in.Notes))
	p.notes = sl.json("scan_jobs", "notes", in.JobID, notes)
	if err := sl.seal(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// SaveResult writes assets, snapshot, components, occurrences, findings and
// vulnerabilities in one transaction and marks the job processed. With
// encryption enabled the sensitive fields are sealed first (see crypto.go).
func (s *Store) SaveResult(ctx context.Context, in SaveInput) (SaveSummary, error) {
	var sum SaveSummary
	p, err := s.prepareSave(ctx, in)
	if err != nil {
		return sum, err
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		assetID, err := upsertAssets(ctx, tx, in.Asset, p)
		if err != nil {
			return err
		}
		sum.AssetID = assetID
		seen, baseline, err := s.previousKeys(ctx, tx, assetID, p)
		if err != nil {
			return fmt.Errorf("finding history: %w", err)
		}
		sum.Baseline = baseline
		if err := tx.QueryRow(ctx, `INSERT INTO snapshots (id, scan_job_id, asset_id, spec_version, cbom, cbom_enc) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			p.snapshotID, in.JobID, assetID, in.BOM.SpecVersion, p.cbom.Plain(), p.cbom.Enc()).Scan(&sum.SnapshotID); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		for i, c := range in.BOM.Components {
			cr := p.components[i]
			var prim, pset *string
			var nist *int
			if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
				ap := c.CryptoProperties.AlgorithmProperties
				prim, pset, nist = nilIfEmpty(ap.Primitive), nilIfEmpty(ap.ParameterSetIdentifier), ap.NISTQuantumSecurityLevel
			}
			_, err := tx.Exec(ctx, `INSERT INTO crypto_components
				(id, snapshot_id, asset_id, bom_ref, component_type, asset_type, name, version, purl, primitive, parameter_set,
				 nist_quantum_level, quantum_risk, classical_status, dedupe_key, properties, properties_enc)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
				cr.id, sum.SnapshotID, assetID, c.BOMRef, c.Type, nilIfEmpty(c.AssetType()), c.Name, nilIfEmpty(c.Version), nilIfEmpty(c.PURL),
				prim, pset, nist, nilIfEmpty(c.Prop(normaliser.PropQuantumRisk)), nilIfEmpty(c.Prop(normaliser.PropClassicalStatus)),
				c.Prop(normaliser.PropDedupeKey), cr.props.Plain(), cr.props.Enc())
			if err != nil {
				return fmt.Errorf("component %s: %w", c.Name, err)
			}
			sum.Components++
			for _, o := range cr.occurrences {
				if _, err := tx.Exec(ctx, `INSERT INTO component_occurrences (id, component_id, location, location_enc, line, context, context_enc, sources)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
					o.id, cr.id, o.location.Plain(), o.location.Enc(), o.line, o.context.Plain(), o.context.Enc(),
					nilIfEmpty(c.Prop(normaliser.PropSources))); err != nil {
					return err
				}
				sum.Occurrences++
			}
		}
		changed := map[string]bool{} // finding keys already listed in Changes
		rowByKey := map[string]string{}
		for i, f := range in.Findings {
			fr := p.findings[i]
			risk, reason := normaliser.FindingRisk(f)
			if _, err := tx.Exec(ctx, `INSERT INTO findings (id, snapshot_id, scan_job_id, asset_id, type, collector, path, path_enc, algorithm,
				params, params_enc, evidence, evidence_enc, quantum_risk, risk_reason, finding_key)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
				fr.id, sum.SnapshotID, in.JobID, assetID, f.Type, f.Collector, fr.path.Plain(), fr.path.Enc(), nilIfEmpty(f.Algorithm),
				fr.params.Plain(), fr.params.Enc(), fr.evidence.Plain(), fr.evidence.Enc(), risk, nilIfEmpty(reason), fr.key); err != nil {
				return fmt.Errorf("finding: %w", err)
			}
			sum.Findings++
			if _, dup := rowByKey[fr.key]; !dup {
				rowByKey[fr.key] = fr.id
			}
			if !baseline && !seen[fr.key] && !changed[fr.key] {
				changed[fr.key] = true
				sum.NewFindings++
				sum.Changes = append(sum.Changes, FindingChange{ID: fr.id, Type: f.Type, Collector: f.Collector, Algorithm: f.Algorithm,
					QuantumRisk: risk, RiskReason: reason, Severity: SeverityForRisk(risk)})
			}
		}
		for i, v := range in.BOM.Vulnerabilities {
			sev, url := "", ""
			pkg, ref := vulnPackageRef(v)
			if len(v.Ratings) > 0 {
				sev = v.Ratings[0].Severity
			}
			if v.Source != nil {
				url = v.Source.URL
			}
			id := newUUID()
			if _, err := tx.Exec(ctx, `INSERT INTO vulnerabilities (id, snapshot_id, asset_id, vuln_id, severity, package, component_bom_ref, recommendation, source_url, finding_key)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, sum.SnapshotID, assetID, v.ID, sev, pkg, ref, nilIfEmpty(v.Recommendation), nilIfEmpty(url), p.vulnKeys[i]); err != nil {
				return err
			}
			if _, dup := rowByKey[p.vulnKeys[i]]; !dup {
				rowByKey[p.vulnKeys[i]] = id
			}
			sum.Vulnerabilities++
		}
		reopened, err := reopenResolved(ctx, tx, assetID, in.JobID, rowByKey)
		if err != nil {
			return fmt.Errorf("reopen resolved findings: %w", err)
		}
		sum.Reopened = len(reopened)
		for i, f := range in.Findings {
			key := p.findings[i].key
			if !reopened[key] || changed[key] {
				continue
			}
			changed[key] = true
			risk, reason := normaliser.FindingRisk(f)
			sum.Changes = append(sum.Changes, FindingChange{ID: p.findings[i].id, Type: f.Type, Collector: f.Collector, Algorithm: f.Algorithm,
				QuantumRisk: risk, RiskReason: reason, Severity: SeverityForRisk(risk), Reopened: true})
		}
		_, err = tx.Exec(ctx, `UPDATE scan_jobs SET status='processed', processed_at=now(), asset_id=$2, raw_object_uri=$3, notes=$4, notes_enc=$5,
			raw_kek_version=coalesce($6, raw_kek_version) WHERE id=$1`,
			in.JobID, assetID, in.RawURI, p.notes.Plain(), p.notes.Enc(), in.RawKEKVersion)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE assets SET last_scan_at = now(), updated_at = now() WHERE id = $1`, assetID)
		return err
	})
	return sum, err
}

// upsertAssets ensures organisation, owner, host and (optionally) application
// rows exist and returns the id of the most specific asset.
func upsertAssets(ctx context.Context, tx pgx.Tx, a job.AssetContext, p *preparedSave) (string, error) {
	org := a.Organisation
	if org == "" {
		org = "default"
	}
	var orgID string
	if err := tx.QueryRow(ctx, `INSERT INTO organisations (name) VALUES ($1) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id`, org).Scan(&orgID); err != nil {
		return "", fmt.Errorf("organisation: %w", err)
	}
	var ownerID *string
	if a.Owner != "" {
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO owners (organisation_id, name) VALUES ($1,$2) ON CONFLICT (organisation_id, name) DO UPDATE SET name = EXCLUDED.name RETURNING id`, orgID, a.Owner).Scan(&id); err != nil {
			return "", fmt.Errorf("owner: %w", err)
		}
		ownerID = &id
	}
	host := assetUpdate{
		conflict: `owner_id = COALESCE(EXCLUDED.owner_id, assets.owner_id),
			environment = CASE WHEN EXCLUDED.environment <> '' THEN EXCLUDED.environment ELSE assets.environment END, updated_at = now()`,
		legacy: `UPDATE assets SET owner_id = COALESCE($2::uuid, owner_id),
			environment = CASE WHEN $3::text <> '' THEN $3::text ELSE environment END, updated_at = now() WHERE id = $1`,
	}
	hostID, err := upsertAsset(ctx, tx, orgID, ownerID, nil, a.Environment, p.host, host)
	if err != nil {
		return "", fmt.Errorf("host asset: %w", err)
	}
	if p.app == nil {
		return hostID, nil
	}
	app := assetUpdate{
		conflict: `owner_id = COALESCE(EXCLUDED.owner_id, assets.owner_id), parent_asset_id = EXCLUDED.parent_asset_id, updated_at = now()`,
		legacy:   `UPDATE assets SET owner_id = COALESCE($2::uuid, owner_id), parent_asset_id = $3::uuid, updated_at = now() WHERE id = $1`,
	}
	appID, err := upsertAsset(ctx, tx, orgID, ownerID, &hostID, a.Environment, p.app, app)
	if err != nil {
		return "", fmt.Errorf("application asset: %w", err)
	}
	return appID, nil
}

// assetUpdate is how an existing asset row is refreshed: conflict is the
// ON CONFLICT DO UPDATE SET list; legacy updates a legacy row by id ($1)
// with owner ($2) and environment (host) or parent (application) ($3).
type assetUpdate struct{ conflict, legacy string }

// upsertAsset inserts or updates one asset and returns its id. Plaintext rows
// conflict on (organisation_id, kind, name); encrypted rows on
// (organisation_id, kind, name_bidx). With encryption enabled, a legacy
// plaintext row for the same name is reused (it keeps its plaintext until
// 'qsafe crypto encrypt-existing' converts it) rather than duplicated.
func upsertAsset(ctx context.Context, tx pgx.Tx, orgID string, ownerID, parentID *string, env string, r *assetRow, u assetUpdate) (string, error) {
	var id string
	if r.bidx == nil {
		err := tx.QueryRow(ctx, `INSERT INTO assets (id, organisation_id, owner_id, parent_asset_id, kind, name, environment) VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (organisation_id, kind, name) DO UPDATE SET `+u.conflict+` RETURNING id`,
			r.id, orgID, ownerID, parentID, r.kind, r.name, env).Scan(&id)
		return id, err
	}
	legacy := `SELECT id FROM assets WHERE organisation_id = $1 AND kind = $2 AND name_enc IS NULL AND name = $3 ORDER BY created_at LIMIT 1`
	match := r.name
	if r.kind == "host" {
		legacy = `SELECT id FROM assets WHERE organisation_id = $1 AND kind = $2 AND name_enc IS NULL
			AND rtrim(lower(btrim(name)), '.') = $3 ORDER BY created_at LIMIT 1`
		match = NormaliseHostname(r.name)
	}
	err := tx.QueryRow(ctx, legacy, orgID, r.kind, match).Scan(&id)
	switch {
	case err == nil:
		third := any(env)
		if r.kind != "host" {
			third = parentID
		}
		_, err = tx.Exec(ctx, u.legacy, id, ownerID, third)
		return id, err
	case !errors.Is(err, pgx.ErrNoRows):
		return "", err
	}
	err = tx.QueryRow(ctx, `INSERT INTO assets (id, organisation_id, owner_id, parent_asset_id, kind, name, name_enc, name_bidx, environment)
		VALUES ($1,$2,$3,$4,$5,NULL,$6,$7,$8)
		ON CONFLICT (organisation_id, kind, name_bidx) DO UPDATE SET `+u.conflict+` RETURNING id`,
		r.id, orgID, ownerID, parentID, r.kind, r.enc.Enc(), *r.bidx, env).Scan(&id)
	return id, err
}

// vulnPackageRef returns a vulnerability's package and affected component ref.
func vulnPackageRef(v normaliser.Vulnerability) (pkg, ref string) {
	if len(v.Affects) > 0 {
		ref = v.Affects[0].Ref
	}
	for _, p := range v.Properties {
		if p.Name == "qsafe:package" {
			pkg = p.Value
		}
	}
	return pkg, ref
}

// previousKeys returns which of this job's finding keys the asset already
// had in earlier scans. baseline is true when the asset's latest earlier
// snapshot has findings without a comparable key (written before 0003, or
// under the other key scheme): then nothing is reported as new, so an
// upgrade or an encryption switch does not flood notifications.
func (s *Store) previousKeys(ctx context.Context, tx pgx.Tx, assetID string, p *preparedSave) (map[string]bool, bool, error) {
	var baseline bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM findings f
		WHERE f.snapshot_id = (SELECT id FROM snapshots WHERE asset_id = $1 ORDER BY created_at DESC LIMIT 1)
		  AND (f.finding_key IS NULL OR left(f.finding_key, length($2)) <> $2))`, assetID, s.keyScheme()).Scan(&baseline); err != nil {
		return nil, false, err
	}
	keys := make([]string, len(p.findings))
	for i, f := range p.findings {
		keys[i] = f.key
	}
	seen := map[string]bool{}
	if len(keys) == 0 {
		return seen, baseline, nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT finding_key FROM findings WHERE asset_id = $1 AND finding_key = ANY($2)`, assetID, keys)
	if err != nil {
		return nil, false, err
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, false, err
	}
	for _, k := range got {
		seen[k] = true
	}
	return seen, baseline, nil
}

// reopenResolved sets resolved triage entries whose finding reappeared in
// this scan back to open (resolved means "gone"; use suppressed to keep a
// finding that is still present out of the way) and records a 'system'
// history event. rowByKey maps each finding key of the job to a row id.
func reopenResolved(ctx context.Context, tx pgx.Tx, assetID, jobID string, rowByKey map[string]string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(rowByKey) == 0 {
		return out, nil
	}
	keys := make([]string, 0, len(rowByKey))
	for k := range rowByKey {
		keys = append(keys, k)
	}
	rows, err := tx.Query(ctx, `UPDATE finding_triage SET status = 'open', reason = NULL, reason_enc = NULL, updated_at = now(), updated_by = 'system'
		WHERE asset_id = $1 AND finding_key = ANY($2) AND status = 'resolved' RETURNING id::text, finding_key`, assetID, keys)
	if err != nil {
		return nil, err
	}
	type hit struct{ id, key string }
	hits, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (hit, error) {
		var h hit
		return h, r.Scan(&h.id, &h.key)
	})
	if err != nil {
		return nil, err
	}
	for _, h := range hits {
		if _, err := tx.Exec(ctx, `INSERT INTO finding_triage_events (id, triage_id, finding_id, scan_job_id, actor, from_status, to_status)
			VALUES ($1,$2,$3,$4,'system','resolved','open')`, newUUID(), h.id, rowByKey[h.key], jobID); err != nil {
			return nil, err
		}
		out[h.key] = true
	}
	return out, nil
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Counts returns row counts of the main tables (used by e2e and healthz).
func (s *Store) Counts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	for _, t := range []string{"organisations", "owners", "assets", "agents", "scan_jobs", "snapshots", "crypto_components", "component_occurrences", "findings", "vulnerabilities"} {
		var n int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{t}.Sanitize()).Scan(&n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, nil
}

// HasFindingContaining is a test/e2e helper: reports whether any stored text
// column contains needle (used to prove secrets were never stored).
func (s *Store) HasFindingContaining(ctx context.Context, needle string) (bool, error) {
	var found bool
	err := s.Pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM findings WHERE coalesce(evidence,'') || coalesce(params::text,'') || coalesce(path,'') LIKE '%' || $1 || '%'
		UNION ALL SELECT 1 FROM snapshots WHERE coalesce(cbom::text,'') LIKE '%' || $1 || '%')`, strings.ReplaceAll(needle, "%", "")).Scan(&found)
	return found, err
}

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.Pool.Ping(ctx) }
