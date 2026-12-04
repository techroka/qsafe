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
	Notes    []string
}

// SaveSummary reports what was written.
type SaveSummary struct {
	AssetID         string `json:"asset_id"`
	SnapshotID      string `json:"snapshot_id"`
	Components      int    `json:"components"`
	Occurrences     int    `json:"occurrences"`
	Findings        int    `json:"findings"`
	Vulnerabilities int    `json:"vulnerabilities"`
}

// SaveResult writes assets, snapshot, components, occurrences, findings and
// vulnerabilities in one transaction and marks the job processed.
func (s *Store) SaveResult(ctx context.Context, in SaveInput) (SaveSummary, error) {
	var sum SaveSummary
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		assetID, err := upsertAssets(ctx, tx, in.Asset)
		if err != nil {
			return err
		}
		sum.AssetID = assetID
		cbom, err := json.Marshal(in.BOM)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO snapshots (scan_job_id, asset_id, spec_version, cbom) VALUES ($1,$2,$3,$4) RETURNING id`,
			in.JobID, assetID, in.BOM.SpecVersion, cbom).Scan(&sum.SnapshotID); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		for _, c := range in.BOM.Components {
			props := map[string]string{}
			for _, p := range c.Properties {
				props[p.Name] = p.Value
			}
			pj, _ := json.Marshal(props)
			var prim, pset *string
			var nist *int
			if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
				ap := c.CryptoProperties.AlgorithmProperties
				prim, pset, nist = nilIfEmpty(ap.Primitive), nilIfEmpty(ap.ParameterSetIdentifier), ap.NISTQuantumSecurityLevel
			}
			var compID string
			err := tx.QueryRow(ctx, `INSERT INTO crypto_components
				(snapshot_id, asset_id, bom_ref, component_type, asset_type, name, version, purl, primitive, parameter_set,
				 nist_quantum_level, quantum_risk, classical_status, dedupe_key, properties)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id`,
				sum.SnapshotID, assetID, c.BOMRef, c.Type, nilIfEmpty(c.AssetType()), c.Name, nilIfEmpty(c.Version), nilIfEmpty(c.PURL),
				prim, pset, nist, nilIfEmpty(c.Prop(normaliser.PropQuantumRisk)), nilIfEmpty(c.Prop(normaliser.PropClassicalStatus)),
				c.Prop(normaliser.PropDedupeKey), pj).Scan(&compID)
			if err != nil {
				return fmt.Errorf("component %s: %w", c.Name, err)
			}
			sum.Components++
			if c.Evidence != nil {
				for _, o := range c.Evidence.Occurrences {
					var line *int
					if o.Line > 0 {
						l := o.Line
						line = &l
					}
					if _, err := tx.Exec(ctx, `INSERT INTO component_occurrences (component_id, location, line, context, sources) VALUES ($1,$2,$3,$4,$5)`,
						compID, o.Location, line, nilIfEmpty(o.AdditionalContext), nilIfEmpty(c.Prop(normaliser.PropSources))); err != nil {
						return err
					}
					sum.Occurrences++
				}
			}
		}
		for _, f := range in.Findings {
			risk, reason := normaliser.FindingRisk(f)
			pj, _ := json.Marshal(f.Params)
			if _, err := tx.Exec(ctx, `INSERT INTO findings (snapshot_id, scan_job_id, asset_id, type, collector, path, algorithm, params, evidence, quantum_risk, risk_reason)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				sum.SnapshotID, in.JobID, assetID, f.Type, f.Collector, f.Path, nilIfEmpty(f.Algorithm), pj, nilIfEmpty(f.Evidence), risk, nilIfEmpty(reason)); err != nil {
				return fmt.Errorf("finding: %w", err)
			}
			sum.Findings++
		}
		for _, v := range in.BOM.Vulnerabilities {
			sev, ref, pkg, url := "", "", "", ""
			if len(v.Ratings) > 0 {
				sev = v.Ratings[0].Severity
			}
			if len(v.Affects) > 0 {
				ref = v.Affects[0].Ref
			}
			for _, p := range v.Properties {
				if p.Name == "qsafe:package" {
					pkg = p.Value
				}
			}
			if v.Source != nil {
				url = v.Source.URL
			}
			if _, err := tx.Exec(ctx, `INSERT INTO vulnerabilities (snapshot_id, asset_id, vuln_id, severity, package, component_bom_ref, recommendation, source_url)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, sum.SnapshotID, assetID, v.ID, sev, pkg, ref, nilIfEmpty(v.Recommendation), nilIfEmpty(url)); err != nil {
				return err
			}
			sum.Vulnerabilities++
		}
		notes, _ := json.Marshal(nonNil(in.Notes))
		_, err = tx.Exec(ctx, `UPDATE scan_jobs SET status='processed', processed_at=now(), asset_id=$2, raw_object_uri=$3, notes=$4 WHERE id=$1`,
			in.JobID, assetID, in.RawURI, notes)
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
func upsertAssets(ctx context.Context, tx pgx.Tx, a job.AssetContext) (string, error) {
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
	host := a.Hostname
	if host == "" {
		host = "unknown-host"
	}
	var hostID string
	if err := tx.QueryRow(ctx, `INSERT INTO assets (organisation_id, owner_id, kind, name, environment) VALUES ($1,$2,'host',$3,$4)
		ON CONFLICT (organisation_id, kind, name) DO UPDATE SET owner_id = COALESCE(EXCLUDED.owner_id, assets.owner_id),
		environment = CASE WHEN EXCLUDED.environment <> '' THEN EXCLUDED.environment ELSE assets.environment END, updated_at = now()
		RETURNING id`, orgID, ownerID, host, a.Environment).Scan(&hostID); err != nil {
		return "", fmt.Errorf("host asset: %w", err)
	}
	if a.Application == "" {
		return hostID, nil
	}
	var appID string
	if err := tx.QueryRow(ctx, `INSERT INTO assets (organisation_id, owner_id, parent_asset_id, kind, name, environment) VALUES ($1,$2,$3,'application',$4,$5)
		ON CONFLICT (organisation_id, kind, name) DO UPDATE SET owner_id = COALESCE(EXCLUDED.owner_id, assets.owner_id),
		parent_asset_id = EXCLUDED.parent_asset_id, updated_at = now() RETURNING id`, orgID, ownerID, hostID, a.Application, a.Environment).Scan(&appID); err != nil {
		return "", fmt.Errorf("application asset: %w", err)
	}
	return appID, nil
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
		SELECT 1 FROM findings WHERE coalesce(evidence,'') || params::text || path LIKE '%' || $1 || '%'
		UNION ALL SELECT 1 FROM snapshots WHERE cbom::text LIKE '%' || $1 || '%')`, strings.ReplaceAll(needle, "%", "")).Scan(&found)
	return found, err
}

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.Pool.Ping(ctx) }
