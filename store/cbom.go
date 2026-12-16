// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// CBOMDoc is a snapshot's stored CycloneDX document (decrypted).
type CBOMDoc struct {
	SnapshotID  string
	AssetID     string
	JobID       string
	SpecVersion string
	CreatedAt   time.Time
	JSON        []byte
}

// SnapshotCBOM returns the CBOM of one snapshot (ErrNotFound if unknown).
func (s *Store) SnapshotCBOM(ctx context.Context, snapshotID string) (CBOMDoc, error) {
	if !ValidID(snapshotID) {
		return CBOMDoc{}, ErrNotFound
	}
	return s.cbom(ctx, `WHERE id = $1`, snapshotID)
}

// LatestCBOM returns the CBOM of the asset's latest snapshot (ErrNotFound if
// the asset is unknown or has never been scanned).
func (s *Store) LatestCBOM(ctx context.Context, assetID string) (CBOMDoc, error) {
	if !ValidID(assetID) {
		return CBOMDoc{}, ErrNotFound
	}
	return s.cbom(ctx, `WHERE asset_id = $1 ORDER BY created_at DESC LIMIT 1`, assetID)
}

func (s *Store) cbom(ctx context.Context, where string, arg string) (CBOMDoc, error) {
	var d CBOMDoc
	var plain, enc []byte
	err := s.Pool.QueryRow(ctx, `SELECT id::text, asset_id::text, scan_job_id, spec_version, created_at, cbom, cbom_enc FROM snapshots `+where, arg).
		Scan(&d.SnapshotID, &d.AssetID, &d.JobID, &d.SpecVersion, &d.CreatedAt, &plain, &enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	if err != nil {
		return d, err
	}
	op := s.newOpener()
	op.raw("snapshots", "cbom", d.SnapshotID, plain, enc, &d.JSON)
	return d, op.open(ctx)
}
