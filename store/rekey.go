// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

// Re-keying of finding keys when the encryption setting changes.
// encrypt-existing turns "sha256:" keys (an unkeyed hash of the identity,
// which includes the path) into keyed "hmac:" keys; decrypt-all turns them
// back. All rows of one (asset_id, finding_key) in findings, vulnerabilities
// and finding_triage move together, so triage stays attached.

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// FindingKeyTables are the tables holding finding keys, in report order.
var FindingKeyTables = []string{"findings", "vulnerabilities", "finding_triage"}

// KeyStatus counts the finding keys of one table per scheme. SHA256 keys are
// unkeyed hashes, so with encrypted paths they should be 0.
type KeyStatus struct {
	Table        string
	SHA256, HMAC int
}

// FindingKeyStatus counts finding keys per scheme in every table that has them.
func (s *Store) FindingKeyStatus(ctx context.Context) ([]KeyStatus, error) {
	out := make([]KeyStatus, 0, len(FindingKeyTables))
	for _, t := range FindingKeyTables {
		ks := KeyStatus{Table: t}
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE left(finding_key, length($1)) = $1),
			count(*) FILTER (WHERE left(finding_key, length($2)) = $2) FROM `+pgx.Identifier{t}.Sanitize(),
			keySchemeSHA256, keySchemeHMAC).Scan(&ks.SHA256, &ks.HMAC); err != nil {
			return nil, err
		}
		out = append(out, ks)
	}
	return out, nil
}

// keyGroup is one (asset, finding key) and the identity of a row holding it.
type keyGroup struct {
	assetID, key, identity string
}

// keyMove replaces key from with key to on one asset.
type keyMove struct {
	assetID, from, to string
}

// planRekey computes the target-scheme key of every group. A group whose key
// is not its identity's key under the source scheme is skipped, so a key is
// never moved onto a different finding; skipped groups keep their key and
// stay visible in FindingKeyStatus.
func (s *Store) planRekey(ctx context.Context, from, to string, groups []keyGroup) (moves []keyMove, skipped []keyGroup, err error) {
	ids := make([]string, len(groups))
	for i, g := range groups {
		ids[i] = g.identity
	}
	check, err := s.keysFor(ctx, from, ids)
	if err != nil {
		return nil, nil, err
	}
	var ok []keyGroup
	ids = ids[:0]
	for i, g := range groups {
		if check[i] != g.key {
			skipped = append(skipped, g)
			continue
		}
		ok = append(ok, g)
		ids = append(ids, g.identity)
	}
	target, err := s.keysFor(ctx, to, ids)
	if err != nil {
		return nil, nil, err
	}
	for i, g := range ok {
		moves = append(moves, keyMove{assetID: g.assetID, from: g.key, to: target[i]})
	}
	return moves, skipped, nil
}

// keySource loads one representative row per (asset_id, finding_key) with
// the given scheme prefix, after the cursor, in cursor order.
type keySource func(ctx context.Context, tx pgx.Tx, prefix, afterAsset, afterKey string, limit int) ([]keyGroup, error)

func (s *Store) findingGroups(ctx context.Context, tx pgx.Tx, prefix, afterAsset, afterKey string, limit int) ([]keyGroup, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (asset_id, finding_key) id::text, asset_id::text, finding_key, type, collector,
		  coalesce(algorithm,''), path, path_enc, params, params_enc
		FROM findings WHERE left(finding_key, length($1)) = $1 AND (asset_id, finding_key) > ($2::uuid, $3::text)
		ORDER BY asset_id, finding_key, created_at DESC, id LIMIT $4`, prefix, afterAsset, afterKey, limit)
	if err != nil {
		return nil, err
	}
	type row struct {
		id, typ, collector, algorithm string
		path                          *string
		pathEnc, params, paramsEnc    []byte
		p                             string
		pj                            []byte
	}
	var got []*row
	var groups []keyGroup
	for rows.Next() {
		r := &row{}
		var g keyGroup
		if err := rows.Scan(&r.id, &g.assetID, &g.key, &r.typ, &r.collector, &r.algorithm, &r.path, &r.pathEnc, &r.params, &r.paramsEnc); err != nil {
			rows.Close()
			return nil, err
		}
		got = append(got, r)
		groups = append(groups, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	op := s.newOpener()
	for _, r := range got {
		op.text("findings", "path", r.id, r.path, r.pathEnc, &r.p)
		op.raw("findings", "params", r.id, r.params, r.paramsEnc, &r.pj)
	}
	if err := op.open(ctx); err != nil {
		return nil, err
	}
	for i, r := range got {
		groups[i].identity = storedFindingIdentity(r.typ, r.collector, r.algorithm, r.p, r.pj)
	}
	return groups, nil
}

func (s *Store) vulnGroups(ctx context.Context, tx pgx.Tx, prefix, afterAsset, afterKey string, limit int) ([]keyGroup, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (asset_id, finding_key) asset_id::text, finding_key, vuln_id, coalesce(package,''), coalesce(component_bom_ref,'')
		FROM vulnerabilities WHERE left(finding_key, length($1)) = $1 AND (asset_id, finding_key) > ($2::uuid, $3::text)
		ORDER BY asset_id, finding_key, created_at DESC, id LIMIT $4`, prefix, afterAsset, afterKey, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (keyGroup, error) {
		var g keyGroup
		var vulnID, pkg, ref string
		if err := r.Scan(&g.assetID, &g.key, &vulnID, &pkg, &ref); err != nil {
			return g, err
		}
		g.identity = vulnIdentity(vulnID, pkg, ref)
		return g, nil
	})
}

// rekeyAll moves every finding key from scheme from to scheme to, one
// transaction per batch of key groups. Groups are found through findings and
// vulnerabilities rows; triage of a finding that no longer has any row
// cannot be recomputed and keeps its key. Returns rows changed per table.
func (s *Store) rekeyAll(ctx context.Context, batch int, from, to string, progress Progress) (map[string]int, error) {
	if batch <= 0 {
		batch = DefaultCryptoBatch
	}
	done := map[string]int{}
	for _, t := range FindingKeyTables {
		done[t+".finding_key"] = 0
	}
	for _, src := range []struct {
		name string
		load keySource
	}{{"findings", s.findingGroups}, {"vulnerabilities", s.vulnGroups}} {
		afterAsset, afterKey := "00000000-0000-0000-0000-000000000000", ""
		for {
			var scanned int
			changed := map[string]int64{}
			err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
				groups, err := src.load(ctx, tx, from, afterAsset, afterKey, batch)
				if err != nil || len(groups) == 0 {
					return err
				}
				scanned = len(groups)
				last := groups[len(groups)-1]
				afterAsset, afterKey = last.assetID, last.key
				moves, _, err := s.planRekey(ctx, from, to, groups)
				if err != nil || len(moves) == 0 {
					return err
				}
				return applyMoves(ctx, tx, moves, changed)
			})
			if err != nil {
				return done, fmt.Errorf("%s.finding_key: %w", src.name, err)
			}
			for _, t := range FindingKeyTables {
				name := t + ".finding_key"
				done[name] += int(changed[t])
				if progress != nil && changed[t] > 0 {
					progress(name, int(changed[t]))
				}
			}
			if scanned < batch {
				break
			}
		}
	}
	return done, nil
}

// applyMoves rewrites the keys in all three tables. finding_triage is unique
// on (asset_id, finding_key): when the target key is already triaged (the
// finding was triaged again after the switch) the batch is refused, like
// colliding host names, and an operator must keep one of the two.
func applyMoves(ctx context.Context, tx pgx.Tx, moves []keyMove, changed map[string]int64) error {
	assets, olds, news := make([]string, len(moves)), make([]string, len(moves)), make([]string, len(moves))
	for i, m := range moves {
		assets[i], olds[i], news[i] = m.assetID, m.from, m.to
	}
	const moveSet = `unnest($1::text[], $2::text[], $3::text[]) AS m(asset_id, old_key, new_key)`
	rows, err := tx.Query(ctx, `SELECT o.id::text || ' and ' || n.id::text FROM `+moveSet+`
		JOIN finding_triage o ON o.asset_id = m.asset_id::uuid AND o.finding_key = m.old_key
		JOIN finding_triage n ON n.asset_id = m.asset_id::uuid AND n.finding_key = m.new_key`, assets, olds, news)
	if err != nil {
		return err
	}
	dups, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(dups) > 0 {
		return fmt.Errorf("the same finding was triaged under both key schemes (finding_triage %s); delete one of each pair (its history goes with it) and re-run", strings.Join(dups, "; "))
	}
	for _, t := range FindingKeyTables {
		tag, err := tx.Exec(ctx, `UPDATE `+pgx.Identifier{t}.Sanitize()+` t SET finding_key = m.new_key FROM `+moveSet+`
			WHERE t.asset_id = m.asset_id::uuid AND t.finding_key = m.old_key`, assets, olds, news)
		if err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
		changed[t] += tag.RowsAffected()
	}
	return nil
}
