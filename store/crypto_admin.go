// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

// Maintenance for encrypted columns: status, encrypt-existing, decrypt-all
// (rollback) and rewrap (KEK rotation); encrypt-existing and decrypt-all
// also re-key finding keys (rekey.go). Each batch is one transaction; every
// command is idempotent and can be re-run after an interruption.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"qsafe/crypto/envelope"
)

// DefaultCryptoBatch is the default rows per maintenance transaction.
const DefaultCryptoBatch = 200

// ColumnStatus is the encryption state of one inventory column.
type ColumnStatus struct {
	Table, Column string
	Plaintext     int         // legacy values still in the plaintext column
	ByKEKVersion  map[int]int // encrypted values per KEK version
}

// Name is "table.column".
func (c ColumnStatus) Name() string { return c.Table + "." + c.Column }

func (c EncryptedColumn) ident() (table, col, enc, bidx string) {
	return pgx.Identifier{c.Table}.Sanitize(), pgx.Identifier{c.Column}.Sanitize(),
		pgx.Identifier{c.Column + "_enc"}.Sanitize(), pgx.Identifier{c.Column + "_bidx"}.Sanitize()
}

// EncryptionStatus counts plaintext and encrypted values per column, plus
// raw payloads (as table "blob", column "raw").
func (s *Store) EncryptionStatus(ctx context.Context) ([]ColumnStatus, error) {
	var out []ColumnStatus
	for _, c := range EncryptedColumns {
		table, col, enc, _ := c.ident()
		st := ColumnStatus{Table: c.Table, Column: c.Column, ByKEKVersion: map[int]int{}}
		if err := s.Pool.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s IS NOT NULL AND %s IS NULL`, table, col, enc)).Scan(&st.Plaintext); err != nil {
			return nil, err
		}
		if err := s.versionCounts(ctx, fmt.Sprintf(`SELECT (%s->>'kek_version')::int, count(*) FROM %s WHERE %s IS NOT NULL GROUP BY 1`, enc, table, enc), st.ByKEKVersion); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	raw := ColumnStatus{Table: "blob", Column: "raw", ByKEKVersion: map[int]int{}}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM scan_jobs WHERE raw_object_uri IS NOT NULL AND raw_kek_version IS NULL`).Scan(&raw.Plaintext); err != nil {
		return nil, err
	}
	if err := s.versionCounts(ctx, `SELECT raw_kek_version, count(*) FROM scan_jobs WHERE raw_kek_version IS NOT NULL GROUP BY 1`, raw.ByKEKVersion); err != nil {
		return nil, err
	}
	return append(out, raw), nil
}

func (s *Store) versionCounts(ctx context.Context, q string, dst map[int]int) error {
	rows, err := s.Pool.Query(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v, n int
		if err := rows.Scan(&v, &n); err != nil {
			return err
		}
		dst[v] = n
	}
	return rows.Err()
}

// MinKEKVersionInUse returns the lowest KEK version of any stored envelope
// (columns and raw payloads); ok is false when nothing is encrypted.
func (s *Store) MinKEKVersionInUse(ctx context.Context) (v int, ok bool, err error) {
	st, err := s.EncryptionStatus(ctx)
	if err != nil {
		return 0, false, err
	}
	for _, c := range st {
		for ver := range c.ByKEKVersion {
			if !ok || ver < v {
				v, ok = ver, true
			}
		}
	}
	return v, ok, nil
}

// HostNameCollisions lists groups of plaintext host assets whose names are
// equal after NormaliseHostname. Their blind indexes would collide, so
// encrypt-existing refuses to run until they are merged or renamed.
func (s *Store) HostNameCollisions(ctx context.Context) ([][]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT array_agg(id::text ORDER BY id) FROM assets WHERE kind = 'host' AND name_enc IS NULL
		GROUP BY organisation_id, rtrim(lower(btrim(name)), '.') HAVING count(*) > 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[[]string])
}

// Progress is called after each batch with the column ("table.column") and
// the number of values changed in that batch.
type Progress func(column string, n int)

func (s *Store) requireEnc() error {
	if s.Enc == nil {
		return errors.New("store: encryption is not configured")
	}
	return nil
}

// EncryptExisting seals every legacy plaintext value in place: the envelope
// goes to *_enc (and the blind index to *_bidx) and the plaintext column is
// set to NULL. It then replaces "sha256:" finding keys with "hmac:" keys.
// Returns values changed per column.
func (s *Store) EncryptExisting(ctx context.Context, batch int, progress Progress) (map[string]int, error) {
	if err := s.requireEnc(); err != nil {
		return nil, err
	}
	if groups, err := s.HostNameCollisions(ctx); err != nil {
		return nil, err
	} else if len(groups) > 0 {
		return nil, fmt.Errorf("host assets differ only in case/whitespace and would share a blind index; merge or rename them first: %v", groups)
	}
	done, err := s.eachColumn(ctx, batch, progress, s.encryptBatch)
	if err != nil {
		return done, err
	}
	return s.mergeRekey(ctx, done, batch, keySchemeSHA256, keySchemeHMAC, progress)
}

func (s *Store) mergeRekey(ctx context.Context, done map[string]int, batch int, from, to string, progress Progress) (map[string]int, error) {
	keys, err := s.rekeyAll(ctx, batch, from, to, progress)
	for k, v := range keys {
		done[k] += v
	}
	return done, err
}

// DecryptAll is the rollback of EncryptExisting: it writes every encrypted
// value back to its plaintext column, clears *_enc and *_bidx, and turns
// "hmac:" finding keys back into the "sha256:" keys ingest writes with
// encryption off.
func (s *Store) DecryptAll(ctx context.Context, batch int, progress Progress) (map[string]int, error) {
	if err := s.requireEnc(); err != nil {
		return nil, err
	}
	done, err := s.eachColumn(ctx, batch, progress, s.decryptBatch)
	if err != nil {
		return done, err
	}
	return s.mergeRekey(ctx, done, batch, keySchemeHMAC, keySchemeSHA256, progress)
}

// RewrapAll re-wraps the DEK of every envelope whose KEK version is below
// the KEK's latest version, leaving nonce and ciphertext untouched. Returns
// the target version and values rewrapped per column.
func (s *Store) RewrapAll(ctx context.Context, batch int, progress Progress) (int, map[string]int, error) {
	if err := s.requireEnc(); err != nil {
		return 0, nil, err
	}
	latest, err := s.Enc.LatestKEKVersion(ctx)
	if err != nil {
		return 0, nil, err
	}
	done, err := s.eachColumn(ctx, batch, progress, func(ctx context.Context, c EncryptedColumn, n int) (int, error) {
		return s.rewrapBatch(ctx, c, n, latest)
	})
	return latest, done, err
}

func (s *Store) eachColumn(ctx context.Context, batch int, progress Progress, fn func(context.Context, EncryptedColumn, int) (int, error)) (map[string]int, error) {
	if batch <= 0 {
		batch = DefaultCryptoBatch
	}
	done := map[string]int{}
	for _, c := range EncryptedColumns {
		name := c.Table + "." + c.Column
		for {
			n, err := fn(ctx, c, batch)
			if err != nil {
				return done, fmt.Errorf("%s: %w", name, err)
			}
			done[name] += n
			if progress != nil && n > 0 {
				progress(name, n)
			}
			if n < batch {
				break
			}
		}
	}
	return done, nil
}

func (s *Store) encryptBatch(ctx context.Context, c EncryptedColumn, limit int) (int, error) {
	table, col, enc, bidx := c.ident()
	kindSel := "''"
	if c.BlindIndex {
		kindSel = "kind"
	}
	n := 0
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT id::text, %s::text, %s FROM %s WHERE %s IS NOT NULL AND %s IS NULL ORDER BY id LIMIT $1 FOR UPDATE`,
			col, kindSel, table, col, enc), limit)
		if err != nil {
			return err
		}
		type row struct{ id, val, kind string }
		got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			return x, r.Scan(&x.id, &x.val, &x.kind)
		})
		if err != nil || len(got) == 0 {
			return err
		}
		items := make([]envelope.Item, len(got))
		for i, r := range got {
			items[i] = envelope.Item{Ref: envelope.Ref{Table: c.Table, Column: c.Column, PK: r.id}, Data: []byte(r.val)}
		}
		sealed, err := s.Enc.EncryptBatch(ctx, items)
		if err != nil {
			return err
		}
		var hashes []string
		if c.BlindIndex {
			if hashes, err = assetBlindIndexesFor(ctx, s.Enc, got, func(r row) (string, string) { return r.kind, r.val }); err != nil {
				return err
			}
		}
		for i, r := range got {
			if c.BlindIndex {
				_, err = tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = NULL, %s = $2, %s = $3 WHERE id = $1`, table, col, enc, bidx), r.id, sealed[i], hashes[i])
			} else {
				_, err = tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = NULL, %s = $2 WHERE id = $1`, table, col, enc), r.id, sealed[i])
			}
			if err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "23505" {
					return fmt.Errorf("row %s: an encrypted asset with the same (normalised) name already exists; merge the two assets first: %w", r.id, err)
				}
				return fmt.Errorf("row %s: %w", r.id, err)
			}
		}
		n = len(got)
		return nil
	})
	return n, err
}

// assetBlindIndexesFor computes blind indexes for asset rows, one HMAC call per
// kind.
func assetBlindIndexesFor[T any](ctx context.Context, enc *envelope.Encryptor, rows []T, kv func(T) (string, string)) ([]string, error) {
	out := make([]string, len(rows))
	byDomain := map[string][]int{}
	values := map[string][]string{}
	for i, r := range rows {
		kind, name := kv(r)
		d, v := assetIndexInput(kind, name)
		byDomain[d] = append(byDomain[d], i)
		values[d] = append(values[d], v)
	}
	for d, idx := range byDomain {
		h, err := enc.BlindIndex(ctx, d, values[d]...)
		if err != nil {
			return nil, err
		}
		for j, i := range idx {
			out[i] = h[j]
		}
	}
	return out, nil
}

func (s *Store) decryptBatch(ctx context.Context, c EncryptedColumn, limit int) (int, error) {
	table, col, enc, bidx := c.ident()
	n := 0
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT id::text, %s FROM %s WHERE %s IS NOT NULL ORDER BY id LIMIT $1 FOR UPDATE`, enc, table, enc), limit)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (envelope.Item, error) {
			it := envelope.Item{Ref: envelope.Ref{Table: c.Table, Column: c.Column}}
			return it, r.Scan(&it.PK, &it.Data)
		})
		if err != nil || len(items) == 0 {
			return err
		}
		plain, err := s.Enc.DecryptBatch(ctx, items)
		if err != nil {
			return err
		}
		set := fmt.Sprintf(`UPDATE %s SET %s = $2, %s = NULL WHERE id = $1`, table, col, enc)
		if c.BlindIndex {
			set = fmt.Sprintf(`UPDATE %s SET %s = $2, %s = NULL, %s = NULL WHERE id = $1`, table, col, enc, bidx)
		}
		for i, it := range items {
			var v any = string(plain[i])
			if c.JSON {
				v = plain[i]
			}
			if _, err := tx.Exec(ctx, set, it.PK, v); err != nil {
				return fmt.Errorf("row %s: %w", it.PK, err)
			}
		}
		n = len(items)
		return nil
	})
	return n, err
}

func (s *Store) rewrapBatch(ctx context.Context, c EncryptedColumn, limit, latest int) (int, error) {
	table, _, enc, _ := c.ident()
	n := 0
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT id::text, %s FROM %s WHERE %s IS NOT NULL AND (%s->>'kek_version')::int < $2
			ORDER BY id LIMIT $1 FOR UPDATE`, enc, table, enc, enc), limit, latest)
		if err != nil {
			return err
		}
		type row struct {
			id  string
			env []byte
		}
		got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			return x, r.Scan(&x.id, &x.env)
		})
		if err != nil || len(got) == 0 {
			return err
		}
		envs := make([][]byte, len(got))
		for i, r := range got {
			envs[i] = r.env
		}
		out, err := s.Enc.Rewrap(ctx, envs)
		if err != nil {
			return err
		}
		for i, r := range got {
			if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $2 WHERE id = $1`, table, enc), r.id, out[i]); err != nil {
				return fmt.Errorf("row %s: %w", r.id, err)
			}
		}
		n = len(got)
		return nil
	})
	return n, err
}

// ---- raw payloads ----------------------------------------------------------

// RawObject is a job's raw payload location.
type RawObject struct {
	JobID, AgentID, URI string
	KEKVersion          *int
}

// Key is the blob key ingest stores the payload under.
func (r RawObject) Key() string { return "jobs/" + r.AgentID + "/" + r.JobID + ".json" }

// Raw object selections for RawObjects.
const (
	RawPlaintext = iota // stored before encryption was enabled
	RawEncrypted        // any encrypted payload
	RawBelow            // encrypted with a KEK version below `below`
)

// RawObjects pages through jobs with a stored raw payload, after afterID.
func (s *Store) RawObjects(ctx context.Context, which int, below int, afterID string, limit int) ([]RawObject, error) {
	cond := "raw_kek_version IS NULL"
	args := []any{afterID, limit}
	switch which {
	case RawEncrypted:
		cond = "raw_kek_version IS NOT NULL"
	case RawBelow:
		cond = "raw_kek_version < $3"
		args = append(args, below)
	}
	rows, err := s.Pool.Query(ctx, `SELECT id, agent_id, raw_object_uri, raw_kek_version FROM scan_jobs
		WHERE raw_object_uri IS NOT NULL AND `+cond+` AND id > $1 ORDER BY id LIMIT $2`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RawObject, error) {
		var o RawObject
		return o, r.Scan(&o.JobID, &o.AgentID, &o.URI, &o.KEKVersion)
	})
}

// RawKEKVersionByKey returns the recorded KEK version of the raw payload
// stored under key (the RawObject.Key form; nil: plaintext). found is false
// when no job recorded a payload under that key.
func (s *Store) RawKEKVersionByKey(ctx context.Context, key string) (v *int, found bool, err error) {
	rest, ok := strings.CutPrefix(key, "jobs/")
	if !ok {
		return nil, false, nil
	}
	rest, ok = strings.CutSuffix(rest, ".json")
	agentID, jobID, cut := strings.Cut(rest, "/")
	if !ok || !cut || strings.Contains(jobID, "/") {
		return nil, false, nil
	}
	err = s.Pool.QueryRow(ctx, `SELECT raw_kek_version FROM scan_jobs WHERE id = $1 AND agent_id = $2 AND raw_object_uri IS NOT NULL`, jobID, agentID).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	return v, err == nil, err
}

// SetRawKEKVersion records the KEK version of a job's raw payload (nil:
// plaintext).
func (s *Store) SetRawKEKVersion(ctx context.Context, jobID string, v *int) error {
	_, err := s.Pool.Exec(ctx, `UPDATE scan_jobs SET raw_kek_version = $2 WHERE id = $1`, jobID, v)
	return err
}

// RecordRawObject stores where a job's raw payload went (and its KEK version
// if encrypted) as soon as it is written, so payloads of jobs that later
// fail are still tracked for encrypt-existing, rewrap and decrypt-all.
func (s *Store) RecordRawObject(ctx context.Context, jobID, uri string, kekVersion *int) error {
	_, err := s.Pool.Exec(ctx, `UPDATE scan_jobs SET raw_object_uri = $2, raw_kek_version = $3 WHERE id = $1`, jobID, uri, kekVersion)
	return err
}

// ---- encryption marker -------------------------------------------------------

// EncryptionState reports whether ingest has run with encryption enabled on
// this database (and with which KEK). ok is false before migration 0002.
func (s *Store) EncryptionState(ctx context.Context) (kek string, since time.Time, ok bool, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT kek_name, enabled_at FROM encryption_state`).Scan(&kek, &since)
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", time.Time{}, false, nil
	case errors.As(err, &pgErr) && pgErr.Code == "42P01": // table missing: migration 0002 not applied
		return "", time.Time{}, false, nil
	case err != nil:
		return "", time.Time{}, false, err
	}
	return kek, since, true, nil
}

// MarkEncryptionEnabled records that this database holds (or will hold)
// encrypted values under kek. A different KEK name than recorded is refused.
func (s *Store) MarkEncryptionEnabled(ctx context.Context, kek string) error {
	if _, err := s.Pool.Exec(ctx, `INSERT INTO encryption_state (kek_name) VALUES ($1) ON CONFLICT (id) DO NOTHING`, kek); err != nil {
		return err
	}
	cur, _, _, err := s.EncryptionState(ctx)
	if err != nil {
		return err
	}
	if cur != kek {
		return fmt.Errorf("this database was encrypted with KEK %q, but the configured KEK is %q", cur, kek)
	}
	return nil
}

// ClearEncryptionMarker removes the marker once no encrypted value remains.
func (s *Store) ClearEncryptionMarker(ctx context.Context) error {
	if v, ok, err := s.MinKEKVersionInUse(ctx); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("encrypted values remain (KEK version %d and up); run decrypt-all to completion first", v)
	}
	_, err := s.Pool.Exec(ctx, `DELETE FROM encryption_state`)
	return err
}

// RequireSchema fails unless migration version v has been applied.
func (s *Store) RequireSchema(ctx context.Context, v int) error {
	applied, err := Status(ctx, s.Pool)
	if err != nil {
		return err
	}
	if !applied[v] {
		return fmt.Errorf("database schema is missing migration %04d; run 'qsafe migrate up'", v)
	}
	return nil
}
