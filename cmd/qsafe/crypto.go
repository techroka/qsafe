// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

// qsafe crypto manages encryption at rest (OpenBao Transit envelope
// encryption): checks, migration of legacy plaintext, rollback, and KEK
// rotation. See docs/ARCHITECTURE.md "Encryption at rest".

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"qsafe/blob"
	"qsafe/crypto/envelope"
	"qsafe/crypto/openbao"
	"qsafe/store"
)

// EnvEncryptionEnabled turns encryption at rest on (default off).
const EnvEncryptionEnabled = "QSAFE_ENCRYPTION_ENABLED"

func runCrypto(args []string) error {
	return dispatch(args, map[string]func([]string) error{
		"check":            cryptoCheck,
		"status":           cryptoStatus,
		"encrypt-existing": cryptoMigrate("encrypt-existing"),
		"decrypt-all":      cryptoMigrate("decrypt-all"),
		"rewrap":           cryptoMigrate("rewrap"),
		"rotate-kek":       cryptoRotate,
		"set-min-version":  cryptoSetMinVersion,
	}, cryptoUsage)
}

func cryptoUsage() {
	fmt.Fprintln(os.Stderr, `  qsafe crypto check                        log in to OpenBao (runtime AppRole) and test datakey/decrypt/hmac
  qsafe crypto status                       plaintext vs encrypted values per column and KEK version, finding keys per scheme
  qsafe crypto encrypt-existing [-batch N]  encrypt legacy plaintext rows and raw payloads, re-key finding keys (idempotent)
  qsafe crypto decrypt-all [-batch N]       rollback: write every value back as plaintext (before 'migrate down')
  qsafe crypto rotate-kek                   OPERATOR: rotate the KEK (operator token)
  qsafe crypto rewrap [-batch N]            re-wrap every DEK under the latest KEK version (runtime AppRole)
  qsafe crypto set-min-version [-version N] OPERATOR: set the KEK min_decryption_version (refuses while data uses older versions)
    environment: QSAFE_DATABASE_URL, QSAFE_OPENBAO_ADDR, QSAFE_OPENBAO_ROLE_ID, QSAFE_OPENBAO_SECRET_ID_FILE (or _SECRET_ID),
                 QSAFE_OPENBAO_TRANSIT_MOUNT, QSAFE_OPENBAO_KEK_NAME, QSAFE_OPENBAO_HMAC_KEY_NAME, QSAFE_OPENBAO_CACERT,
                 QSAFE_OPENBAO_OPERATOR_TOKEN_FILE (or _OPERATOR_TOKEN) for operator commands`)
}

// encryptionEnabled parses QSAFE_ENCRYPTION_ENABLED (empty: false).
func encryptionEnabled(getenv func(string) string) (bool, error) {
	v := strings.TrimSpace(getenv(EnvEncryptionEnabled))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q: want true or false", EnvEncryptionEnabled, v)
	}
	return b, nil
}

// encryptionFromEnv returns nil when encryption is disabled. When enabled it
// connects to OpenBao and proves the runtime permissions, failing with an
// error that names the OpenBao address.
func encryptionFromEnv(ctx context.Context, getenv func(string) string) (*envelope.Encryptor, error) {
	on, err := encryptionEnabled(getenv)
	if err != nil || !on {
		return nil, err
	}
	enc, err := connectOpenBao(ctx, getenv)
	if err != nil {
		return nil, fmt.Errorf("encryption is enabled (%s) but OpenBao is not usable: %w", EnvEncryptionEnabled, err)
	}
	return enc, nil
}

// connectOpenBao builds the runtime Transit client and runs its startup check.
func connectOpenBao(ctx context.Context, getenv func(string) string) (*envelope.Encryptor, error) {
	cfg := openbao.ConfigFromEnv(getenv)
	c, err := openbao.New(cfg)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.Check(cctx); err != nil {
		return nil, err
	}
	return envelope.New(c), nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func operatorFromEnv(tokenFile string) (*openbao.Operator, error) {
	cfg := openbao.ConfigFromEnv(os.Getenv)
	if tokenFile == "" {
		tokenFile = os.Getenv(openbao.EnvOperatorFile)
	}
	token := os.Getenv(openbao.EnvOperatorToken)
	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return nil, fmt.Errorf("operator token: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	return openbao.NewOperator(cfg, token)
}

func cryptoCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	enc, err := connectOpenBao(ctx, os.Getenv)
	if err != nil {
		return err
	}
	v, err := enc.LatestKEKVersion(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("ok: OpenBao %s, KEK %s (latest version %d), runtime permissions verified\n", os.Getenv(openbao.EnvAddr), enc.KEKName(), v)
	return nil
}

func cryptoStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.RequireSchema(ctx, store.CurrentSchema); err != nil {
		return err
	}
	cols, err := st.EncryptionStatus(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "COLUMN\tPLAINTEXT\tENCRYPTED (by KEK version)")
	for _, c := range cols {
		fmt.Fprintf(tw, "%s\t%d\t%s\n", c.Name(), c.Plaintext, versions(c.ByKEKVersion))
	}
	keys, err := st.FindingKeyStatus(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(tw, "\nFINDING KEYS\tSHA256 (unkeyed)\tHMAC (keyed)")
	for _, k := range keys {
		fmt.Fprintf(tw, "%s.finding_key\t%d\t%d\n", k.Table, k.SHA256, k.HMAC)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	kek, since, on, err := st.EncryptionState(ctx)
	if err != nil {
		return err
	}
	if on {
		fmt.Printf("encryption enabled on this database since %s (KEK %s)\n", since.Format(time.RFC3339), kek)
		if n := unkeyed(keys); n > 0 {
			fmt.Printf("%d finding keys are unkeyed SHA-256 hashes of the finding identity (path included); run 'qsafe crypto encrypt-existing'\n", n)
		}
	}
	return nil
}

// unkeyed is the number of "sha256:" finding keys.
func unkeyed(keys []store.KeyStatus) int {
	n := 0
	for _, k := range keys {
		n += k.SHA256
	}
	return n
}

// warnLeftKeys reports finding keys a re-key left under the old scheme: triage
// of findings that no longer have any row, which nothing can recompute.
func warnLeftKeys(ctx context.Context, st *store.Store, cmd string) error {
	keys, err := st.FindingKeyStatus(ctx)
	if err != nil {
		return err
	}
	n, scheme := unkeyed(keys), "sha256"
	if cmd == "decrypt-all" {
		n, scheme = 0, "hmac"
		for _, k := range keys {
			n += k.HMAC
		}
	}
	if n > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d %s finding keys were left as they are (triage of findings no longer in any snapshot, or keys that do not match their finding); see 'qsafe crypto status'\n", n, scheme)
	}
	return nil
}

func versions(m map[int]int) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("v%d: %d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

// cryptoMigrate runs encrypt-existing, decrypt-all or rewrap over the
// database columns and then the raw payloads.
func cryptoMigrate(cmd string) func([]string) error {
	return func(args []string) error {
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
		batch := fs.Int("batch", store.DefaultCryptoBatch, "rows per transaction / OpenBao batch")
		skipBlob := fs.Bool("skip-blob-errors", false, "report unreadable raw payloads and continue instead of stopping")
		fs.Parse(args)
		ctx, stop := signalContext()
		defer stop()
		enc, err := connectOpenBao(ctx, os.Getenv)
		if err != nil {
			return fmt.Errorf("OpenBao: %w", err)
		}
		st, err := openStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.RequireSchema(ctx, store.CurrentSchema); err != nil {
			return err
		}
		st.Enc = enc
		progress := func(col string, n int) { fmt.Printf("  %s: %d\n", col, n) }
		var done map[string]int
		target := 0
		switch cmd {
		case "encrypt-existing":
			if err := st.MarkEncryptionEnabled(ctx, enc.KEKName()); err != nil {
				return err
			}
			done, err = st.EncryptExisting(ctx, *batch, progress)
		case "decrypt-all":
			done, err = st.DecryptAll(ctx, *batch, progress)
		case "rewrap":
			target, done, err = st.RewrapAll(ctx, *batch, progress)
		}
		if err != nil {
			return err
		}
		raw := &rawMigrator{st: st, enc: enc, batch: *batch, skip: *skipBlob, s3: map[string]*blob.S3{}}
		var n, skipped int
		switch cmd {
		case "encrypt-existing":
			n, skipped, err = raw.run(ctx, store.RawPlaintext, 0, raw.encrypt)
		case "decrypt-all":
			n, skipped, err = raw.run(ctx, store.RawEncrypted, 0, raw.decrypt)
		case "rewrap":
			n, skipped, err = raw.run(ctx, store.RawBelow, target, raw.rewrap)
		}
		done["blob.raw"] = n
		total := 0
		for _, v := range done {
			total += v
		}
		fmt.Printf("%s: %d values changed (raw payloads: %d", cmd, total, n)
		if skipped > 0 {
			fmt.Printf(", %d skipped", skipped)
		}
		fmt.Println(")")
		if err != nil {
			return err
		}
		if cmd != "rewrap" {
			if err := warnLeftKeys(ctx, st, cmd); err != nil {
				return err
			}
		}
		switch cmd {
		case "decrypt-all":
			if skipped > 0 {
				return fmt.Errorf("%d raw payloads could not be decrypted; the encryption marker is kept", skipped)
			}
			if err := st.ClearEncryptionMarker(ctx); err != nil {
				return err
			}
			fmt.Println("all values are plaintext again; ingest may now run with encryption disabled, or 'qsafe migrate down' can revert 0002")
		case "rewrap":
			fmt.Printf("every envelope now uses KEK version %d or later; an operator can run 'qsafe crypto set-min-version -version %d'\n", target, target)
		}
		if skipped > 0 {
			return fmt.Errorf("%d raw payloads were skipped; fix them and re-run", skipped)
		}
		return nil
	}
}

// rawMigrator converts raw payloads in blob storage. Each object is located
// from scan_jobs.raw_object_uri (file:// or s3://), not from the current
// QSAFE_BLOB_DIR, so a missing S3 never silently redirects to a local dir.
type rawMigrator struct {
	st    *store.Store
	enc   *envelope.Encryptor
	batch int
	skip  bool
	s3    map[string]*blob.S3
}

func (m *rawMigrator) store(uri, key string) (blob.Store, error) {
	if p, ok := strings.CutPrefix(uri, "file://"); ok {
		dir, ok := strings.CutSuffix(p, "/"+key)
		if !ok {
			return nil, fmt.Errorf("raw uri %s does not end in %s", uri, key)
		}
		return blob.Local{Dir: dir}, nil
	}
	if rest, ok := strings.CutPrefix(uri, "s3://"); ok {
		bucket, objKey, _ := strings.Cut(rest, "/")
		if objKey != key {
			return nil, fmt.Errorf("raw uri %s does not match key %s", uri, key)
		}
		if s, ok := m.s3[bucket]; ok {
			return s, nil
		}
		ep := os.Getenv("QSAFE_S3_ENDPOINT")
		if ep == "" {
			return nil, fmt.Errorf("raw payload %s is in S3 but QSAFE_S3_ENDPOINT is not set", uri)
		}
		s := &blob.S3{Endpoint: ep, Region: env("QSAFE_S3_REGION", "us-east-1"), Bucket: bucket,
			AccessKey: os.Getenv("QSAFE_S3_ACCESS_KEY"), SecretKey: os.Getenv("QSAFE_S3_SECRET_KEY")}
		m.s3[bucket] = s
		return s, nil
	}
	return nil, fmt.Errorf("unsupported raw uri %q", uri)
}

// run applies fn to every selected raw object; fn returns the new KEK version
// to record (nil: plaintext).
func (m *rawMigrator) run(ctx context.Context, which, below int, fn func(context.Context, blob.Store, string, []byte) (*int, error)) (done, skipped int, err error) {
	after := ""
	for {
		objs, err := m.st.RawObjects(ctx, which, below, after, m.batch)
		if err != nil {
			return done, skipped, err
		}
		for _, o := range objs {
			after = o.JobID
			if err := m.one(ctx, o, fn); err != nil {
				if !m.skip {
					return done, skipped, fmt.Errorf("raw payload of job %s: %w (use -skip-blob-errors to continue past it)", o.JobID, err)
				}
				fmt.Fprintf(os.Stderr, "  skipped raw payload of job %s: %v\n", o.JobID, err)
				skipped++
				continue
			}
			done++
		}
		if len(objs) < m.batch {
			return done, skipped, nil
		}
	}
}

func (m *rawMigrator) one(ctx context.Context, o store.RawObject, fn func(context.Context, blob.Store, string, []byte) (*int, error)) error {
	key := o.Key()
	bs, err := m.store(o.URI, key)
	if err != nil {
		return err
	}
	data, err := bs.Get(ctx, key)
	if err != nil {
		return err
	}
	v, err := fn(ctx, bs, key, data)
	if err != nil {
		return err
	}
	return m.st.SetRawKEKVersion(ctx, o.JobID, v)
}

func (m *rawMigrator) encrypt(ctx context.Context, bs blob.Store, key string, data []byte) (*int, error) {
	if envelope.LooksLikeEnvelope(data) { // sealed by an earlier, interrupted run
		if _, err := m.enc.Decrypt(ctx, blob.RawTable, blob.RawColumn, key, data); err != nil {
			return nil, err
		}
		env, err := envelope.Parse(data)
		if err != nil {
			return nil, err
		}
		return &env.KEKVersion, nil
	}
	sealed, v, err := blob.NewEncrypted(bs, m.enc).Seal(ctx, key, data)
	if err != nil {
		return nil, err
	}
	if _, err := bs.Put(ctx, key, sealed, "application/json"); err != nil {
		return nil, err
	}
	return &v, nil
}

func (m *rawMigrator) decrypt(ctx context.Context, bs blob.Store, key string, data []byte) (*int, error) {
	if !envelope.LooksLikeEnvelope(data) {
		return nil, nil // already plaintext
	}
	pt, err := m.enc.Decrypt(ctx, blob.RawTable, blob.RawColumn, key, data)
	if err != nil {
		return nil, err
	}
	_, err = bs.Put(ctx, key, pt, "application/json")
	return nil, err
}

func (m *rawMigrator) rewrap(ctx context.Context, bs blob.Store, key string, data []byte) (*int, error) {
	if !envelope.LooksLikeEnvelope(data) {
		return nil, errors.New("recorded as encrypted but the object is not an envelope")
	}
	out, err := m.enc.Rewrap(ctx, [][]byte{data})
	if err != nil {
		return nil, err
	}
	env, err := envelope.Parse(out[0])
	if err != nil {
		return nil, err
	}
	if _, err := bs.Put(ctx, key, out[0], "application/json"); err != nil {
		return nil, err
	}
	return &env.KEKVersion, nil
}

func cryptoRotate(args []string) error {
	fs := flag.NewFlagSet("rotate-kek", flag.ExitOnError)
	tokenFile := fs.String("operator-token-file", "", "file holding the operator token (default $"+openbao.EnvOperatorFile+")")
	fs.Parse(args)
	op, err := operatorFromEnv(*tokenFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	v, err := op.RotateKEK(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("rotated %s: new data keys are wrapped with version %d\n", op.KEKName(), v)
	fmt.Println("next: 'qsafe crypto rewrap' (runtime AppRole), then 'qsafe crypto set-min-version' (operator)")
	return nil
}

func cryptoSetMinVersion(args []string) error {
	fs := flag.NewFlagSet("set-min-version", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	tokenFile := fs.String("operator-token-file", "", "file holding the operator token (default $"+openbao.EnvOperatorFile+")")
	version := fs.Int("version", 0, "min_decryption_version to set (default: the KEK's latest version)")
	fs.Parse(args)
	op, err := operatorFromEnv(*tokenFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	key, err := op.ReadKey(ctx, op.KEKName())
	if err != nil {
		return err
	}
	target := *version
	if target == 0 {
		target = key.LatestVersion
	}
	if target > key.LatestVersion {
		return fmt.Errorf("version %d is above the KEK's latest version %d", target, key.LatestVersion)
	}
	st, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.RequireSchema(ctx, store.CurrentSchema); err != nil {
		return err
	}
	if inUse, ok, err := st.MinKEKVersionInUse(ctx); err != nil {
		return err
	} else if ok && inUse < target {
		return fmt.Errorf("stored envelopes still use KEK version %d; run 'qsafe crypto rewrap' first (setting %d now would make them undecryptable)", inUse, target)
	}
	if err := op.SetMinDecryptionVersion(ctx, target); err != nil {
		return err
	}
	fmt.Printf("%s: min_decryption_version is now %d (was %d)\n", op.KEKName(), target, key.MinDecryptionVersion)
	return nil
}
