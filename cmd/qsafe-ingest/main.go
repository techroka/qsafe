// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Command qsafe-ingest runs the ingest API and admin helpers.
//
//	qsafe-ingest serve [flags]
//	qsafe-ingest register-agent -public-key B64 [-name NAME]
//	qsafe-ingest migrate
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"qsafe/blob"
	"qsafe/ingest"
	"qsafe/job"
	"qsafe/store"
)

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "register-agent":
		err = registerAgent(os.Args[2:])
	case "migrate":
		err = migrate(os.Args[2:])
	case "blob-get":
		err = blobGet(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "qsafe-ingest:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  qsafe-ingest serve [-addr 127.0.0.1:8080] [-dev-auto-enrol] [-mtls-mode dev-loopback]
  qsafe-ingest register-agent -public-key BASE64 [-name NAME]
  qsafe-ingest migrate
  qsafe-ingest blob-get -key jobs/<agent>/<job>.json   print a stored raw payload
environment: QSAFE_DATABASE_URL, QSAFE_S3_ENDPOINT, QSAFE_S3_BUCKET, QSAFE_S3_ACCESS_KEY,
             QSAFE_S3_SECRET_KEY, QSAFE_S3_REGION, QSAFE_BLOB_DIR`)
}

func openStore(ctx context.Context, url string) (*store.Store, error) {
	if url == "" {
		return nil, errors.New("QSAFE_DATABASE_URL or -database-url is required")
	}
	return store.Open(ctx, url)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", env("QSAFE_INGEST_ADDR", "127.0.0.1:8080"), "listen address (loopback only in dev-loopback mode)")
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	mtls := fs.String("mtls-mode", env("QSAFE_MTLS_MODE", ingest.MTLSDevLoopback), "dev-loopback | required (required is a TODO stub and refuses to start)")
	autoEnrol := fs.Bool("dev-auto-enrol", false, "DEV ONLY: trust-on-first-use enrolment of loopback agents that send their public key")
	skew := fs.Duration("max-skew", 5*time.Minute, "accepted clock skew for job timestamps")
	cors := fs.String("cors-origins", env("QSAFE_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"), "comma-separated origins allowed to call GET endpoints")
	migrateFirst := fs.Bool("migrate", false, "apply migrations before serving")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg := ingest.Config{Addr: *addr, MTLSMode: *mtls, DevAutoEnrol: *autoEnrol, MaxSkew: *skew, CORSOrigins: strings.Split(*cors, ",")}
	if err := cfg.CheckBind(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, *dbURL)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	if *migrateFirst {
		if _, err := store.MigrateUp(ctx, st.Pool); err != nil {
			return err
		}
	}
	bs := blobStore(ctx, log)
	if *autoEnrol {
		log.Warn("DEV AUTO-ENROL ENABLED: unknown loopback agents presenting a public key will be trusted on first use. Never use in production.")
	}
	srv := ingest.New(cfg, st, bs, log)
	hs := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("qsafe-ingest listening", "addr", *addr, "mtls_mode", cfg.MTLSMode, "blob", bs.Kind())
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// blobStore uses S3 when configured and reachable, otherwise a local directory.
func blobStore(ctx context.Context, log *slog.Logger) blob.Store {
	local := blob.Local{Dir: env("QSAFE_BLOB_DIR", ".data/blobs")}
	ep := os.Getenv("QSAFE_S3_ENDPOINT")
	if ep == "" {
		log.Info("S3 not configured; storing raw payloads in local directory", "dir", local.Dir)
		return local
	}
	s3 := &blob.S3{Endpoint: ep, Region: env("QSAFE_S3_REGION", "us-east-1"), Bucket: env("QSAFE_S3_BUCKET", "qsafe-raw"),
		AccessKey: os.Getenv("QSAFE_S3_ACCESS_KEY"), SecretKey: os.Getenv("QSAFE_S3_SECRET_KEY")}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s3.EnsureBucket(cctx); err != nil {
		log.Warn("S3 unavailable; falling back to local directory", "err", err, "dir", local.Dir)
		return local
	}
	log.Info("storing raw payloads in S3", "endpoint", ep, "bucket", s3.Bucket)
	return s3
}

func registerAgent(args []string) error {
	fs := flag.NewFlagSet("register-agent", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	pubB64 := fs.String("public-key", "", "agent Ed25519 public key, base64 (from 'qsafe-agent identity')")
	name := fs.String("name", "", "friendly name")
	fs.Parse(args)
	pub, err := job.DecodePublicKey(*pubB64)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	id := job.AgentIDFromPublicKey(pub)
	if err := st.RegisterAgent(ctx, id, *name, pub, "register-agent"); err != nil {
		return err
	}
	fmt.Printf("registered agent %s\n", id)
	return nil
}

func migrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	done, err := store.MigrateUp(ctx, st.Pool)
	if err != nil {
		return err
	}
	fmt.Printf("applied migrations: %v\n", done)
	return nil
}

func blobGet(args []string) error {
	fs := flag.NewFlagSet("blob-get", flag.ExitOnError)
	key := fs.String("key", "", "object key, e.g. jobs/<agent_id>/<job_id>.json")
	fs.Parse(args)
	if *key == "" {
		return errors.New("-key is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bs := blobStore(ctx, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	data, err := bs.Get(ctx, *key)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}
