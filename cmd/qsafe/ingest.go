// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

// qsafe ingest runs the ingest API and its admin helpers.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"qsafe/agent/authz"
	"qsafe/blob"
	"qsafe/crypto/envelope"
	"qsafe/ingest"
	"qsafe/job"
	"qsafe/notify"
	"qsafe/store"
)

func runIngest(args []string) error {
	return dispatch(args, map[string]func([]string) error{
		"serve":          serve,
		"register-agent": registerAgent,
		"list-agents":    listAgents,
		"revoke-agent":   agentAction("revoke-agent"),
		"restore-agent":  agentAction("restore-agent"),
		"delete-agent":   agentAction("delete-agent"),
		"blob-get":       blobGet,
	}, ingestUsage)
}

func ingestUsage() {
	fmt.Fprintln(os.Stderr, `  qsafe ingest serve [-addr 127.0.0.1:8080] [-dev-auto-enrol] [-migrate] [-mtls-mode dev-loopback|required]
  qsafe ingest register-agent [PUBLIC_KEY] [NAME]     allow an agent to submit jobs (prompts when no key is given;
                                                      also reads piped 'qsafe agent identity' output)
  qsafe ingest list-agents                            show registered agents, their status and last contact
  qsafe ingest revoke-agent AGENT                     stop accepting jobs from AGENT (id or name); history is kept
  qsafe ingest restore-agent AGENT                    accept jobs from a revoked AGENT again
  qsafe ingest delete-agent AGENT                     remove an AGENT that never submitted a job
  qsafe ingest blob-get -key jobs/<agent>/<job>.json   print a stored raw payload (with encryption on, needs QSAFE_DATABASE_URL)
    environment: QSAFE_DATABASE_URL, QSAFE_S3_ENDPOINT, QSAFE_S3_BUCKET, QSAFE_S3_ACCESS_KEY,
                 QSAFE_S3_SECRET_KEY, QSAFE_S3_REGION, QSAFE_BLOB_DIR,
                 QSAFE_ADMIN_TOKEN (enables the admin API: agent management, exports, triage),
                 QSAFE_NOTIFY_* (finding notifications by webhook / e-mail, off by default),
                 QSAFE_ENCRYPTION_ENABLED + QSAFE_OPENBAO_* (encryption at rest, see 'qsafe crypto')`)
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
	mtls := fs.String("mtls-mode", env("QSAFE_MTLS_MODE", ingest.MTLSDevLoopback), "dev-loopback (plain HTTP, loopback only) | required (HTTPS on any address, agents must present their identity certificate)")
	tlsCert := fs.String("tls-cert", os.Getenv("QSAFE_TLS_CERT"), "required mode: server certificate (PEM); empty = generate one in -tls-dir on first start")
	tlsKey := fs.String("tls-key", os.Getenv("QSAFE_TLS_KEY"), "required mode: server private key (PEM), with -tls-cert")
	tlsDir := fs.String("tls-dir", env("QSAFE_TLS_DIR", ingest.DefaultTLSDir()), "required mode: where a generated server certificate is kept")
	tlsHosts := fs.String("tls-hosts", os.Getenv("QSAFE_TLS_HOSTS"), "required mode: comma-separated DNS names and IPs agents use to reach ingest, put in a generated certificate")
	autoEnrol := fs.Bool("dev-auto-enrol", false, "DEV ONLY: trust-on-first-use enrolment of loopback agents that send their public key")
	skew := fs.Duration("max-skew", 5*time.Minute, "accepted clock skew for job timestamps")
	cors := fs.String("cors-origins", env("QSAFE_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"), "comma-separated origins allowed to call GET endpoints")
	migrateFirst := fs.Bool("migrate", false, "apply migrations before serving")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg := ingest.Config{Addr: *addr, MTLSMode: *mtls, DevAutoEnrol: *autoEnrol, MaxSkew: *skew, CORSOrigins: strings.Split(*cors, ","),
		AdminToken: os.Getenv("QSAFE_ADMIN_TOKEN")}
	if err := cfg.CheckBind(); err != nil {
		return err
	}
	if err := ingest.CheckAdminToken(cfg.AdminToken); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Encryption at rest: with QSAFE_ENCRYPTION_ENABLED=true, refuse to start
	// unless OpenBao answers and the runtime AppRole can do its job.
	enc, err := encryptionFromEnv(ctx, os.Getenv)
	if err != nil {
		return err
	}
	cfg.Encryption = enc != nil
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
	if err := checkEncryptionState(ctx, st, enc); err != nil {
		return err
	}
	bs := blobStore(ctx, log)
	if enc != nil {
		st.Enc = enc
		bs = blob.NewEncrypted(bs, enc)
		log.Info("encryption at rest enabled", "openbao", os.Getenv("QSAFE_OPENBAO_ADDR"), "kek", enc.KEKName())
	}
	if *autoEnrol {
		log.Warn("DEV AUTO-ENROL ENABLED: unknown loopback agents presenting a public key will be trusted on first use. Never use in production.")
	}
	// Notifications (off by default): only the configured endpoints.
	ncfg, err := notify.ConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	notifier, err := notify.New(ncfg, log)
	if err != nil {
		return err
	}
	srv := ingest.New(cfg, st, bs, log)
	if notifier != nil {
		srv.Notifier = notifier
		defer func() {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			notifier.Close(cctx)
		}()
		log.Info("finding notifications enabled", "min_risk", ncfg.MinRisk, "channels", strings.Join(notifier.Channels(), ", "))
	}
	hs := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	if cfg.MTLSMode == ingest.MTLSRequired {
		tlsCfg, pin, created, err := ingest.ServerTLS(ingest.TLSFiles{Cert: *tlsCert, Key: *tlsKey, Dir: *tlsDir, Hosts: strings.Split(*tlsHosts, ",")})
		if err != nil {
			return err
		}
		hs.TLSConfig = tlsCfg
		if created {
			log.Info("generated a server certificate", "dir", *tlsDir, "hosts", *tlsHosts)
		}
		// Agents pin this with -ingest-pin (or QSAFE_INGEST_PIN) when the certificate is not from a CA they trust.
		log.Info("ingest server certificate", "pin", pin)
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("qsafe ingest listening", "addr", *addr, "mtls_mode", cfg.MTLSMode, "blob", bs.Kind(), "agent_admin", cfg.AdminToken != "", "encryption", cfg.Encryption)
	listen := hs.ListenAndServe
	if hs.TLSConfig != nil {
		listen = func() error { return hs.ListenAndServeTLS("", "") }
	}
	if err := listen(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// checkEncryptionState keeps the database and the encryption setting in step:
// the schema must include migration 0002; with encryption on the database is
// marked as encrypted; with it off, a marked database is refused (its
// encrypted rows would be unreadable).
func checkEncryptionState(ctx context.Context, st *store.Store, enc *envelope.Encryptor) error {
	// The write path uses the 0002 and 0003 columns in both modes: fail at
	// startup, not on the first job, when the schema is behind.
	if err := st.RequireSchema(ctx, store.CurrentSchema); err != nil {
		return err
	}
	if enc != nil {
		return st.MarkEncryptionEnabled(ctx, enc.KEKName())
	}
	kek, since, ok, err := st.EncryptionState(ctx)
	if err != nil {
		return err
	}
	if ok {
		return fmt.Errorf("this database holds data encrypted with OpenBao KEK %q (since %s): start with %s=true, or roll back with 'qsafe crypto decrypt-all'",
			kek, since.Format(time.RFC3339), EnvEncryptionEnabled)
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
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: qsafe ingest register-agent [PUBLIC_KEY] [NAME]

  qsafe ingest register-agent                     prompt for the key and name
  qsafe ingest register-agent KEY web01           non-interactive
  ssh web01 sudo qsafe agent identity | qsafe ingest register-agent web01

PUBLIC_KEY is the public_key= value printed by 'qsafe agent identity' on the server.`)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	in, err := readAgentInput(fs.Args(), os.Stdin, authz.StdinIsTerminal(), os.Stderr)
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
	id := job.AgentIDFromPublicKey(in.pub)
	if err := st.RegisterAgent(ctx, id, in.name, in.pub, "register-agent"); err != nil {
		if errors.Is(err, store.ErrKeyMismatch) {
			return fmt.Errorf("agent %s is already registered with a different key", id)
		}
		if errors.Is(err, store.ErrAgentRevoked) {
			return fmt.Errorf("agent %s is revoked; run 'qsafe ingest restore-agent %s' to allow it again", id, id)
		}
		return err
	}
	if in.name != "" {
		fmt.Printf("registered agent %s (%s)\n", id, in.name)
	} else {
		fmt.Printf("registered agent %s\n", id)
	}
	return nil
}

type agentInput struct {
	pub  ed25519.PublicKey
	name string
}

// readAgentInput takes the key from args, from piped 'qsafe agent identity'
// output, or by prompting on a terminal; a first argument that is not a key is the name.
func readAgentInput(args []string, stdin io.Reader, tty bool, prompt io.Writer) (agentInput, error) {
	if len(args) > 2 {
		return agentInput{}, errors.New("too many arguments: want [PUBLIC_KEY] [NAME]")
	}
	if len(args) > 0 {
		if pub, err := parseAgentKey(args[0]); err == nil {
			in := agentInput{pub: pub}
			if len(args) == 2 {
				in.name = strings.TrimSpace(args[1])
			}
			return in, nil
		}
		if len(args) == 2 {
			return agentInput{}, fmt.Errorf("%q is not an agent public key (base64 Ed25519 from 'qsafe agent identity')", args[0])
		}
	}
	var name string
	if len(args) == 1 {
		name = strings.TrimSpace(args[0])
	}
	r := bufio.NewReader(stdin)
	if !tty {
		data, err := io.ReadAll(io.LimitReader(r, 64<<10))
		if err != nil {
			return agentInput{}, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if pub, err := parseAgentKey(line); err == nil {
				return agentInput{pub: pub, name: name}, nil
			}
		}
		return agentInput{}, errors.New("no public key given: pass PUBLIC_KEY, pipe 'qsafe agent identity' output, or run in a terminal to be prompted")
	}
	var pub ed25519.PublicKey
	for pub == nil {
		fmt.Fprint(prompt, "Agent public key (public_key= from 'sudo qsafe agent identity' on the server): ")
		line, err := r.ReadString('\n')
		if strings.TrimSpace(line) == "" && err != nil {
			return agentInput{}, errors.New("cancelled")
		}
		if pub, err = parseAgentKey(line); err != nil {
			fmt.Fprintf(prompt, "  not a valid key: %v\n", err)
		}
	}
	if name == "" {
		fmt.Fprint(prompt, "Name for this agent, e.g. the server's hostname (optional): ")
		line, _ := r.ReadString('\n')
		name = strings.TrimSpace(line)
	}
	return agentInput{pub: pub, name: name}, nil
}

// parseAgentKey accepts a bare base64 key or a "public_key=..." line.
func parseAgentKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "public_key=")
	if s == "" {
		return nil, errors.New("empty")
	}
	return job.DecodePublicKey(s)
}

func listAgents(args []string) error {
	fs := flag.NewFlagSet("list-agents", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := openStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return err
	}
	if len(agents) == 0 {
		fmt.Println("no agents registered; add one with 'qsafe ingest register-agent'")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tLAST SEEN\tJOBS\tREGISTERED")
	for _, a := range agents {
		status := "active"
		if a.RevokedAt != nil {
			status = "revoked"
		}
		seen := "never"
		if a.LastSeenAt != nil {
			seen = a.LastSeenAt.Local().Format("2006-01-02 15:04")
		}
		name := a.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", a.ID, name, status, seen, a.Jobs, a.CreatedAt.Local().Format("2006-01-02 15:04"))
	}
	return tw.Flush()
}

// agentAction runs revoke-agent, restore-agent or delete-agent on an agent id or name.
func agentAction(cmd string) func([]string) error {
	return func(args []string) error {
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
		fs.Usage = func() {
			fmt.Fprintf(os.Stderr, "usage: qsafe ingest %s AGENT   (agent id or name, see 'qsafe ingest list-agents')\n", cmd)
			fs.PrintDefaults()
		}
		fs.Parse(args)
		if fs.NArg() != 1 {
			fs.Usage()
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st, err := openStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		id, err := st.ResolveAgent(ctx, fs.Arg(0))
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no agent with id or name %q", fs.Arg(0))
		}
		if err != nil {
			return err
		}
		switch cmd {
		case "revoke-agent":
			if _, err := st.SetAgentRevoked(ctx, id, true); err != nil {
				return err
			}
			fmt.Printf("revoked agent %s: ingest now rejects its jobs\n", id)
		case "restore-agent":
			if _, err := st.SetAgentRevoked(ctx, id, false); err != nil {
				return err
			}
			fmt.Printf("restored agent %s\n", id)
		case "delete-agent":
			if err := st.DeleteAgent(ctx, id); err != nil {
				if errors.Is(err, store.ErrAgentHasJobs) {
					return fmt.Errorf("agent %s has submitted jobs, so its history depends on it; use 'qsafe ingest revoke-agent %s'", id, id)
				}
				return err
			}
			fmt.Printf("deleted agent %s\n", id)
		}
		return nil
	}
}

func blobGet(args []string) error {
	fs := flag.NewFlagSet("blob-get", flag.ExitOnError)
	key := fs.String("key", "", "object key, e.g. jobs/<agent_id>/<job_id>.json")
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL (required with encryption on, to check the recorded KEK version)")
	fs.Parse(args)
	if *key == "" {
		return errors.New("-key is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bs := blobStore(ctx, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	enc, err := encryptionFromEnv(ctx, os.Getenv)
	if err != nil {
		return err
	}
	var data []byte
	if enc == nil {
		data, err = bs.Get(ctx, *key)
	} else {
		data, err = getRecorded(ctx, blob.NewEncrypted(bs, enc), *dbURL, *key)
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

// getRecorded reads an object with encryption on, refusing a non-envelope
// where scan_jobs records an encrypted payload.
func getRecorded(ctx context.Context, bs *blob.Encrypted, dbURL, key string) ([]byte, error) {
	st, err := openStore(ctx, dbURL)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	v, _, err := st.RawKEKVersionByKey(ctx, key)
	if err != nil {
		return nil, err
	}
	return bs.GetRecorded(ctx, key, v)
}
