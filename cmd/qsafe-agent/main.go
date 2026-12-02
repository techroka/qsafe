// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Command qsafe-agent scans a host directory for cryptographic metadata, runs
// Syft/CBOMkit-theia (and optionally Grype, testssl.sh, Zeek log import), signs
// the resulting job with its Ed25519 identity and posts it to ingest.
//
// Network scanning (testssl.sh, Zeek import) is off by default and needs an
// enable flag, an explicit target list and a confirmation; see package
// qsafe/agent/authz.
//
//	qsafe-agent identity [-identity PATH]
//	qsafe-agent scan -root DIR [-ingest-url URL] [flags]
package main

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"qsafe/agent"
	"qsafe/agent/authz"
	"qsafe/agent/tools"
	"qsafe/job"
	"qsafe/scanners/grype"
	"qsafe/scanners/testssl"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "identity":
		err = cmdIdentity(os.Args[2:])
	case "scan":
		err = cmdScan(os.Args[2:])
	case "submit":
		err = cmdSubmit(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "qsafe-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  qsafe-agent identity [-identity PATH]   print (and create if missing) the agent id and public key
  qsafe-agent scan -root DIR [flags]      scan DIR, sign the job and POST it to ingest (see -h)
  qsafe-agent submit -file JOB.json       re-sign and POST a previously written job (ingest rejects replays)`)
}

func cmdIdentity(args []string) error {
	fs := flag.NewFlagSet("identity", flag.ExitOnError)
	idPath := fs.String("identity", env("QSAFE_AGENT_IDENTITY", agent.DefaultIdentityPath()), "path to the agent's Ed25519 identity key (PKCS#8 PEM)")
	fs.Parse(args)
	priv, created, err := agent.LoadOrCreateIdentity(*idPath)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if created {
		fmt.Fprintf(os.Stderr, "created new identity key at %s\n", *idPath)
	}
	fmt.Printf("agent_id=%s\npublic_key=%s\n", job.AgentIDFromPublicKey(pub), job.EncodePublicKey(pub))
	return nil
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	root := fs.String("root", "", "directory to scan (required)")
	ingestURL := fs.String("ingest-url", env("QSAFE_INGEST_URL", "http://127.0.0.1:8080"), "ingest base URL")
	idPath := fs.String("identity", env("QSAFE_AGENT_IDENTITY", agent.DefaultIdentityPath()), "agent Ed25519 identity key path (created if missing)")
	host, _ := os.Hostname()
	org := fs.String("org", env("QSAFE_ORG", "default"), "organisation name")
	hostname := fs.String("host", env("QSAFE_HOST", host), "host name to record")
	app := fs.String("app", env("QSAFE_APP", ""), "application name (optional)")
	owner := fs.String("owner", env("QSAFE_OWNER", ""), "owner / team (optional)")
	envName := fs.String("env", env("QSAFE_ENVIRONMENT", ""), "environment label, e.g. on-prem, cloud")
	syftBin := fs.String("syft-bin", env("QSAFE_SYFT_BIN", "syft"), "Syft binary")
	syftImage := fs.String("syft-docker-image", env("QSAFE_SYFT_IMAGE", "anchore/syft:latest"), "Syft docker fallback image (empty disables)")
	syftDocker := fs.Bool("syft-force-docker", false, "always run Syft via docker")
	noSyft := fs.Bool("no-syft", false, "skip Syft")
	cbomBin := fs.String("cbomkit-bin", env("QSAFE_CBOMKIT_BIN", "cbomkit-theia"), "CBOMkit-theia binary")
	cbomImage := fs.String("cbomkit-docker-image", env("QSAFE_CBOMKIT_IMAGE", ""), "CBOMkit-theia docker fallback image (empty disables)")
	noCbom := fs.Bool("no-cbomkit", false, "skip CBOMkit-theia")
	runGrype := fs.Bool("grype", false, "run Grype on the Syft SBOM (downloads its vulnerability DB from Anchore on first use unless -grype-offline)")
	grypeOffline := fs.Bool("grype-offline", false, "run Grype with GRYPE_DB_AUTO_UPDATE=false and GRYPE_DB_VALIDATE_AGE=false: no DB download, uses an already cached DB")
	grypeBin := fs.String("grype-bin", env("QSAFE_GRYPE_BIN", "grype"), "Grype binary")
	grypeImage := fs.String("grype-docker-image", env("QSAFE_GRYPE_IMAGE", "anchore/grype:latest"), "Grype docker fallback image (empty disables)")
	// Network scanning: off by default, see package qsafe/agent/authz.
	enableTestSSL := fs.Bool("enable-testssl", false, "enable testssl.sh network scanning of the listed targets (off by default)")
	var testsslTargets multi
	fs.Var(&testsslTargets, "testssl-target", "host:port to scan with testssl.sh (repeatable; needs -enable-testssl)")
	targetsFile := fs.String("targets-file", "", "file of testssl.sh targets, one host:port per line, # comments (needs -enable-testssl)")
	testsslBin := fs.String("testssl-bin", env("QSAFE_TESTSSL_BIN", "testssl.sh"), "testssl.sh path (run unmodified as a separate process)")
	enableZeek := fs.Bool("enable-zeek", false, "enable import of Zeek network-sensor logs (off by default)")
	zeekDir := fs.String("zeek-log-dir", "", "directory containing Zeek ssl.log / x509.log to import (needs -enable-zeek)")
	var zeekScope multi
	fs.Var(&zeekScope, "zeek-scope", "networks the Zeek sensor monitors: CIDRs or a description (repeatable or comma-separated; needs -enable-zeek)")
	iAmAuthorised := fs.Bool("i-am-authorised", false, "confirm without a prompt that you own or are permitted to assess every network-scan target (recorded in the audit log)")
	auditLog := fs.String("audit-log", env("QSAFE_AUDIT_LOG", authz.DefaultAuditLogPath()), "audit log for authorised network scans (JSON lines, mode 0600)")
	out := fs.String("out", "", "also write the signed job JSON to this file")
	dryRun := fs.Bool("dry-run", false, "build the job but do not POST it")
	sendPub := fs.Bool("dev-send-public-key", false, "dev only: send the public key header so an ingest started with -dev-auto-enrol can enrol this agent")
	timeout := fs.Duration("timeout", 20*time.Minute, "overall timeout")
	fs.Parse(args)
	if *root == "" {
		return fmt.Errorf("-root is required")
	}
	plan, err := authz.BuildPlan(authz.Flags{
		EnableTestSSL: *enableTestSSL, TestSSLTargets: testsslTargets, TargetsFile: *targetsFile,
		EnableZeek: *enableZeek, ZeekLogDir: *zeekDir, ZeekScope: zeekScope,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	priv, created, err := agent.LoadOrCreateIdentity(*idPath)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	agentID := job.AgentIDFromPublicKey(pub)
	if created {
		fmt.Fprintf(os.Stderr, "created identity %s at %s (public key %s)\n", agentID, *idPath, job.EncodePublicKey(pub))
	}
	jobID := job.NewJobID()
	grant, err := authz.Gate{
		IAmAuthorised: *iAmAuthorised, In: os.Stdin, Out: os.Stderr, IsTTY: authz.StdinIsTerminal,
		AuditLog: *auditLog, AgentVersion: version, JobID: jobID,
	}.Authorise(plan)
	if err != nil {
		return err
	}
	j, err := agent.BuildJob(ctx, agentID, agent.Options{
		Root:        *root,
		Asset:       job.AssetContext{Organisation: *org, Hostname: *hostname, Application: *app, Owner: *owner, Environment: *envName},
		Syft:        tools.Options{Binary: *syftBin, DockerImage: *syftImage, ForceDocker: *syftDocker},
		SkipSyft:    *noSyft,
		CBOMKit:     tools.Options{Binary: *cbomBin, DockerImage: *cbomImage},
		SkipCBOMKit: *noCbom,
		RunGrype:    *runGrype,
		Grype:       grype.Options{Binary: *grypeBin, DockerImage: *grypeImage, DBVolume: "qsafe-grype-db", Offline: *grypeOffline},
		TestSSL:     testssl.Options{Binary: *testsslBin},
		Network:     grant,
		JobID:       jobID,
	})
	if err != nil {
		return err
	}
	payload, err := agent.Marshal(j)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "job %s: %d findings, %d tool outputs, %d bytes\n", j.JobID, len(j.Findings), len(j.ToolOutputs), len(payload))
	for _, t := range j.ToolOutputs {
		fmt.Fprintf(os.Stderr, "  tool %-14s %-11s %s\n", t.Tool, t.Status, t.Note)
	}
	if *out != "" {
		if err := os.WriteFile(*out, payload, 0o600); err != nil {
			return err
		}
	}
	if *dryRun {
		return nil
	}
	status, body, err := agent.Submit(ctx, strings.TrimRight(*ingestURL, "/"), priv, payload, *sendPub)
	if err != nil {
		return fmt.Errorf("submit: %w", err)
	}
	fmt.Println(strings.TrimSpace(string(body)))
	if status/100 != 2 {
		return fmt.Errorf("ingest returned HTTP %d", status)
	}
	return nil
}

func cmdSubmit(args []string) error {
	fs := flag.NewFlagSet("submit", flag.ExitOnError)
	file := fs.String("file", "", "job JSON written by 'scan -out'")
	ingestURL := fs.String("ingest-url", env("QSAFE_INGEST_URL", "http://127.0.0.1:8080"), "ingest base URL")
	idPath := fs.String("identity", env("QSAFE_AGENT_IDENTITY", agent.DefaultIdentityPath()), "agent Ed25519 identity key path")
	fs.Parse(args)
	payload, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	priv, _, err := agent.LoadOrCreateIdentity(*idPath)
	if err != nil {
		return err
	}
	status, body, err := agent.Submit(context.Background(), strings.TrimRight(*ingestURL, "/"), priv, payload, false)
	if err != nil {
		return err
	}
	fmt.Printf("HTTP %d %s\n", status, strings.TrimSpace(string(body)))
	if status/100 != 2 {
		return fmt.Errorf("ingest returned HTTP %d", status)
	}
	return nil
}
