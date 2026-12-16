// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

// qsafe report: exports, CBOM download, triage and notification test,
// working directly against the database like the other admin commands.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"text/tabwriter"
	"time"

	"qsafe/export"
	"qsafe/notify"
	"qsafe/store"
)

func runReport(args []string) error {
	return dispatch(args, map[string]func([]string) error{
		"export":      reportExport,
		"cbom":        reportCBOM,
		"triage":      reportTriage,
		"history":     reportHistory,
		"notify-test": reportNotifyTest,
	}, reportUsage)
}

func reportUsage() {
	fmt.Fprintln(os.Stderr, `  qsafe report export -what findings|inventory [-format csv|json] [-asset ID|NAME] [-include-libraries] [-o FILE [-force]]
                                                      export findings (with triage status) or the crypto inventory
  qsafe report cbom (-asset ID|NAME | -snapshot ID) [-o FILE [-force]]
                                                      CycloneDX CBOM of an asset's latest scan or of one snapshot
  qsafe report triage FINDING_ID -status open|acknowledged|in_progress|resolved|suppressed [-reason TEXT] [-assignee NAME] [-actor NAME]
                                                      set a finding's triage status (reason required for resolved/suppressed)
  qsafe report history FINDING_ID [-json]             show a finding's triage history
  qsafe report notify-test                            send a sample notification with the QSAFE_NOTIFY_* settings
    exports contain decrypted, sensitive data: -o files are created with mode 0600`)
}

// openReportStore opens the database with the encryption settings of ingest
// (QSAFE_ENCRYPTION_ENABLED + QSAFE_OPENBAO_*), so encrypted rows decrypt.
func openReportStore(ctx context.Context, dbURL string) (*store.Store, error) {
	enc, err := encryptionFromEnv(ctx, os.Getenv)
	if err != nil {
		return nil, err
	}
	st, err := openStore(ctx, dbURL)
	if err != nil {
		return nil, err
	}
	if err := st.RequireSchema(ctx, store.CurrentSchema); err != nil {
		st.Close()
		return nil, err
	}
	st.Enc = enc
	return st, nil
}

// splitID takes a leading positional id so both "triage ID -status x" and
// "triage -status x ID" work with the flag package.
func splitID(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

// resolveAsset accepts an asset id or an exact asset name.
func resolveAsset(ctx context.Context, st *store.Store, ref string) (string, error) {
	if ref == "" || store.ValidID(ref) {
		return ref, nil
	}
	assets, err := st.ListAssets(ctx, store.AssetFilter{Name: ref})
	if err != nil {
		return "", err
	}
	switch len(assets) {
	case 0:
		return "", fmt.Errorf("no asset named %q", ref)
	case 1:
		return assets[0].ID, nil
	}
	ids := make([]string, len(assets))
	for i, a := range assets {
		ids[i] = a.ID + " (" + a.Kind + ")"
	}
	return "", fmt.Errorf("%q matches several assets, pass an id: %s", ref, strings.Join(ids, ", "))
}

// openOutput returns stdout, or a new 0600 file (existing files only with force).
func openOutput(path string, force bool) (io.WriteCloser, error) {
	if path == "" || path == "-" {
		return nopCloser{os.Stdout}, nil
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%s exists; pass -force to overwrite", path)
	}
	return f, err
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func writeOutput(path string, force bool, write func(io.Writer) error) error {
	out, err := openOutput(path, force)
	if err != nil {
		return err
	}
	if err := write(out); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if path != "" && path != "-" {
		fmt.Fprintf(os.Stderr, "wrote %s\n", path)
	}
	return nil
}

func reportExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	what := fs.String("what", "", "findings | inventory")
	format := fs.String("format", export.CSV, "csv | json")
	asset := fs.String("asset", "", "only this asset (id or exact name)")
	libs := fs.Bool("include-libraries", false, "inventory: include library components from the SBOM")
	out := fs.String("o", "", "output file (default stdout)")
	force := fs.Bool("force", false, "overwrite an existing -o file")
	fs.Parse(args)
	if err := export.CheckKind(*what, *format); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := openReportStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	assetID, err := resolveAsset(ctx, st, *asset)
	if err != nil {
		return err
	}
	var findings []store.FindingView
	var comps []store.ComponentView
	if *what == export.Findings {
		findings, err = st.ListFindings(ctx, assetID)
	} else {
		comps, err = st.ListComponents(ctx, store.ComponentFilter{AssetID: assetID, IncludeLibraries: *libs, All: true})
	}
	if err != nil {
		return err
	}
	now := time.Now()
	return writeOutput(*out, *force, func(w io.Writer) error {
		return export.Write(w, *what, *format, assetID, now, findings, comps)
	})
}

func reportCBOM(args []string) error {
	fs := flag.NewFlagSet("cbom", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	asset := fs.String("asset", "", "asset id or exact name: its latest scan")
	snapshot := fs.String("snapshot", "", "snapshot id")
	out := fs.String("o", "", "output file (default stdout)")
	force := fs.Bool("force", false, "overwrite an existing -o file")
	fs.Parse(args)
	if (*asset == "") == (*snapshot == "") {
		return errors.New("pass exactly one of -asset and -snapshot")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := openReportStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	var doc store.CBOMDoc
	if *snapshot != "" {
		doc, err = st.SnapshotCBOM(ctx, *snapshot)
	} else {
		var id string
		if id, err = resolveAsset(ctx, st, *asset); err != nil {
			return err
		}
		doc, err = st.LatestCBOM(ctx, id)
	}
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("no CBOM: unknown id, or the asset has never been scanned")
	}
	if err != nil {
		return err
	}
	return writeOutput(*out, *force, func(w io.Writer) error {
		_, err := w.Write(append(doc.JSON, '\n'))
		return err
	})
}

func defaultActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

func reportTriage(args []string) error {
	id, rest := splitID(args)
	fs := flag.NewFlagSet("triage", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	status := fs.String("status", "", strings.Join(store.TriageStatuses, " | "))
	reason := fs.String("reason", "", "why (required for resolved and suppressed)")
	var assignee optString
	fs.Var(&assignee, "assignee", `who works on it ("" clears; omit to keep)`)
	actor := fs.String("actor", defaultActor(), "name recorded in the history (self-asserted, not authenticated)")
	fs.Parse(rest)
	if id == "" && fs.NArg() == 1 {
		id = fs.Arg(0)
	}
	if id == "" || *status == "" {
		return errors.New("usage: qsafe report triage FINDING_ID -status STATUS [-reason TEXT] [-assignee NAME]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := openReportStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	v, err := st.SetTriage(ctx, id, store.TriageInput{Status: *status, Reason: *reason, Assignee: assignee.ptr(), Actor: store.ActorCLI, ClaimedActor: *actor})
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no finding with id %q (ids are shown by 'qsafe report export -what findings')", id)
	}
	if err != nil {
		return err
	}
	fmt.Printf("finding %s: %s", id, v.Status)
	if v.Assignee != "" {
		fmt.Printf(", assigned to %s", v.Assignee)
	}
	fmt.Println()
	return nil
}

// optString is a flag that tells "not given" from "given empty".
type optString struct {
	v   string
	set bool
}

func (o *optString) String() string { return o.v }
func (o *optString) Set(v string) error {
	o.v, o.set = v, true
	return nil
}
func (o *optString) ptr() *string {
	if !o.set {
		return nil
	}
	return &o.v
}

func reportHistory(args []string) error {
	id, rest := splitID(args)
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Parse(rest)
	if id == "" && fs.NArg() == 1 {
		id = fs.Arg(0)
	}
	if id == "" {
		return errors.New("usage: qsafe report history FINDING_ID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := openReportStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	events, err := st.TriageHistory(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no finding with id %q", id)
	}
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(events)
	}
	if len(events) == 0 {
		fmt.Println("never triaged (status open)")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "WHEN\tACTOR\tSTATUS\tASSIGNEE\tREASON")
	for _, e := range events {
		who := e.Actor
		if e.ClaimedActor != "" {
			who += " (says " + e.ClaimedActor + ")"
		}
		assign := "-"
		if e.FromAssignee != "" || e.ToAssignee != "" {
			assign = orDash(e.FromAssignee) + " → " + orDash(e.ToAssignee)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s → %s\t%s\t%s\n", e.At.Local().Format("2006-01-02 15:04"), who, e.FromStatus, e.ToStatus, assign,
			strings.ReplaceAll(orDash(e.Reason), "\n", " "))
	}
	return tw.Flush()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func reportNotifyTest(args []string) error {
	fs := flag.NewFlagSet("notify-test", flag.ExitOnError)
	fs.Parse(args)
	cfg, err := notify.ConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	n, err := notify.New(cfg, nil)
	if err != nil {
		return err
	}
	if n == nil {
		return fmt.Errorf("notifications are disabled: set %s=true and a channel", notify.EnvEnabled)
	}
	defer n.Close(context.Background())
	ev := notify.Event{JobID: "job_notify_test", At: time.Now(),
		Asset:    notify.Asset{ID: "00000000-0000-4000-8000-000000000000", Name: "qsafe-notify-test", Kind: "host"},
		Findings: []notify.Finding{{ID: "00000000-0000-4000-8000-000000000001", Type: "ssh-config", Collector: "ssh", Algorithm: "ssh-rsa", QuantumRisk: cfg.MinRisk, Severity: store.SeverityForRisk(cfg.MinRisk)}}}
	if err := n.Send(ev); err != nil {
		return err
	}
	fmt.Printf("sent a test notification to: %s\n", strings.Join(n.Channels(), ", "))
	return nil
}
