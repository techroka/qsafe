// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package authz is the agent's gate for network scanning.
//
// Host-local collectors (SSH/VPN/keystore config files, Syft and CBOMkit-theia
// on the local filesystem) never need it. The network scanners do:
//
//   - testssl.sh connects to remote TLS endpoints;
//   - Zeek log import ingests traffic metadata about other machines on a
//     monitored network;
//   - the PostgreSQL collector logs in to a database server, local or remote.
//
// Both are OFF by default. Turning one on requires an explicit enable flag, an
// explicit target list (or, for Zeek, a declared monitoring scope), and a
// confirmation: either typing "yes" at an interactive prompt on a terminal, or
// the --i-am-authorised flag. Every authorised run is appended as a JSON line
// to a local audit log before anything is scanned; if that write fails the
// scan is refused.
//
// The only way to obtain a non-empty Grant is through Gate.Authorise, and the
// agent only runs network scanners listed in a Grant.
package authz

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Scanner names recorded in the audit log.
const (
	ScannerTestSSL    = "testssl"
	ScannerZeek       = "zeek"
	ScannerDBPostgres = "db-postgres"
)

// How a run was authorised.
const (
	MethodInteractive = "interactive"
	MethodFlag        = "flag"
)

// ConfirmWord is what the operator must type at the interactive prompt.
const ConfirmWord = "yes"

// Flags are the network-scanning command-line flags of `qsafe agent scan`.
type Flags struct {
	EnableTestSSL  bool
	TestSSLTargets []string // -testssl-target (repeatable)
	TargetsFile    string   // -targets-file: testssl.sh targets, one per line

	EnableZeek bool
	ZeekLogDir string   // -zeek-log-dir
	ZeekScope  []string // -zeek-scope (repeatable): networks the sensor monitors

	EnableDBPostgres  bool
	DBPostgresTargets []string // -db-postgres-target (repeatable): host:port
}

// Plan is a validated set of network scans that still needs confirmation.
type Plan struct {
	TestSSLTargets    []string
	ZeekLogDir        string
	ZeekScope         []string
	DBPostgresTargets []string
}

// Empty reports whether the plan contains no network scanning at all.
func (p Plan) Empty() bool {
	return len(p.TestSSLTargets) == 0 && p.ZeekLogDir == "" && len(p.DBPostgresTargets) == 0
}

// BuildPlan validates the flags. Network scanners are disabled unless their
// enable flag is set; passing targets for a disabled scanner is an error, and
// an enabled scanner without an explicit target list is an error.
func BuildPlan(f Flags) (Plan, error) {
	var p Plan
	targets := append([]string{}, f.TestSSLTargets...)
	if f.TargetsFile != "" {
		if !f.EnableTestSSL {
			return Plan{}, errors.New("-targets-file was given but testssl.sh scanning is disabled (network scanning is off by default); add -enable-testssl to turn it on")
		}
		fromFile, err := ReadTargetsFile(f.TargetsFile)
		if err != nil {
			return Plan{}, err
		}
		targets = append(targets, fromFile...)
	}
	switch {
	case !f.EnableTestSSL && len(targets) > 0:
		return Plan{}, errors.New("-testssl-target was given but testssl.sh scanning is disabled (network scanning is off by default); add -enable-testssl to turn it on")
	case f.EnableTestSSL && len(targets) == 0:
		return Plan{}, errors.New("-enable-testssl needs an explicit target list: -testssl-target host:port (repeatable) and/or -targets-file FILE")
	}
	for _, t := range targets {
		if err := checkTarget(t); err != nil {
			return Plan{}, err
		}
		p.TestSSLTargets = appendUnique(p.TestSSLTargets, t)
	}

	var scope []string
	for _, s := range f.ZeekScope {
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				scope = appendUnique(scope, part)
			}
		}
	}
	switch {
	case !f.EnableZeek && f.ZeekLogDir != "":
		return Plan{}, errors.New("-zeek-log-dir was given but Zeek import is disabled (network scanning is off by default); add -enable-zeek to turn it on")
	case !f.EnableZeek && len(scope) > 0:
		return Plan{}, errors.New("-zeek-scope was given but Zeek import is disabled (network scanning is off by default); add -enable-zeek to turn it on")
	case f.EnableZeek && f.ZeekLogDir == "":
		return Plan{}, errors.New("-enable-zeek needs -zeek-log-dir DIR (the directory holding ssl.log / x509.log)")
	case f.EnableZeek && len(scope) == 0:
		return Plan{}, errors.New("-enable-zeek needs -zeek-scope: declare the networks the Zeek sensor monitors (CIDRs or a description, repeatable or comma-separated)")
	}
	if f.EnableZeek {
		dir, err := filepath.Abs(f.ZeekLogDir)
		if err != nil {
			return Plan{}, err
		}
		p.ZeekLogDir, p.ZeekScope = dir, scope
	}

	switch {
	case !f.EnableDBPostgres && len(f.DBPostgresTargets) > 0:
		return Plan{}, errors.New("-db-postgres-target was given but database scanning is disabled (network scanning is off by default); add -enable-db-postgres to turn it on")
	case f.EnableDBPostgres && len(f.DBPostgresTargets) == 0:
		return Plan{}, errors.New("-enable-db-postgres needs an explicit target list: -db-postgres-target host:port (repeatable)")
	}
	for _, t := range f.DBPostgresTargets {
		if err := checkHostPort(t); err != nil {
			return Plan{}, err
		}
		p.DBPostgresTargets = appendUnique(p.DBPostgresTargets, t)
	}
	return p, nil
}

// checkHostPort accepts host:port only (a database target is never a URL or a connection string, so it can
// never carry a password).
func checkHostPort(t string) error {
	host, port, err := net.SplitHostPort(t)
	if err != nil || host == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, " \t\r\n@/?=") {
		return fmt.Errorf("invalid database target %q: expected host:port", t)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid database target %q: port must be 1-65535", t)
	}
	return nil
}

// ReadTargetsFile reads one target per line; blank lines and lines starting
// with '#' are ignored.
func ReadTargetsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("targets file: %w", err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("targets file: %w", err)
	}
	return out, nil
}

// checkTarget rejects values that are empty, contain whitespace, or start with
// '-' (which testssl.sh would read as an option rather than a target).
func checkTarget(t string) error {
	if t == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, " \t\r\n") {
		return fmt.Errorf("invalid testssl.sh target %q: expected host:port (or a URL), with no spaces and no leading '-'", t)
	}
	return nil
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// Grant is the confirmed, audited permission to run specific network scans.
// The zero value permits nothing.
type Grant struct {
	testssl    []string
	zeekDir    string
	zeekScope  []string
	dbPostgres []string
	method     string
}

// DBPostgresTargets returns the PostgreSQL servers the database collector may log in to.
func (g *Grant) DBPostgresTargets() []string {
	if g == nil {
		return nil
	}
	return append([]string{}, g.dbPostgres...)
}

// TestSSLTargets returns the targets testssl.sh may scan.
func (g *Grant) TestSSLTargets() []string {
	if g == nil {
		return nil
	}
	return append([]string{}, g.testssl...)
}

// ZeekLogDir returns the Zeek log directory that may be imported ("" if none).
func (g *Grant) ZeekLogDir() string {
	if g == nil {
		return ""
	}
	return g.zeekDir
}

// Method returns how the grant was authorised (interactive or flag).
func (g *Grant) Method() string {
	if g == nil {
		return ""
	}
	return g.method
}

// AuditRecord is one line of the audit log.
type AuditRecord struct {
	Timestamp    string   `json:"timestamp"` // UTC, RFC 3339
	User         string   `json:"user"`
	Hostname     string   `json:"hostname"`
	Scanner      string   `json:"scanner"`
	Targets      []string `json:"targets"` // testssl: host:port; zeek: declared scope
	ZeekLogDir   string   `json:"zeek_log_dir,omitempty"`
	AuthorisedBy string   `json:"authorised_by"` // interactive | flag
	AgentVersion string   `json:"agent_version,omitempty"`
	JobID        string   `json:"job_id,omitempty"`
}

// Gate asks for confirmation and writes the audit log.
type Gate struct {
	// IAmAuthorised is the --i-am-authorised flag.
	IAmAuthorised bool
	// In and Out are used for the interactive prompt (normally stdin/stderr).
	In  io.Reader
	Out io.Writer
	// IsTTY reports whether In is an interactive terminal.
	IsTTY func() bool
	// AuditLog is the audit log path (default DefaultAuditLogPath()).
	AuditLog     string
	AgentVersion string
	JobID        string

	// Overridable for tests.
	Now      func() time.Time
	User     func() string
	Hostname func() string
}

// Authorise confirms the plan and appends one audit line per scanner. An empty
// plan returns an empty grant without prompting or logging.
func (g Gate) Authorise(p Plan) (*Grant, error) {
	if p.Empty() {
		return &Grant{}, nil
	}
	out := g.Out
	if out == nil {
		out = io.Discard
	}
	method := MethodFlag
	if !g.IAmAuthorised {
		isTTY := g.IsTTY
		if isTTY == nil {
			isTTY = StdinIsTerminal
		}
		if g.In == nil || !isTTY() {
			return nil, errors.New("network scanning needs confirmation: run on an interactive terminal and type \"yes\" when asked, or pass --i-am-authorised to confirm you own or are permitted to assess every target")
		}
		if err := confirm(g.In, out, p); err != nil {
			return nil, err
		}
		method = MethodInteractive
	}

	path := g.AuditLog
	if path == "" {
		path = DefaultAuditLogPath()
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	who := currentUser
	if g.User != nil {
		who = g.User
	}
	hostname := func() string { h, _ := os.Hostname(); return h }
	if g.Hostname != nil {
		hostname = g.Hostname
	}
	base := AuditRecord{
		Timestamp: now().UTC().Format(time.RFC3339), User: who(), Hostname: hostname(),
		AuthorisedBy: method, AgentVersion: g.AgentVersion, JobID: g.JobID,
	}
	var recs []AuditRecord
	if len(p.TestSSLTargets) > 0 {
		r := base
		r.Scanner, r.Targets = ScannerTestSSL, p.TestSSLTargets
		recs = append(recs, r)
	}
	if p.ZeekLogDir != "" {
		r := base
		r.Scanner, r.Targets, r.ZeekLogDir = ScannerZeek, p.ZeekScope, p.ZeekLogDir
		recs = append(recs, r)
	}
	if len(p.DBPostgresTargets) > 0 {
		r := base
		r.Scanner, r.Targets = ScannerDBPostgres, p.DBPostgresTargets
		recs = append(recs, r)
	}
	if err := AppendAudit(path, recs...); err != nil {
		return nil, fmt.Errorf("refusing to scan: could not write audit log %s: %w", path, err)
	}
	fmt.Fprintf(out, "network scan authorised (%s); recorded in %s\n", method, path)
	return &Grant{
		testssl: append([]string{}, p.TestSSLTargets...), zeekDir: p.ZeekLogDir,
		zeekScope: append([]string{}, p.ZeekScope...), dbPostgres: append([]string{}, p.DBPostgresTargets...), method: method,
	}, nil
}

func confirm(in io.Reader, out io.Writer, p Plan) error {
	fmt.Fprintln(out, "QSafe is about to run network scanning. Only continue if you own, or have permission to assess, every target below.")
	if len(p.TestSSLTargets) > 0 {
		fmt.Fprintln(out, "testssl.sh will connect to:")
		for _, t := range p.TestSSLTargets {
			fmt.Fprintf(out, "  - %s\n", t)
		}
	}
	if p.ZeekLogDir != "" {
		fmt.Fprintf(out, "Zeek logs will be imported from %s, covering the declared networks:\n", p.ZeekLogDir)
		for _, s := range p.ZeekScope {
			fmt.Fprintf(out, "  - %s\n", s)
		}
	}
	if len(p.DBPostgresTargets) > 0 {
		fmt.Fprintln(out, "The database collector will log in to these PostgreSQL servers and read their TLS and password settings:")
		for _, t := range p.DBPostgresTargets {
			fmt.Fprintf(out, "  - %s\n", t)
		}
	}
	fmt.Fprintf(out, "Type %q to confirm you are authorised: ", ConfirmWord)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("reading confirmation: %w", err)
	}
	if strings.TrimSpace(line) != ConfirmWord {
		return errors.New("network scan not confirmed; nothing was scanned")
	}
	return nil
}

// AppendAudit appends records as JSON lines to path. The directory is created
// with mode 0700 and the file is kept at mode 0600.
func AppendAudit(path string, recs ...AuditRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	var buf []byte
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			f.Close()
			return err
		}
		buf = append(append(buf, b...), '\n')
	}
	if _, err := f.Write(buf); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// DefaultAuditLogPath is <user config dir>/qsafe/audit.log.
func DefaultAuditLogPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = filepath.Join(os.TempDir(), "qsafe-config")
	}
	return filepath.Join(dir, "qsafe", "audit.log")
}

// StdinIsTerminal reports whether stdin is an interactive terminal. Redirected
// input (a file, a pipe, /dev/null) is not.
func StdinIsTerminal() bool { return isTerminal(os.Stdin.Fd()) }

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	return fmt.Sprintf("uid:%d", os.Getuid())
}
