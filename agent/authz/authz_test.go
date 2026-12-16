// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package authz

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mustPlan(t *testing.T, f Flags) Plan {
	t.Helper()
	p, err := BuildPlan(f)
	if err != nil {
		t.Fatalf("BuildPlan(%+v): %v", f, err)
	}
	return p
}

func TestNetworkScanningDisabledByDefault(t *testing.T) {
	p := mustPlan(t, Flags{})
	if !p.Empty() {
		t.Fatalf("default flags produced a network plan: %+v", p)
	}
	// An empty plan needs no confirmation and writes no audit line.
	logPath := filepath.Join(t.TempDir(), "audit.log")
	g, err := Gate{AuditLog: logPath, IsTTY: func() bool { return false }}.Authorise(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.TestSSLTargets()) != 0 || g.ZeekLogDir() != "" {
		t.Fatalf("empty plan granted scans: %+v", g)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("audit log written for a run without network scanning")
	}
	var zero *Grant
	if zero.TestSSLTargets() != nil || zero.ZeekLogDir() != "" {
		t.Fatal("nil grant permits scans")
	}
}

func TestTargetsWithoutEnableFlagError(t *testing.T) {
	targets := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(targets, []byte("app.example.test:443\n"), 0o600)
	for name, f := range map[string]Flags{
		"testssl-target": {TestSSLTargets: []string{"app.example.test:443"}},
		"targets-file":   {TargetsFile: targets},
		"zeek-log-dir":   {ZeekLogDir: "/var/log/zeek"},
		"zeek-scope":     {ZeekScope: []string{"10.0.0.0/8"}},
	} {
		_, err := BuildPlan(f)
		if err == nil || !strings.Contains(err.Error(), "disabled") || !strings.Contains(err.Error(), "-enable-") {
			t.Errorf("%s without enable flag: got %v, want a 'disabled ... -enable-' error", name, err)
		}
	}
}

func TestEnabledWithoutTargetsErrors(t *testing.T) {
	for name, f := range map[string]Flags{
		"testssl":          {EnableTestSSL: true},
		"zeek no dir":      {EnableZeek: true, ZeekScope: []string{"10.0.0.0/8"}},
		"zeek no scope":    {EnableZeek: true, ZeekLogDir: "/var/log/zeek"},
		"zeek blank scope": {EnableZeek: true, ZeekLogDir: "/var/log/zeek", ZeekScope: []string{" , "}},
	} {
		if _, err := BuildPlan(f); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPlanCollectsTargets(t *testing.T) {
	targets := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(targets, []byte("# comment\n\napp.example.test:443\n  db.example.test:5432  \napp.example.test:443\n"), 0o600)
	p := mustPlan(t, Flags{
		EnableTestSSL: true, TestSSLTargets: []string{"web.example.test:443"}, TargetsFile: targets,
		EnableZeek: true, ZeekLogDir: "/var/log/zeek", ZeekScope: []string{"10.0.0.0/8, 192.168.1.0/24", "office LAN"},
	})
	if want := []string{"web.example.test:443", "app.example.test:443", "db.example.test:5432"}; !reflect.DeepEqual(p.TestSSLTargets, want) {
		t.Errorf("targets %v, want %v", p.TestSSLTargets, want)
	}
	if want := []string{"10.0.0.0/8", "192.168.1.0/24", "office LAN"}; !reflect.DeepEqual(p.ZeekScope, want) {
		t.Errorf("scope %v, want %v", p.ZeekScope, want)
	}
	if _, err := BuildPlan(Flags{EnableTestSSL: true, TestSSLTargets: []string{"--file=/etc/passwd"}}); err == nil {
		t.Error("option-like target accepted")
	}
}

var plan = Plan{TestSSLTargets: []string{"app.example.test:443"}}

func testGate(t *testing.T) (Gate, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "state", "qsafe", "audit.log")
	return Gate{
		AuditLog: logPath, AgentVersion: "1.2.3", JobID: "job-1",
		Now:      func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.FixedZone("MYT", 8*3600)) },
		User:     func() string { return "alice" },
		Hostname: func() string { return "scanner-01" },
	}, logPath
}

func TestNonTTYWithoutFlagRefuses(t *testing.T) {
	g, logPath := testGate(t)
	g.In, g.IsTTY = strings.NewReader("yes\n"), func() bool { return false }
	if _, err := g.Authorise(plan); err == nil || !strings.Contains(err.Error(), "--i-am-authorised") {
		t.Fatalf("non-TTY without flag: got %v", err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("refused run wrote an audit line")
	}
	g.In = nil
	g.IsTTY = func() bool { return true }
	if _, err := g.Authorise(plan); err == nil {
		t.Fatal("no input reader: expected refusal")
	}
}

func TestFlagAllows(t *testing.T) {
	g, _ := testGate(t)
	g.IAmAuthorised, g.IsTTY = true, func() bool { return false }
	gr, err := g.Authorise(plan)
	if err != nil {
		t.Fatal(err)
	}
	if gr.Method() != MethodFlag || !reflect.DeepEqual(gr.TestSSLTargets(), plan.TestSSLTargets) {
		t.Fatalf("grant %+v", gr)
	}
}

func TestInteractiveConfirmation(t *testing.T) {
	for input, ok := range map[string]bool{
		"yes\n": true, "  yes  \n": true, "yes": true,
		"y\n": false, "YES\n": false, "no\n": false, "\n": false, "": false, "yes please\n": false,
	} {
		g, logPath := testGate(t)
		var out bytes.Buffer
		g.In, g.Out, g.IsTTY = strings.NewReader(input), &out, func() bool { return true }
		gr, err := g.Authorise(plan)
		if ok {
			if err != nil || gr.Method() != MethodInteractive {
				t.Errorf("input %q: got grant %+v err %v, want interactive grant", input, gr, err)
			}
			if !strings.Contains(out.String(), "app.example.test:443") {
				t.Errorf("prompt did not list the targets: %q", out.String())
			}
			continue
		}
		if err == nil || gr != nil {
			t.Errorf("input %q: expected refusal, got grant %+v", input, gr)
		}
		if _, err := os.Stat(logPath); !os.IsNotExist(err) {
			t.Errorf("input %q: refused run wrote an audit line", input)
		}
	}
}

func TestAuditLogLine(t *testing.T) {
	g, logPath := testGate(t)
	g.IAmAuthorised = true
	p := Plan{TestSSLTargets: []string{"a.example.test:443", "b.example.test:8443"}, ZeekLogDir: "/var/log/zeek", ZeekScope: []string{"10.0.0.0/8"}}
	if _, err := g.Authorise(p); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorise(Plan{TestSSLTargets: []string{"c.example.test:443"}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("audit log mode %o, want 600", fi.Mode().Perm())
	}
	di, _ := os.Stat(filepath.Dir(logPath))
	if di.Mode().Perm() != 0o700 {
		t.Errorf("audit dir mode %o, want 700", di.Mode().Perm())
	}
	f, _ := os.Open(logPath)
	defer f.Close()
	var lines []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("audit line is not JSON: %q", sc.Text())
		}
		lines = append(lines, m)
	}
	if len(lines) != 3 {
		t.Fatalf("got %d audit lines, want 3 (append, one per scanner)", len(lines))
	}
	first := lines[0]
	for k, want := range map[string]any{
		"timestamp": "2026-12-02T02:00:00Z", "user": "alice", "hostname": "scanner-01", "scanner": "testssl",
		"authorised_by": "flag", "agent_version": "1.2.3", "job_id": "job-1",
	} {
		if first[k] != want {
			t.Errorf("audit %s = %v, want %v", k, first[k], want)
		}
	}
	if got := first["targets"]; !reflect.DeepEqual(got, []any{"a.example.test:443", "b.example.test:8443"}) {
		t.Errorf("audit targets %v", got)
	}
	if lines[1]["scanner"] != "zeek" || lines[1]["zeek_log_dir"] != "/var/log/zeek" || !reflect.DeepEqual(lines[1]["targets"], []any{"10.0.0.0/8"}) {
		t.Errorf("zeek audit line %v", lines[1])
	}
	if !reflect.DeepEqual(lines[2]["targets"], []any{"c.example.test:443"}) {
		t.Errorf("second run line %v", lines[2])
	}
}

func TestAuditWriteFailureBlocksScan(t *testing.T) {
	g, _ := testGate(t)
	g.IAmAuthorised = true
	// The audit "directory" is a regular file, so the log cannot be created.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	os.WriteFile(blocker, nil, 0o600)
	g.AuditLog = filepath.Join(blocker, "audit.log")
	gr, err := g.Authorise(plan)
	if err == nil || gr != nil || !strings.Contains(err.Error(), "refusing to scan") {
		t.Fatalf("audit failure: got grant %+v err %v, want refusal", gr, err)
	}
}

func TestRedirectedInputIsNotATerminal(t *testing.T) {
	for _, name := range []string{os.DevNull, filepath.Join(t.TempDir(), "file")} {
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if isTerminal(f.Fd()) {
			t.Errorf("%s reported as a terminal", name)
		}
		f.Close()
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(r.Fd()) {
		t.Error("pipe reported as a terminal")
	}
}

func TestZeekLogDirRecordedAbsolute(t *testing.T) {
	p := mustPlan(t, Flags{EnableZeek: true, ZeekLogDir: "relative/zeek", ZeekScope: []string{"192.0.2.0/24"}})
	if !filepath.IsAbs(p.ZeekLogDir) {
		t.Fatalf("zeek log dir %q is not absolute", p.ZeekLogDir)
	}
}
