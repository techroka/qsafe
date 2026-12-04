// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"qsafe/agent/tools"
	"qsafe/job"
	"qsafe/scanners/grype"
)

// netGuard records and refuses every outbound attempt made through Go's
// default HTTP transport or the default DNS resolver.
type netGuard struct {
	mu       sync.Mutex
	attempts []string
}

func (g *netGuard) record(what string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.attempts = append(g.attempts, what)
	return errors.New("network access blocked by test: " + what)
}

func (g *netGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, g.record("http " + r.Method + " " + r.URL.String())
}

func (g *netGuard) take() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.attempts
	g.attempts = nil
	return a
}

func installNetGuard(t *testing.T) *netGuard {
	t.Helper()
	g := &netGuard{}
	oldTransport, oldResolver := http.DefaultTransport, net.DefaultResolver
	http.DefaultTransport = g
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, g.record("dns " + network + " " + address)
	}}
	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = oldTransport, oldResolver })
	return g
}

func fakeTool(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLocalScanMakesNoNetworkCalls runs the agent's full local scan (all
// collectors, Syft, CBOMkit-theia and Grype with fake or missing binaries, no
// docker on PATH) with Go's network entry points guarded, and fails on any
// attempt. Submitting to ingest is a separate, explicit step.
func TestLocalScanMakesNoNetworkCalls(t *testing.T) {
	g := installNetGuard(t)
	bin := t.TempDir()
	sbom, err := filepath.Abs("../testdata/syft/cyclonedx.json")
	if err != nil {
		t.Fatal(err)
	}
	syft := fakeTool(t, bin, "syft", "exec /bin/cat '"+sbom+"'")
	grypeBin := fakeTool(t, bin, "grype", `printf '{"matches":[],"descriptor":{"name":"grype","version":"fake"}}'`)
	t.Setenv("PATH", t.TempDir()) // no docker, so no image pulls

	j, err := BuildJob(context.Background(), "ag_test", Options{
		Root:     "../testdata/e2e-sample",
		Asset:    job.AssetContext{Organisation: "Example Org", Hostname: "host1"},
		Syft:     tools.Options{Binary: syft, DockerImage: "anchore/syft:latest"},
		CBOMKit:  tools.Options{Binary: "/nonexistent/cbomkit-theia", DockerImage: "example/cbomkit:test"},
		RunGrype: true,
		Grype:    grype.Options{Binary: grypeBin, DockerImage: "anchore/grype:latest"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Marshal(j); err != nil {
		t.Fatal(err)
	}
	if a := g.take(); len(a) != 0 {
		t.Fatalf("local scan attempted network access: %v", a)
	}
	status := map[string]string{}
	for _, o := range j.ToolOutputs {
		status[o.Tool] = o.Status
	}
	if status[job.ToolSyft] != job.ToolOK || status[job.ToolGrype] != job.ToolOK || status[job.ToolCBOMKit] != job.ToolUnavailable {
		t.Fatalf("unexpected tool statuses %v", status)
	}
	if len(j.Findings) == 0 {
		t.Fatal("expected collector findings from the sample tree")
	}
	for _, o := range j.ToolOutputs {
		if o.Tool == job.ToolTestSSL || o.Tool == job.ToolZeekSSL || o.Tool == job.ToolZeekX509 {
			t.Fatalf("network scanner %s ran without an authorisation grant", o.Tool)
		}
	}

	// The guard really is in the path: an explicit submit is caught.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := Submit(context.Background(), "https://ingest.example.test", priv, []byte("{}"), false, TLSOptions{}); err == nil {
		t.Fatal("submit succeeded through the guard")
	}
	if a := g.take(); len(a) == 0 {
		t.Fatal("net guard did not observe the explicit submit; the test would not catch a real call")
	}
}
