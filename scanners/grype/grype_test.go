// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package grype

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFixture(t *testing.T) {
	data, err := os.ReadFile("../../testdata/grype/grype.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if r.Descriptor.Name != "grype" || len(r.Matches) != 3 {
		t.Fatalf("%+v", r)
	}
	m := r.Matches[0]
	if m.Vulnerability.ID != "GHSA-3ww4-gg4f-jr7f" || m.Vulnerability.Severity != "High" || m.Artifact.PURL != "pkg:pypi/cryptography@41.0.0" || m.Vulnerability.Fix.Versions[0] != "42.0.0" {
		t.Fatalf("%+v", m)
	}
	if r.Matches[2].Vulnerability.Fix.State != "not-fixed" {
		t.Fatal("fix state")
	}
}

func TestParseInvalid(t *testing.T) {
	if _, err := Parse([]byte("nope")); err == nil {
		t.Fatal("expected error")
	}
}

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeGrype reports the update-related variables it sees in Grype's own JSON
// shape: descriptor.name = app update check, descriptor.version = DB settings.
const fakeGrype = `printf '{"matches":[],"descriptor":{"name":"%s","version":"%s|%s"}}' "$GRYPE_CHECK_FOR_APP_UPDATE" "$GRYPE_DB_AUTO_UPDATE" "$GRYPE_DB_VALIDATE_AGE"`

func TestGrypeSubprocessEnv(t *testing.T) {
	dir := t.TempDir()
	bin := writeScript(t, dir, "grype", fakeGrype)
	t.Setenv("GRYPE_CHECK_FOR_APP_UPDATE", "true")
	_, rep, err := Run(context.Background(), []byte(`{}`), Options{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Descriptor.Name != "false" || rep.Descriptor.Version != "|" {
		t.Fatalf("default run: descriptor %+v, want update check off and DB auto-update left to Grype", rep.Descriptor)
	}
	_, rep, err = Run(context.Background(), []byte(`{}`), Options{Binary: bin, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Descriptor.Name != "false" || rep.Descriptor.Version != "false|false" {
		t.Fatalf("offline run: descriptor %+v, want GRYPE_DB_AUTO_UPDATE=false and GRYPE_DB_VALIDATE_AGE=false", rep.Descriptor)
	}

	// Docker fallback passes the same variables with -e.
	pathDir := t.TempDir()
	writeScript(t, pathDir, "docker", `printf '{"matches":[],"descriptor":{"name":"docker","version":"%s"}}' "$*"`)
	t.Setenv("PATH", pathDir)
	_, rep, err = Run(context.Background(), []byte(`{}`), Options{Binary: "/nonexistent/grype", DockerImage: "example/grype:test", Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-e GRYPE_CHECK_FOR_APP_UPDATE=false", "-e GRYPE_DB_AUTO_UPDATE=false", "-e GRYPE_DB_VALIDATE_AGE=false"} {
		if !strings.Contains(rep.Descriptor.Version, want) {
			t.Errorf("docker args %q lack %s", rep.Descriptor.Version, want)
		}
	}
}
