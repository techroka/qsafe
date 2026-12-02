// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qsafe/job"
)

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSyftRunsWithUpdateCheckDisabled checks the environment the Syft
// subprocess actually sees, natively and through the docker fallback.
func TestSyftRunsWithUpdateCheckDisabled(t *testing.T) {
	dir := t.TempDir()
	syft := writeScript(t, dir, "syft", `printf '{"update_check":"%s"}' "$SYFT_CHECK_FOR_APP_UPDATE"`)
	t.Setenv("SYFT_CHECK_FOR_APP_UPDATE", "true") // the agent must override an inherited value
	out := Syft(context.Background(), dir, Options{Binary: syft})
	if out.Status != job.ToolOK {
		t.Fatalf("native syft: %s %s", out.Status, out.Note)
	}
	var got map[string]string
	json.Unmarshal(out.Data, &got)
	if got["update_check"] != "false" {
		t.Fatalf("native syft saw SYFT_CHECK_FOR_APP_UPDATE=%q, want false", got["update_check"])
	}

	// Docker fallback: a fake "docker" on PATH echoes its arguments.
	bin := t.TempDir()
	writeScript(t, bin, "docker", `printf '{"args":"%s"}' "$*"`)
	t.Setenv("PATH", bin)
	out = Syft(context.Background(), dir, Options{Binary: "/nonexistent/syft", DockerImage: "example/syft:test"})
	if out.Status != job.ToolOK {
		t.Fatalf("docker syft: %s %s", out.Status, out.Note)
	}
	json.Unmarshal(out.Data, &got)
	if !strings.Contains(got["args"], "-e SYFT_CHECK_FOR_APP_UPDATE=false") {
		t.Fatalf("docker args %q lack -e SYFT_CHECK_FOR_APP_UPDATE=false", got["args"])
	}
}
