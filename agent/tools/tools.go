// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package tools wraps the third-party scanners the agent runs as separate,
// unmodified processes: Syft (SBOM) and CBOMkit-theia (CBOM).
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"qsafe/internal/execx"
	"qsafe/job"
)

// Options configure a tool invocation.
type Options struct {
	Binary      string        // native binary name/path ("" disables native)
	DockerImage string        // docker fallback image ("" disables fallback)
	ForceDocker bool          // skip the native binary
	Timeout     time.Duration // default 10 minutes
}

// SyftEnv disables Syft's update check, so a scan makes no outbound call.
var SyftEnv = []string{"SYFT_CHECK_FOR_APP_UPDATE=false"}

// dockerEnv turns KEY=VALUE pairs into "docker run" -e arguments.
func dockerEnv(env []string) []string {
	var out []string
	for _, e := range env {
		out = append(out, "-e", e)
	}
	return out
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 10 * time.Minute
	}
	return o.Timeout
}

// Syft produces a CycloneDX JSON SBOM of dir, with the update check disabled.
// Native:  SYFT_CHECK_FOR_APP_UPDATE=false syft dir:DIR -o cyclonedx-json -q
// Docker:  docker run --rm -e SYFT_CHECK_FOR_APP_UPDATE=false -v DIR:/scan:ro IMAGE /scan -o cyclonedx-json -q
// (docker may pull IMAGE if it is not present locally).
func Syft(ctx context.Context, dir string, o Options) job.ToolOutput {
	abs, _ := filepath.Abs(dir)
	cmd := execx.Command{
		Name: "syft", Binary: o.Binary, ForceDocker: o.ForceDocker, Timeout: o.timeout(),
		Args: []string{"dir:" + abs, "-o", "cyclonedx-json", "-q"}, Env: SyftEnv,
	}
	if o.DockerImage != "" {
		d := append([]string{"run", "--rm"}, dockerEnv(SyftEnv)...)
		cmd.DockerArgs = append(d, "-v", abs+":/scan:ro", o.DockerImage, "/scan", "-o", "cyclonedx-json", "-q")
	}
	return runJSON(ctx, job.ToolSyft, cmd, abs)
}

// CBOMKit runs CBOMkit-theia over dir and returns its CycloneDX CBOM.
// Native:  cbomkit-theia dir DIR
// Docker:  docker run --rm -v DIR:/scan:ro IMAGE dir /scan
func CBOMKit(ctx context.Context, dir string, o Options) job.ToolOutput {
	abs, _ := filepath.Abs(dir)
	cmd := execx.Command{
		Name: "cbomkit-theia", Binary: o.Binary, ForceDocker: o.ForceDocker, Timeout: o.timeout(),
		Args: []string{"dir", abs},
	}
	if o.DockerImage != "" {
		cmd.DockerArgs = []string{"run", "--rm", "-v", abs + ":/scan:ro", o.DockerImage, "dir", "/scan"}
	}
	return runJSON(ctx, job.ToolCBOMKit, cmd, abs)
}

func runJSON(ctx context.Context, tool string, cmd execx.Command, location string) job.ToolOutput {
	out := job.ToolOutput{Tool: tool, Format: job.FormatJSON, Location: location}
	res, err := cmd.Run(ctx)
	switch {
	case errors.Is(err, execx.ErrUnavailable):
		out.Status, out.Note = job.ToolUnavailable, err.Error()
		return out
	case err != nil:
		out.Status, out.Note = job.ToolFailed, err.Error()
		return out
	}
	if !json.Valid(res.Stdout) {
		out.Status, out.Note = job.ToolFailed, tool+" produced non-JSON output via "+res.Via
		return out
	}
	out.Status, out.Note, out.Data = job.ToolOK, "ran via "+res.Via, json.RawMessage(res.Stdout)
	return out
}
