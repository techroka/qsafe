// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package execx runs external scanners as separate processes, with an optional
// "docker run" fallback when the native binary is not installed.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ErrUnavailable means neither the binary nor a docker fallback could be used.
var ErrUnavailable = errors.New("tool unavailable")

// Command describes how to run a tool natively and, optionally, via docker.
type Command struct {
	Name   string   // human name, e.g. "syft"
	Binary string   // binary name or path; empty disables native execution
	Args   []string // native args
	// DockerArgs, if set, are the arguments after "docker" for the fallback,
	// e.g. ["run","--rm","-v","/x:/scan:ro","anchore/syft:latest","/scan"].
	DockerArgs []string
	// ForceDocker skips the native binary.
	ForceDocker bool
	Stdin       []byte
	Timeout     time.Duration
	// Env holds extra KEY=VALUE pairs added to the native process environment
	// (on top of the agent's own). Docker invocations must pass their
	// variables with "-e" in DockerArgs instead.
	Env []string
}

// Result is the outcome of a run.
type Result struct {
	Stdout  []byte
	Stderr  []byte
	Via     string // "native" or "docker"
	Command string // the command line that was executed (no secrets)
}

// Resolve reports which executable would be used, without running it.
func (c Command) Resolve() (path string, via string, err error) {
	if c.Binary != "" && !c.ForceDocker {
		if p, err := exec.LookPath(c.Binary); err == nil {
			return p, "native", nil
		}
	}
	if len(c.DockerArgs) > 0 {
		if p, err := exec.LookPath("docker"); err == nil {
			return p, "docker", nil
		}
	}
	return "", "", fmt.Errorf("%w: %s (binary %q not found and no docker fallback)", ErrUnavailable, c.Name, c.Binary)
}

// Run executes the command and returns its output.
func (c Command) Run(ctx context.Context) (*Result, error) {
	exe, via, err := c.Resolve()
	if err != nil {
		return nil, err
	}
	args := c.Args
	if via == "docker" {
		args = c.DockerArgs
	}
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	if len(c.Env) > 0 {
		cmd.Env = append(os.Environ(), c.Env...)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	res := &Result{Via: via, Command: exe + " " + strings.Join(args, " ")}
	err = cmd.Run()
	res.Stdout, res.Stderr = out.Bytes(), errb.Bytes()
	if err != nil {
		return res, fmt.Errorf("%s via %s: %w: %s", c.Name, via, err, tail(errb.String(), 400))
	}
	return res, nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}
