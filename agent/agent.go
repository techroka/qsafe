// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package agent builds, guards, signs and submits QSafe scan jobs.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"qsafe/agent/authz"
	"qsafe/agent/collectors"
	"qsafe/agent/guard"
	"qsafe/agent/tools"
	"qsafe/internal/execx"
	"qsafe/job"
	"qsafe/scanners/grype"
	"qsafe/scanners/testssl"
	"qsafe/scanners/zeek"
)

// Options configure one scan.
type Options struct {
	Root        string
	Asset       job.AssetContext
	Syft        tools.Options
	SkipSyft    bool
	CBOMKit     tools.Options
	SkipCBOMKit bool
	RunGrype    bool
	Grype       grype.Options
	TestSSL     testssl.Options
	// Network lists the network scans (testssl.sh targets, Zeek log import)
	// confirmed and audited by authz.Gate. nil or empty: no network scanning.
	Network *authz.Grant
	// JobID is used when set (so the audit log and the job share it);
	// otherwise a new random id is generated.
	JobID      string
	Collectors []collectors.Collector // default collectors.All()
	Now        func() time.Time
}

// BuildJob runs all collectors and tools and returns a guarded job.
func BuildJob(ctx context.Context, agentID string, o Options) (*job.ScanJob, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	cs := o.Collectors
	if cs == nil {
		cs = collectors.All()
	}
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return nil, err
	}
	res, err := collectors.Run(root, cs)
	if err != nil {
		return nil, fmt.Errorf("collectors: %w", err)
	}
	j := &job.ScanJob{
		Schema: job.SchemaVersion, JobID: o.JobID, AgentID: agentID, CreatedAt: now().UTC(),
		ScanRoot: root, Asset: o.Asset, Findings: res.Findings, Notes: res.Notes,
	}
	if j.JobID == "" {
		j.JobID = job.NewJobID()
	}
	if j.Findings == nil {
		j.Findings = []job.Finding{}
	}
	var sbom []byte
	if o.SkipSyft {
		j.ToolOutputs = append(j.ToolOutputs, job.ToolOutput{Tool: job.ToolSyft, Status: job.ToolSkipped, Note: "disabled by flag"})
	} else {
		out := tools.Syft(ctx, root, o.Syft)
		if out.Status == job.ToolOK {
			sbom = out.Data
		}
		j.ToolOutputs = append(j.ToolOutputs, out)
	}
	if o.SkipCBOMKit {
		j.ToolOutputs = append(j.ToolOutputs, job.ToolOutput{Tool: job.ToolCBOMKit, Status: job.ToolSkipped, Note: "disabled by flag"})
	} else {
		j.ToolOutputs = append(j.ToolOutputs, tools.CBOMKit(ctx, root, o.CBOMKit))
	}
	if o.RunGrype {
		out := job.ToolOutput{Tool: job.ToolGrype, Format: job.FormatJSON}
		if sbom == nil {
			out.Status, out.Note = job.ToolSkipped, "no Syft SBOM available"
		} else if raw, _, err := grype.Run(ctx, sbom, o.Grype); err != nil {
			out.Status, out.Note = toolErrStatus(err), err.Error()
		} else {
			out.Status, out.Data, out.Note = job.ToolOK, raw, "ran on Syft SBOM"
		}
		j.ToolOutputs = append(j.ToolOutputs, out)
	}
	// Network scanners run only for what the authorisation gate granted.
	for _, t := range o.Network.TestSSLTargets() {
		out := job.ToolOutput{Tool: job.ToolTestSSL, Format: job.FormatJSON, Location: t}
		if raw, _, err := testssl.Run(ctx, t, o.TestSSL); err != nil {
			out.Status, out.Note = toolErrStatus(err), err.Error()
		} else {
			out.Status, out.Data = job.ToolOK, raw
		}
		j.ToolOutputs = append(j.ToolOutputs, out)
	}
	if dir := o.Network.ZeekLogDir(); dir != "" {
		j.ToolOutputs = append(j.ToolOutputs, zeekOutputs(dir)...)
	}
	if n := guard.SanitizeJob(j); n > 0 {
		j.Notes = append(j.Notes, fmt.Sprintf("guard: redacted %d value(s) in job before sending", n))
	}
	return j, nil
}

func toolErrStatus(err error) string {
	if errors.Is(err, execx.ErrUnavailable) {
		return job.ToolUnavailable
	}
	return job.ToolFailed
}

func zeekOutputs(dir string) []job.ToolOutput {
	var outs []job.ToolOutput
	for _, spec := range []struct {
		tool  string
		names []string
		parse func([]byte) (any, error)
	}{
		{job.ToolZeekSSL, []string{"ssl.log", "ssl.json", "ssl.json.log"}, func(b []byte) (any, error) { return zeek.ParseSSL(b) }},
		{job.ToolZeekX509, []string{"x509.log", "x509.json", "x509.json.log"}, func(b []byte) (any, error) { return zeek.ParseX509(b) }},
	} {
		for _, n := range spec.names {
			p := filepath.Join(dir, n)
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			out := job.ToolOutput{Tool: spec.tool, Format: job.FormatRecords, Location: p}
			recs, err := spec.parse(data)
			if err != nil {
				out.Status, out.Note = job.ToolFailed, err.Error()
			} else {
				b, _ := json.Marshal(recs)
				out.Status, out.Data = job.ToolOK, b
			}
			outs = append(outs, out)
			break
		}
	}
	return outs
}

// Marshal serialises the job and fails closed if the final payload still
// contains anything that looks like private key material.
func Marshal(j *job.ScanJob) ([]byte, error) {
	b, err := json.Marshal(j)
	if err != nil {
		return nil, err
	}
	if err := guard.CheckBytes(b); err != nil {
		return nil, fmt.Errorf("refusing to send job: %w", err)
	}
	return b, nil
}

// ---- identity ---------------------------------------------------------------

// DefaultIdentityPath is outside any repository: <user config dir>/qsafe/agent_ed25519.pem.
func DefaultIdentityPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = filepath.Join(os.TempDir(), "qsafe-config")
	}
	return filepath.Join(dir, "qsafe", "agent_ed25519.pem")
}

// LoadOrCreateIdentity loads the agent's own Ed25519 identity key, creating
// it (mode 0600) if absent. This is the agent's signing identity, not
// collected data; it is never placed in a job.
func LoadOrCreateIdentity(path string) (ed25519.PrivateKey, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		blk, _ := pem.Decode(data)
		if blk == nil {
			return nil, false, fmt.Errorf("%s: not PEM", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, false, err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, false, fmt.Errorf("%s: not an Ed25519 key", path)
		}
		return priv, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return nil, false, err
	}
	return priv, true, nil
}

// ---- submission ---------------------------------------------------------------

// Submit signs payload with priv and POSTs it to <ingestURL>/v1/jobs.
func Submit(ctx context.Context, ingestURL string, priv ed25519.PrivateKey, payload []byte, sendPublicKey bool) (int, []byte, error) {
	pub := priv.Public().(ed25519.PublicKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ingestURL+"/v1/jobs", bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(job.HeaderAgentID, job.AgentIDFromPublicKey(pub))
	req.Header.Set(job.HeaderSignature, job.Sign(priv, payload))
	if sendPublicKey {
		req.Header.Set(job.HeaderAgentPublicKey, job.EncodePublicKey(pub))
	}
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, nil
}
