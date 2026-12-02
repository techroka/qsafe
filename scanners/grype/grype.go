// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package grype runs Anchore Grype against a Syft SBOM (as a subprocess, with
// a docker fallback) and parses its JSON output.
package grype

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"qsafe/internal/execx"
)

// Report is the subset of Grype's JSON output QSafe uses.
type Report struct {
	Matches    []Match    `json:"matches"`
	Descriptor Descriptor `json:"descriptor"`
}

type Descriptor struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Match struct {
	Vulnerability Vulnerability `json:"vulnerability"`
	Artifact      Artifact      `json:"artifact"`
}

type Vulnerability struct {
	ID          string   `json:"id"`
	DataSource  string   `json:"dataSource"`
	Namespace   string   `json:"namespace"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	URLs        []string `json:"urls"`
	Fix         Fix      `json:"fix"`
}

type Fix struct {
	Versions []string `json:"versions"`
	State    string   `json:"state"`
}

type Artifact struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Type      string     `json:"type"`
	PURL      string     `json:"purl"`
	Locations []Location `json:"locations"`
}

type Location struct {
	Path string `json:"path"`
}

// Parse decodes Grype JSON output.
func Parse(data []byte) (*Report, error) {
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("grype: %w", err)
	}
	return &r, nil
}

// Options configure a Grype run.
type Options struct {
	Binary      string // default "grype"
	DockerImage string // e.g. anchore/grype:latest; "" disables fallback
	// DBVolume is a docker volume used to cache the vulnerability DB between runs.
	DBVolume string
	// Offline stops Grype from downloading or updating its vulnerability DB
	// (GRYPE_DB_AUTO_UPDATE=false) and accepts a cached DB of any age
	// (GRYPE_DB_VALIDATE_AGE=false). A DB must already be cached; results are
	// only as current as that DB.
	Offline bool
	Timeout time.Duration
}

// Env returns the environment Grype runs with. The application update check
// is always off. Unless Offline is set, Grype downloads its vulnerability DB
// from Anchore on first use and when it is stale: the one outbound connection
// QSafe's own scan can trigger, and only when Grype is enabled.
func (o Options) Env() []string {
	env := []string{"GRYPE_CHECK_FOR_APP_UPDATE=false"}
	if o.Offline {
		env = append(env, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false")
	}
	return env
}

// Run scans a CycloneDX/Syft SBOM with Grype and returns raw + parsed output.
// Native: grype sbom:FILE -o json. Docker: SBOM on stdin.
func Run(ctx context.Context, sbom []byte, o Options) ([]byte, *Report, error) {
	if o.Binary == "" {
		o.Binary = "grype"
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Minute
	}
	f, err := os.CreateTemp("", "qsafe-sbom-*.json")
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(sbom); err != nil {
		f.Close()
		return nil, nil, err
	}
	f.Close()
	env := o.Env()
	cmd := execx.Command{Name: "grype", Binary: o.Binary, Args: []string{"sbom:" + f.Name(), "-o", "json", "-q"}, Timeout: o.Timeout, Env: env}
	if o.DockerImage != "" {
		// docker may pull the image if it is not present locally.
		d := []string{"run", "--rm", "-i", "-e", "GRYPE_DB_CACHE_DIR=/grype-db"}
		for _, e := range env {
			d = append(d, "-e", e)
		}
		if o.DBVolume != "" {
			d = append(d, "-v", o.DBVolume+":/grype-db")
		}
		cmd.DockerArgs = append(d, o.DockerImage, "-o", "json", "-q")
		cmd.Stdin = sbom
	}
	res, err := cmd.Run(ctx)
	if err != nil {
		return nil, nil, err
	}
	rep, err := Parse(res.Stdout)
	return res.Stdout, rep, err
}
