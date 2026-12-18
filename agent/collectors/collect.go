// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package collectors contains the agent's own metadata collectors (SSH, VPN,
// Java keystores, OpenPGP keyrings). Collectors report algorithms and
// parameters only.
//
// HARD RULE: collectors never open private key files and never emit private
// key contents. The walker refuses to hand likely private-key paths to any
// collector (except IsPublicKeyringPath keyrings), and every Finding passes
// through guard.SanitizeFinding.
package collectors

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"qsafe/agent/guard"
	"qsafe/job"
)

// MaxTextFileSize bounds how much of a config file a collector will read.
const MaxTextFileSize = 1 << 20

// Collector inspects files selected by Match.
type Collector interface {
	Name() string
	// Match is called with the path and file info; it must not open the file.
	Match(path string, info fs.FileInfo) bool
	// Collect extracts findings. Notes are human readable remarks.
	Collect(path string, info fs.FileInfo) (findings []job.Finding, notes []string, err error)
}

// All returns every built-in collector.
func All() []Collector {
	return []Collector{SSH{}, VPN{}, Keystore{}, OpenPGP{}}
}

// Result is the aggregated output of a collection run.
type Result struct {
	Findings          []job.Finding
	Notes             []string
	Redactions        int
	SkippedPrivateKey int
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".cache": true, "proc": true, "sys": true, "dev": true,
	"run": true, ".hg": true, ".svn": true,
}

// Run walks root and applies every collector. Symlinks are not followed.
func Run(root string, cs []Collector) (Result, error) {
	var res Result
	info, err := os.Stat(root)
	if err != nil {
		return res, err
	}
	if !info.IsDir() {
		return res, fmt.Errorf("scan root %s is not a directory", root)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, fs.ErrPermission) {
				return nil
			}
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if IsLikelyPrivateKeyPath(path) && !IsPublicKeyringPath(displayPath(root, path)) {
			res.SkippedPrivateKey++
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		for _, c := range cs {
			if !c.Match(path, fi) {
				continue
			}
			fs, notes, err := c.Collect(path, fi)
			if err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("%s: %s: %v", c.Name(), displayPath(root, path), err))
				continue
			}
			for _, f := range fs {
				f.Collector = c.Name()
				f.Path = displayPath(root, f.Path)
				clean, n := guard.SanitizeFinding(f)
				res.Redactions += n
				res.Findings = append(res.Findings, clean)
			}
			for _, n := range notes {
				n = strings.ReplaceAll(n, path, displayPath(root, path))
				clean, hit := guard.Redact(n)
				if hit {
					res.Redactions++
				}
				res.Notes = append(res.Notes, c.Name()+": "+clean)
			}
		}
		return nil
	})
	if res.SkippedPrivateKey > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("walker: skipped %d likely private-key file(s) without opening them", res.SkippedPrivateKey))
	}
	if res.Redactions > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("guard: redacted %d value(s) that looked like private key material", res.Redactions))
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		if res.Findings[i].Path != res.Findings[j].Path {
			return res.Findings[i].Path < res.Findings[j].Path
		}
		return res.Findings[i].Type < res.Findings[j].Type
	})
	return res, err
}

// displayPath reports paths relative to the scan root, as if the root were
// "/" (the same convention Syft uses), so scanning a mounted image or a
// sample directory yields /etc/ssh/sshd_config rather than a host path.
func displayPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return "/" + filepath.ToSlash(rel)
}

// IsLikelyPrivateKeyPath reports file names that conventionally hold private
// keys or secrets. Such files are never opened by any collector.
func IsLikelyPrivateKeyPath(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(base)
	switch ext {
	case ".pub", ".jks", ".jceks", ".p12", ".pfx", ".keystore", ".truststore", ".conf", ".ovpn", ".cnf":
		// Public keys, keystores (header-only magic check) and configs are
		// handled by collectors that never extract key values.
		return false
	case ".key", ".pem", ".ppk", ".p8", ".pk8", ".priv", ".secrets", ".secret", ".gpg", ".asc", ".kdbx":
		return true
	}
	switch {
	case strings.HasPrefix(base, "id_") && ext == "":
		return true // id_rsa, id_ed25519, id_ecdsa_sk ...
	case strings.HasSuffix(base, "_key") || strings.HasSuffix(base, "-key"):
		return true // ssh_host_ed25519_key, server-key
	case base == "privatekey" || base == "private.key" || base == "ipsec.secrets" || base == "presharedkey":
		return true
	case strings.Contains(base, "private") && !strings.Contains(base, "."):
		return true
	}
	return false
}

// readText reads a small text file line by line. The callback receives each
// line; collectors must decide what to keep without storing secret values.
func readText(path string, fn func(lineNo int, line string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, MaxTextFileSize))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		fn(n, sc.Text())
	}
	return sc.Err()
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ':' || r == ' ' || r == '\t' }) {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
