// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package collectors

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"qsafe/agent/guard"
	"qsafe/job"
)

// Finding types emitted by the SSH collector.
const (
	TypeSSHConfig    = "ssh-config"
	TypeSSHHostKey   = "ssh-host-key"
	TypeSSHPublicKey = "ssh-public-key"
	TypePEMPublicKey = "pem-public-key"
)

// sshDirectives are the algorithm-list directives we report (lower-cased).
var sshDirectives = map[string]string{
	"kexalgorithms":               "KexAlgorithms",
	"ciphers":                     "Ciphers",
	"macs":                        "MACs",
	"hostkeyalgorithms":           "HostKeyAlgorithms",
	"pubkeyacceptedalgorithms":    "PubkeyAcceptedAlgorithms",
	"pubkeyacceptedkeytypes":      "PubkeyAcceptedAlgorithms", // legacy name
	"casignaturealgorithms":       "CASignatureAlgorithms",
	"hostbasedacceptedalgorithms": "HostbasedAcceptedAlgorithms",
}

// SSH collects OpenSSH client/server configuration and public host keys.
type SSH struct{}

func (SSH) Name() string { return "ssh" }

func (SSH) Match(path string, info fs.FileInfo) bool {
	base := filepath.Base(path)
	parent := filepath.Base(filepath.Dir(path))
	switch {
	case base == "sshd_config" || base == "ssh_config":
		return info.Size() <= MaxTextFileSize
	case (parent == "sshd_config.d" || parent == "ssh_config.d") && strings.HasSuffix(base, ".conf"):
		return info.Size() <= MaxTextFileSize
	case strings.HasSuffix(base, ".pub"):
		return info.Size() <= 64*1024
	}
	return false
}

func (s SSH) Collect(path string, info fs.FileInfo) ([]job.Finding, []string, error) {
	if strings.HasSuffix(path, ".pub") {
		return collectPublicKey(path)
	}
	return collectSSHConfig(path)
}

func collectSSHConfig(path string) ([]job.Finding, []string, error) {
	role := "client"
	if strings.Contains(filepath.Base(path), "sshd") || strings.Contains(filepath.Base(filepath.Dir(path)), "sshd") {
		role = "server"
	}
	var out []job.Finding
	block := ""
	err := readText(path, func(n int, line string) {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			return
		}
		key, val := splitDirective(t)
		lk := strings.ToLower(key)
		if lk == "match" || lk == "host" {
			block = key + " " + val
			return
		}
		if canon, ok := sshDirectives[lk]; ok {
			algs := splitList(strings.TrimLeft(val, "+-^"))
			params := map[string]string{
				"directive":  canon,
				"role":       role,
				"algorithms": strings.Join(algs, ","),
				"line":       strconv.Itoa(n),
			}
			if m := strings.TrimLeft(val, " "); len(m) > 0 && strings.ContainsAny(m[:1], "+-^") {
				params["modifier"] = m[:1]
			}
			if block != "" {
				params["block"] = block
			}
			out = append(out, job.Finding{
				Type:      TypeSSHConfig,
				Path:      path,
				Algorithm: strings.Join(algs, ","),
				Params:    params,
				Evidence:  fmt.Sprintf("%s:%d: %s %s", filepath.Base(path), n, canon, val),
			})
			return
		}
		if lk == "hostkey" {
			// Path only: the private host key itself is never opened.
			out = append(out, job.Finding{
				Type:     TypeSSHConfig,
				Path:     path,
				Params:   map[string]string{"directive": "HostKey", "role": role, "host_key_path": val, "line": strconv.Itoa(n)},
				Evidence: fmt.Sprintf("%s:%d: HostKey %s (private key file not opened)", filepath.Base(path), n, val),
			})
		}
	})
	return out, nil, err
}

func splitDirective(t string) (string, string) {
	i := strings.IndexAny(t, " \t=")
	if i < 0 {
		return t, ""
	}
	key := t[:i]
	val := strings.TrimLeft(t[i:], " \t=")
	return key, strings.TrimSpace(val)
}

// collectPublicKey parses an OpenSSH public key line from a .pub file.
func collectPublicKey(path string) ([]job.Finding, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	// A ".pub" that actually holds a private key is skipped without echoing
	// any of its content.
	if guard.Check(string(data)) != nil {
		return nil, []string{fmt.Sprintf("%s: skipped, file contains private key material (content not read into findings)", path)}, nil
	}
	if bytes.Contains(data, []byte("-----BEGIN PUBLIC KEY-----")) || bytes.Contains(data, []byte("-----BEGIN RSA PUBLIC KEY-----")) {
		return collectPEMPublicKeys(path, data)
	}
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, nil, nil // not an OpenSSH public key; ignore quietly
	}
	pk, err := ParseSSHPublicKey(fields[0], fields[1])
	if err != nil {
		return nil, []string{fmt.Sprintf("%s: not a parseable OpenSSH public key: %v", path, err)}, nil
	}
	typ := TypeSSHPublicKey
	if strings.HasPrefix(filepath.Base(path), "ssh_host_") {
		typ = TypeSSHHostKey
	}
	params := map[string]string{
		"key_type":    pk.KeyType,
		"bits":        strconv.Itoa(pk.Bits),
		"fingerprint": pk.Fingerprint,
		"source":      "public key file",
	}
	if pk.Curve != "" {
		params["curve"] = pk.Curve
	}
	if pk.Certificate {
		params["certificate"] = "true"
	}
	return []job.Finding{{
		Type:      typ,
		Path:      path,
		Algorithm: pk.Algorithm,
		Params:    params,
		Evidence:  fmt.Sprintf("%s %d-bit %s", pk.KeyType, pk.Bits, pk.Fingerprint),
	}}, nil, nil
}

// collectPEMPublicKeys parses SPKI and PKCS#1 PEM blocks, e.g. Alpine apk keys.
func collectPEMPublicKeys(path string, data []byte) ([]job.Finding, []string, error) {
	var out []job.Finding
	var notes []string
	for i := 1; ; i++ {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		var pub any
		var err error
		format := "SPKI"
		switch block.Type {
		case "PUBLIC KEY":
			pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		case "RSA PUBLIC KEY":
			format = "PKCS#1"
			pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: PEM block %d is not a parseable public key", path, i))
			continue
		}
		alg, curve, usage, bits := "", "", "signature", 0
		switch k := pub.(type) {
		case *rsa.PublicKey:
			alg, bits, usage = "RSA", k.N.BitLen(), ""
		case *dsa.PublicKey:
			alg, bits = "DSA", k.P.BitLen()
		case *ecdsa.PublicKey:
			alg, curve, bits = "ECDSA", k.Curve.Params().Name, k.Curve.Params().BitSize
		case ed25519.PublicKey:
			alg, bits = "Ed25519", 256
		case *ecdh.PublicKey:
			if k.Curve() != ecdh.X25519() {
				notes = append(notes, fmt.Sprintf("%s: PEM block %d holds an unsupported ECDH key", path, i))
				continue
			}
			alg, bits, usage = "X25519", 256, "encryption"
		default:
			notes = append(notes, fmt.Sprintf("%s: PEM block %d holds an unsupported key type %T", path, i, pub))
			continue
		}
		sum := sha256.Sum256(block.Bytes)
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		params := map[string]string{
			"key_type":    alg,
			"bits":        strconv.Itoa(bits),
			"fingerprint": fp,
			"format":      format,
			"source":      "PEM public key file",
		}
		if curve != "" {
			params["curve"] = curve
		}
		if usage != "" {
			params["usage"] = usage
		}
		out = append(out, job.Finding{
			Type:      TypePEMPublicKey,
			Path:      path,
			Algorithm: alg,
			Params:    params,
			Evidence:  fmt.Sprintf("PEM %s %s %d-bit %s", format, alg, bits, fp),
		})
	}
	if len(out) == 0 && len(notes) == 0 {
		notes = append(notes, path+": no PEM public key block found")
	}
	return out, notes, nil
}

// SSHPublicKey is the metadata extracted from an OpenSSH public key.
type SSHPublicKey struct {
	KeyType     string // wire type, e.g. ssh-ed25519
	Algorithm   string // normalised algorithm family, e.g. Ed25519, RSA, ECDSA
	Bits        int
	Curve       string
	Certificate bool
	Fingerprint string // SHA256:base64 (OpenSSH style)
}

// ParseSSHPublicKey decodes the base64 wire blob of an OpenSSH public key.
func ParseSSHPublicKey(typ, b64 string) (*SSHPublicKey, error) {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}
	r := &wire{b: blob}
	wt, err := r.str()
	if err != nil {
		return nil, err
	}
	if string(wt) != typ {
		return nil, fmt.Errorf("type mismatch %q vs %q", typ, wt)
	}
	sum := sha256.Sum256(blob)
	pk := &SSHPublicKey{KeyType: typ, Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}
	base := typ
	if strings.HasSuffix(base, "-cert-v01@openssh.com") {
		pk.Certificate = true
		base = strings.TrimSuffix(base, "-cert-v01@openssh.com")
		if _, err := r.str(); err != nil { // nonce
			return nil, err
		}
	}
	switch base {
	case "ssh-rsa":
		if _, err := r.str(); err != nil { // e
			return nil, err
		}
		n, err := r.str()
		if err != nil {
			return nil, err
		}
		pk.Algorithm, pk.Bits = "RSA", new(big.Int).SetBytes(n).BitLen()
	case "ssh-dss":
		p, err := r.str()
		if err != nil {
			return nil, err
		}
		pk.Algorithm, pk.Bits = "DSA", new(big.Int).SetBytes(p).BitLen()
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		pk.Algorithm, pk.Bits = "Ed25519", 256
	case "ssh-ed448":
		pk.Algorithm, pk.Bits = "Ed448", 456
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com":
		c, err := r.str()
		if err != nil {
			return nil, err
		}
		pk.Algorithm, pk.Curve = "ECDSA", string(c)
		switch pk.Curve {
		case "nistp256":
			pk.Bits = 256
		case "nistp384":
			pk.Bits = 384
		case "nistp521":
			pk.Bits = 521
		}
	default:
		pk.Algorithm = base
	}
	return pk, nil
}

type wire struct{ b []byte }

func (w *wire) str() ([]byte, error) {
	if len(w.b) < 4 {
		return nil, errors.New("short ssh wire data")
	}
	n := binary.BigEndian.Uint32(w.b)
	if uint64(n) > uint64(len(w.b)-4) {
		return nil, errors.New("invalid ssh wire length")
	}
	s := w.b[4 : 4+n]
	w.b = w.b[4+n:]
	return s, nil
}
