// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package testssl runs testssl.sh as a separate, unmodified process and parses
// its flat JSON output (--jsonfile).
//
// testssl.sh is GPLv2. QSafe never vendors, links or modifies it: it is only
// executed via its command-line interface. See THIRD_PARTY.md.
package testssl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qsafe/internal/execx"
)

// Entry is one object of testssl.sh's flat JSON output.
type Entry struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Severity string `json:"severity"`
	Finding  string `json:"finding"`
	CVE      string `json:"cve,omitempty"`
	CWE      string `json:"cwe,omitempty"`
}

// Protocol is an SSL/TLS protocol version and whether it is offered.
type Protocol struct {
	Name    string `json:"name"`    // e.g. "TLS 1.2"
	Version string `json:"version"` // e.g. "1.2"
	Family  string `json:"family"`  // "tls" or "ssl"
	Offered bool   `json:"offered"`
}

// Cipher is one offered cipher suite.
type Cipher struct {
	ProtocolVersion string `json:"protocol_version"` // "1.2"
	HexCode         string `json:"hex_code"`
	OpenSSLName     string `json:"openssl_name"`
	KeyExchange     string `json:"key_exchange"`
	KeyExchangeBits int    `json:"key_exchange_bits,omitempty"`
	Encryption      string `json:"encryption"`
	EncryptionBits  int    `json:"encryption_bits,omitempty"`
	IANAName        string `json:"iana_name"`
}

// Certificate is the server certificate summary.
type Certificate struct {
	KeyAlgorithm       string `json:"key_algorithm"` // RSA, EC
	KeyBits            int    `json:"key_bits"`
	Curve              string `json:"curve,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	CommonName         string `json:"common_name"`
	Issuer             string `json:"issuer"`
	NotBefore          string `json:"not_before"`
	NotAfter           string `json:"not_after"`
	Serial             string `json:"serial"`
	FingerprintSHA256  string `json:"fingerprint_sha256"`
}

// Result is the parsed testssl.sh output for one target.
type Result struct {
	Target       string        `json:"target"` // host:port
	IP           string        `json:"ip"`
	Port         string        `json:"port"`
	Protocols    []Protocol    `json:"protocols"`
	Ciphers      []Cipher      `json:"ciphers"`
	Groups       []string      `json:"groups"` // key exchange groups / KEMs
	Certificates []Certificate `json:"certificates"`
	Entries      []Entry       `json:"-"`
}

var (
	protoIDs = map[string]Protocol{
		"SSLv2":  {Name: "SSL 2.0", Version: "2.0", Family: "ssl"},
		"SSLv3":  {Name: "SSL 3.0", Version: "3.0", Family: "ssl"},
		"TLS1":   {Name: "TLS 1.0", Version: "1.0", Family: "tls"},
		"TLS1_1": {Name: "TLS 1.1", Version: "1.1", Family: "tls"},
		"TLS1_2": {Name: "TLS 1.2", Version: "1.2", Family: "tls"},
		"TLS1_3": {Name: "TLS 1.3", Version: "1.3", Family: "tls"},
	}
	cipherIDRe = regexp.MustCompile(`^cipher-(tls1(?:_[0-3])?|ssl[23])_x([0-9a-fA-F]+)$`)
	hexTokRe   = regexp.MustCompile(`^x[0-9a-fA-F]{2,6}$`)
	certSuffix = regexp.MustCompile(`\s*<cert#(\d+)>$`)
	bitsRe     = regexp.MustCompile(`^(\w+)\s+(\d+)\s*bits?(?:.*curve\s+([\w-]+))?`)
)

// Parse decodes testssl.sh flat JSON output.
func Parse(data []byte) (*Result, error) {
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		// --jsonfile-pretty wraps results in {"scanResult":[{...,"protocols":[...]}]};
		// only the flat format is supported here.
		return nil, fmt.Errorf("testssl: expected flat JSON array (--jsonfile): %w", err)
	}
	r := &Result{Entries: entries}
	certs := map[int]*Certificate{}
	certOf := func(id string) (*Certificate, string) {
		n := 1
		if m := certSuffix.FindStringSubmatch(id); m != nil {
			n, _ = strconv.Atoi(m[1])
			id = certSuffix.ReplaceAllString(id, "")
		}
		if certs[n] == nil {
			certs[n] = &Certificate{}
		}
		return certs[n], id
	}
	for _, e := range entries {
		if r.IP == "" && strings.Trim(e.IP, "/") != "" {
			r.IP, r.Port = e.IP, e.Port
		}
		if p, ok := protoIDs[e.ID]; ok {
			f := strings.ToLower(e.Finding)
			p.Offered = strings.HasPrefix(f, "offered")
			r.Protocols = append(r.Protocols, p)
			continue
		}
		if m := cipherIDRe.FindStringSubmatch(e.ID); m != nil {
			if c, ok := parseCipher(e.Finding); ok {
				c.ProtocolVersion = protoVersionFromID(m[1])
				r.Ciphers = append(r.Ciphers, c)
			}
			continue
		}
		if strings.HasPrefix(e.ID, "FS_") && (strings.HasSuffix(e.ID, "curves") || strings.HasSuffix(e.ID, "KEMs") || strings.HasSuffix(e.ID, "groups")) {
			for _, g := range strings.Fields(e.Finding) {
				r.Groups = appendUnique(r.Groups, g)
			}
			continue
		}
		if strings.HasPrefix(e.ID, "cert_") {
			c, id := certOf(e.ID)
			switch id {
			case "cert_keySize":
				if m := bitsRe.FindStringSubmatch(e.Finding); m != nil {
					c.KeyAlgorithm = m[1]
					c.KeyBits, _ = strconv.Atoi(m[2])
					c.Curve = m[3]
				}
			case "cert_signatureAlgorithm":
				c.SignatureAlgorithm = e.Finding
			case "cert_commonName":
				c.CommonName = e.Finding
			case "cert_caIssuers":
				c.Issuer = e.Finding
			case "cert_notBefore":
				c.NotBefore = e.Finding
			case "cert_notAfter":
				c.NotAfter = e.Finding
			case "cert_serialNumber":
				c.Serial = e.Finding
			case "cert_fingerprintSHA256":
				c.FingerprintSHA256 = e.Finding
			}
		}
	}
	for i := 1; i <= len(certs); i++ {
		if c := certs[i]; c != nil && (c.KeyAlgorithm != "" || c.CommonName != "") {
			r.Certificates = append(r.Certificates, *c)
		}
	}
	host := r.IP
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if host != "" {
		r.Target = host + ":" + r.Port
	}
	return r, nil
}

func protoVersionFromID(s string) string {
	switch s {
	case "ssl2":
		return "2.0"
	case "ssl3":
		return "3.0"
	case "tls1":
		return "1.0"
	}
	return strings.ReplaceAll(strings.TrimPrefix(s, "tls"), "_", ".")
}

// parseCipher parses lines like
// "TLSv1.2  xc030  ECDHE-RSA-AES256-GCM-SHA384  ECDH 253  AESGCM  256  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".
func parseCipher(finding string) (Cipher, bool) {
	toks := strings.Fields(finding)
	idx := -1
	for i, t := range toks {
		if hexTokRe.MatchString(t) {
			idx = i
			break
		}
	}
	if idx < 0 || len(toks) < idx+5 {
		return Cipher{}, false
	}
	c := Cipher{HexCode: toks[idx], OpenSSLName: toks[idx+1], KeyExchange: toks[idx+2]}
	rest := toks[idx+3:]
	if len(rest) > 0 {
		if n, err := strconv.Atoi(rest[0]); err == nil {
			c.KeyExchangeBits = n
			rest = rest[1:]
		}
	}
	if len(rest) > 0 {
		c.Encryption = rest[0]
		rest = rest[1:]
	}
	if len(rest) > 0 {
		if n, err := strconv.Atoi(rest[0]); err == nil {
			c.EncryptionBits = n
			rest = rest[1:]
		}
	}
	if len(rest) > 0 {
		c.IANAName = rest[len(rest)-1]
	}
	return c, true
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// OfferedVersions returns the offered protocol versions.
func (r *Result) OfferedVersions() []Protocol {
	var out []Protocol
	for _, p := range r.Protocols {
		if p.Offered {
			out = append(out, p)
		}
	}
	return out
}

// Options configure a testssl.sh run.
type Options struct {
	Binary      string // default "testssl.sh"
	DockerImage string // optional fallback image; "" disables
	ExtraArgs   []string
	Timeout     time.Duration
}

// Run executes testssl.sh against target (host:port) and returns the raw JSON
// and its parsed form.
func Run(ctx context.Context, target string, o Options) ([]byte, *Result, error) {
	if o.Binary == "" {
		o.Binary = "testssl.sh"
	}
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Minute
	}
	dir, err := os.MkdirTemp("", "qsafe-testssl-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "result.json")
	base := []string{"--quiet", "--warnings", "off", "--color", "0"}
	args := append(append(append([]string{}, base...), o.ExtraArgs...), "--jsonfile", out, target)
	cmd := execx.Command{Name: "testssl.sh", Binary: o.Binary, Args: args, Timeout: o.Timeout}
	if o.DockerImage != "" {
		dargs := append(append(append([]string{}, base...), o.ExtraArgs...), "--jsonfile", "/out/result.json", target)
		cmd.DockerArgs = append([]string{"run", "--rm", "-v", dir + ":/out", o.DockerImage}, dargs...)
	}
	if _, err := cmd.Run(ctx); err != nil && !errors.Is(err, execx.ErrUnavailable) {
		// testssl.sh exits non-zero when it finds problems; use the file if written.
		if _, statErr := os.Stat(out); statErr != nil {
			return nil, nil, err
		}
	} else if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return nil, nil, err
	}
	res, err := Parse(data)
	return data, res, err
}
