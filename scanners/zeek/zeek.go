// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package zeek parses Zeek ssl.log and x509.log files in both the default TSV
// format (with #fields header) and the JSON-lines format.
package zeek

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SSLRecord is one ssl.log entry.
type SSLRecord struct {
	TS           string   `json:"ts"`
	UID          string   `json:"uid"`
	OrigH        string   `json:"orig_h"`
	OrigP        string   `json:"orig_p"`
	RespH        string   `json:"resp_h"`
	RespP        string   `json:"resp_p"`
	Version      string   `json:"version"` // e.g. TLSv12, TLSv13
	Cipher       string   `json:"cipher"`  // IANA suite name
	Curve        string   `json:"curve,omitempty"`
	ServerName   string   `json:"server_name,omitempty"`
	Established  bool     `json:"established"`
	CertChainFps []string `json:"cert_chain_fps,omitempty"`
	NextProtocol string   `json:"next_protocol,omitempty"`
}

// X509Record is one x509.log entry.
type X509Record struct {
	TS          string   `json:"ts"`
	Fingerprint string   `json:"fingerprint"` // or legacy "id"
	Version     string   `json:"version"`
	Serial      string   `json:"serial"`
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	NotBefore   string   `json:"not_valid_before"`
	NotAfter    string   `json:"not_valid_after"`
	KeyAlg      string   `json:"key_alg"`  // rsaEncryption, id-ecPublicKey
	SigAlg      string   `json:"sig_alg"`  // sha256WithRSAEncryption
	KeyType     string   `json:"key_type"` // rsa, ecdsa, dsa
	KeyLength   int      `json:"key_length"`
	Curve       string   `json:"curve,omitempty"`
	SANDNS      []string `json:"san_dns,omitempty"`
	CA          bool     `json:"ca"`
	HostCert    bool     `json:"host_cert"`
}

// Endpoint returns host:port of the responder.
func (r SSLRecord) Endpoint() string { return r.RespH + ":" + r.RespP }

// ProtocolVersion converts Zeek's "TLSv12" style into "1.2" and a family.
func (r SSLRecord) ProtocolVersion() (family, version string) {
	v := strings.ToUpper(r.Version)
	switch {
	case strings.HasPrefix(v, "TLSV1") && len(v) == 6:
		return "tls", "1." + v[5:]
	case v == "TLSV10" || v == "TLSV1":
		return "tls", "1.0"
	case v == "SSLV3":
		return "ssl", "3.0"
	case v == "SSLV2":
		return "ssl", "2.0"
	case strings.HasPrefix(v, "DTLSV1"):
		return "dtls", "1." + strings.TrimPrefix(v, "DTLSV1")
	}
	return "tls", r.Version
}

// Rows parses a Zeek log (TSV or JSON lines) into string maps keyed by field
// name. Set/vector values are joined with ",". Unset/empty fields are "".
func Rows(r io.Reader) ([]map[string]string, error) {
	br := bufio.NewReader(r)
	peek, _ := br.Peek(1)
	if len(peek) == 1 && peek[0] == '{' {
		return jsonRows(br)
	}
	return tsvRows(br)
}

func tsvRows(r io.Reader) ([]map[string]string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	sep, setSep, unset, empty := "\t", ",", "-", "(empty)"
	var fields []string
	var out []map[string]string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			key, val, _ := strings.Cut(line[1:], sep)
			if key == line[1:] { // "#separator \x09" uses a space
				key, val, _ = strings.Cut(line[1:], " ")
			}
			switch key {
			case "separator":
				if s, err := strconv.Unquote(`"` + val + `"`); err == nil {
					sep = s
				}
			case "set_separator":
				setSep = val
			case "unset_field":
				unset = val
			case "empty_field":
				empty = val
			case "fields":
				fields = strings.Split(val, sep)
			}
			continue
		}
		if fields == nil || strings.TrimSpace(line) == "" {
			continue
		}
		vals := strings.Split(line, sep)
		row := make(map[string]string, len(fields))
		for i, f := range fields {
			v := ""
			if i < len(vals) {
				v = vals[i]
			}
			if v == unset || v == empty {
				v = ""
			}
			if setSep != "," {
				v = strings.ReplaceAll(v, setSep, ",")
			}
			row[f] = v
		}
		out = append(out, row)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, fmt.Errorf("zeek: no #fields header and not JSON")
	}
	return out, nil
}

func jsonRows(r io.Reader) ([]map[string]string, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var out []map[string]string
	for {
		var m map[string]any
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("zeek json: %w", err)
		}
		row := make(map[string]string, len(m))
		for k, v := range m {
			row[k] = stringify(v)
		}
		out = append(out, row)
	}
	return out, nil
}

func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "T"
		}
		return "F"
	case json.Number:
		return t.String()
	case []any:
		parts := make([]string, len(t))
		for i := range t {
			parts[i] = stringify(t[i])
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func boolField(s string) bool { return s == "T" || strings.EqualFold(s, "true") }

func listField(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// ParseSSL parses an ssl.log (TSV or JSON).
func ParseSSL(data []byte) ([]SSLRecord, error) {
	rows, err := Rows(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	out := make([]SSLRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, SSLRecord{
			TS: r["ts"], UID: r["uid"],
			OrigH: r["id.orig_h"], OrigP: r["id.orig_p"], RespH: r["id.resp_h"], RespP: r["id.resp_p"],
			Version: r["version"], Cipher: r["cipher"], Curve: r["curve"], ServerName: r["server_name"],
			Established: boolField(r["established"]), CertChainFps: listField(r["cert_chain_fps"]),
			NextProtocol: r["next_protocol"],
		})
	}
	return out, nil
}

// ParseX509 parses an x509.log (TSV or JSON).
func ParseX509(data []byte) ([]X509Record, error) {
	rows, err := Rows(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	out := make([]X509Record, 0, len(rows))
	for _, r := range rows {
		fp := r["fingerprint"]
		if fp == "" {
			fp = r["id"]
		}
		kl, _ := strconv.Atoi(r["certificate.key_length"])
		out = append(out, X509Record{
			TS: r["ts"], Fingerprint: fp,
			Version: r["certificate.version"], Serial: r["certificate.serial"],
			Subject: r["certificate.subject"], Issuer: r["certificate.issuer"],
			NotBefore: r["certificate.not_valid_before"], NotAfter: r["certificate.not_valid_after"],
			KeyAlg: r["certificate.key_alg"], SigAlg: r["certificate.sig_alg"], KeyType: r["certificate.key_type"],
			KeyLength: kl, Curve: r["certificate.curve"], SANDNS: listField(r["san.dns"]),
			CA: boolField(r["basic_constraints.ca"]), HostCert: boolField(r["host_cert"]),
		})
	}
	return out, nil
}
