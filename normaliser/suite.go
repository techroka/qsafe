// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import "strings"

// SuiteParts is a TLS cipher suite decomposed into its algorithms.
type SuiteParts struct {
	Name           string
	KeyExchange    string // ECDHE, DHE, RSA, ECDH, PSK, "" for TLS 1.3
	Authentication string // RSA, ECDSA, DSS, PSK, anon, "" for TLS 1.3
	Cipher         string // e.g. AES_256_GCM
	Hash           string // SHA384, SHA256, SHA (=SHA-1), MD5
	TLS13          bool
}

var suiteHashes = map[string]bool{"SHA": true, "SHA256": true, "SHA384": true, "SHA512": true, "MD5": true}

// ParseSuite decomposes IANA names (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
// TLS_AES_256_GCM_SHA384, OpenVPN's TLS-ECDHE-...) and common OpenSSL names
// (ECDHE-RSA-AES128-GCM-SHA256).
func ParseSuite(name string) (SuiteParts, bool) {
	n := strings.ToUpper(strings.TrimSpace(name))
	p := SuiteParts{Name: name}
	if strings.HasPrefix(n, "TLS_") || strings.HasPrefix(n, "SSL_") || strings.HasPrefix(n, "TLS-") {
		n = strings.ReplaceAll(n[4:], "-", "_")
		if i := strings.Index(n, "_WITH_"); i >= 0 {
			left, right := n[:i], n[i+6:]
			lt := strings.Split(left, "_")
			p.KeyExchange = lt[0]
			if len(lt) > 1 {
				p.Authentication = strings.Join(lt[1:], "_")
			} else if lt[0] == "RSA" {
				p.Authentication = "RSA"
			}
			p.Cipher, p.Hash = splitHash(right)
			return p, p.Cipher != ""
		}
		// TLS 1.3: TLS_<AEAD>_<HASH>
		p.TLS13 = true
		p.Cipher, p.Hash = splitHash(n)
		return p, p.Cipher != "" && p.Hash != ""
	}
	if !strings.Contains(n, "-") {
		return p, false
	}
	toks := strings.Split(n, "-")
	i := 0
	switch toks[0] {
	case "ECDHE", "DHE", "EDH", "ECDH", "DH", "PSK", "RSA", "SRP":
		p.KeyExchange = toks[0]
		if p.KeyExchange == "EDH" {
			p.KeyExchange = "DHE"
		}
		i = 1
		if len(toks) > 1 {
			switch toks[1] {
			case "RSA", "ECDSA", "DSS", "PSK":
				p.Authentication = toks[1]
				i = 2
			}
		}
		if p.KeyExchange == "RSA" && p.Authentication == "" {
			p.Authentication = "RSA"
		}
	default:
		p.KeyExchange, p.Authentication = "RSA", "RSA"
	}
	rest := toks[i:]
	if len(rest) > 1 && suiteHashes[rest[len(rest)-1]] {
		p.Hash = rest[len(rest)-1]
		rest = rest[:len(rest)-1]
	}
	p.Cipher = strings.Join(rest, "_")
	return p, p.Cipher != ""
}

func splitHash(s string) (cipher, hash string) {
	toks := strings.Split(s, "_")
	if len(toks) > 1 && suiteHashes[toks[len(toks)-1]] {
		return strings.Join(toks[:len(toks)-1], "_"), toks[len(toks)-1]
	}
	return s, ""
}

// IsAEAD reports whether the suite's cipher is an AEAD (hash is then the PRF).
func (p SuiteParts) IsAEAD() bool {
	c := strings.ToUpper(p.Cipher)
	return strings.Contains(c, "GCM") || strings.Contains(c, "CCM") || strings.Contains(c, "POLY1305")
}
