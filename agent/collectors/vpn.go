// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package collectors

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"qsafe/job"
)

// Finding types emitted by the VPN collector.
const (
	TypeOpenVPN    = "vpn-openvpn"
	TypeWireGuard  = "vpn-wireguard"
	TypeStrongSwan = "vpn-strongswan"
)

// VPN collects OpenVPN, WireGuard and strongSwan crypto configuration.
type VPN struct{}

func (VPN) Name() string { return "vpn" }

func (VPN) Match(path string, info fs.FileInfo) bool {
	if info.Size() > MaxTextFileSize {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasSuffix(base, ".ovpn"):
		return true
	case base == "ipsec.conf" || base == "swanctl.conf" || strings.HasSuffix(path, filepath.Join("swanctl", "conf.d", base)):
		return strings.HasSuffix(base, ".conf")
	case strings.HasSuffix(base, ".conf"):
		// Generic .conf: content sniffing decides (OpenVPN or WireGuard).
		return true
	}
	return false
}

func (VPN) Collect(path string, info fs.FileInfo) ([]job.Finding, []string, error) {
	base := strings.ToLower(filepath.Base(path))
	if base == "ipsec.conf" || base == "swanctl.conf" || strings.Contains(path, string(filepath.Separator)+"swanctl"+string(filepath.Separator)) {
		return collectStrongSwan(path)
	}
	kind, err := sniffVPN(path)
	if err != nil {
		return nil, nil, err
	}
	switch kind {
	case "wireguard":
		return collectWireGuard(path)
	case "openvpn":
		return collectOpenVPN(path)
	}
	return nil, nil, nil
}

// sniffVPN classifies a .conf/.ovpn by directive names only; values of lines
// are not retained.
func sniffVPN(path string) (string, error) {
	kind := ""
	wg, ovpn := 0, 0
	if strings.HasSuffix(strings.ToLower(path), ".ovpn") {
		ovpn += 3
	}
	err := readText(path, func(_ int, line string) {
		t := strings.TrimSpace(line)
		lt := strings.ToLower(t)
		switch {
		case lt == "[interface]" || lt == "[peer]":
			wg += 2
		case strings.HasPrefix(lt, "listenport") || strings.HasPrefix(lt, "allowedips") || strings.HasPrefix(lt, "endpoint"):
			wg++
		case strings.HasPrefix(lt, "client") && len(lt) == 6, strings.HasPrefix(lt, "remote "), strings.HasPrefix(lt, "dev tun"),
			strings.HasPrefix(lt, "dev tap"), strings.HasPrefix(lt, "proto "), strings.HasPrefix(lt, "data-ciphers"),
			strings.HasPrefix(lt, "cipher "), strings.HasPrefix(lt, "tls-cipher"), strings.HasPrefix(lt, "tls-client"), strings.HasPrefix(lt, "tls-server"):
			ovpn++
		}
	})
	switch {
	case wg >= 2 && wg >= ovpn:
		kind = "wireguard"
	case ovpn >= 2:
		kind = "openvpn"
	}
	return kind, err
}

var openvpnDirectives = map[string]string{
	"cipher":                "cipher",
	"data-ciphers":          "data-ciphers",
	"ncp-ciphers":           "data-ciphers",
	"data-ciphers-fallback": "data-ciphers-fallback",
	"tls-cipher":            "tls-cipher",
	"tls-ciphersuites":      "tls-ciphersuites",
	"tls-groups":            "tls-groups",
	"auth":                  "auth",
	"ecdh-curve":            "ecdh-curve",
	"tls-version-min":       "tls-version-min",
	"tls-version-max":       "tls-version-max",
}

// Inline OpenVPN blocks that may hold secrets: their content is skipped.
var openvpnSecretBlocks = map[string]bool{"key": true, "tls-auth": true, "tls-crypt": true, "tls-crypt-v2": true, "secret": true, "pkcs12": true}

func collectOpenVPN(path string) ([]job.Finding, []string, error) {
	var out []job.Finding
	var notes []string
	inBlock := ""
	err := readText(path, func(n int, line string) {
		t := strings.TrimSpace(line)
		if inBlock != "" {
			if strings.EqualFold(t, "</"+inBlock+">") {
				inBlock = ""
			}
			return // block content never retained
		}
		if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") && !strings.HasPrefix(t, "</") {
			name := strings.ToLower(strings.Trim(t, "<>"))
			inBlock = name
			if openvpnSecretBlocks[name] {
				out = append(out, job.Finding{
					Type: TypeOpenVPN, Path: path,
					Params:   map[string]string{"directive": "<" + name + ">", "inline": "true", "line": strconv.Itoa(n)},
					Evidence: fmt.Sprintf("%s:%d: inline <%s> block present (content not read)", filepath.Base(path), n, name),
				})
			}
			return
		}
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			return
		}
		fields := strings.Fields(t)
		d := strings.ToLower(fields[0])
		if canon, ok := openvpnDirectives[d]; ok && len(fields) > 1 {
			val := strings.Join(fields[1:], " ")
			algs := splitList(val)
			kind := ""
			switch canon {
			case "auth":
				kind = "mac"
			case "tls-cipher", "tls-ciphersuites":
				kind = "cipher-suite"
			case "tls-groups", "ecdh-curve":
				kind = "key-agree"
			case "tls-version-min", "tls-version-max":
				kind = "protocol-version"
			default:
				kind = "cipher"
			}
			out = append(out, job.Finding{
				Type: TypeOpenVPN, Path: path, Algorithm: strings.Join(algs, ","),
				Params:   map[string]string{"directive": canon, "algorithms": strings.Join(algs, ","), "kind": kind, "line": strconv.Itoa(n)},
				Evidence: fmt.Sprintf("%s:%d: %s %s", filepath.Base(path), n, fields[0], val),
			})
			return
		}
		switch d {
		case "key", "secret", "tls-auth", "tls-crypt", "pkcs12", "dh", "cert", "ca":
			if len(fields) > 1 {
				// Record the referenced path only; the file is never opened.
				out = append(out, job.Finding{
					Type: TypeOpenVPN, Path: path,
					Params:   map[string]string{"directive": d, "referenced_path": fields[1], "line": strconv.Itoa(n)},
					Evidence: fmt.Sprintf("%s:%d: %s %s (referenced file not opened)", filepath.Base(path), n, d, fields[1]),
				})
			}
		}
	})
	return out, notes, err
}

func collectWireGuard(path string) ([]job.Finding, []string, error) {
	section := ""
	peers := 0
	hasPrivate, hasPSK := false, false
	err := readText(path, func(_ int, line string) {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.ToLower(t)
			if section == "[peer]" {
				peers++
			}
			return
		}
		eq := strings.IndexByte(t, '=')
		if eq < 0 {
			return
		}
		// Only the key NAME is inspected; values of PrivateKey/PresharedKey
		// are never sliced, stored or returned.
		key := strings.ToLower(strings.TrimSpace(t[:eq]))
		switch key {
		case "privatekey":
			hasPrivate = true
		case "presharedkey":
			hasPSK = true
		}
	})
	if err != nil {
		return nil, nil, err
	}
	params := map[string]string{
		"protocol":            "WireGuard",
		"handshake":           "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
		"algorithms":          "X25519,ChaCha20-Poly1305,BLAKE2s",
		"key_exchange":        "Curve25519",
		"peers":               strconv.Itoa(peers),
		"private_key_present": strconv.FormatBool(hasPrivate),
		"psk_present":         strconv.FormatBool(hasPSK),
	}
	ev := fmt.Sprintf("WireGuard config with %d peer(s); Curve25519 key exchange", peers)
	if hasPrivate {
		ev += "; PrivateKey line present (value not read)"
	}
	if hasPSK {
		ev += "; PresharedKey present (value not read)"
	}
	return []job.Finding{{Type: TypeWireGuard, Path: path, Algorithm: "Curve25519", Params: params, Evidence: ev}}, nil, nil
}

func collectStrongSwan(path string) ([]job.Finding, []string, error) {
	var out []job.Finding
	conn := ""
	err := readText(path, func(n int, line string) {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			return
		}
		if strings.HasPrefix(t, "conn ") {
			conn = strings.TrimSpace(strings.TrimPrefix(t, "conn "))
			return
		}
		if strings.HasSuffix(t, "{") {
			name := strings.TrimSpace(strings.TrimSuffix(t, "{"))
			if name != "" && !strings.Contains(name, "=") {
				conn = name
			}
			return
		}
		eq := strings.IndexByte(t, '=')
		if eq < 0 {
			return
		}
		key := strings.ToLower(strings.TrimSpace(t[:eq]))
		val := strings.TrimSpace(t[eq+1:])
		var kind string
		switch key {
		case "ike", "proposals":
			kind = "ike"
		case "esp", "esp_proposals":
			kind = "esp"
		case "ah", "ah_proposals":
			kind = "ah"
		default:
			return
		}
		props := splitList(val)
		out = append(out, job.Finding{
			Type: TypeStrongSwan, Path: path, Algorithm: strings.Join(props, ","),
			Params:   map[string]string{"directive": key, "kind": kind, "connection": conn, "proposals": strings.Join(props, ","), "line": strconv.Itoa(n)},
			Evidence: fmt.Sprintf("%s:%d: %s = %s", filepath.Base(path), n, key, val),
		})
	})
	return out, nil, err
}
