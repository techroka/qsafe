// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package collectors

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qsafe/internal/testkeys"
	"qsafe/job"
)

func put(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func byType(fs []job.Finding, typ string) []job.Finding {
	var out []job.Finding
	for _, f := range fs {
		if f.Type == typ {
			out = append(out, f)
		}
	}
	return out
}

func TestSSHCollector(t *testing.T) {
	k, _ := testkeys.New()
	dir := t.TempDir()
	put(t, dir, "sshd_config", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\nCiphers +aes256-gcm@openssh.com\nMatch User git\n  MACs hmac-sha2-512\nHostKey /etc/ssh/ssh_host_rsa_key\n")
	put(t, dir, "ssh_host_rsa_key.pub", k.RSAPub)
	put(t, dir, "ssh_host_ecdsa_key.pub", k.ECPub)
	put(t, dir, "id_ed25519.pub", k.EdPubLine)
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	cfg := byType(res.Findings, TypeSSHConfig)
	if len(cfg) != 4 {
		t.Fatalf("want 4 ssh-config findings, got %d: %+v", len(cfg), cfg)
	}
	if cfg[0].Params["directive"] != "KexAlgorithms" || cfg[0].Params["algorithms"] != "curve25519-sha256,mlkem768x25519-sha256" || cfg[0].Params["role"] != "server" {
		t.Fatalf("unexpected kex finding %+v", cfg[0].Params)
	}
	if cfg[1].Params["modifier"] != "+" {
		t.Fatalf("modifier not recorded: %+v", cfg[1].Params)
	}
	if cfg[2].Params["block"] != "Match User git" {
		t.Fatalf("match block not recorded: %+v", cfg[2].Params)
	}
	hk := byType(res.Findings, TypeSSHHostKey)
	if len(hk) != 2 {
		t.Fatalf("want 2 host keys, got %+v", hk)
	}
	for _, f := range hk {
		switch f.Algorithm {
		case "RSA":
			if f.Params["bits"] != "2048" {
				t.Fatalf("rsa bits %s", f.Params["bits"])
			}
		case "ECDSA":
			if f.Params["bits"] != "256" || f.Params["curve"] != "nistp256" {
				t.Fatalf("ecdsa %+v", f.Params)
			}
		default:
			t.Fatalf("unexpected %s", f.Algorithm)
		}
	}
	if pk := byType(res.Findings, TypeSSHPublicKey); len(pk) != 1 || pk[0].Algorithm != "Ed25519" || pk[0].Params["bits"] != "256" {
		t.Fatalf("ed25519 public key %+v", pk)
	}
}

func TestVPNCollector(t *testing.T) {
	dir := t.TempDir()
	raw := make([]byte, 32)
	rand.Read(raw)
	fakeKey := base64.StdEncoding.EncodeToString(raw) // generated per run; no key is committed
	put(t, dir, "wg0.conf", "[Interface]\nPrivateKey = "+fakeKey+"\n[Peer]\nPublicKey = abc\nAllowedIPs = 0.0.0.0/0\n")
	put(t, dir, "office.ovpn", "client\nremote vpn.example.test 1194\ndata-ciphers AES-256-GCM:AES-128-GCM\nauth SHA512\ntls-version-min 1.2\n")
	put(t, dir, "swanctl/swanctl.conf", "connections {\n  site {\n    proposals = aes256-sha384-ecp384,aes128-sha256-modp3072\n    children {\n      net {\n        esp_proposals = aes256gcm16\n      }\n    }\n  }\n}\n")
	put(t, dir, "nginx.conf", "server { listen 443 ssl; }\n")
	res, err := Run(dir, All())
	if err != nil {
		t.Fatal(err)
	}
	wg := byType(res.Findings, TypeWireGuard)
	if len(wg) != 1 || wg[0].Algorithm != "Curve25519" || wg[0].Params["private_key_present"] != "true" || wg[0].Params["peers"] != "1" {
		t.Fatalf("wireguard %+v", wg)
	}
	if wg[0].Path != "/wg0.conf" {
		t.Fatalf("paths must be relative to the scan root, got %q", wg[0].Path)
	}
	for _, f := range res.Findings {
		for _, v := range f.Params {
			if strings.Contains(v, fakeKey) {
				t.Fatal("wireguard private key value leaked")
			}
		}
	}
	ov := byType(res.Findings, TypeOpenVPN)
	if len(ov) != 3 || ov[0].Params["algorithms"] != "AES-256-GCM,AES-128-GCM" || ov[1].Params["kind"] != "mac" {
		t.Fatalf("openvpn %+v", ov)
	}
	ss := byType(res.Findings, TypeStrongSwan)
	if len(ss) != 2 || ss[0].Params["kind"] != "ike" || ss[1].Params["kind"] != "esp" || ss[1].Params["connection"] != "net" {
		t.Fatalf("strongswan %+v", ss)
	}
}

func TestKeystoreMagic(t *testing.T) {
	cases := map[string][]byte{
		"JKS":    {0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2},
		"JCEKS":  {0xCE, 0xCE, 0xCE, 0xCE, 0, 0, 0, 2},
		"PKCS12": {0x30, 0x82, 0x0a, 0x00, 0x02, 0x01, 0x03, 0x30},
		"":       []byte("not a keystore"),
	}
	for want, head := range cases {
		if got := DetectKeystoreType(head); got != want {
			t.Errorf("want %q got %q", want, got)
		}
	}
}

func TestPrivateKeyPathDenyList(t *testing.T) {
	deny := []string{"/etc/ssh/ssh_host_rsa_key", "/home/u/.ssh/id_ed25519", "/etc/ssl/private/a.key", "/x/server.pem", "/x/user.ppk", "/etc/ipsec.secrets", "/etc/wireguard/privatekey"}
	allow := []string{"/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/sshd_config", "/app/keystore.p12", "/etc/wireguard/wg0.conf", "/etc/ipsec.conf"}
	for _, p := range deny {
		if !IsLikelyPrivateKeyPath(p) {
			t.Errorf("%s should be denied", p)
		}
	}
	for _, p := range allow {
		if IsLikelyPrivateKeyPath(p) {
			t.Errorf("%s should be allowed", p)
		}
	}
}
