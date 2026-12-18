// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package agent

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qsafe/agent/guard"
	"qsafe/agent/tools"
	"qsafe/internal/testkeys"
	"qsafe/job"
)

func write(t *testing.T, root, rel, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// buildFixture lays out a host-like tree full of real private keys.
func buildFixture(t *testing.T, k *testkeys.Set) string {
	root := t.TempDir()
	wg := base64.StdEncoding.EncodeToString(k.WGKey)
	psk := base64.StdEncoding.EncodeToString(k.WGPSK)
	edDERb64 := strings.Join(strings.Split(strings.TrimSpace(k.EdPKCS8PEM), "\n")[1:2], "")

	write(t, root, "etc/ssh/ssh_host_ed25519_key", k.OpenSSHPEM, 0o600)
	write(t, root, "etc/ssh/ssh_host_ed25519_key.pub", k.EdPubLine+"\n", 0o644)
	write(t, root, "etc/ssh/ssh_host_rsa_key", k.RSAPKCS1PEM, 0o600)
	write(t, root, "etc/ssh/ssh_host_rsa_key.pub", k.RSAPub+"\n", 0o644)
	write(t, root, "etc/ssh/ssh_host_ecdsa_key", k.ECSEC1PEM, 0o600)
	write(t, root, "etc/ssh/ssh_host_ecdsa_key.pub", k.ECPub+"\n", 0o644)
	write(t, root, "etc/ssh/sshd_config", `# test
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr
MACs hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-256
`, 0o644)
	write(t, root, "home/user/.ssh/id_ed25519", k.EdPKCS8PEM, 0o600)
	write(t, root, "home/user/.ssh/id_rsa", k.RSAPKCS8PEM, 0o600)
	write(t, root, "home/user/.ssh/id_ed25519.pub", k.EdPubLine+"\n", 0o644)
	write(t, root, "home/user/.ssh/config.ppk", k.PuTTY, 0o600)
	write(t, root, "home/user/keys/backup.ppk", k.PuTTY, 0o600)
	// A ".pub" that actually contains a private key must be skipped.
	write(t, root, "home/user/misnamed.pub", k.ECSEC1PEM, 0o644)
	write(t, root, "etc/wireguard/wg0.conf", "[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = "+wg+"\n\n[Peer]\nPublicKey = "+base64.StdEncoding.EncodeToString(k.EdPub)+"\nPresharedKey = "+psk+"\nAllowedIPs = 10.8.0.2/32\n", 0o600)
	write(t, root, "etc/wireguard/privatekey", wg+"\n", 0o600)
	write(t, root, "etc/openvpn/client.ovpn", "client\ndev tun\nproto udp\nremote vpn.example.test 1194\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\nauth SHA256\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\n<key>\n"+k.RSAPKCS1PEM+"</key>\n<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n"+strings.Repeat("0123456789abcdef", 16)+"\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n", 0o600)
	// Malicious/odd config: a directive whose VALUE is private key material.
	write(t, root, "etc/openvpn/odd.conf", "client\ndev tun\nremote vpn.example.test 1194\ntls-cipher "+edDERb64+"\nkey /etc/openvpn/client.key\n", 0o600)
	write(t, root, "etc/openvpn/client.key", k.RSAPKCS1PEM, 0o600)
	write(t, root, "etc/ipsec.conf", "conn site\n  ike=aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048!\n  esp=aes256gcm16-mlkem768\n", 0o644)
	write(t, root, "etc/ipsec.secrets", ": RSA /etc/ipsec.d/private/site.key\n: PSK \"0123456789supersecretpsk\"\n"+k.RSAPKCS1PEM, 0o600)
	write(t, root, "etc/ssl/private/server.key", k.RSAPKCS8PEM, 0o600)
	write(t, root, "etc/ssl/private/server.pem", k.EdPKCS8PEM, 0o600)
	write(t, root, "etc/ssl/private/enc.p8", k.EncryptedPKCS8PEM, 0o600)
	write(t, root, "etc/ssl/private/dsa", k.DSAPEM, 0o600)
	write(t, root, "app/keystore.p12", string(k.PKCS12DER), 0o600)
	write(t, root, "app/keystore.jks", "\xFE\xED\xFE\xED\x00\x00\x00\x02"+string(k.PKCS12DER[22:]), 0o600)
	write(t, root, "app/keystore.jceks", "\xCE\xCE\xCE\xCE\x00\x00\x00\x02"+string(k.PKCS12DER[22:]), 0o600)
	// OpenPGP v4 Ed25519: a public keyring and secret-key-packet keyrings holding the real seed.
	pub := append([]byte{4, 0x66, 0, 0, 0, 27}, k.EdPub...)
	sec := append(append(append([]byte{}, pub...), 0), k.Ed.Seed()...)
	write(t, root, "etc/apt/trusted.gpg.d/test.gpg", string(append([]byte{0x98, byte(len(pub))}, pub...)), 0o644)
	write(t, root, "usr/share/keyrings/leaky.gpg", string(append([]byte{0x94, byte(len(sec))}, sec...)), 0o644)
	write(t, root, "root/.gnupg/secring.gpg", string(append([]byte{0x94, byte(len(sec))}, sec...)), 0o600)
	spki, _ := x509.MarshalPKIXPublicKey(&k.RSA.PublicKey)
	write(t, root, "etc/apk/keys/test.rsa.pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})), 0o644)
	return root
}

// TestNoPrivateKeyMaterialLeaves runs every collector (and the tool runners,
// which are unavailable here) over a fixture tree of real private keys,
// serialises the whole job, and fails if any key material appears.
func TestNoPrivateKeyMaterialLeaves(t *testing.T) {
	k, err := testkeys.New()
	if err != nil {
		t.Fatal(err)
	}
	root := buildFixture(t, k)
	j, err := BuildJob(context.Background(), "ag_test", Options{
		Root:    root,
		Asset:   job.AssetContext{Organisation: "Example Org", Hostname: "host1", Owner: "platform-team"},
		Syft:    tools.Options{Binary: "/nonexistent/syft"},          // no docker image => unavailable
		CBOMKit: tools.Options{Binary: "/nonexistent/cbomkit-theia"}, // unavailable
		Now:     func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Marshal(j)
	if err != nil {
		t.Fatalf("final guard refused payload: %v", err)
	}
	s := string(payload)
	if os.Getenv("QSAFE_TEST_DUMP") != "" {
		t.Logf("payload: %s", s)
	}
	for _, needle := range k.SecretNeedles() {
		if strings.Contains(s, needle) {
			t.Errorf("private key material leaked into job JSON: %q", needle)
		}
	}
	if strings.Contains(s, "0123456789supersecretpsk") || strings.Contains(s, strings.Repeat("0123456789abcdef", 2)) {
		t.Error("PSK / static key leaked")
	}
	if err := guard.CheckBytes(payload); err != nil {
		t.Errorf("guard finds material in payload: %v", err)
	}

	// The collectors must still have produced useful metadata.
	want := map[string]bool{"ssh-config": false, "ssh-host-key": false, "ssh-public-key": false, "vpn-wireguard": false,
		"vpn-openvpn": false, "vpn-strongswan": false, "java-keystore": false, "openpgp-public-key": false, "pem-public-key": false}
	keystores := 0
	for _, f := range j.Findings {
		if _, ok := want[f.Type]; ok {
			want[f.Type] = true
		}
		if f.Type == "java-keystore" {
			keystores++
		}
		if strings.Contains(f.Path, "misnamed.pub") {
			t.Errorf("misnamed .pub holding a private key produced a finding")
		}
		if strings.Contains(f.Path, "leaky.gpg") || strings.Contains(f.Path, "secring.gpg") {
			t.Errorf("keyring holding a secret key packet produced a finding: %s", f.Path)
		}
	}
	for typ, seen := range want {
		if !seen {
			t.Errorf("expected a %s finding", typ)
		}
	}
	if keystores != 3 {
		t.Errorf("expected 3 keystores (JKS, JCEKS, PKCS12), got %d", keystores)
	}
	if !strings.Contains(s, "redacted") {
		t.Error("expected a guard redaction note for the odd tls-cipher value")
	}
	for _, to := range j.ToolOutputs {
		if to.Status != job.ToolUnavailable {
			t.Errorf("tool %s: expected unavailable, got %s (%s)", to.Tool, to.Status, to.Note)
		}
	}
}
