// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package normaliser

import (
	"os"
	"testing"

	"qsafe/job"
	"qsafe/scanners/grype"
	"qsafe/scanners/testssl"
	"qsafe/scanners/zeek"
)

var testAsset = job.AssetContext{Organisation: "Example Org", Hostname: "web-01", Application: "payments-api", Owner: "payments-team", Environment: "on-prem"}

func fixture(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/" + p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func agentFindings() []job.Finding {
	return []job.Finding{
		{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config", Params: map[string]string{"directive": "KexAlgorithms", "line": "4",
			"algorithms": "mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1"}},
		{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config", Params: map[string]string{"directive": "Ciphers", "line": "5",
			"algorithms": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr"}},
		{Type: "ssh-config", Collector: "ssh", Path: "/etc/ssh/sshd_config", Params: map[string]string{"directive": "MACs", "line": "6", "algorithms": "hmac-sha2-256-etm@openssh.com"}},
		{Type: "ssh-host-key", Collector: "ssh", Path: "/etc/ssh/ssh_host_ed25519_key.pub", Algorithm: "Ed25519", Params: map[string]string{"bits": "256", "fingerprint": "SHA256:abc"}},
		{Type: "ssh-host-key", Collector: "ssh", Path: "/etc/ssh/ssh_host_rsa_key.pub", Algorithm: "RSA", Params: map[string]string{"bits": "3072", "fingerprint": "SHA256:def"}},
		{Type: "vpn-openvpn", Collector: "vpn", Path: "/etc/openvpn/client.ovpn", Algorithm: "AES-256-GCM", Params: map[string]string{"directive": "cipher", "kind": "cipher", "algorithms": "AES-256-GCM", "line": "5"}},
		{Type: "vpn-openvpn", Collector: "vpn", Path: "/etc/openvpn/client.ovpn", Params: map[string]string{"directive": "auth", "kind": "mac", "algorithms": "SHA256", "line": "7"}},
		{Type: "vpn-wireguard", Collector: "vpn", Path: "/etc/wireguard/wg0.conf", Algorithm: "Curve25519", Params: map[string]string{"algorithms": "X25519,ChaCha20-Poly1305,BLAKE2s", "psk_present": "true"}},
		{Type: "vpn-strongswan", Collector: "vpn", Path: "/etc/ipsec.conf", Params: map[string]string{"kind": "ike", "proposals": "aes256gcm16-prfsha384-ecp384,aes128-sha256-modp2048!", "line": "2"}},
		{Type: "vpn-strongswan", Collector: "vpn", Path: "/etc/ipsec.conf", Params: map[string]string{"kind": "esp", "proposals": "aes256gcm16-mlkem768", "line": "3"}},
		{Type: "java-keystore", Collector: "keystore", Path: "/app/keystore.p12", Params: map[string]string{"keystore_type": "PKCS12"}},
	}
}

func allFixtures(t *testing.T) *Builder {
	t.Helper()
	b := NewBuilder(testAsset)
	if err := b.AddSyft(fixture(t, "syft/cyclonedx.json")); err != nil {
		t.Fatal(err)
	}
	if err := b.AddCBOMKit(fixture(t, "cbomkit/cbom.json")); err != nil {
		t.Fatal(err)
	}
	ts, err := testssl.Parse(fixture(t, "testssl/app.example.test_443.json"))
	if err != nil {
		t.Fatal(err)
	}
	b.AddTestSSL(ts)
	ssl, _ := zeek.ParseSSL(fixture(t, "zeek/ssl.log"))
	b.AddZeekSSL(ssl)
	x, _ := zeek.ParseX509(fixture(t, "zeek/x509.log"))
	b.AddZeekX509(x)
	g, _ := grype.Parse(fixture(t, "grype/grype.json"))
	b.AddGrype(g)
	b.AddFindings(agentFindings())
	return b
}
