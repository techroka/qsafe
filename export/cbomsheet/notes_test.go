// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package cbomsheet

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"testing"

	"qsafe/job"
	"qsafe/normaliser"
)

func TestLocationSummary(t *testing.T) {
	var keyrings []string
	for i := 0; i < 9; i++ {
		keyrings = append(keyrings, fmt.Sprintf("/etc/apt/trusted.gpg.d/key%d.asc", i))
	}
	keyrings = append(keyrings, "/usr/share/keyrings/nginx-archive-keyring.gpg", "/usr/share/keyrings/postgresql.gpg",
		"/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc")
	cases := []struct {
		locs []string
		want string
	}{
		{nil, ""},
		{[]string{"/etc/apk/keys/a.rsa.pub"}, "lokasi: /etc/apk/keys/a.rsa.pub"},
		{keyrings, "lokasi: /etc/apt/trusted.gpg.d (9), /usr/share/keyrings (2), +1 lagi"},
		{[]string{"/etc/ssh/ssh_host_rsa_key.pub", "/root/.ssh/authorized_keys"}, "lokasi: /etc/ssh/ssh_host_rsa_key.pub, /root/.ssh/authorized_keys"},
		{[]string{"/a/1", "/a/2", "/b/1", "/c/1", "/c/2", "/c/3"}, "lokasi: /c (3), /a (2), +1 lagi"},
		{[]string{"db.example.test:5432", "app.example.test:443"}, "lokasi: app.example.test:443, db.example.test:5432"},
	}
	for _, c := range cases {
		if got := locationSummary(c.locs); got != c.want {
			t.Errorf("locationSummary(%v) = %q, want %q", c.locs, got, c.want)
		}
	}
}

func TestPublicKeyNoteFollowsKeyFormat(t *testing.T) {
	rsa := Algo{Name: "RSA-4096", Primitive: "pke", ParamSet: "4096"}
	cases := []struct {
		ctx  Context
		want string
	}{
		{Context{Role: RolePublicKey, KeyFormat: FormatOpenPGP}, "OpenPGP public key (package signing)"},
		{Context{Protocol: "SSH", Role: RolePublicKey, KeyFormat: FormatOpenSSH}, "SSH public key"},
		{Context{Role: RolePublicKey, KeyFormat: FormatPEM}, "PEM public key"},
		{Context{Protocol: "TLS", Role: RolePublicKey, KeyFormat: FormatX509}, "RSA public key; untuk TLS 1.3, handshake signature menggunakan RSA-PSS"},
		{Context{Role: RolePublicKey, KeyFormat: FormatX509}, "RSA public key; untuk TLS 1.3, handshake signature menggunakan RSA-PSS"},
	}
	for _, c := range cases {
		if got := MapAlgorithm(rsa, c.ctx).Note; got != c.want {
			t.Errorf("%+v: note %q, want %q", c.ctx, got, c.want)
		}
	}
	ed := MapAlgorithm(Algo{Name: "Ed25519", Primitive: "signature", ParamSet: "256"}, Context{Role: RolePublicKey, KeyFormat: FormatOpenPGP})
	if ed.Note != "OpenPGP public key (package signing)" {
		t.Errorf("Ed25519 OpenPGP note %q", ed.Note)
	}
	ecdsa := MapAlgorithm(Algo{Name: "ECDSA-P256", Primitive: "signature", Curve: "P-256"}, Context{Role: RolePublicKey, KeyFormat: FormatOpenPGP})
	if strings.Contains(ecdsa.Note, "TLS") {
		t.Errorf("ECDSA OpenPGP note mentions TLS: %q", ecdsa.Note)
	}
}

// TestOpenPGPKeyringRowNote builds a CBOM from twelve OpenPGP keyring keys and
// checks the merged row's whole Catatan.
func TestOpenPGPKeyringRowNote(t *testing.T) {
	var paths []string
	for i := 0; i < 9; i++ {
		paths = append(paths, fmt.Sprintf("/etc/apt/trusted.gpg.d/debian-archive-%d.asc", i))
	}
	paths = append(paths, "/usr/share/keyrings/nginx-archive-keyring.gpg", "/usr/share/keyrings/postgresql.gpg",
		"/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc")
	var fs []job.Finding
	for i, p := range paths {
		fs = append(fs, job.Finding{Type: "openpgp-public-key", Collector: "openpgp", Path: p, Algorithm: "RSA",
			Params: map[string]string{"bits": "4096", "fingerprint": fmt.Sprintf("%040X", i), "role": "primary", "user_id": "Archive Key"}})
	}
	b := normaliser.NewBuilder(job.AssetContext{Hostname: "web-01"})
	b.AddFindings(fs)
	rows := Rows([]*normaliser.BOM{b.BOM()}, nil)
	var got []string
	for _, r := range rows {
		if r.Algorithm == "RSA" && r.Size == "4096" {
			got = append(got, r.Note)
		}
	}
	want := "tidak tersenarai dalam Ruj_CryptoMap; OpenPGP public key (package signing); risiko kuantum: terdedah (algoritma Shor); " +
		"lokasi: /etc/apt/trusted.gpg.d (9), /usr/share/keyrings (2), +1 lagi"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("RSA-4096 row notes %q\nwant %q", got, want)
	}
}

func TestWriteXLSX(t *testing.T) {
	rows := []Row{
		{No: "1.1.1", AssetName: "SISTEM X", Primitive: PrimSignature, Algorithm: "RSA", Size: "4096",
			Note: "OpenPGP public key (package signing); lokasi: /etc/apt/trusted.gpg.d/public key.asc"},
		{No: "1.1.2", AssetName: "=HYPERLINK(\"http://x\")", Algorithm: "@SUM(A1)", Note: "RSA key transport, tanpa forward secrecy <&>"},
	}
	var buf bytes.Buffer
	if err := WriteXLSX(&buf, rows); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		parts[f.Name] = string(data)
		d := xml.NewDecoder(bytes.NewReader(data))
		for {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s is not well-formed XML: %v", f.Name, err)
			}
		}
	}
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml", "xl/worksheets/sheet1.xml"} {
		if _, ok := parts[name]; !ok {
			t.Fatalf("missing part %s", name)
		}
	}
	sheet := parts["xl/worksheets/sheet1.xml"]
	italic := `<rPr><i/><sz val="11"/><rFont val="Calibri"/></rPr><t xml:space="preserve">`
	for _, term := range []string{"public key", "package signing", "key transport", "forward secrecy"} {
		if !strings.Contains(sheet, italic+term+"</t>") {
			t.Errorf("%q is not an italic run", term)
		}
	}
	if strings.Count(sheet, italic+"public key</t>") != 1 {
		t.Error("a term inside a path was italicised")
	}
	if strings.Contains(sheet, "<f>") || !strings.Contains(sheet, `=HYPERLINK(&#34;http://x&#34;)`) || strings.Contains(sheet, "'=") {
		t.Error("formula-like text must stay a plain inline string")
	}
	if !strings.Contains(sheet, "&lt;&amp;&gt;") {
		t.Error("note text not escaped")
	}
}

func TestRuns(t *testing.T) {
	got := runs("SSH public key; hashes; varian hash")
	want := []run{{"SSH ", false}, {"public key", true}, {"; hashes; varian ", false}, {"hash", true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("runs = %v, want %v", got, want)
	}
}
