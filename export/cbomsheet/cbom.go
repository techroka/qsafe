// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package cbomsheet writes QSafe CBOMs as rows of a CBOM inventory sheet
// (the "(CBOM)" table with Ruj_CryptoMap primitives).
//
// The output is a self-assessment aid only: unofficial, not an official form,
// submission or certification. Review every row before submitting it.
package cbomsheet

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"qsafe/normaliser"
)

// Asset holds the columns a scan cannot know, keyed in the assets file by the
// QSafe asset name (the -app name, or the host name when no app was given).
type Asset struct {
	No            string `json:"no"`            // row prefix, e.g. "1.1"
	Name          string `json:"nama"`          // Nama Aset / Identifier (Jadual_0 Column_C)
	Component     string `json:"komponen"`      // Jadual_1 Column_C
	Version       string `json:"versiKomponen"` // Jadual_1 Column_D
	SubComponent  string `json:"subKomponen"`   // Jadual_1 Column_E
	Library       string `json:"pustaka"`       // overrides the crypto library found by the scan
	LibraryVer    string `json:"versiPustaka"`
	ExternalShare string `json:"pendedahan"` // Ya / Tidak
}

// Headers are the sheet's columns in order, plus a trailing QSafe note column.
var Headers = []string{
	"#",
	"Nama Aset / Identifier",
	"Komponen",
	"Versi Komponen",
	"Sub-komponen",
	"Primitif Kriptografi",
	"Algoritma Kriptografi",
	"Saiz Kunci / Digest (-bit)",
	"Protokol Kriptografi",
	"Versi Protokol Kriptografi",
	"Tujuan / Penggunaan Kriptografi",
	"Tempoh Sah Sijil Digital",
	"Adakah sijil digital kekal sah selepas 2030?",
	"Pustaka Kriptografi (Crypto Libraries)",
	"Versi Pustaka Kriptografi",
	"Kategori Data",
	"Potensi pendedahan data terenkripsi kepada pihak luar?",
	"Catatan (QSafe)",
}

// Row is one line of the sheet.
type Row struct {
	No, AssetName, Component, ComponentVersion, SubComponent string
	Primitive, Algorithm, Size                               string
	Protocol, ProtocolVersion, Purpose                       string
	Validity, ValidAfter2030                                 string
	Library, LibraryVersion, DataCategory, External, Note    string
}

func (r Row) cells() []string {
	return []string{r.No, r.AssetName, r.Component, r.ComponentVersion, r.SubComponent, r.Primitive, r.Algorithm, r.Size,
		r.Protocol, r.ProtocolVersion, r.Purpose, r.Validity, r.ValidAfter2030, r.Library, r.LibraryVersion, r.DataCategory, r.External, r.Note}
}

const (
	NA            = "n/a"
	DataInTransit = "Data-in-Transit"
	DataAtRest    = "Data-at-Rest"
)

var reIKE = regexp.MustCompile(`^IKEv(\d)$`)

// cutoff: a certificate "stays valid after 2030" when it expires on or after this instant.
var cutoff = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

// AssetName is the QSafe name of the asset a CBOM describes.
func AssetName(b *normaliser.BOM) string {
	if b.Metadata != nil && b.Metadata.Component != nil && b.Metadata.Component.Name != "" {
		return b.Metadata.Component.Name
	}
	for _, c := range b.Components {
		if v := firstNonEmpty(c.Prop(normaliser.PropApplication), c.Prop(normaliser.PropHost)); v != "" {
			return v
		}
	}
	return "unknown-asset"
}

// Rows turns CBOMs into sheet rows. Several CBOMs of one asset (say a host scan
// and a testssl.sh scan of its endpoint) are merged into that asset's rows.
func Rows(boms []*normaliser.BOM, assets map[string]Asset) []Row {
	byAsset := map[string][]*normaliser.BOM{}
	var names []string
	for _, b := range boms {
		n := AssetName(b)
		if _, ok := byAsset[n]; !ok {
			names = append(names, n)
		}
		byAsset[n] = append(byAsset[n], b)
	}
	sort.Slice(names, func(i, j int) bool {
		ni, nj := assets[names[i]].No, assets[names[j]].No
		if ni != nj {
			return lessNo(ni, nj, names[i], names[j])
		}
		return names[i] < names[j]
	})

	taken := map[string]bool{}
	for _, name := range names {
		taken[assets[name].No] = true
	}
	var out []Row
	auto := 0
	for _, name := range names {
		meta := assets[name]
		prefix := meta.No
		for prefix == "" || (meta.No == "" && taken[prefix]) {
			auto++
			prefix = fmt.Sprintf("1.%d", auto)
		}
		taken[prefix] = true
		rows := assetRows(name, byAsset[name], meta)
		for i := range rows {
			rows[i].No = fmt.Sprintf("%s.%d", prefix, i+1)
		}
		out = append(out, rows...)
	}
	return out
}

// lessNo orders "1.2" before "1.10"; assets without a number come last.
func lessNo(a, b, an, bn string) bool {
	if a == "" || b == "" {
		return b == ""
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		var x, y int
		fmt.Sscan(pa[i], &x)
		fmt.Sscan(pb[i], &y)
		if x != y {
			return x < y
		}
	}
	if len(pa) != len(pb) {
		return len(pa) < len(pb)
	}
	return an < bn
}

type library struct{ name, version string }

type draft struct {
	row      Row
	versions []string
	notes    []string
	locs     []string
	order    int
}

func assetRows(name string, boms []*normaliser.BOM, meta Asset) []Row {
	libs := cryptoLibraries(boms)
	merged := map[string]*draft{}
	var keys []string
	add := func(r Row, version, note string, locs []string, order int) {
		k := strings.Join([]string{r.Protocol, r.Primitive, r.Algorithm, r.Size, r.Purpose, r.Validity, r.DataCategory}, "|")
		d, ok := merged[k]
		if !ok {
			d = &draft{row: r, order: order}
			merged[k] = d
			keys = append(keys, k)
		}
		for _, v := range strings.Split(version, ", ") {
			if v != "" {
				d.versions = appendUnique(d.versions, v)
			}
		}
		for _, n := range strings.Split(note, "; ") {
			if n != "" {
				d.notes = appendUnique(d.notes, n)
			}
		}
		for _, l := range locs {
			d.locs = appendUnique(d.locs, l)
		}
	}

	for _, b := range boms {
		g := newGraph(b)
		used := map[string]bool{}
		tlsVersions := g.protocolVersions("TLS")

		for _, p := range g.protocols {
			label, version := protocolLabel(p)
			for _, ref := range p.CryptoProperties.ProtocolProperties.CryptoRefArray {
				a, ok := g.algorithm(ref)
				if !ok {
					continue
				}
				used[ref] = true
				if label == "TLS" && a.Primitive == "kem" && version != "1.3" {
					continue
				}
				m := MapAlgorithm(a, Context{Protocol: label, Version: version})
				r := baseRow(m, label, DataInTransit)
				r.Library, r.LibraryVersion = pickLibrary(libs, label)
				add(r, version, noteFor(m, g.byRef[ref], ""), nil, protocolOrder(label))
			}
		}

		for _, c := range g.certs {
			cp := c.CryptoProperties.CertificateProperties
			validity, after := certValidity(cp)
			proto, version := NA, ""
			if fromNetwork(c) && len(tlsVersions) > 0 {
				proto, version = "TLS", strings.Join(tlsVersions, ", ")
			}
			where := "sijil " + certName(c)
			if a, ok := g.algorithm(cp.SignatureAlgorithmRef); ok {
				used[cp.SignatureAlgorithmRef] = true
				m := MapAlgorithm(a, Context{Protocol: proto, Role: RoleCertSignature, KeyFormat: FormatX509})
				r := baseRow(m, proto, DataInTransit)
				r.Validity, r.ValidAfter2030 = validity, after
				r.Library, r.LibraryVersion = pickLibrary(libs, proto)
				add(r, version, noteFor(m, g.byRef[cp.SignatureAlgorithmRef], where), nil, 50)
			}
			if a, size, ref, ok := g.keyAlgorithm(cp.SubjectPublicKeyRef); ok {
				used[ref] = true
				if size != "" {
					a.ParamSet = size
				}
				m := MapAlgorithm(a, Context{Protocol: proto, Role: RolePublicKey, KeyFormat: FormatX509})
				r := baseRow(m, proto, DataInTransit)
				r.Validity, r.ValidAfter2030 = validity, after
				r.Library, r.LibraryVersion = pickLibrary(libs, proto)
				add(r, version, noteFor(m, g.byRef[ref], where), nil, 51)
			}
		}

		for _, k := range g.keys {
			rp := k.CryptoProperties.RelatedCryptoMaterialProperties
			if g.certKeys[k.BOMRef] {
				continue
			}
			if rp.AlgorithmRef == "" {
				r := Row{Primitive: NA, Algorithm: firstNonEmpty(rp.Format, k.Name), Size: "", Protocol: NA, ProtocolVersion: NA,
					Validity: NA, ValidAfter2030: NA, DataCategory: DataAtRest}
				r.Library, r.LibraryVersion = pickLibrary(libs, "")
				add(r, "", "keystore; kandungannya tidak diperiksa", locations(k), 90)
				continue
			}
			a, ok := g.algorithm(rp.AlgorithmRef)
			if !ok {
				continue
			}
			used[rp.AlgorithmRef] = true
			if rp.Size > 0 {
				a.ParamSet = fmt.Sprint(rp.Size)
			}
			proto, version, category := NA, "", DataAtRest
			if rp.Format == "OpenSSH" {
				proto, version, category = "SSH", "2.0", DataInTransit
			}
			m := MapAlgorithm(a, Context{Protocol: proto, Role: RolePublicKey, KeyFormat: rp.Format})
			r := baseRow(m, proto, category)
			r.Library, r.LibraryVersion = pickLibrary(libs, proto)
			add(r, version, noteFor(m, g.byRef[rp.AlgorithmRef], ""), locations(k), 60)
		}

		for _, a := range g.algorithms {
			if used[a.BOMRef] {
				continue
			}
			m := MapAlgorithm(algoOf(a), Context{})
			r := baseRow(m, NA, "")
			r.Library, r.LibraryVersion = pickLibrary(libs, "")
			add(r, "", noteFor(m, a, "sila sahkan penggunaan dan Kategori Data"), locations(a), 80)
		}
	}

	ds := make([]*draft, 0, len(keys))
	for _, k := range keys {
		if d := merged[k]; d.row.Size != NA || !hasSized(merged, d.row) {
			ds = append(ds, d)
		}
	}
	sort.SliceStable(ds, func(i, j int) bool {
		if ds[i].order != ds[j].order {
			return ds[i].order < ds[j].order
		}
		if ds[i].row.Protocol != ds[j].row.Protocol {
			return ds[i].row.Protocol < ds[j].row.Protocol
		}
		return purposeOrder(ds[i].row.Purpose) < purposeOrder(ds[j].row.Purpose)
	})

	rows := make([]Row, 0, len(ds))
	for _, d := range ds {
		r := d.row
		r.AssetName = firstNonEmpty(meta.Name, name)
		r.Component, r.ComponentVersion, r.SubComponent = meta.Component, meta.Version, meta.SubComponent
		if r.Protocol != NA {
			sort.Strings(d.versions)
			r.ProtocolVersion = firstNonEmpty(strings.Join(d.versions, ", "), NA)
		}
		if meta.Library != "" {
			r.Library, r.LibraryVersion = meta.Library, meta.LibraryVer
		}
		r.External = meta.ExternalShare
		notes := d.notes
		if l := locationSummary(d.locs); l != "" {
			notes = append(notes[:len(notes):len(notes)], l)
		}
		r.Note = strings.Join(notes, "; ")
		rows = append(rows, r)
	}
	return rows
}

// hasSized reports whether a row with a known size covers the same use, so a
// size-less duplicate (a suite naming ECDHE next to the group it negotiated) can go.
func hasSized(merged map[string]*draft, r Row) bool {
	for _, d := range merged {
		o := d.row
		if o.Size != NA && o.Protocol == r.Protocol && o.Primitive == r.Primitive && o.Algorithm == r.Algorithm && o.Purpose == r.Purpose {
			return true
		}
	}
	return false
}

func baseRow(m Mapped, protocol, category string) Row {
	r := Row{Primitive: m.Primitive, Algorithm: m.Algorithm, Size: firstNonEmpty(m.Size, NA), Purpose: m.Purpose,
		Protocol: protocol, ProtocolVersion: NA, Validity: NA, ValidAfter2030: NA, DataCategory: category}
	if protocol == "" {
		r.Protocol = NA
	}
	return r
}

func noteFor(m Mapped, c normaliser.Component, extra string) string {
	var n []string
	if !m.InMap {
		n = append(n, "tidak tersenarai dalam Ruj_CryptoMap")
	}
	if m.Note != "" {
		n = append(n, m.Note)
	}
	if risk := c.Prop(normaliser.PropQuantumRisk); risk != "" {
		n = append(n, "risiko kuantum: "+firstNonEmpty(riskLabels[risk], risk))
	}
	if extra != "" {
		n = append(n, extra)
	}
	return strings.Join(n, "; ")
}

var riskLabels = map[string]string{
	normaliser.RiskVulnerable: "terdedah (algoritma Shor)",
	normaliser.RiskWeakened:   "dilemahkan (algoritma Grover)",
	normaliser.RiskUnknown:    "tidak diketahui",
	normaliser.RiskPQCHybrid:  "hibrid PQC",
	normaliser.RiskResistant:  "tahan kuantum",
	normaliser.RiskPQC:        "pasca-kuantum (PQC)",
}

// locationSummary shortens a row's locations: one stays whole; more are
// counted per parent directory, the two largest named and the rest as "+N lagi".
func locationSummary(locs []string) string {
	if len(locs) == 0 {
		return ""
	}
	if len(locs) == 1 {
		return "lokasi: " + locs[0]
	}
	count, first := map[string]int{}, map[string]string{}
	var groups []string
	for _, l := range locs {
		g := l
		if strings.Contains(l, "/") {
			g = path.Dir(l)
		}
		if count[g] == 0 {
			groups, first[g] = append(groups, g), l
		}
		count[g]++
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if count[groups[i]] != count[groups[j]] {
			return count[groups[i]] > count[groups[j]]
		}
		return groups[i] < groups[j]
	})
	var parts []string
	shown := 0
	for _, g := range groups[:min(2, len(groups))] {
		if count[g] == 1 {
			parts = append(parts, first[g])
		} else {
			parts = append(parts, fmt.Sprintf("%s (%d)", g, count[g]))
		}
		shown += count[g]
	}
	if rest := len(locs) - shown; rest > 0 {
		parts = append(parts, fmt.Sprintf("+%d lagi", rest))
	}
	return "lokasi: " + strings.Join(parts, ", ")
}

func protocolOrder(label string) int {
	switch label {
	case "TLS":
		return 10
	case "SSH":
		return 20
	}
	return 30
}

func purposeOrder(p string) int {
	for i, v := range []string{PurposeKeyExchange, PurposeAuthentication, PurposeSignature, PurposeConfidentiality, PurposeIntegrity, PurposeKeyDerivation} {
		if p == v {
			return i
		}
	}
	return 99
}

// protocolLabel splits "TLS 1.3" into ("TLS", "1.3").
func protocolLabel(p normaliser.Component) (string, string) {
	pp := p.CryptoProperties.ProtocolProperties
	name := strings.TrimSpace(p.Name)
	if pp.Version != "" && strings.HasSuffix(name, " "+pp.Version) {
		name = strings.TrimSpace(strings.TrimSuffix(name, pp.Version))
	}
	if name == "" {
		name = strings.ToUpper(pp.Type)
	}
	if m := reIKE.FindStringSubmatch(name); m != nil && pp.Version == "" {
		return "IKE", m[1]
	}
	return name, pp.Version
}

func certValidity(cp *normaliser.CertificateProperties) (string, string) {
	after, ok := parseTime(cp.NotValidAfter)
	if !ok {
		return "tidak diketahui", "tidak diketahui"
	}
	span := after.Format("02/01/2006")
	if before, ok := parseTime(cp.NotValidBefore); ok {
		span = before.Format("02/01/2006") + " - " + span
	}
	if after.Before(cutoff) {
		return span, "Tidak"
	}
	return span, "Ya"
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func fromNetwork(c normaliser.Component) bool {
	s := c.Prop(normaliser.PropSources)
	return strings.Contains(s, "testssl") || strings.Contains(s, "zeek")
}

func certName(c normaliser.Component) string {
	if cp := c.CryptoProperties.CertificateProperties; cp != nil && cp.SubjectName != "" {
		return cp.SubjectName
	}
	return c.Name
}

func locations(c normaliser.Component) []string {
	var out []string
	if c.Evidence != nil {
		for _, o := range c.Evidence.Occurrences {
			if o.Location != "" {
				out = appendUnique(out, o.Location)
			}
		}
	}
	if len(out) == 0 && c.Name != "" {
		out = []string{c.Name}
	}
	return out
}

// cryptoLibraries lists the crypto libraries the scans found on the asset.
func cryptoLibraries(boms []*normaliser.BOM) []library {
	seen := map[library]bool{}
	var libs []library
	for _, b := range boms {
		for _, c := range b.Components {
			if c.Type != normaliser.TypeLibrary || c.Prop(normaliser.PropCryptoLibrary) != "true" {
				continue
			}
			l := library{libraryName(c.Name), c.Version}
			if !seen[l] {
				seen[l] = true
				libs = append(libs, l)
			}
		}
	}
	sort.Slice(libs, func(i, j int) bool { return libs[i].name+libs[i].version < libs[j].name+libs[j].version })
	return libs
}

func libraryName(n string) string {
	l := strings.ToLower(n)
	switch {
	case l == "openssl" || strings.HasPrefix(l, "libssl") || strings.HasPrefix(l, "openssl-") || strings.HasPrefix(l, "libcrypto"):
		return "OpenSSL"
	case strings.Contains(l, "gnutls"):
		return "GnuTLS"
	case strings.HasPrefix(l, "bcprov") || strings.Contains(l, "bouncycastle"):
		return "Bouncy Castle"
	case strings.Contains(l, "libgcrypt"):
		return "Libgcrypt"
	case l == "nss" || strings.HasPrefix(l, "libnss3"):
		return "NSS"
	case strings.Contains(l, "boringssl"):
		return "BoringSSL"
	case strings.Contains(l, "libressl"):
		return "LibreSSL"
	case strings.Contains(l, "wolfssl"):
		return "wolfSSL"
	case strings.Contains(l, "mbedtls"):
		return "Mbed TLS"
	case strings.Contains(l, "libsodium"):
		return "libsodium"
	}
	return n
}

// pickLibrary chooses the library behind a row: OpenSSL for network protocols
// when present, otherwise the only crypto library, otherwise blank for the user.
func pickLibrary(libs []library, protocol string) (string, string) {
	if protocol != "" && protocol != NA {
		for _, l := range libs {
			if l.name == "OpenSSL" {
				return l.name, l.version
			}
		}
	}
	names := map[string]bool{}
	for _, l := range libs {
		names[l.name] = true
	}
	if len(names) == 1 {
		vs := make([]string, 0, len(libs))
		for _, l := range libs {
			vs = appendUnique(vs, l.version)
		}
		return libs[0].name, strings.Join(vs, ", ")
	}
	return "", ""
}

// WriteCSV writes the sheet with a UTF-8 BOM so Excel opens it correctly.
func WriteCSV(w io.Writer, rows []Row) error {
	if _, err := io.WriteString(w, "\xEF\xBB\xBF"); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	if err := cw.Write(Headers); err != nil {
		return err
	}
	section := make([]string, len(Headers))
	section[0] = "Sistem / Aplikasi"
	if err := cw.Write(section); err != nil {
		return err
	}
	for _, r := range rows {
		cells := r.cells()
		for i, c := range cells {
			cells[i] = defuse(c)
		}
		if err := cw.Write(cells); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// defuse stops Excel from reading scan-derived text as a formula.
func defuse(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ParseAssets reads the assets file: a JSON object keyed by QSafe asset name.
func ParseAssets(data []byte) (map[string]Asset, error) {
	m := map[string]Asset{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("assets file: %w", err)
	}
	return m, nil
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
