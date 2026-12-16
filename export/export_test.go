// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"qsafe/store"
)

func TestSafeCell(t *testing.T) {
	cases := map[string]string{
		"=HYPERLINK(\"x\")": "'=HYPERLINK(\"x\")",
		"+1":                "'+1",
		"-2+3":              "'-2+3",
		"@SUM(A1)":          "'@SUM(A1)",
		"\tcmd":             "'\tcmd",
		"\rcmd":             "'\rcmd",
		"/etc/ssh":          "/etc/ssh",
		"":                  "",
		"a=b":               "a=b",
	}
	for in, want := range cases {
		if got := SafeCell(in); got != want {
			t.Errorf("SafeCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func sampleFindings() []store.FindingView {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	return []store.FindingView{{
		ID: "f1", AssetID: "a1", AssetName: "=cmd|' /C calc'!A0", Severity: "high", Title: "SSH configuration KexAlgorithms: ecdh", Type: "ssh-config",
		Collector: "ssh", Algorithm: "ecdh-sha2-nistp256", QuantumRisk: "quantum-vulnerable", Path: "/etc/ssh/sshd_config",
		Evidence: "KexAlgorithms ecdh-sha2-nistp256,\"quoted\"\nsecond line", Params: map[string]string{"line": "3", "directive": "KexAlgorithms"},
		CreatedAt: now, Triage: store.TriageView{Status: "suppressed", Reason: "@accepted risk", Assignee: "ops", UpdatedAt: &now, UpdatedBy: "admin-token"},
	}}
}

func TestFindingsCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := FindingsCSV(&buf, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || strings.Join(recs[0], ",") != strings.Join(FindingsHeader, ",") {
		t.Fatalf("records %q", recs)
	}
	row := map[string]string{}
	for i, h := range recs[0] {
		row[h] = recs[1][i]
	}
	want := map[string]string{
		"asset_name":        "'=cmd|' /C calc'!A0", // formula neutralised
		"triage_status":     "suppressed",
		"triage_reason":     "'@accepted risk",
		"triage_assignee":   "ops",
		"evidence":          "KexAlgorithms ecdh-sha2-nistp256,\"quoted\"\nsecond line", // quoting round-trips
		"params":            "directive=KexAlgorithms; line=3",
		"created_at":        "2026-12-04T10:00:00Z",
		"triage_updated_by": "admin-token",
	}
	for k, v := range want {
		if row[k] != v {
			t.Errorf("%s = %q, want %q", k, row[k], v)
		}
	}
}

func TestInventoryCSV(t *testing.T) {
	lvl := 0
	comps := []store.ComponentView{{ID: "c1", AssetID: "a1", AssetName: "web-01", Name: "RSA-2048", ComponentType: "cryptographic-asset", AssetType: "algorithm",
		NISTQuantumLevel: &lvl, QuantumRisk: "quantum-vulnerable", Occurrences: []store.OccurrenceView{{Location: "/etc/ssl/a.pem", Line: 4}, {Location: "-x"}}}}
	var buf bytes.Buffer
	if err := InventoryCSV(&buf, comps); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %q", err, recs)
	}
	row := map[string]string{}
	for i, h := range recs[0] {
		row[h] = recs[1][i]
	}
	if row["occurrences"] != "/etc/ssl/a.pem:4; -x" || row["occurrence_count"] != "2" || row["nist_quantum_level"] != "0" || row["quantum_safe"] != "false" {
		t.Fatalf("row %v", row)
	}
}

func TestJSONShape(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	if err := Write(&buf, Findings, JSON, "a1", at, sampleFindings(), nil); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Kind        string           `json:"kind"`
		GeneratedAt string           `json:"generatedAt"`
		AssetID     string           `json:"assetId"`
		Count       int              `json:"count"`
		Items       []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind != "findings" || doc.GeneratedAt != "2026-12-04T10:00:00Z" || doc.AssetID != "a1" || doc.Count != 1 || len(doc.Items) != 1 {
		t.Fatalf("doc %+v", doc)
	}
	tri, _ := doc.Items[0]["triage"].(map[string]any)
	if tri["status"] != "suppressed" || tri["reason"] != "@accepted risk" { // JSON keeps values verbatim
		t.Fatalf("triage %v", doc.Items[0]["triage"])
	}
	buf.Reset()
	if err := Write(&buf, Inventory, JSON, "", at, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"items": []`) || !strings.Contains(buf.String(), `"kind": "inventory"`) {
		t.Fatalf("empty inventory: %s", buf.String())
	}
}

func TestNamesAndKinds(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 15, 0, 0, time.UTC)
	if got := Filename(Findings, CSV, "", at); got != "qsafe-findings-20261204T101500Z.csv" {
		t.Fatal(got)
	}
	if got := Filename(Inventory, JSON, `a1"; x=../y`, at); got != "qsafe-inventory-a1xy-20261204T101500Z.json" {
		t.Fatal(got)
	}
	if CheckKind("findings", "xml") == nil || CheckKind("secrets", "csv") == nil || CheckKind("inventory", "csv") != nil {
		t.Fatal("CheckKind")
	}
	if ContentType(CSV) != "text/csv; charset=utf-8" || ContentType(JSON) != "application/json" {
		t.Fatal("ContentType")
	}
}
