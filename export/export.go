// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package export writes findings and the crypto inventory as CSV or JSON
// for the API (GET /v1/export/...) and the CLI (qsafe report export). It
// formats data the store already decrypted; callers decide who may see it.
package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"qsafe/store"
)

// Kinds and formats.
const (
	Findings  = "findings"
	Inventory = "inventory"
	CSV       = "csv"
	JSON      = "json"
)

// CycloneDXMediaType is the content type of a CBOM download.
const CycloneDXMediaType = "application/vnd.cyclonedx+json"

// ContentType returns the media type of a format.
func ContentType(format string) string {
	if format == CSV {
		return "text/csv; charset=utf-8"
	}
	return "application/json"
}

// CheckKind validates what/format.
func CheckKind(what, format string) error {
	if what != Findings && what != Inventory {
		return fmt.Errorf("unknown export %q (want findings or inventory)", what)
	}
	if format != CSV && format != JSON {
		return fmt.Errorf("unknown format %q (want csv or json)", format)
	}
	return nil
}

// Filename is the suggested download name, e.g.
// qsafe-findings-20261204T101500Z.csv (with an asset id when filtered).
func Filename(what, format, assetID string, at time.Time) string {
	name := "qsafe-" + what
	if assetID != "" {
		name += "-" + safeName(assetID)
	}
	return name + "-" + at.UTC().Format("20060102T150405Z") + "." + format
}

// CBOMFilename is the suggested name of a CBOM download.
func CBOMFilename(d store.CBOMDoc) string {
	return "qsafe-cbom-" + safeName(d.AssetID) + "-" + d.CreatedAt.UTC().Format("20060102T150405Z") + ".cdx.json"
}

// safeName keeps only characters that are safe in a filename and a
// Content-Disposition header.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() > 64 {
		return b.String()[:64]
	}
	return b.String()
}

// SafeCell neutralises spreadsheet formula injection: a cell starting with
// = + - @ tab or carriage return is prefixed with a single quote, so Excel,
// LibreOffice and Sheets show it as text instead of evaluating it.
func SafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func writeCSV(w io.Writer, header []string, rows [][]string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range rows {
		safe := make([]string, len(r))
		for i, c := range r {
			safe[i] = SafeCell(c)
		}
		if err := cw.Write(safe); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func timeStr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// FindingsHeader is the CSV header of a findings export.
var FindingsHeader = []string{"finding_id", "asset_id", "asset_name", "severity", "title", "type", "collector", "algorithm", "quantum_risk", "risk_reason",
	"path", "params", "evidence", "recommendation", "created_at", "triage_status", "triage_reason", "triage_assignee", "triage_updated_at", "triage_updated_by"}

// FindingsCSV writes findings (with triage state) as CSV.
func FindingsCSV(w io.Writer, items []store.FindingView) error {
	rows := make([][]string, 0, len(items))
	for _, f := range items {
		rows = append(rows, []string{f.ID, f.AssetID, f.AssetName, f.Severity, f.Title, f.Type, f.Collector, f.Algorithm, f.QuantumRisk, f.RiskReason,
			f.Path, paramsString(f.Params), f.Evidence, f.Recommendation, timeStr(&f.CreatedAt), f.Triage.Status, f.Triage.Reason, f.Triage.Assignee,
			timeStr(f.Triage.UpdatedAt), f.Triage.UpdatedBy})
	}
	return writeCSV(w, FindingsHeader, rows)
}

// paramsString renders params as sorted "key=value" pairs separated by "; ".
func paramsString(p map[string]string) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + p[k]
	}
	return strings.Join(parts, "; ")
}

// InventoryHeader is the CSV header of an inventory export.
var InventoryHeader = []string{"component_id", "asset_id", "asset_name", "name", "component_type", "asset_type", "primitive", "parameter_set",
	"nist_quantum_level", "quantum_risk", "quantum_safe", "classical_status", "version", "purl", "occurrence_count", "occurrences"}

// InventoryCSV writes components (one row each, occurrences joined) as CSV.
func InventoryCSV(w io.Writer, items []store.ComponentView) error {
	rows := make([][]string, 0, len(items))
	for _, c := range items {
		level := ""
		if c.NISTQuantumLevel != nil {
			level = strconv.Itoa(*c.NISTQuantumLevel)
		}
		occ := make([]string, len(c.Occurrences))
		for i, o := range c.Occurrences {
			occ[i] = o.Location
			if o.Line > 0 {
				occ[i] += ":" + strconv.Itoa(o.Line)
			}
		}
		rows = append(rows, []string{c.ID, c.AssetID, c.AssetName, c.Name, c.ComponentType, c.AssetType, c.Primitive, c.ParameterSet, level,
			c.QuantumRisk, strconv.FormatBool(c.QuantumSafe), c.ClassicalStatus, c.Version, c.PURL, strconv.Itoa(len(c.Occurrences)), strings.Join(occ, "; ")})
	}
	return writeCSV(w, InventoryHeader, rows)
}

// Document is the JSON export envelope.
type Document[T any] struct {
	Kind        string    `json:"kind"` // findings | inventory
	GeneratedAt time.Time `json:"generatedAt"`
	AssetID     string    `json:"assetId,omitempty"`
	Count       int       `json:"count"`
	Items       []T       `json:"items"`
}

// WriteJSON writes items in a Document.
func WriteJSON[T any](w io.Writer, kind, assetID string, at time.Time, items []T) error {
	if items == nil {
		items = []T{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Document[T]{Kind: kind, GeneratedAt: at.UTC(), AssetID: assetID, Count: len(items), Items: items})
}

// Write writes an export of findings or components in format.
func Write(w io.Writer, what, format, assetID string, at time.Time, findings []store.FindingView, components []store.ComponentView) error {
	switch {
	case what == Findings && format == CSV:
		return FindingsCSV(w, findings)
	case what == Findings:
		return WriteJSON(w, Findings, assetID, at, findings)
	case format == CSV:
		return InventoryCSV(w, components)
	default:
		return WriteJSON(w, Inventory, assetID, at, components)
	}
}
