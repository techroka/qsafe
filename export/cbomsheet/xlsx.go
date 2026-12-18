// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package cbomsheet

import (
	"archive/zip"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// englishTerms are the English technical terms kept untranslated in notes; the
// XLSX writer sets them in italics. Names of algorithms and standards stay upright.
var englishTerms = []string{
	"public key encryption", "public key", "package signing", "handshake signature", "handshake",
	"forward secrecy", "key transport", "key schedule", "key agreement", "digital signature", "keystore", "hash",
}

func init() {
	sort.SliceStable(englishTerms, func(i, j int) bool { return len(englishTerms[i]) > len(englishTerms[j]) })
}

type run struct {
	text   string
	italic bool
}

// runs splits s so each English term (as a whole word) is its own italic run.
func runs(s string) []run {
	var out []run
	start := 0
	for i := 0; i < len(s); {
		term := termAt(s, i)
		if term == "" {
			_, n := utf8.DecodeRuneInString(s[i:])
			i += n
			continue
		}
		if start < i {
			out = append(out, run{s[start:i], false})
		}
		out = append(out, run{s[i : i+len(term)], true})
		i += len(term)
		start = i
	}
	if start < len(s) {
		out = append(out, run{s[start:], false})
	}
	return out
}

func termAt(s string, i int) string {
	if i > 0 && wordByte(s[i-1]) {
		return ""
	}
	for _, t := range englishTerms {
		if strings.HasPrefix(s[i:], t) && (i+len(t) == len(s) || !wordByte(s[i+len(t)])) {
			return t
		}
	}
	return ""
}

func wordByte(b byte) bool {
	r := rune(b)
	return b >= utf8.RuneSelf || unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("/._-", r)
}

// WriteXLSX writes the sheet as a minimal Office Open XML workbook. Cells are
// inline strings, so scan-derived text is never read as a formula.
func WriteXLSX(w io.Writer, rows []Row) error {
	zw := zip.NewWriter(w)
	parts := []struct{ name, body string }{
		{"[Content_Types].xml", xlsxContentTypes},
		{"_rels/.rels", xlsxRootRels},
		{"xl/workbook.xml", xlsxWorkbook},
		{"xl/_rels/workbook.xml.rels", xlsxWorkbookRels},
		{"xl/styles.xml", xlsxStyles},
		{"xl/worksheets/sheet1.xml", sheetXML(rows)},
	}
	for _, p := range parts {
		f, err := zw.Create(p.name)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(f, p.body); err != nil {
			return err
		}
	}
	return zw.Close()
}

func sheetXML(rows []Row) string {
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`)
	fmt.Fprintf(&b, `<cols><col min="%d" max="%d" width="80" customWidth="1"/></cols><sheetData>`, len(Headers), len(Headers))
	section := make([]string, len(Headers))
	section[0] = "Sistem / Aplikasi"
	writeRow(&b, 1, Headers, 1, false)
	writeRow(&b, 2, section, 0, false)
	for i, r := range rows {
		writeRow(&b, i+3, r.cells(), 0, true)
	}
	b.WriteString(`</sheetData></worksheet>`)
	return b.String()
}

// writeRow writes one row; with rich set, the last cell (Catatan) gets italic runs.
func writeRow(b *strings.Builder, n int, cells []string, style int, rich bool) {
	fmt.Fprintf(b, `<row r="%d">`, n)
	for i, c := range cells {
		if c == "" {
			continue
		}
		ref := fmt.Sprintf("%s%d", columnName(i), n)
		if style > 0 {
			fmt.Fprintf(b, `<c r="%s" s="%d" t="inlineStr"><is>`, ref, style)
		} else {
			fmt.Fprintf(b, `<c r="%s" t="inlineStr"><is>`, ref)
		}
		if rich && i == len(cells)-1 {
			for _, r := range runs(c) {
				b.WriteString("<r><rPr>")
				if r.italic {
					b.WriteString("<i/>")
				}
				b.WriteString(`<sz val="11"/><rFont val="Calibri"/></rPr>`)
				writeText(b, r.text)
				b.WriteString("</r>")
			}
		} else {
			writeText(b, c)
		}
		b.WriteString("</is></c>")
	}
	b.WriteString("</row>")
}

func writeText(b *strings.Builder, s string) {
	b.WriteString(`<t xml:space="preserve">`)
	xml.EscapeText(b, []byte(s))
	b.WriteString("</t>")
}

func columnName(i int) string {
	name := ""
	for i++; i > 0; i = (i - 1) / 26 {
		name = string(rune('A'+(i-1)%26)) + name
	}
	return name
}

const (
	xlsxContentTypes = xml.Header + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
		`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
		`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` +
		`</Types>`
	xlsxRootRels = xml.Header + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
		`</Relationships>`
	xlsxWorkbook = xml.Header + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
		`<sheets><sheet name="CBOM" sheetId="1" r:id="rId1"/></sheets></workbook>`
	xlsxWorkbookRels = xml.Header + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
		`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
		`</Relationships>`
	xlsxStyles = xml.Header + `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
		`<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>` +
		`<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>` +
		`<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>` +
		`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
		`<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>` +
		`<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>` +
		`</styleSheet>`
)
