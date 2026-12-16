// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// CSV writing for the sample-data exports, with the same rules as ingest
// (export/export.go): RFC 4180 quoting and spreadsheet formula neutralising.

/** Prefixes a cell starting with = + - @ tab or CR with a single quote so spreadsheets show it as text. */
export function safeCell(value: string): string {
  return /^[=+\-@\t\r]/.test(value) ? `'${value}` : value
}

function quote(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value
}

/** Rows to CSV text (CRLF line ends, header first). */
export function toCsv(header: string[], rows: string[][]): string {
  return [header, ...rows.map((r) => r.map(safeCell))].map((r) => r.map(quote).join(',')).join('\r\n') + '\r\n'
}
