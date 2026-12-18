// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"

	"qsafe/export/cbomsheet"
	"qsafe/job"
	"qsafe/normaliser"
)

func exportUsage() {
	fmt.Fprintln(os.Stderr, `  qsafe export cbom [-assets FILE] [-out FILE] JOB_OR_CBOM.json...   write the CBOM sheet as CSV (XLSX when FILE ends in .xlsx)
  qsafe export assets [-out FILE] JOB_OR_CBOM.json...                write a starter assets file to fill in`)
}

func runExport(args []string) error {
	return dispatch(args, map[string]func([]string) error{
		"cbom":   cmdExportCBOM,
		"assets": cmdExportAssets,
	}, exportUsage)
}

func cmdExportCBOM(args []string) error {
	fs := flag.NewFlagSet("export cbom", flag.ExitOnError)
	assetsPath := fs.String("assets", "", "assets file (JSON) with the columns a scan cannot know; see 'qsafe export assets'")
	out := fs.String("out", "", "file to write: XLSX when it ends in .xlsx, otherwise CSV (default stdout, CSV)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: qsafe export cbom [-assets FILE] [-out FILE] JOB_OR_CBOM.json...")
		fmt.Fprintln(os.Stderr, "\nInputs are job files from 'qsafe agent scan -out' or CycloneDX CBOM JSON.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	boms, err := loadBOMs(fs.Args())
	if err != nil {
		return err
	}
	assets := map[string]cbomsheet.Asset{}
	if *assetsPath != "" {
		data, err := os.ReadFile(*assetsPath)
		if err != nil {
			return err
		}
		if assets, err = cbomsheet.ParseAssets(data); err != nil {
			return err
		}
	}
	if *assetsPath != "" {
		warned := map[string]bool{}
		for _, b := range boms {
			n := cbomsheet.AssetName(b)
			if _, ok := assets[n]; !ok && !warned[n] {
				warned[n] = true
				fmt.Fprintf(os.Stderr, "warning: %q is not in %s; its Komponen columns stay empty\n", n, *assetsPath)
			}
		}
	}
	rows := cbomsheet.Rows(boms, assets)
	write := cbomsheet.WriteCSV
	if strings.HasSuffix(strings.ToLower(*out), ".xlsx") {
		write = cbomsheet.WriteXLSX
	}
	return writeOut(*out, false, func(w io.Writer) error { return write(w, rows) }, fmt.Sprintf("%d rows", len(rows)))
}

func cmdExportAssets(args []string) error {
	fs := flag.NewFlagSet("export assets", flag.ExitOnError)
	out := fs.String("out", "", "JSON file to write (default stdout); an existing file is not overwritten")
	fs.Parse(args)
	boms, err := loadBOMs(fs.Args())
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for _, b := range boms {
		names[cbomsheet.AssetName(b)] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	tmpl := map[string]cbomsheet.Asset{}
	for i, n := range sorted {
		tmpl[n] = cbomsheet.Asset{No: fmt.Sprintf("1.%d", i+1), Name: n}
	}
	data, err := json.MarshalIndent(tmpl, "", "  ")
	if err != nil {
		return err
	}
	return writeOut(*out, true, func(w io.Writer) error {
		_, err := w.Write(append(data, '\n'))
		return err
	}, fmt.Sprintf("%d assets", len(sorted)))
}

// writeOut writes to path, or stdout when empty; keep refuses to replace an existing file.
func writeOut(path string, keep bool, write func(io.Writer) error, summary string) error {
	if path == "" {
		return write(os.Stdout)
	}
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if keep {
		flags = os.O_CREATE | os.O_WRONLY | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists; edit it or choose another -out", path)
	}
	if err != nil {
		return err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%s)\n", path, summary)
	return nil
}

// loadBOMs reads scan jobs (normalised here, offline) and CycloneDX CBOMs.
func loadBOMs(paths []string) ([]*normaliser.BOM, error) {
	if len(paths) == 0 {
		return nil, errors.New("no input files; pass job files from 'qsafe agent scan -out' or CBOM JSON")
	}
	var boms []*normaliser.BOM
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var head struct {
			Schema    string `json:"schema"`
			BOMFormat string `json:"bomFormat"`
		}
		if err := json.Unmarshal(data, &head); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		switch {
		case head.Schema == job.SchemaVersion:
			var j job.ScanJob
			if err := json.Unmarshal(data, &j); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			b, notes, err := normaliser.FromJob(&j)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			for _, n := range notes {
				fmt.Fprintf(os.Stderr, "%s: %s\n", p, n)
			}
			boms = append(boms, b)
		case head.BOMFormat == normaliser.BOMFormat:
			var b normaliser.BOM
			if err := json.Unmarshal(data, &b); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			boms = append(boms, &b)
		default:
			return nil, fmt.Errorf("%s: neither a QSafe scan job nor a CycloneDX BOM", p)
		}
	}
	return boms, nil
}
