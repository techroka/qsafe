// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Command qsafe is the QSafe CLI: qsafe <tool> <command> [flags].
//
//	qsafe agent   identity | scan | submit
//	qsafe ingest  serve | register-agent | blob-get
//	qsafe migrate up | down | status
//	qsafe crypto  check | status | encrypt-existing | decrypt-all | rotate-kek | rewrap | set-min-version
//	qsafe report  export | cbom | triage | history | notify-test
//	qsafe export  cbom | assets
package main

import (
	"fmt"
	"os"
	"strings"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type tool struct {
	run   func(args []string) error
	usage func()
}

var toolset = map[string]tool{
	"agent":   {runAgent, agentUsage},
	"ingest":  {runIngest, ingestUsage},
	"migrate": {runMigrate, migrateUsage},
	"crypto":  {runCrypto, cryptoUsage},
	"report":  {runReport, reportUsage},
	"export":  {runExport, exportUsage},
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	name := os.Args[1]
	switch name {
	case "-h", "--help", "help":
		usage()
		return
	case "version", "-version", "--version":
		fmt.Println(version)
		return
	}
	t, ok := toolset[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "qsafe: unknown tool %q\n\n", name)
		usage()
		os.Exit(2)
	}
	if err := t.run(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "qsafe %s: %v\n", name, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: qsafe <tool> <command> [flags]\n\ntools:")
	for _, n := range []string{"agent", "ingest", "migrate", "crypto", "report", "export"} {
		toolset[n].usage()
	}
	fmt.Fprintln(os.Stderr, "\nqsafe version   print the build version")
}

// dispatch runs the subcommand named by args[0] from cmds.
func dispatch(args []string, cmds map[string]func([]string) error, usage func()) error {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage:")
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stderr, "usage:")
		usage()
		return nil
	}
	fn, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\nusage:\n", args[0])
		usage()
		os.Exit(2)
	}
	return fn(args[1:])
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }
