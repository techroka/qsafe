// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package authz

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestDBPostgresIsOffByDefaultAndNeedsTargets(t *testing.T) {
	if _, err := BuildPlan(Flags{DBPostgresTargets: []string{"db.example.test:5432"}}); err == nil || !strings.Contains(err.Error(), "add -enable-db-postgres") {
		t.Fatalf("targets without the enable flag: %v", err)
	}
	if _, err := BuildPlan(Flags{EnableDBPostgres: true}); err == nil || !strings.Contains(err.Error(), "explicit target list") {
		t.Fatalf("enable flag without targets: %v", err)
	}
	p := mustPlan(t, Flags{EnableDBPostgres: true, DBPostgresTargets: []string{"db.example.test:5432", "192.0.2.7:6432", "db.example.test:5432"}})
	if p.Empty() || !reflect.DeepEqual(p.DBPostgresTargets, []string{"db.example.test:5432", "192.0.2.7:6432"}) {
		t.Fatalf("plan %+v", p)
	}
}

func TestDBPostgresTargetsAreHostPortOnly(t *testing.T) {
	for _, bad := range []string{"db.example.test", "postgres://u:pw@db.example.test:5432/x", "u@db.example.test:5432", "db.example.test:0",
		"db.example.test:99999", "db.example.test:pg", "-h:5432", "db example:5432", ":5432", "host=db port=5432"} {
		if _, err := BuildPlan(Flags{EnableDBPostgres: true, DBPostgresTargets: []string{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	mustPlan(t, Flags{EnableDBPostgres: true, DBPostgresTargets: []string{"[2001:db8::7]:5432", "localhost:5432"}})
}

func TestDBPostgresIsConfirmedAndAudited(t *testing.T) {
	p := Plan{DBPostgresTargets: []string{"db.example.test:5432"}}
	g, logPath := testGate(t)
	var out bytes.Buffer
	g.In, g.Out, g.IsTTY = strings.NewReader("yes\n"), &out, func() bool { return true }
	gr, err := g.Authorise(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "log in to these PostgreSQL servers") || !strings.Contains(out.String(), "db.example.test:5432") {
		t.Fatalf("prompt did not name the database targets:\n%s", out.String())
	}
	if !reflect.DeepEqual(gr.DBPostgresTargets(), p.DBPostgresTargets) {
		t.Fatalf("grant %v", gr.DBPostgresTargets())
	}
	f, _ := os.Open(logPath)
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("no audit line")
	}
	var rec AuditRecord
	json.Unmarshal(sc.Bytes(), &rec)
	if rec.Scanner != ScannerDBPostgres || !reflect.DeepEqual(rec.Targets, p.DBPostgresTargets) || rec.AuthorisedBy != MethodInteractive {
		t.Fatalf("audit %+v", rec)
	}

	// Not confirmed: nothing granted.
	g2, _ := testGate(t)
	g2.In, g2.IsTTY = strings.NewReader("no\n"), func() bool { return true }
	if _, err := g2.Authorise(p); err == nil {
		t.Fatal("unconfirmed database scan was granted")
	}
	var nilGrant *Grant
	if nilGrant.DBPostgresTargets() != nil {
		t.Fatal("nil grant permits database targets")
	}
	if len((&Grant{}).DBPostgresTargets()) != 0 {
		t.Fatal("zero grant permits database targets")
	}
}
