// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package netpolicy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// allowed lists the only non-test files that may open outbound connections,
// and why. Adding a file here needs review: QSafe must not phone home.
var allowed = map[string]string{
	"agent/agent.go":           "Submit: POSTs the signed job to the operator-configured ingest URL",
	"blob/blob.go":             "S3 client for the operator-configured object store (ingest side)",
	"store/store.go":           "Postgres pool for the operator-configured QSAFE_DATABASE_URL (ingest side)",
	"cmd/qsafe/migrate.go":     "Postgres pool for the operator-configured QSAFE_DATABASE_URL (migrations)",
	"agent/dbscan/postgres.go": "PostgreSQL collector: logs in only to servers the network-scanning gate granted (agent/authz)",
	"crypto/openbao/client.go": "OpenBao Transit client for the operator-configured QSAFE_OPENBAO_ADDR (encryption at rest)",
	"notify/webhook.go":        "finding notifications: POST to the operator-configured QSAFE_NOTIFY_WEBHOOK_URLS only (off by default)",
	"notify/smtp.go":           "finding notifications: e-mail via the operator-configured QSAFE_NOTIFY_SMTP_ADDR only (off by default)",
}

// outbound lists, per import path, the identifiers that create outbound
// connections. An empty set means the import itself is not allowed.
var outbound = map[string]map[string]bool{
	"net/http": {
		"Get": true, "Post": true, "PostForm": true, "Head": true,
		"NewRequest": true, "NewRequestWithContext": true,
		"Client": true, "DefaultClient": true, "Transport": true, "DefaultTransport": true,
	},
	"net": {
		"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true,
		"DialUnix": true, "Dialer": true,
	},
	"crypto/tls": {"Dial": true, "DialWithDialer": true, "Dialer": true},
	// Database drivers open connections too.
	"github.com/jackc/pgx/v5":         {"Connect": true, "ConnectConfig": true},
	"github.com/jackc/pgx/v5/pgxpool": {"New": true, "NewWithConfig": true},
	"github.com/jackc/pgx/v5/pgconn":  {"Connect": true, "ConnectConfig": true},
	"net/smtp":                        {},
	"net/rpc":                         {},
	"net/rpc/jsonrpc":                 {},
}

// violations returns "file:line: pkg.Ident" for each outbound use in f.
func violations(fset *token.FileSet, f *ast.File) []string {
	var out []string
	names := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		idents, watched := outbound[path]
		if !watched {
			continue
		}
		pos := fset.Position(imp.Pos())
		name := filepath.Base(path)
		if v := name; len(v) > 1 && v[0] == 'v' && strings.Trim(v[1:], "0123456789") == "" {
			name = filepath.Base(filepath.Dir(path)) // a major-version suffix: github.com/jackc/pgx/v5 is package pgx
		}
		if imp.Name != nil {
			name = imp.Name.Name
		}
		switch {
		case len(idents) == 0:
			out = append(out, pos.String()+": import "+path)
		case name == ".":
			out = append(out, pos.String()+": dot import of "+path)
		case name != "_":
			names[name] = path
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Obj != nil { // id.Obj != nil: a local variable, not a package
			return true
		}
		if path, ok := names[id.Name]; ok && outbound[path][sel.Sel.Name] {
			out = append(out, fset.Position(sel.Pos()).String()+": "+path+"."+sel.Sel.Name)
		}
		return true
	})
	return out
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

var skipDirs = map[string]bool{".git": true, ".cache": true, "web": true, "node_modules": true, "testdata": true, "bin": true, ".e2e": true, ".data": true}

// TestOutboundNetworkCodeIsAllowListed parses every non-test Go file in the
// module and fails on outbound network use outside the allow-list.
func TestOutboundNetworkCodeIsAllowListed(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	seen := map[string]bool{}
	var bad []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		v := violations(fset, f)
		if len(v) == 0 {
			return nil
		}
		seen[rel] = true
		if _, ok := allowed[rel]; !ok {
			bad = append(bad, v...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("outbound network use outside the reviewed allow-list: %s", b)
	}
	if len(bad) > 0 {
		t.Log("QSafe output stays local by default. If this new outbound call is intended, review it and add the file to `allowed` in internal/netpolicy/netpolicy_test.go with a reason.")
	}
	for f := range allowed {
		if !seen[f] {
			t.Errorf("allow-list entry %s has no outbound use any more (or was moved); remove or update it", f)
		}
	}
}

// TestDetector makes sure the checker itself catches the patterns it claims to.
func TestDetector(t *testing.T) {
	src := `package x
import (
	"context"
	h "net/http"
	"net"
	"crypto/tls"
	_ "net/smtp"
)
func f(ctx context.Context) {
	h.Get("http://example.test")
	_, _ = h.NewRequestWithContext(ctx, "GET", "http://example.test", nil)
	c := &h.Client{}
	_ = c
	net.Dial("tcp", "example.test:80")
	var d net.Dialer
	_ = d
	tls.Dial("tcp", "example.test:443", nil)
	_ = h.StatusOK
	_ = net.ParseIP("127.0.0.1")
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(violations(fset, f), "\n")
	for _, want := range []string{"import net/smtp", "net/http.Get", "net/http.NewRequestWithContext", "net/http.Client", "net.Dial", "net.Dialer", "crypto/tls.Dial"} {
		if !strings.Contains(got, want) {
			t.Errorf("detector missed %s; got:\n%s", want, got)
		}
	}
	for _, notWant := range []string{"StatusOK", "ParseIP"} {
		if strings.Contains(got, notWant) {
			t.Errorf("detector flagged harmless %s", notWant)
		}
	}
}
