// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package blob

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLocalRoundTrip(t *testing.T) {
	l := Local{Dir: t.TempDir()}
	uri, err := l.Put(context.Background(), "jobs/a/b.json", []byte(`{"x":1}`), "application/json")
	if err != nil || !strings.HasPrefix(uri, "file://") {
		t.Fatalf("put: %v %s", err, uri)
	}
	got, err := l.Get(context.Background(), "jobs/a/b.json")
	if err != nil || string(got) != `{"x":1}` {
		t.Fatalf("get: %v %s", err, got)
	}
	if _, err := l.Put(context.Background(), "../escape", nil, ""); err == nil {
		t.Fatal("expected traversal rejection")
	}
}

// TestS3SignedRequests exercises the client against a fake S3 that checks the
// SigV4 header shape and stores objects in memory.
func TestS3SignedRequests(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	bucket := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AK/20261202/us-east-1/s3/aws4_request") || !strings.Contains(auth, "Signature=") {
			http.Error(w, "bad auth "+auth, 403)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/qsafe" && r.Method == http.MethodHead:
			if !bucket {
				w.WriteHeader(404)
			}
		case r.URL.Path == "/qsafe" && r.Method == http.MethodPut:
			bucket = true
		case r.Method == http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = b
		case r.Method == http.MethodGet:
			b, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Write(b)
		}
	}))
	defer srv.Close()
	s := &S3{Endpoint: srv.URL, Bucket: "qsafe", AccessKey: "AK", SecretKey: "SK", now: func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }}
	ctx := context.Background()
	if err := s.EnsureBucket(ctx); err != nil {
		t.Fatal(err)
	}
	uri, err := s.Put(ctx, "jobs/ag_1/job_1.json", []byte("payload"), "application/json")
	if err != nil || uri != "s3://qsafe/jobs/ag_1/job_1.json" {
		t.Fatalf("put %v %s", err, uri)
	}
	got, err := s.Get(ctx, "jobs/ag_1/job_1.json")
	if err != nil || string(got) != "payload" {
		t.Fatalf("get %v %q", err, got)
	}
}
