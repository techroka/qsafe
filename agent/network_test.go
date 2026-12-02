// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package agent

import (
	"context"
	"path/filepath"
	"testing"

	"qsafe/agent/authz"
	"qsafe/job"
)

// TestNetworkScannersRunOnlyWhenGranted: Zeek import runs for a grant issued
// by the authorisation gate, and the job carries the audited job id.
func TestNetworkScannersRunOnlyWhenGranted(t *testing.T) {
	base := Options{Root: t.TempDir(), SkipSyft: true, SkipCBOMKit: true}
	run := func(o Options) map[string]bool {
		t.Helper()
		j, err := BuildJob(context.Background(), "ag_test", o)
		if err != nil {
			t.Fatal(err)
		}
		tools := map[string]bool{}
		for _, out := range j.ToolOutputs {
			tools[out.Tool] = true
		}
		if o.JobID != "" && j.JobID != o.JobID {
			t.Fatalf("job id %s, want %s", j.JobID, o.JobID)
		}
		return tools
	}
	if got := run(base); got[job.ToolZeekSSL] || got[job.ToolTestSSL] {
		t.Fatalf("network scanners ran without a grant: %v", got)
	}
	o := base
	o.Network = &authz.Grant{} // forged zero grant permits nothing
	if got := run(o); got[job.ToolZeekSSL] {
		t.Fatalf("zero grant ran zeek: %v", got)
	}

	plan, err := authz.BuildPlan(authz.Flags{EnableZeek: true, ZeekLogDir: "../testdata/zeek", ZeekScope: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := authz.Gate{IAmAuthorised: true, AuditLog: filepath.Join(t.TempDir(), "audit.log"), JobID: "job-fixed"}.Authorise(plan)
	if err != nil {
		t.Fatal(err)
	}
	o.Network, o.JobID = grant, "job-fixed"
	if got := run(o); !got[job.ToolZeekSSL] || !got[job.ToolZeekX509] {
		t.Fatalf("granted zeek import did not run: %v", got)
	}
}
