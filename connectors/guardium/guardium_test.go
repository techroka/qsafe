// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package guardium

import (
	"context"
	"errors"
	"testing"

	"qsafe/job"
)

func TestStubNotConfigured(t *testing.T) {
	var c Connector = Stub{}
	if _, err := c.Fetch(context.Background(), job.AssetContext{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("got %v", err)
	}
}
