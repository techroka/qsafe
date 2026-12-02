// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package nacsa

import (
	"encoding/json"
	"testing"
)

func TestSchemaIsValidJSON(t *testing.T) {
	var v map[string]any
	if err := json.Unmarshal(SchemaJSON, &v); err != nil {
		t.Fatal(err)
	}
	if v["title"] == nil {
		t.Fatal("missing title")
	}
}
