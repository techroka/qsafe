// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package guardium is an OPTIONAL connector stub for IBM Guardium data
// sources. It is not required by any QSafe component and does nothing until
// someone implements it against a real, licensed Guardium deployment.
package guardium

import (
	"context"
	"errors"

	"qsafe/job"
)

// ErrNotConfigured is returned by every method of the stub.
var ErrNotConfigured = errors.New("guardium connector not configured")

// Connector imports crypto findings from an external Guardium source.
type Connector interface {
	// Fetch returns findings for the given asset context.
	Fetch(ctx context.Context, asset job.AssetContext) ([]job.Finding, error)
}

// Stub implements Connector and always returns ErrNotConfigured.
type Stub struct{}

func (Stub) Fetch(context.Context, job.AssetContext) ([]job.Finding, error) {
	return nil, ErrNotConfigured
}
