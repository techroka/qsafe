// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package netpolicy holds a test that keeps QSafe's outbound network code
// reviewable: any non-test Go file that makes outbound connections must be on
// an explicit allow-list. QSafe output stays local by default; the only
// allowed outbound paths are listed in netpolicy_test.go.
package netpolicy
