// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

//go:build !linux && !darwin && !freebsd

package authz

// isTerminal is conservative on other platforms: it never reports a terminal,
// so network scanning there needs --i-am-authorised.
func isTerminal(uintptr) bool { return false }
