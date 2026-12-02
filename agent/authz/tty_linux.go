// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

//go:build linux

package authz

import (
	"syscall"
	"unsafe"
)

// isTerminal reports whether fd is a terminal (TCGETS succeeds). Unlike a
// character-device check it is false for /dev/null.
func isTerminal(fd uintptr) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}
