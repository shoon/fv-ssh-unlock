// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 Shaun Murphy

//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package main

import (
	"context"
	"os/exec"
	"time"
)

// readARPTable returns the client's current IPv4 neighbor table from
// "arp -a". A missing or unreadable table only removes MAC hints; it never
// fails an operation.
func readARPTable(ctx context.Context) ([]arpEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "arp", "-a").Output() // #nosec G204 -- fixed program and arguments.
	return parseARPTable(string(out)), err
}
