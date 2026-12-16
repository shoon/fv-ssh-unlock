// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 Shaun Murphy

//go:build linux

package main

import (
	"context"
	"os"
)

// readARPTable returns the client's current IPv4 neighbor table. A missing or
// unreadable table only removes MAC hints; it never fails an operation.
func readARPTable(context.Context) ([]arpEntry, error) {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	return parseARPTable(string(data)), nil
}
