// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 Shaun Murphy

//go:build darwin || freebsd || netbsd || openbsd

package main

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// readARPTable returns the client's current IPv4 neighbor table from the
// routing socket, the same source arp(8) reads. A missing or unreadable table
// only removes MAC hints; it never fails an operation. The routing socket is
// used instead of running arp(8), whose output was observed to be empty when
// launched from some parent processes on macOS.
func readARPTable(context.Context) ([]arpEntry, error) {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBType(syscall.NET_RT_FLAGS), syscall.RTF_LLINFO)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	var entries []arpEntry
	for _, message := range messages {
		routeMessage, ok := message.(*route.RouteMessage)
		if !ok || len(routeMessage.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		destination, ok := routeMessage.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		link, ok := routeMessage.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
		if !ok || len(link.Addr) != 6 {
			continue
		}
		mac, ok := normalizeMAC(net.HardwareAddr(link.Addr).String())
		if !ok {
			continue
		}
		entries = append(entries, arpEntry{addr: netip.AddrFrom4(destination.IP), mac: mac})
	}
	return entries, nil
}
