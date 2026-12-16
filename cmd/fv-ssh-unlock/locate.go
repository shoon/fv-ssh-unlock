// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 Shaun Murphy

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/shoon/fv-ssh-unlock/internal/config"
	"github.com/shoon/fv-ssh-unlock/internal/securefs"
	"github.com/shoon/fv-ssh-unlock/pkg/fvcore"
)

// A Mac at the FileVault screen does not advertise Bonjour, so a .local name
// stops resolving, and a DHCP lease can move it to a new address. Locating
// finds the device again by the only property that proves its identity: an
// SSH server presenting a host key pinned for that device. MAC addresses from
// the local ARP table and the configured host only decide which addresses are
// probed first; an optional IPv4 range is swept when they do not lead to it.
// Every probe is the password-free handshake used by scan, and the later
// unlock connection re-verifies the key against the device's pinned entry.

const (
	defaultLocateTimeout     = 3 * time.Second
	defaultLocateConcurrency = 256
)

// errNoPinnedHostKey means the device has no enrolled key to search for.
var errNoPinnedHostKey = errors.New("no pinned host key")

// notLocatedError reports that no probed address presented a pinned key. The
// notes describe addresses that answered with some other key, which is the
// evidence an operator needs when a hint (such as a MAC address) is right but
// the key is not.
type notLocatedError struct {
	device string
	tried  []string
	notes  []string
}

func (e *notLocatedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "could not locate %s: no address presented its pinned host key (tried %s)", e.device, strings.Join(e.tried, ", "))
	for _, note := range e.notes {
		b.WriteString("; ")
		b.WriteString(note)
	}
	return b.String()
}

type arpEntry struct {
	addr netip.Addr
	mac  net.HardwareAddr
}

type locateResult struct {
	endpoint    string
	via         string
	fingerprint string
}

type locator struct {
	knownHostsPath string
	timeout        time.Duration
	concurrency    int
	probe          func(ctx context.Context, endpoint string, timeout time.Duration) (scanFinding, bool)
	sweep          func(ctx context.Context, addresses []netip.Addr, port int, timeout time.Duration, concurrency int) ([]scanFinding, error)
	readARP        func(ctx context.Context) ([]arpEntry, error)

	mu    sync.Mutex
	cache map[string]string
}

func newLocator(knownHosts string, timeout time.Duration) *locator {
	if timeout <= 0 {
		timeout = defaultLocateTimeout
	}
	return &locator{
		knownHostsPath: knownHosts,
		timeout:        timeout,
		concurrency:    defaultLocateConcurrency,
		probe: func(ctx context.Context, endpoint string, timeout time.Duration) (scanFinding, bool) {
			return probeScanEndpoint(ctx, endpoint, defaultScanUser, timeout)
		},
		sweep: func(ctx context.Context, addresses []netip.Addr, port int, timeout time.Duration, concurrency int) ([]scanFinding, error) {
			return collectActiveScan(ctx, addresses, port, defaultScanUser, timeout, concurrency, nil)
		},
		readARP: readARPTable,
		cache:   make(map[string]string),
	}
}

// pinnedFingerprints returns the SHA256 fingerprints pinned for the device's
// configured endpoint.
func (l *locator) pinnedFingerprints(device config.Device) (map[string]bool, error) {
	data, err := securefs.ReadPrivate(l.knownHostsPath, "known_hosts", maxKnownHostsSize)
	if os.IsNotExist(err) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	pinned := make(map[string]bool)
	for fingerprint := range matchPinnedTargetNames(data, []config.Device{device}) {
		pinned[fingerprint] = true
	}
	return pinned, nil
}

// locate returns an endpoint that currently presents one of the device's
// pinned host keys.
func (l *locator) locate(ctx context.Context, device config.Device) (locateResult, error) {
	pinned, err := l.pinnedFingerprints(device)
	if err != nil {
		return locateResult{}, fmt.Errorf("read pinned host keys: %w", err)
	}
	if len(pinned) == 0 {
		return locateResult{}, fmt.Errorf("%w for %s", errNoPinnedHostKey, device.Name)
	}
	macs, err := device.MACAddresses()
	if err != nil {
		return locateResult{}, err
	}
	port := device.Port
	if port == 0 {
		port = 22
	}
	portText := strconv.Itoa(port)

	tried := make(map[string]bool)
	report := &notLocatedError{device: device.Name}
	try := func(endpoint, via string) (locateResult, bool) {
		if tried[endpoint] {
			return locateResult{}, false
		}
		tried[endpoint] = true
		report.tried = append(report.tried, via)
		finding, open := l.probe(ctx, endpoint, l.timeout)
		if !open || finding.fingerprint == "" {
			return locateResult{}, false
		}
		if pinned[finding.fingerprint] {
			return locateResult{endpoint: endpoint, via: via, fingerprint: finding.fingerprint}, true
		}
		report.notes = append(report.notes, fmt.Sprintf("%s presented unpinned %s %s", endpoint, finding.keyType, finding.fingerprint))
		return locateResult{}, false
	}
	found := func(result locateResult) (locateResult, error) {
		l.mu.Lock()
		l.cache[device.Name] = result.endpoint
		l.mu.Unlock()
		return result, nil
	}
	tryMACs := func(label string) (locateResult, bool) {
		if len(macs) == 0 {
			return locateResult{}, false
		}
		entries, err := l.readARP(ctx)
		if err != nil && len(entries) == 0 {
			return locateResult{}, false
		}
		for _, entry := range entries {
			if !macListContains(macs, entry.mac) {
				continue
			}
			endpoint := net.JoinHostPort(entry.addr.String(), portText)
			if result, ok := try(endpoint, fmt.Sprintf("%s %s (%s)", label, entry.mac, entry.addr)); ok {
				return result, true
			}
		}
		return locateResult{}, false
	}

	l.mu.Lock()
	cached := l.cache[device.Name]
	l.mu.Unlock()
	if cached != "" {
		if result, ok := try(cached, "last located address "+cached); ok {
			return found(result)
		}
	}
	configured := deviceEndpoint(device)
	if result, ok := try(configured, "configured host "+configured); ok {
		return found(result)
	}
	if result, ok := tryMACs("MAC"); ok {
		return found(result)
	}
	if err := ctx.Err(); err != nil {
		return locateResult{}, err
	}

	if device.LocateCIDR != "" {
		prefix, err := config.ParseLocateCIDR(device.LocateCIDR)
		if err != nil {
			return locateResult{}, err
		}
		addresses, err := expandScanCIDRs([]string{prefix.String()})
		if err != nil {
			return locateResult{}, err
		}
		report.tried = append(report.tried, "sweep of "+prefix.String())
		findings, err := l.sweep(ctx, addresses, port, l.timeout, l.concurrency)
		if err != nil {
			return locateResult{}, err
		}
		// A Wi-Fi Mac in power save can miss a short probe while the first ARP
		// request is still unanswered. The sweep itself refreshes the ARP table,
		// so probe once more every address that now has a neighbor entry but did
		// not answer SSH.
		answered := make(map[netip.Addr]bool, len(findings))
		for _, finding := range findings {
			answered[finding.address] = true
		}
		neighbors, _ := l.readARP(ctx)
		hinted := make(map[netip.Addr]net.HardwareAddr)
		var retry []netip.Addr
		for _, entry := range neighbors {
			if !prefix.Contains(entry.addr) {
				continue
			}
			if macListContains(macs, entry.mac) {
				hinted[entry.addr] = entry.mac
			}
			if !answered[entry.addr] {
				answered[entry.addr] = true
				retry = append(retry, entry.addr)
			}
		}
		if len(retry) > 0 {
			sort.Slice(retry, func(i, j int) bool { return retry[i].Compare(retry[j]) < 0 })
			more, err := l.sweep(ctx, retry, port, l.timeout, l.concurrency)
			if err != nil {
				return locateResult{}, err
			}
			findings = append(findings, more...)
		}
		var matches []scanFinding
		for _, finding := range findings {
			if pinned[finding.fingerprint] {
				matches = append(matches, finding)
			}
		}
		if len(matches) > 0 {
			sort.SliceStable(matches, func(i, j int) bool { return matches[i].address.Compare(matches[j].address) < 0 })
			match := matches[0]
			endpoint := net.JoinHostPort(match.address.String(), portText)
			return found(locateResult{endpoint: endpoint, via: "sweep of " + prefix.String(), fingerprint: match.fingerprint})
		}
		for _, finding := range findings {
			endpoint := net.JoinHostPort(finding.address.String(), portText)
			if mac, ok := hinted[finding.address]; ok && finding.fingerprint != "" && !tried[endpoint] {
				report.notes = append(report.notes, fmt.Sprintf("%s (MAC %s) presented unpinned %s %s", endpoint, mac, finding.keyType, finding.fingerprint))
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return locateResult{}, err
	}
	return locateResult{}, report
}

func macListContains(list []net.HardwareAddr, mac net.HardwareAddr) bool {
	for _, candidate := range list {
		if strings.EqualFold(candidate.String(), mac.String()) {
			return true
		}
	}
	return false
}

var (
	arpIPv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	arpMACPattern  = regexp.MustCompile(`(?i)\b[0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5}\b`)
)

// parseARPTable accepts Linux /proc/net/arp, Windows "arp -a", and BSD
// "arp -an" text. BSD output drops leading zeros ("3:aa"), so octets are
// normalized before comparison.
func parseARPTable(text string) []arpEntry {
	var entries []arpEntry
	for _, line := range strings.Split(text, "\n") {
		ipText := arpIPv4Pattern.FindString(line)
		macText := arpMACPattern.FindString(line)
		if ipText == "" || macText == "" {
			continue
		}
		addr, err := netip.ParseAddr(ipText)
		if err != nil || !addr.Is4() {
			continue
		}
		mac, ok := normalizeMAC(macText)
		if !ok {
			continue
		}
		entries = append(entries, arpEntry{addr: addr, mac: mac})
	}
	return entries
}

func normalizeMAC(text string) (net.HardwareAddr, bool) {
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return nil, false
	}
	allZero := true
	for i, part := range parts {
		if len(part) == 1 {
			parts[i] = "0" + part
		}
		if parts[i] != "00" {
			allZero = false
		}
	}
	if allZero {
		return nil, false
	}
	mac, err := net.ParseMAC(strings.Join(parts, ":"))
	if err != nil {
		return nil, false
	}
	return mac, true
}

// locatingClient routes unlock and status calls for devices with locate hints
// to the address where their pinned host key currently answers. The host-key
// callback for that connection checks the key against the device's configured
// endpoint, not the dialed address, so an address change never weakens
// pinning and never enrolls a key.
type locatingClient struct {
	base    *fvcore.RealSSHClient
	devices map[string]config.Device
	locator *locator
	out     io.Writer

	mu        sync.Mutex
	announced map[string]string
}

func newLocatingClient(base *fvcore.RealSSHClient, devices []config.Device, loc *locator, out io.Writer) daemonSSHClient {
	if base.InsecureIgnoreHostKey || base.HostKeyCallback == nil || loc == nil {
		return base
	}
	byEndpoint := make(map[string]config.Device)
	for _, device := range devices {
		if device.LocateEnabled() {
			byEndpoint[deviceEndpoint(device)] = device
		}
	}
	if len(byEndpoint) == 0 {
		return base
	}
	return &locatingClient{base: base, devices: byEndpoint, locator: loc, out: out, announced: make(map[string]string)}
}

func (c *locatingClient) target(ctx context.Context, host string) (*fvcore.RealSSHClient, string, error) {
	device, ok := c.devices[host]
	if !ok {
		return c.base, host, nil
	}
	result, err := c.locator.locate(ctx, device)
	if errors.Is(err, errNoPinnedHostKey) {
		// Nothing to search for: keep the original behavior, which fails closed
		// on the unknown key at the configured endpoint.
		return c.base, host, nil
	}
	if err != nil {
		return nil, "", err
	}
	if result.endpoint == host {
		return c.base, host, nil
	}
	c.mu.Lock()
	if c.announced[device.Name] != result.endpoint {
		c.announced[device.Name] = result.endpoint
		terminalWritef(c.out, "Located %s at %s (%s); its pinned host key %s answered there.\n",
			terminalSafeInline(device.Name), terminalSafeInline(result.endpoint), terminalSafeInline(result.via), terminalSafeInline(result.fingerprint))
	}
	c.mu.Unlock()
	return c.bindIdentity(host), result.endpoint, nil
}

// bindIdentity returns a copy of the base client whose host-key callback
// always verifies against identity, whatever address is dialed.
func (c *locatingClient) bindIdentity(identity string) *fvcore.RealSSHClient {
	bound := *c.base
	verify := c.base.HostKeyCallback
	bound.HostKeyCallback = func(_ string, remote net.Addr, key ssh.PublicKey) error {
		return verify(identity, remote, key)
	}
	return &bound
}

func (c *locatingClient) AnalyzePrompt(ctx context.Context, host, user, password, successMsg string) (fvcore.DeviceStatus, string, error) {
	client, endpoint, err := c.target(ctx, host)
	if err != nil {
		return fvcore.StatusUnknown, "", err
	}
	return client.AnalyzePrompt(ctx, endpoint, user, password, successMsg)
}

func (c *locatingClient) ProbeStatus(ctx context.Context, host, user string) (fvcore.DeviceStatus, string, error) {
	client, endpoint, err := c.target(ctx, host)
	if err != nil {
		return fvcore.StatusUnknown, "", err
	}
	return client.ProbeStatus(ctx, endpoint, user)
}

// locatingClientFor wraps base for the selected devices using the command's
// --locate-timeout flag.
func locatingClientFor(cmd *cobra.Command, base *fvcore.RealSSHClient, devices []config.Device) (daemonSSHClient, error) {
	timeout, _ := cmd.Flags().GetDuration("locate-timeout")
	if timeout <= 0 {
		return nil, errors.New("--locate-timeout must be greater than zero")
	}
	path, err := knownHostsPath()
	if err != nil {
		return nil, err
	}
	return newLocatingClient(base, devices, newLocator(path, timeout), os.Stderr), nil
}

const locateLongHelp = `Find where configured devices currently answer SSH, without sending a
password or offering a private key.

A device is found only at an address whose SSH server presents a host key
already pinned for that device. The configured host is tried first, then
addresses whose ARP entry matches one of the device's MAC address hints, then,
if the device has a locate CIDR, every address in that range. MAC addresses,
names, and Bonjour are only hints; the pinned key is the identity.

unlock and status use the same search automatically for devices with MAC
address hints or a locate CIDR, so a Mac whose DHCP address changed, or whose
.local name stopped resolving at the FileVault screen, is still reached.`

func newLocateCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "locate [name...]",
		Short: "Find configured devices by their pinned SSH host key without sending credentials",
		Long:  locateLongHelp,
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			all, _ := cmd.Flags().GetBool("all")
			if all && len(args) > 0 {
				return errors.New("--all cannot be combined with device names")
			}
			if !all && len(args) == 0 {
				return errors.New("specify at least one device name or use --all")
			}
			timeout, _ := cmd.Flags().GetDuration("locate-timeout")
			if timeout <= 0 {
				return errors.New("--locate-timeout must be greater than zero")
			}
			store, err := configStore()
			if err != nil {
				return err
			}
			devices, err := store.Load()
			if err != nil {
				return err
			}
			if !all {
				devices, err = selectConfiguredDevices(devices, args)
				if err != nil {
					return err
				}
			}
			path, err := knownHostsPath()
			if err != nil {
				return err
			}
			return runLocate(cmd.Context(), cmd.OutOrStdout(), newLocator(path, timeout), devices)
		},
	}
	cmd.Flags().Bool("all", false, "Locate every configured device")
	cmd.Flags().Duration("locate-timeout", defaultLocateTimeout, "TCP and SSH timeout per probed address")
	return cmd
}

func runLocate(ctx context.Context, out io.Writer, loc *locator, devices []config.Device) error {
	var failed []string
	for _, device := range devices {
		result, err := loc.locate(ctx, device)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			terminalWritef(out, "%s: not found: %s\n", terminalSafeInline(device.Name), terminalSafeInline(err.Error()))
			failed = append(failed, device.Name)
			continue
		}
		terminalWritef(out, "%s: %s via %s, host key %s\n", terminalSafeInline(device.Name), terminalSafeInline(result.endpoint),
			terminalSafeInline(result.via), terminalSafeInline(result.fingerprint))
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not locate %d of %d device(s): %s", len(failed), len(devices), strings.Join(failed, ", "))
	}
	return nil
}
