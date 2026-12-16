// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 Shaun Murphy

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/shoon/fv-ssh-unlock/internal/config"
	"github.com/shoon/fv-ssh-unlock/pkg/fvcore"
)

func TestParseARPTableFormats(t *testing.T) {
	text := strings.Join([]string{
		// macOS/BSD arp -an drops leading zeros and lists one entry per interface.
		"? (192.0.2.1) at 0:0:5e:0:53:a on en0 ifscope [ethernet]",
		"? (192.0.2.85) at 00:00:5e:00:53:01 on en1 ifscope [ethernet]",
		"? (192.0.2.11) at (incomplete) on en1 ifscope [ethernet]",
		// Linux /proc/net/arp, including an incomplete all-zero entry.
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.0.2.87   0x1         0x2         00:00:5e:00:53:03     *        eth0",
		"192.0.2.99   0x1         0x0         00:00:00:00:00:00     *        eth0",
		// Windows arp -a.
		"  192.0.2.32        00-00-5e-00-53-04     dynamic",
	}, "\n")
	entries := parseARPTable(text)
	want := map[string]string{
		"192.0.2.1":  "00:00:5e:00:53:0a",
		"192.0.2.85": "00:00:5e:00:53:01",
		"192.0.2.87": "00:00:5e:00:53:03",
		"192.0.2.32": "00:00:5e:00:53:04",
	}
	if len(entries) != len(want) {
		t.Fatalf("parsed %d entries, want %d: %v", len(entries), len(want), entries)
	}
	for _, entry := range entries {
		if want[entry.addr.String()] != entry.mac.String() {
			t.Errorf("entry %s -> %s, want %s", entry.addr, entry.mac, want[entry.addr.String()])
		}
	}
}

// fakeNetwork maps endpoints to the host key fingerprint they present.
type fakeNetwork struct {
	mu        sync.Mutex
	keys      map[string]string
	arp       []arpEntry
	arpAfter  []arpEntry
	slowOnce  map[string]bool
	probed    []string
	sweptSets [][]netip.Addr
}

func (n *fakeNetwork) probe(_ context.Context, endpoint string, _ time.Duration) (scanFinding, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.probed = append(n.probed, endpoint)
	fingerprint, ok := n.keys[endpoint]
	if !ok {
		return scanFinding{}, false
	}
	if n.slowOnce[endpoint] {
		delete(n.slowOnce, endpoint)
		return scanFinding{}, false
	}
	host, _, _ := net.SplitHostPort(endpoint)
	address, _ := netip.ParseAddr(host)
	return scanFinding{address: address, keyType: "ssh-ed25519", fingerprint: fingerprint}, true
}

func (n *fakeNetwork) sweep(ctx context.Context, addresses []netip.Addr, port int, timeout time.Duration, _ int) ([]scanFinding, error) {
	n.mu.Lock()
	n.sweptSets = append(n.sweptSets, addresses)
	if n.arpAfter != nil {
		n.arp = n.arpAfter
	}
	n.mu.Unlock()
	var out []scanFinding
	for _, address := range addresses {
		if finding, ok := n.probe(ctx, net.JoinHostPort(address.String(), strconv.Itoa(port)), timeout); ok {
			out = append(out, finding)
		}
	}
	return out, nil
}

func (n *fakeNetwork) readARP(context.Context) ([]arpEntry, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]arpEntry(nil), n.arp...), nil
}

func mustMAC(t *testing.T, text string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(text)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

// pinKey writes a known_hosts entry for endpoint and returns its fingerprint.
func pinKey(t *testing.T, path, endpoint string) (ssh.PublicKey, string) {
	t.Helper()
	key := testPublicKey(t)
	line := knownhosts.Line([]string{knownhosts.Normalize(endpoint)}, key) + "\n"
	existing, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(existing, line...), 0o600); err != nil {
		t.Fatal(err)
	}
	return key, ssh.FingerprintSHA256(key)
}

func testLocator(path string, network *fakeNetwork) *locator {
	loc := newLocator(path, time.Second)
	loc.probe = network.probe
	loc.sweep = network.sweep
	loc.readARP = network.readARP
	return loc
}

func TestLocateFindsMovedDeviceOnlyByPinnedKey(t *testing.T) {
	path := privateKnownHostsTestPath(t)
	device := config.Device{Name: "mini", Host: "mini.local", User: "user", Port: 22,
		MACAddress: "00:00:5e:00:53:01", LocateCIDR: "192.0.2.0/28"}
	_, pinned := pinKey(t, path, deviceEndpoint(device))

	tests := map[string]struct {
		network  *fakeNetwork
		endpoint string
		via      string
	}{
		"configured host still answers": {
			network:  &fakeNetwork{keys: map[string]string{"mini.local:22": pinned}},
			endpoint: "mini.local:22", via: "configured host",
		},
		"MAC hint leads to new address": {
			network: &fakeNetwork{
				keys: map[string]string{"192.0.2.9:22": pinned},
				arp:  []arpEntry{{addr: netip.MustParseAddr("192.0.2.9"), mac: mustMAC(t, "00:00:5e:00:53:01")}},
			},
			endpoint: "192.0.2.9:22", via: "MAC",
		},
		"MAC hint presenting another key is not trusted": {
			network: &fakeNetwork{
				keys: map[string]string{"192.0.2.9:22": "SHA256:impostor", "192.0.2.4:22": pinned},
				arp:  []arpEntry{{addr: netip.MustParseAddr("192.0.2.9"), mac: mustMAC(t, "00:00:5e:00:53:01")}},
			},
			endpoint: "192.0.2.4:22", via: "sweep",
		},
		"stale configured address now belongs to another host": {
			network:  &fakeNetwork{keys: map[string]string{"mini.local:22": "SHA256:other", "192.0.2.5:22": pinned}},
			endpoint: "192.0.2.5:22", via: "sweep",
		},
		"second pass reaches a host that missed the sweep": {
			network: &fakeNetwork{
				keys:     map[string]string{"192.0.2.7:22": pinned},
				slowOnce: map[string]bool{"192.0.2.7:22": true},
				arpAfter: []arpEntry{{addr: netip.MustParseAddr("192.0.2.7"), mac: mustMAC(t, "aa:bb:cc:dd:ee:ff")}},
			},
			endpoint: "192.0.2.7:22", via: "sweep",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := testLocator(path, test.network).locate(t.Context(), device)
			if err != nil {
				t.Fatalf("locate: %v", err)
			}
			if result.endpoint != test.endpoint || !strings.Contains(result.via, test.via) || result.fingerprint != pinned {
				t.Fatalf("locate = %+v, want endpoint %s via %s", result, test.endpoint, test.via)
			}
		})
	}
}

func TestLocateReportsUnpinnedKeysAndMissingPins(t *testing.T) {
	path := privateKnownHostsTestPath(t)
	device := config.Device{Name: "mini", Host: "mini.local", User: "user", Port: 22,
		MACAddress: "00:00:5e:00:53:01", LocateCIDR: "192.0.2.0/29"}

	network := &fakeNetwork{
		keys: map[string]string{"192.0.2.3:22": "SHA256:preboot-or-impostor"},
		arp:  []arpEntry{{addr: netip.MustParseAddr("192.0.2.3"), mac: mustMAC(t, "00:00:5e:00:53:01")}},
	}
	if _, err := testLocator(path, network).locate(t.Context(), device); !errors.Is(err, errNoPinnedHostKey) {
		t.Fatalf("locate without a pinned key = %v, want errNoPinnedHostKey", err)
	}
	if len(network.probed) != 0 {
		t.Fatalf("locate probed %v before any key was pinned", network.probed)
	}

	pinKey(t, path, deviceEndpoint(device))
	_, err := testLocator(path, network).locate(t.Context(), device)
	var notFound *notLocatedError
	if !errors.As(err, &notFound) {
		t.Fatalf("locate = %v, want notLocatedError", err)
	}
	message := err.Error()
	for _, want := range []string{"configured host mini.local:22", "MAC 00:00:5e:00:53:01", "sweep of 192.0.2.0/29", "SHA256:preboot-or-impostor"} {
		if !strings.Contains(message, want) {
			t.Errorf("error %q does not mention %q", message, want)
		}
	}
}

func TestLocatePrefersLastLocatedAddress(t *testing.T) {
	path := privateKnownHostsTestPath(t)
	device := config.Device{Name: "mini", Host: "mini.local", User: "user", Port: 22, LocateCIDR: "192.0.2.0/29"}
	_, pinned := pinKey(t, path, deviceEndpoint(device))
	network := &fakeNetwork{keys: map[string]string{"192.0.2.6:22": pinned}}
	loc := testLocator(path, network)
	if _, err := loc.locate(t.Context(), device); err != nil {
		t.Fatal(err)
	}
	network.probed, network.sweptSets = nil, nil
	result, err := loc.locate(t.Context(), device)
	if err != nil || result.endpoint != "192.0.2.6:22" {
		t.Fatalf("second locate = %+v, %v", result, err)
	}
	if len(network.probed) != 1 || len(network.sweptSets) != 0 {
		t.Fatalf("second locate probed %v and swept %d time(s); want one cached probe", network.probed, len(network.sweptSets))
	}
}

// fileVaultTestServer models the pre-boot unlock exchange on loopback and
// accepts any number of connections.
type fileVaultTestServer struct {
	addr      netip.Addr
	port      int
	hostKey   ssh.PublicKey
	mu        sync.Mutex
	passwords []string
}

func startFileVaultTestServer(t *testing.T) *fileVaultTestServer {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &fileVaultTestServer{hostKey: signer.PublicKey()}
	serverConfig := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_10.2",
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge("", scanTestLockedBanner, []string{"Password:"}, []bool{false})
			if err != nil || len(answers) != 1 {
				return nil, errors.New("no answer")
			}
			server.mu.Lock()
			server.passwords = append(server.passwords, answers[0])
			server.mu.Unlock()
			_, _ = challenge("", defaultSuccessMessage, nil, nil)
			return nil, errors.New("unlocked; reconnect")
		},
	}
	serverConfig.AddHostKey(signer)
	var connections sync.WaitGroup
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer connections.Done()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _, _, _ = ssh.NewServerConn(conn, serverConfig)
				_ = conn.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		connections.Wait()
	})
	tcp := listener.Addr().(*net.TCPAddr)
	server.addr = netip.MustParseAddr(tcp.IP.String())
	server.port = tcp.Port
	return server
}

func (s *fileVaultTestServer) received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.passwords...)
}

func locatingTestClient(t *testing.T, path string, device config.Device, hint arpEntry) (daemonSSHClient, *bytes.Buffer) {
	t.Helper()
	callback, err := hostKeyCallback(path, false)
	if err != nil {
		t.Fatal(err)
	}
	base := &fvcore.RealSSHClient{DialTimeout: 5 * time.Second, HostKeyCallback: callback}
	loc := newLocator(path, 2*time.Second)
	loc.readARP = func(context.Context) ([]arpEntry, error) { return []arpEntry{hint}, nil }
	var out bytes.Buffer
	return newLocatingClient(base, []config.Device{device}, loc, &out), &out
}

func TestLocatingClientUnlocksMovedDeviceAgainstItsPinnedIdentity(t *testing.T) {
	server := startFileVaultTestServer(t)
	path := privateKnownHostsTestPath(t)
	// The configured name no longer resolves, as a .local name does not at the
	// FileVault screen. The MAC hint leads to the server's current address.
	device := config.Device{Name: "mini", Host: "mini.invalid", User: "user", Port: server.port, MACAddress: "00:00:5e:00:53:01"}
	line := knownhosts.Line([]string{knownhosts.Normalize(deviceEndpoint(device))}, server.hostKey) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	client, out := locatingTestClient(t, path, device, arpEntry{addr: server.addr, mac: mustMAC(t, "00:00:5e:00:53:01")})

	status, _, err := client.AnalyzePrompt(t.Context(), deviceEndpoint(device), device.User, "correct-horse", defaultSuccessMessage)
	if err != nil || status != fvcore.StatusUnlocked {
		t.Fatalf("AnalyzePrompt = %v, %v; want unlocked", status, err)
	}
	if got := server.received(); len(got) != 1 || got[0] != "correct-horse" {
		t.Fatalf("server received %q", got)
	}
	if !strings.Contains(out.String(), "Located mini at 127.0.0.1:") {
		t.Fatalf("missing locate notice: %q", out.String())
	}
	// Locating must not enroll the new address or change pins.
	if data, _ := os.ReadFile(path); string(data) != line {
		t.Fatalf("known_hosts changed:\n%s", data)
	}
}

func TestLocatingClientNeverSendsPasswordToUnpinnedHost(t *testing.T) {
	impostor := startFileVaultTestServer(t)
	path := privateKnownHostsTestPath(t)
	device := config.Device{Name: "mini", Host: "mini.invalid", User: "user", Port: impostor.port, MACAddress: "00:00:5e:00:53:01"}
	// The pinned key belongs to the real Mac, not to the server at the hinted
	// address, even though its MAC address matches.
	pinKey(t, path, deviceEndpoint(device))
	client, _ := locatingTestClient(t, path, device, arpEntry{addr: impostor.addr, mac: mustMAC(t, "00:00:5e:00:53:01")})

	status, _, err := client.AnalyzePrompt(t.Context(), deviceEndpoint(device), device.User, "correct-horse", defaultSuccessMessage)
	var notFound *notLocatedError
	if status != fvcore.StatusUnknown || !errors.As(err, &notFound) {
		t.Fatalf("AnalyzePrompt = %v, %v; want unknown with notLocatedError", status, err)
	}
	if errors.Is(err, fvcore.ErrHostKeyMismatch) {
		t.Fatal("a missing device must stay retryable, not a fatal host-key error")
	}
	if got := impostor.received(); len(got) != 0 {
		t.Fatalf("password sent to an unpinned host: %q", got)
	}
}

func TestLocatingClientBindsHostKeyToConfiguredIdentity(t *testing.T) {
	path := privateKnownHostsTestPath(t)
	device := config.Device{Name: "mini", Host: "mini.local", User: "user", Port: 22, LocateCIDR: "192.0.2.0/29"}
	key, _ := pinKey(t, path, deviceEndpoint(device))
	callback, err := hostKeyCallback(path, false)
	if err != nil {
		t.Fatal(err)
	}
	client := newLocatingClient(&fvcore.RealSSHClient{HostKeyCallback: callback}, []config.Device{device}, newLocator(path, time.Second), &bytes.Buffer{})
	bound := client.(*locatingClient).bindIdentity(deviceEndpoint(device))
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.5"), Port: 22}
	if err := bound.HostKeyCallback("192.0.2.5:22", remote, key); err != nil {
		t.Fatalf("pinned key at a new address rejected: %v", err)
	}
	if err := bound.HostKeyCallback("192.0.2.5:22", remote, testPublicKey(t)); err == nil {
		t.Fatal("different key accepted at a new address")
	}
	// Devices without hints, or insecure mode, keep the unwrapped client.
	plain := device
	plain.LocateCIDR = ""
	if _, wrapped := newLocatingClient(&fvcore.RealSSHClient{HostKeyCallback: callback}, []config.Device{plain}, newLocator(path, time.Second), &bytes.Buffer{}).(*locatingClient); wrapped {
		t.Fatal("device without locate hints was wrapped")
	}
	if _, wrapped := newLocatingClient(&fvcore.RealSSHClient{InsecureIgnoreHostKey: true}, []config.Device{device}, newLocator(path, time.Second), &bytes.Buffer{}).(*locatingClient); wrapped {
		t.Fatal("insecure client was wrapped")
	}
}

func TestLocateCommandValidatesArguments(t *testing.T) {
	for _, args := range [][]string{{}, {"--all", "mini"}, {"mini", "--locate-timeout", "0s"}} {
		cmd := newLocateCommand()
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Errorf("locate %v succeeded", args)
		}
	}
}

func TestRunLocateReportsEachDevice(t *testing.T) {
	path := privateKnownHostsTestPath(t)
	found := config.Device{Name: "found", Host: "found.local", User: "user", Port: 22}
	missing := config.Device{Name: "missing", Host: "missing.local", User: "user", Port: 22}
	_, pinned := pinKey(t, path, deviceEndpoint(found))
	pinKey(t, path, deviceEndpoint(missing))
	loc := testLocator(path, &fakeNetwork{keys: map[string]string{"found.local:22": pinned}})

	var out bytes.Buffer
	err := runLocate(t.Context(), &out, loc, []config.Device{found, missing})
	if err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Fatalf("runLocate error = %v", err)
	}
	for _, want := range []string{"found: found.local:22 via configured host", "missing: not found"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output %q does not contain %q", out.String(), want)
		}
	}
}
