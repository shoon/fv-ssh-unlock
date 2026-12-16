// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 ncdents, LLC.

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"unicode"

	"github.com/shoon/fv-ssh-unlock/internal/credentials"
	"github.com/shoon/fv-ssh-unlock/internal/securefs"
)

const maxConfigSize = 1 << 20

// ErrDeviceChanged means a conditional rollback found that another writer had
// already replaced the device. The replacement is preserved.
var ErrDeviceChanged = errors.New("device changed since it was added")

var errNoMutation = errors.New("configuration mutation is already satisfied")

// Device represents a configured target device.
type Device struct {
	Name             string `json:"name"`
	Host             string `json:"host"`
	User             string `json:"user"`
	Port             int    `json:"port,omitempty"`
	Cred             string `json:"cred"`
	CredentialSource string `json:"credential_source,omitempty"`
	CredentialRef    string `json:"credential_ref,omitempty"`
	SuccessMessage   string `json:"success_message,omitempty"`
	// MACAddress holds one or more comma-separated link-layer addresses. They
	// are only hints for finding a Mac whose IP address changed; a host is never
	// trusted because its MAC address matches.
	MACAddress string `json:"mac_address,omitempty"`
	// LocateCIDR is an IPv4 range that may be swept, without credentials, for
	// an SSH server presenting this device's pinned host key when the
	// configured host no longer answers with it.
	LocateCIDR string `json:"locate_cidr,omitempty"`
	AutoUnlock bool   `json:"auto_unlock,omitempty"`
}

// MaxLocateAddresses bounds the IPv4 range a device may ask to be swept.
const MaxLocateAddresses = 4096

// MACAddresses parses the comma-separated MAC address hints.
func (d Device) MACAddresses() ([]net.HardwareAddr, error) {
	if d.MACAddress == "" {
		return nil, nil
	}
	var out []net.HardwareAddr
	for _, field := range strings.Split(d.MACAddress, ",") {
		mac, err := net.ParseMAC(strings.TrimSpace(field))
		if err != nil {
			return nil, fmt.Errorf("invalid MAC address %q", strings.TrimSpace(field))
		}
		out = append(out, mac)
	}
	return out, nil
}

// LocateEnabled reports whether the device has any hint that lets a client
// look for it at an address other than the configured host.
func (d Device) LocateEnabled() bool {
	return d.MACAddress != "" || d.LocateCIDR != ""
}

// ParseLocateCIDR validates an IPv4 range for credential-free locating.
func ParseLocateCIDR(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid locate CIDR %q: %w", value, err)
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("locate CIDR %q is not IPv4", value)
	}
	if 1<<(32-prefix.Bits()) > MaxLocateAddresses {
		return netip.Prefix{}, fmt.Errorf("locate CIDR %q contains more than %d addresses", value, MaxLocateAddresses)
	}
	return prefix.Masked(), nil
}

// Store manages a JSON file of devices. The in-process mutex orders goroutines
// inside one process; an advisory lock on a sidecar file orders the daemon
// against a separate CLI process, so a load-modify-save cycle cannot silently
// lose a device written by the other one.
type Store struct {
	Path string
	mu   sync.Mutex
}

// lockPath is the sidecar whose advisory lock guards the store. It is a
// separate file so the lock survives the atomic rename that replaces the store.
func (s *Store) lockPath() string { return s.Path + ".lock" }

// mutate serializes a read-modify-write of the store against every other
// process, re-reading the file under the lock so a concurrent writer's device
// is never overwritten from a stale in-memory copy.
func (s *Store) mutate(ctx context.Context, apply func([]Device) ([]Device, error), prepare func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := securefs.AcquireLockContext(ctx, s.lockPath(), "configuration")
	if err != nil {
		return err
	}
	defer lock.Release()
	devs, err := s.Load()
	if err != nil {
		return err
	}
	next, err := apply(devs)
	if err != nil {
		if errors.Is(err, errNoMutation) {
			return nil
		}
		return err
	}
	// Validate before preparing external state. In particular, a keyring write
	// must not happen until duplicate names and credential-environment
	// collisions have been checked while the cross-process lock is held.
	if err := validateDevices(next); err != nil {
		return err
	}
	if prepare != nil {
		if err := prepare(); err != nil {
			return err
		}
	}
	if err := s.save(next); err != nil {
		if prepare != nil {
			return fmt.Errorf("save configuration after preparing external state; prepared state was retained for safety: %w", err)
		}
		return err
	}
	return nil
}

// Load returns the list of devices from the store file.
func (s *Store) Load() ([]Device, error) {
	f, err := securefs.ReadPrivate(s.Path, "configuration", maxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var devs []Device
	decoder := json.NewDecoder(bytes.NewReader(f))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&devs); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("configuration contains trailing data")
	}
	if err := validateDevices(devs); err != nil {
		return nil, err
	}
	return devs, nil
}

// Save replaces the devices in the store file. The caller-supplied inventory is
// authoritative, but the cross-process lock is still held so the replacement
// cannot interleave with another process's read-modify-write cycle.
func (s *Store) Save(devs []Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := securefs.AcquireLock(s.lockPath(), "configuration")
	if err != nil {
		return err
	}
	defer lock.Release()
	return s.save(devs)
}

func (s *Store) save(devs []Device) error {
	if err := validateDevices(devs); err != nil {
		return err
	}
	// #nosec G117 -- Device.Cred is a credential provider reference (a keyring entry or file path), never secret material; secrets live only in the OS keyring, credential file, or TPM.
	b, err := json.MarshalIndent(devs, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > maxConfigSize {
		return fmt.Errorf("configuration exceeds %d bytes", maxConfigSize)
	}
	return securefs.WritePrivate(s.Path, "configuration", ".devices-*.tmp", b)
}

// Add adds a device to the store.
func (s *Store) Add(d Device) error {
	return s.AddContext(context.Background(), d)
}

// AddContext adds a device and permits cancellation while waiting for another
// process to finish a configuration transaction.
func (s *Store) AddContext(ctx context.Context, d Device) error {
	return s.addPrepared(ctx, d, nil)
}

// AddPrepared adds a device and runs prepare only after validation and the
// duplicate check succeed under the cross-process configuration lock. It is
// intended for external state, such as storing a keyring credential, that must
// never be overwritten by a losing concurrent add.
func (s *Store) AddPrepared(d Device, prepare func() error) error {
	return s.addPrepared(context.Background(), d, prepare)
}

func (s *Store) addPrepared(ctx context.Context, d Device, prepare func() error) error {
	return s.mutate(ctx, func(devs []Device) ([]Device, error) {
		// prevent duplicate device names
		for _, ex := range devs {
			if ex.Name == d.Name {
				return nil, fmt.Errorf("device already exists: %s", d.Name)
			}
		}
		return append(devs, d), nil
	}, prepare)
}

// Update replaces an existing device with the same name.
func (s *Store) Update(d Device) error {
	if err := ValidateDevice(d); err != nil {
		return err
	}
	return s.mutate(context.Background(), func(devs []Device) ([]Device, error) {
		for i := range devs {
			if devs[i].Name == d.Name {
				devs[i] = d
				return devs, nil
			}
		}
		return nil, fmt.Errorf("device not found: %s", d.Name)
	}, nil)
}

// Remove deletes a device by name.
func (s *Store) Remove(name string) error {
	return s.mutate(context.Background(), func(devs []Device) ([]Device, error) {
		out := make([]Device, 0, len(devs))
		found := false
		for _, d := range devs {
			if d.Name == name {
				found = true
				continue
			}
			out = append(out, d)
		}
		if !found {
			return nil, fmt.Errorf("device not found: %s", name)
		}
		return out, nil
	}, nil)
}

// RemoveIfUnchangedContext removes expected only if the current entry is
// byte-for-byte identical. It makes rollback safe when another process can
// replace the same device name between the original add and cleanup. A missing
// entry is already rolled back and succeeds; a replacement is preserved and
// reported as ErrDeviceChanged.
func (s *Store) RemoveIfUnchangedContext(ctx context.Context, expected Device) error {
	return s.mutate(ctx, func(devs []Device) ([]Device, error) {
		for i, device := range devs {
			if device.Name != expected.Name {
				continue
			}
			if device != expected {
				return nil, fmt.Errorf("%w: %s", ErrDeviceChanged, expected.Name)
			}
			return append(devs[:i:i], devs[i+1:]...), nil
		}
		return nil, errNoMutation
	}, nil)
}

// ValidateDevice rejects values that could redirect a credential to an
// ambiguous endpoint or inject control sequences into terminal output.
func ValidateDevice(d Device) error {
	if err := validatePlain("name", d.Name, 128); err != nil {
		return err
	}
	if err := validatePlain("host", d.Host, 253); err != nil {
		return err
	}
	if err := validatePlain("user", d.User, 256); err != nil {
		return err
	}
	if strings.Contains(d.Host, ":") {
		if _, err := netip.ParseAddr(d.Host); err != nil {
			return fmt.Errorf("host must not include a port; use the port field")
		}
	}
	if d.Port < 0 || d.Port > 65535 {
		return fmt.Errorf("port must be zero (legacy default) or between 1 and 65535")
	}
	if d.CredentialSource != "" && d.CredentialSource != credentials.ProviderKeyring && d.CredentialSource != credentials.ProviderRuntime && d.CredentialSource != credentials.ProviderFile {
		return fmt.Errorf("invalid credential source %q", d.CredentialSource)
	}
	if d.AutoUnlock {
		source := d.CredentialSource
		if source == "" {
			if d.Cred == "" {
				source = credentials.ProviderRuntime
			} else {
				source = credentials.ProviderKeyring
			}
		}
		if source == credentials.ProviderRuntime {
			return fmt.Errorf("automatic unlock requires a persistent secure credential provider; runtime/environment credentials are not accepted")
		}
	}
	if d.CredentialSource == credentials.ProviderFile {
		if err := validatePlain("credential reference", d.CredentialRef, 4096); err != nil {
			return err
		}
		if _, err := credentials.NormalizeFileReference(d.CredentialRef); err != nil {
			return err
		}
	} else if d.CredentialRef != "" {
		return fmt.Errorf("credential reference is only valid with the file credential source")
	}
	if d.Cred != "" {
		if err := validatePlain("credential identifier", d.Cred, 256); err != nil {
			return err
		}
		if d.Cred != credentials.ID(d.Name) {
			return fmt.Errorf("credential identifier must match the device name")
		}
	}
	if len(d.SuccessMessage) > 4096 || strings.ContainsRune(d.SuccessMessage, '\x00') {
		return fmt.Errorf("success message is invalid or too long")
	}
	if d.MACAddress != "" {
		if err := validatePlain("MAC address", d.MACAddress, 512); err != nil {
			return err
		}
		if _, err := d.MACAddresses(); err != nil {
			return err
		}
	}
	if d.LocateCIDR != "" {
		if err := validatePlain("locate CIDR", d.LocateCIDR, 64); err != nil {
			return err
		}
		if _, err := ParseLocateCIDR(d.LocateCIDR); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDevices validates a complete declarative device inventory, including
// cross-device constraints such as unique names and credential identifiers.
func ValidateDevices(devices []Device) error {
	return validateDevices(devices)
}

// validateDevices enforces invariants that involve more than one entry. In
// particular, two otherwise different names can normalize to the same
// environment variable (for example, "office-mac" and "office_mac"). Such a
// collision could cause one device's password to be sent to another device.
func validateDevices(devs []Device) error {
	names := make(map[string]int, len(devs))
	envNames := make(map[string]int, len(devs))
	for i, d := range devs {
		if err := ValidateDevice(d); err != nil {
			return fmt.Errorf("invalid device at index %d: %w", i, err)
		}
		if prior, exists := names[d.Name]; exists {
			return fmt.Errorf("duplicate device name %q at indexes %d and %d", d.Name, prior, i)
		}
		names[d.Name] = i

		credentialID := d.Cred
		if credentialID == "" {
			credentialID = credentials.ID(d.Name)
		}
		envName := credentials.EnvName(credentialID)
		if prior, exists := envNames[envName]; exists {
			return fmt.Errorf("devices %q and %q share credential environment variable %s", devs[prior].Name, d.Name, envName)
		}
		envNames[envName] = i
	}
	return nil
}

func validatePlain(field, value string, maxLen int) error {
	if value == "" || strings.TrimSpace(value) != value {
		return fmt.Errorf("%s must be non-empty and have no surrounding whitespace", field)
	}
	if len(value) > maxLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxLen)
	}
	for _, r := range value {
		if unicode.Is(unicode.Categories["C"], r) {
			return fmt.Errorf("%s contains a control or formatting character", field)
		}
	}
	return nil
}
