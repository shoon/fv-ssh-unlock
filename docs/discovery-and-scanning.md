# Discovery and scanning

[Documentation home](index.md) | [Persistent daemon and TUI](daemon-and-tui.md) | [Use cases](use-cases.md) | [Troubleshooting](troubleshooting.md)

`discover` and `scan` find network candidates without using credentials. They
use different mechanisms and answer different questions.

## Contents

- [Choose the right network check](#choose-the-right-network-check)
- [Bonjour discovery](#bonjour-discovery)
- [Persistent candidate discovery](#persistent-candidate-discovery)
- [Why a locked Mac can disappear](#why-a-locked-mac-can-disappear)
- [Names, aliases, and addresses](#names-aliases-and-addresses)
- [Active IPv4 scanning](#active-ipv4-scanning)
- [What banner evidence proves](#what-banner-evidence-proves)
- [Pinned host-key matching](#pinned-host-key-matching)
- [Locate a Mac whose address changed](#locate-a-mac-whose-address-changed)
- [Scan options and safety](#scan-options-and-safety)

## Choose the right network check

| Check | Mechanism | What it establishes |
| --- | --- | --- |
| `discover` | Browses Bonjour for `_ssh._tcp` and `_sftp-ssh._tcp`. | A device is advertising SSH. It is not a TCP/22 scan. |
| Resolve `my-mac.local` | Performs an mDNS hostname lookup. | The hostname currently maps to an address. It says nothing about a service advertisement. |
| Test TCP/22 | Uses `nc`, `Test-NetConnection`, or another connection check. | Something accepts connections at the address and port. It does not identify FileVault. |
| `scan` | Connects to TCP/22 in an explicit IPv4 CIDR and performs a password-free SSH handshake. | Which addresses answer SSH, their public host-key fingerprints, and limited banner evidence. |
| `status` | Connects to one configured target and verifies its pinned SSH key. | A locked banner, accepted public key, or conservative `indeterminate` state. |
| `locate` | Probes the configured host, MAC-matched ARP entries, and an optional per-target CIDR without credentials. | Which address currently presents the target's pinned host key. |

## Bonjour discovery

Use `discover` while normal macOS is booted:

```bash
fv-ssh-unlock discover
fv-ssh-unlock discover --timeout 30s
fv-ssh-unlock discover --interface en0
fv-ssh-unlock discover --verbose
```

The command combines the advertised service name, hostname, port, and
addresses into a candidate list. It does not open a TCP connection, perform an
SSH handshake, read a login banner, or look for FileVault-specific text.

A result may be a suitable Mac, a Mac without FileVault-over-SSH, or a non-Mac
SSH device. Identify it independently, save a stable address with `config add`,
and use `status` to enroll and verify the target's SSH host key.

A device can be absent when:

- Remote Login is off;
- the Mac is asleep;
- it is on another subnet or VLAN;
- multicast is filtered;
- the wrong interface was selected;
- packets were lost on busy Wi-Fi; or
- the Mac restarted into FileVault pre-boot and stopped advertising Bonjour.

On macOS, compare the browse with:

```bash
dns-sd -B _ssh._tcp local.
```

Increase `--timeout` for intermittent responses.

## Persistent candidate discovery

The foreground `daemon` can repeat both discovery methods and maintain a
durable candidate inbox for the TUI. Bonjour runs once at startup and every
five minutes by default:

```bash
fv-ssh-unlock daemon --discover-interval 5m --discover-timeout 8s
```

Use `--discover-interface eth0` to restrict multicast browsing or
`--discover-interval 0` to disable it. Bonjour results normally have names and
addresses but no SSH fingerprint, so they enter the inbox as `discovered` and
cannot be enrolled yet.

Periodic active scanning is disabled until an operator supplies an authorized
CIDR. It runs once at daemon startup and then every 15 minutes by default:

```bash
fv-ssh-unlock daemon \
  --scan-cidr 192.168.1.0/24 \
  --scan-interval 15m \
  --scan-timeout 1.5s \
  --scan-concurrency 32
```

The active probe collects the public SSH host-key fingerprint without loading
an identity or answering the authentication challenge. A candidate with a
fingerprint becomes `identity_pending`, ready for independent verification in
the TUI:

```bash
fv-ssh-unlock tui
```

The inbox combines observations primarily by SHA-256 fingerprint. Names and
addresses remain untrusted hints; the same fingerprint can follow an address
change, while different fingerprints at a reused address remain separate.
Non-ignored candidate observations expire after seven days. An ignored
candidate remains durable until restored through the local API.

Persistent discovery does **not** automatically accept a host key, configure a
device, select an unlock user, retrieve a credential, or enable automatic
unlock. Pressing `a` in the TUI still requires the operator to obtain the
fingerprint locally from the Mac and type the complete exact value. Only then
does the daemon reconnect expecting that fingerprint and enroll it.

Read [Persistent daemon and terminal dashboard](daemon-and-tui.md) for the
complete candidate lifecycle, enrollment ceremony, active-scan authorization,
and TUI controls.

## Why a locked Mac can disappear

Real-hardware testing showed a Mac advertising SSH while normal macOS was
booted, then disappearing from Bonjour after it restarted into FileVault
pre-boot. TCP/22 still answered at the same address.

Plan discovery as a booted-state inventory operation, not a recovery-time
locator. Before restarting:

1. identify the correct Mac;
2. create a DHCP reservation for the interface used in pre-boot;
3. save the address in the client configuration; and
4. verify and pin the SSH host key.

If the address is unknown after restart, use `scan` only on a local subnet you
own or are authorized to test.

## Names, aliases, and addresses

In this command:

```bash
fv-ssh-unlock config add my-mac --host 192.0.2.10 --user unlockuser
```

`my-mac` is only an alias stored by `fv-ssh-unlock`. It does not create a DNS
record, a Bonjour service name, or a `.local` hostname.

The Mac's advertised name may include punctuation or differ from the alias you
prefer. Use its exact working hostname while booted, or preferably store its
reserved numeric address for pre-boot recovery.

`.local` names normally use multicast DNS rather than the network's ordinary
DNS server. Name resolution and Bonjour service browsing are independent, so
either can work while the other fails. On Windows, test mDNS resolution and the
SSH port with:

```powershell
Resolve-DnsName my-mac.local
Test-NetConnection -ComputerName my-mac.local -Port 22
```

Do not add `-DnsOnly` when testing `.local`; that bypasses mDNS.

## Active IPv4 scanning

Use `scan` when Bonjour finds nothing and you know the authorized local IPv4
subnet. The CIDR is required so the scope is explicit:

```bash
fv-ssh-unlock scan --cidr 192.168.1.0/24
```

Example output:

```text
Active password-free scan of 254 IPv4 address(es) on TCP/22...
No passwords, identity keys, host-key enrollments, or configuration changes are used.

ADDRESS           SSH VERSION    MATCH      EVIDENCE
---------------------------------------------------------------
192.168.1.30      OpenSSH_10.2   lab-mac    Password prompt; state indeterminate
  host key: ssh-ed25519 SHA256:ZWAU0KRhq7wzMR3tHKKSVvwmCqAEAJsgq2E3gR3lRMY

Scan complete: 1 open port(s) across 254 address(es).
MATCH is based on a previously pinned SSH host key; scan never enrolls keys.
```

Unlike `discover`, `scan` actively connects. It performs enough of an SSH
handshake to collect the public host key and request the authentication
challenge. It never answers that challenge.

## What banner evidence proves

An original captured FileVault server included this distinctive explanation:

```text
This system is locked. To unlock it, use a local
account name and password...
```

When that text is present, the scanner reports `FileVault locked banner`.

A later macOS 26 FileVault server advertised `OpenSSH_10.2` but showed only the
generic hidden `Password:` prompt. Ordinary booted SSH servers can present the
same prompt. The OpenSSH version and advertised authentication methods are not
unique FileVault fingerprints either.

For that reason, the scanner reports `Password prompt; state indeterminate`
instead of guessing. The prompt-only server can still be unlocked after the
operator selects a configured, trusted target. Ambiguous evidence affects only
password-free classification.

## Pinned host-key matching

During setup, `status --accept-new-host-key` stores the target's verified SSH
host key. A later scan compares every presented public key with those pinned
keys. The `MATCH` column can therefore identify a known Mac at a new address
without sending its FileVault password.

A match proves that the server holds the private key corresponding to the
pinned public key. It separately reports the available state evidence. A match
with `Password prompt; state indeterminate` identifies the known target but
does not claim to distinguish pre-boot from booted password-only SSH.

## Locate a Mac whose address changed

A Mac at the FileVault screen stops answering Bonjour and `.local` lookups, and
without a DHCP reservation it can come back on a different address. Give the
target hints for finding it again:

```bash
fv-ssh-unlock config add lab-mac --host lab-mac.local --user unlockuser \
  --mac 00:00:5e:00:53:01 --mac 00:00:5e:00:53:02 \
  --locate-cidr 192.168.1.0/24
```

Existing targets can gain the same `mac_address` (comma-separated) and
`locate_cidr` fields through `config export` and `config apply`.

For a target with hints, `unlock` and `status` first check that its pinned key
still answers at the configured host. If it does not, they read the client's
ARP table and probe addresses whose MAC address matches a hint, then sweep the
`locate_cidr` range with the same password-free probe as `scan`. The sweep is
followed by a second probe of every address that gained an ARP entry but did
not answer, because a Wi-Fi Mac in power save can miss the first probe.

MAC hints depend on the client's ARP table. macOS was observed to return an
empty table to a client started by some parent processes, such as a Python
automation runner, while TCP connections still worked. Configure a locate CIDR
as well when the client runs unattended.

Only the pinned host key identifies the Mac. A matching MAC address, name, or
ARP entry never authorizes anything: ARP can be spoofed, and a Mac using a
private Wi-Fi address can present a different MAC address in pre-boot. The
unlock connection to the located address verifies the key against the
target's own pinned entry, so the password is sent only to a server holding
that key, and no key is enrolled for the new address. An address that presents
a different key, including a stale configured address now used by another
device, is skipped without sending anything, and the error lists the keys seen
at MAC-matched addresses. Use `locate` to check the result without unlocking:

```bash
fv-ssh-unlock locate --all
```

Enroll the key while the Mac is booted, as described above. macOS keeps the
public keys that the pre-boot server uses under
`/System/Volumes/Preboot/<UUID>/var/db/sshd/`. On a Mac mini checked for this
guide they were identical to `/etc/ssh/ssh_host_*_key.pub`. Compare them on
the booted Mac before relying on a key pinned while booted:

```bash
sudo sh -c 'for f in /System/Volumes/Preboot/*/var/db/sshd/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done'
```

Each connection negotiates a single host-key type, and enrollment pins only
the key that was negotiated. Locate matches any key pinned for the target, so
if you add the Mac's other public keys from `/etc/ssh/ssh_host_*_key.pub`
(copied over a channel you already trust) to `known_hosts` under the same host,
a server offering a different key type is still recognized.

## Scan options and safety

| Flag | Default | Purpose |
| --- | --- | --- |
| `--cidr <range>` | required | IPv4 CIDR to scan; repeatable. Combined input is limited to 4096 addresses. |
| `--port <number>` | `22` | Probe a nonstandard SSH port. |
| `--timeout <duration>` | `1.5s` | Bound the TCP connection and SSH handshake time per address. |
| `--concurrency <number>` | `64` | Parallel probes; accepted range is 1 through 256. |
| `--user <name>` | `fv-ssh-probe` | Synthetic username used only to request an authentication challenge. |
| `--verbose` | off | Show sanitized SSH handshake failures for open ports. |

Scanning is IPv4-only because exhaustive IPv6 subnet scanning is not
practical. The tool caps combined input at 4096 addresses.

The one-shot `scan` command never reads the OS keyring or environment
credentials, loads private identity keys, sends a password, enrolls a host key,
stores a discovered key, or changes device configuration. The daemon's periodic
scanner stores only candidate observations and fingerprints in its review
inbox; it still does not trust or enroll them. Both forms make connection
attempts that may be logged or trigger network monitoring. Scan only networks
you own or are authorized to test.

The default synthetic username worked with the observed FileVault server. If a
server suppresses the authentication challenge for unknown users, pass the
already-known local account:

```bash
fv-ssh-unlock scan --cidr 192.168.1.0/24 --user unlockuser
```

This still sends no password or identity key.

---

[Documentation home](index.md) | [Persistent daemon and TUI](daemon-and-tui.md) | [Use cases](use-cases.md) | [Troubleshooting](troubleshooting.md)
