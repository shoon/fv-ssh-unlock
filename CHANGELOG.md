# Changelog

All notable changes to this project are documented here.

## [Unreleased]

## [0.3.1] - 2026-12-24

### Changed

- Updated `golang.org/x/crypto` to v0.62.0, `golang.org/x/net` to v0.65.0, and
  `golang.org/x/term` to v0.49.0.

## [0.3.0] - 2026-12-16

### Added

- `unlock` and `status` can find a Mac whose address changed. A target with
  MAC address hints (`config add --mac`) or a locate range
  (`config add --locate-cidr`) is searched for by its pinned SSH host key when
  the configured host does not present it: first at ARP entries matching a MAC
  hint, then across the range, with a second probe of addresses that missed
  the first pass. The password is still sent only to a server holding the
  target's pinned key, and no key is enrolled for the new address.
- `locate` reports where configured targets currently answer, without
  credentials.

### Changed

- `status --accept-new-host-key` now takes the SHA256 fingerprint you verified
  on the Mac (`--accept-new-host-key SHA256:...`) and enrolls only that key.
  The flag used to take no value and pinned whichever key the host presented
  on that run. Scripts that pass the bare flag must add the fingerprint.
- The TUI shows only an abbreviated candidate fingerprint before asking for
  the fingerprint read on the Mac, so the expected value cannot be copied back
  into its own verification prompt.
- `status` probes its targets a few at a time, so several unreachable Macs no
  longer each cost a full timeout in turn. `--verbose` stays sequential.
- `unlock` with several devices continues past a device whose host key does
  not match, reports it at the end, and still exits unsuccessfully. It used to
  stop at the first such device and skip the rest.
- Password prompts are written to stderr, so piped stdout holds only results.
- The Ansible example role requires `fv_ssh_unlock_binary_sha256` and refuses
  to install a binary that does not match it.
- Updated `github.com/zalando/go-keyring` to v0.2.9.

### Fixed

- A connection that ends after the password was sent, before the server
  answered, is now reported as an unacknowledged outcome and verified without
  resubmission, as the security documentation describes. It was reported as an
  incorrect password, which stopped `unlock` regardless of `--retry-attempts`
  and made the daemon record a credential failure that needed an operator to
  clear. Only an authentication failure or a repeated password prompt from the
  server now counts as a rejected password.
- `status` and the daemon report `locked` only for the complete FileVault
  locked explanation, as `scan` already did. A booted Mac whose own SSH banner
  contained "system is locked" was classified as locked.
- The candidate inbox keeps at most 32 endpoints and 8 names and hostnames per
  candidate. A host advertising thousands of addresses under one hostname
  could grow the inbox past its size limit, after which discovery rounds and
  ignore, restore, and verify could not be saved.
- Banner and instruction text kept from one connection is limited to 16 KiB,
  and a server that sends more ends the probe. A host in a scanned range could
  keep sending banners until the connection deadline.
- The previously unused `mac_address` field now accepts a comma-separated list
  and is used as a locate hint.
- The daemon warns at startup (`daemon.identity_missing`) when automatic
  unlock is enabled and no SSH identity loaded. In that configuration each
  device was unlocked once and never again, with nothing logged.
- `unlock` no longer says a public key was accepted when it finds a Mac
  already booted; the login may have completed another way.

### Documentation

- Automatic unlock requires an SSH identity the Macs authorize; the daemon
  guide now says so and why.
- The container and service guides restrict the verification key in
  `authorized_keys` with `restrict,command="/usr/bin/true"`.

## [0.2.1] - 2026-12-11

### Security

- Built with Go 1.26.12, which fixes GO-2026-6859 (HTTP/1 server crash from a
  `MaxBytesReader` header race) and GO-2026-7052 in `net/http`, both reachable
  from this program.
- Updated `golang.org/x/net` to v0.64.0 (GO-2026-7052), `golang.org/x/crypto`
  to v0.60.0, `golang.org/x/sys` to v0.50.0, and `golang.org/x/term` to
  v0.48.0.

## [0.2.0] - 2026-10-31

First stable release of the 0.2.0 series: the daemon, TUI, candidate inbox,
secure-provider model, service/container deployment, and native packages
described in the release candidates below. The shipped code is identical to
0.2.0-rc.5.

### Changed

- Prepare tagged release now verifies the published release in the same run,
  so one dispatch tags, publishes, and verifies.
- Documentation now targets the stable release instead of a prerelease.

## [0.2.0-rc.5] - 2026-10-31

### Security

- Built with Go 1.26.10, which fixes standard-library vulnerabilities reachable
  from this program in `net/http`, `net/textproto`, `crypto/tls`, and
  `crypto/x509` (GO-2026-6603, GO-2026-6605, GO-2026-6607, GO-2026-6608,
  GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617,
  GO-2026-6809). The container build image is updated to match.
- Updated `golang.org/x/crypto` to v0.58.0, `golang.org/x/sys` to v0.49.0,
  `golang.org/x/term` to v0.47.0, and `golang.org/x/net` to v0.60.0.

### Changed

- Release verification now checks the published archives, SBOMs, signed
  checksums, source archive, and signed container for each tagged release, and
  Homebrew/Scoop package updates are proposed automatically for maintainer
  approval.
- Updated pinned GitHub Actions (GoReleaser, Docker login, upload-artifact,
  Syft).

## [0.2.0-rc.4] - 2026-09-24

### Changed

- Tagged releases can be prepared from GitHub Actions against an exact, tested
  `main` commit.
- Updated `golang.org/x/crypto` to v0.57.0 and pinned Docker build actions.

## [0.2.0-rc.3] - 2026-09-01

### Added

- Project-owned Homebrew and Scoop sources for prerelease installation, plus
  release-built DEB and RPM packages for Linux AMD64 and ARM64.
- Package CI that builds, inspects, installs, executes, and removes native
  packages before release.
- DEB and RPM packages now include the hardened systemd unit with its command
  path adjusted to the packaged `/usr/bin/fv-ssh-unlock` binary.
- GitHub CodeQL default setup analyzes Go and GitHub Actions. CI now runs
  dependency review, golangci-lint across the default and keyring variants,
  and a Linux Secret Service keyring round trip in addition to the macOS and
  Windows keyring tests.
- The local API now reports configured probe/unlock budgets and process-lifetime
  candidate drop/eviction counters; structured logs expose the corresponding
  `candidate.dropped` and `candidate.evicted` capacity events.
- Container author and GitHub Sponsors metadata exposed as OCI labels without
  adding files or packages to the scratch image.
- A one-line GitHub Sponsors link after selected successful terminal setup and
  discovery flows, excluded from JSON, redirected output, daemon logs, health
  checks, status, unlock, and one-shot TUI output.

### Changed

- Bound native releases to the pushed semantic-version tag, exact checkout,
  GitHub event commit, and `main` ancestry, matching the container release
  gate, while manual dispatch performs read-only verification without
  publishing. Container signature verification now tolerates bounded registry
  referrer propagation without weakening the expected workflow identity.
- Release builds and CI now resolve the checked-in module graph with
  `GOWORK=off`, preventing a local workspace dependency from silently changing
  a shipped build.
- Pinned the dormant Bonjour dependency's attacker-reachable DNS parser to
  `github.com/miekg/dns` v1.1.73 instead of its 2019 minimum.

### Fixed

- Daemon probe and unlock timeout flags now reach the SSH layer instead of
  being silently limited by internal fallback values.
- Candidate enrollment now commits the verified host key only after device
  registration, rolls configuration, monitoring, and trust state back together
  on failure, and no longer blocks unrelated control requests during its SSH
  probe.
- Private configuration, candidate, monitor, known-hosts, lock, and identity
  reads now use no-follow stable opens with native owner/permission validation;
  application-written state and trust files use atomic replacement. Device
  mutations reload under a cross-process lock so concurrent daemon and CLI
  updates cannot silently overwrite each other.
- A full discovery inbox now evicts only the oldest unreviewed entry, or drops
  only the new observation when every entry is operator-pinned, rather than
  failing an entire discovery round. Duplicate Bonjour instance names also no
  longer hide distinct hosts.
- Consecutive clean unreachable observations now increase monitor backoff, and
  a failed one-attempt-marker write emits the error-state event expected by TUI
  and SIEM consumers.
- Candidate-derived terminal output is escaped at its print sites, credential
  and host-key errors preserve their wrapped causes, and CLI validation/help is
  consistent with the action each command performs.

## [0.2.0-rc.2] - 2026-08-31

### Added

- Public, multi-platform Docker Hub releases at
  `shoonimages/fv-ssh-unlock:<version>`, with automatic semantic-tag
  publication, anonymous-access verification, SPDX SBOM and provenance
  attestations, keyless signing, exact workflow-identity verification, and
  immutable `v*` registry tags.
- A canonical logging and SIEM guide covering the JSON event contract,
  severity and sequence semantics, alerting, bounded retention, and external
  Fluent Bit or Vector collection.

### Changed

- Reorganized and audited the user documentation around known-Mac onboarding,
  always-on Raspberry Pi/Linux operation, public container deployment,
  hosting-service workflows, Ansible integration, and secure credential
  delivery.
- Hardened the Compose and Swarm examples with bounded local log rotation,
  explicit digest inputs, and safer host-directory handling.
- Candidate enrollment now rejects the keyring source because that workflow
  cannot create the required keyring credential; known devices can still use
  `config add` to provision an OS-keyring entry.
- Corrected `config add` help to state that `--host` and `--user` are required
  and that the positional device name is an optional local alias.

## [0.2.0-rc.1] - 2026-08-30

### Added

- Foreground `daemon` with explicit per-device automatic unlock, bounded
  concurrency, jittered polling, durable lock episodes, one-submission guards,
  cooldowns, failure latches, and password-free post-boot verification.
- Lightweight `tui`, local Unix-socket v1 API, built-in `healthcheck`, and
  versioned JSON status/dashboard output.
- Persistent Bonjour and opt-in CIDR candidate discovery with fingerprint-first
  deduplication, review/ignore state, exact out-of-band fingerprint enrollment,
  and immediate monitoring of newly approved devices.
- Declarative `config export`, `config apply --check --json`, and per-device
  `config auto-unlock` commands for infrastructure automation.
- A single-layer, non-root `FROM scratch` container for Linux AMD64 and ARM64,
  hardened Compose/Swarm/systemd examples, an image/runtime verifier, and a
  manual private-image workflow with SBOM, provenance, and keyless signing.
- An example Ansible controller role, inventory, local-API query, and
  non-secret device-inventory reconciliation.
- Timestamped daemon logs with text/JSON formats, configurable levels, stable
  versioned event fields, and stdout/stderr collection suitable for journald,
  Docker logging drivers, Fluent Bit, Vector, and SIEM pipelines.
- Credential-provider registry with runtime, OS-keyring, and externally managed
  file providers.
- `credentials providers` human-readable and JSON capability reports, including
  keyring availability, secure file-delivery detection, and honest TPM2 backend
  status.
- Docker Swarm secret and systemd credential-file integration without new
  runtime dependencies, including portable `systemd:<name>` references.
- An action-scoped `--allow-unsafe-credential-storage` override for plaintext
  disk credential files; unsafe storage is otherwise refused and is never an
  automatic fallback.

### Changed

- Automatic-recovery targets use a short TCP/22 preflight after an endpoint is
  known down, avoiding ICMP while waking the pinned SSH probe promptly when the
  network returns. TCP reachability alone never releases a credential.
- `status` now follows normal SSH expectations by trying standard private-key
  filenames in `~/.ssh` when `--identity` is omitted, reports positive booted
  state as `booted`, and calls ambiguous password-free evidence
  `indeterminate`.
- `unlock` and `config remove` now require explicit `--all` for fleet-wide
  actions. Named multi-target operations validate every name before making a
  change and return an unsuccessful exit status for partial failures.
- Status operational failures now produce an unsuccessful exit status;
  `status --require-known` also makes an indeterminate state unsuccessful for
  automation.
- Unlock classification now returns success immediately when FileVault emits
  its authoritative post-password success banner, even if the pre-boot SSH
  server keeps the connection open instead of disconnecting promptly.
- When FileVault accepts a password but does not acknowledge the outcome before
  the SSH timeout, `unlock` now performs password-free boot verification before
  considering a retry and reports the distinction explicitly.
- Unlock attempts watch the configured SSH TCP endpoint after password
  submission and begin boot verification as soon as the pre-boot service goes
  away. This provides event-driven transition detection without depending on
  ICMP/ping; only pinned public-key SSH authentication can prove success.

## [0.1.0] - 2026-08-27

Initial public release.

### Added

- FileVault unlock over the macOS 26 pre-boot SSH service, with retries and
  optional public-key verification after normal macOS finishes booting.
- Password-free `status`, Bonjour-based `discover`, and explicit-CIDR `scan`
  commands.
- SSH host-key pinning, terminal-safe output, strict protocol checks, and
  credential support for OS keyrings, environment variables, and interactive
  prompts.
- Named-device configuration for individual Macs and lab fleets.
- A protocol test server that models the captured FileVault banner, prompt-only
  behavior, and locked-to-unlocked transitions.
- Cross-platform release archives for macOS, Linux, and Windows on AMD64 and
  ARM64, with checksums, Sigstore signing bundles, and SPDX SBOMs.
- GitHub Actions CI, Dependabot updates, private vulnerability reporting, and
  GitHub Sponsors integration.
