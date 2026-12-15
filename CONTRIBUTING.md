# Contributing to fv-ssh-unlock

Thanks for your interest in contributing! This project is licensed under the
**Apache License 2.0**, and all contributions are accepted under that license.

## Developer Certificate of Origin (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/)
instead of a CLA. It is a lightweight way for you to certify that you wrote, or
otherwise have the right to submit, the code you are contributing.

Add a `Signed-off-by` line to your commits by committing with `-s`:

```bash
git commit -s -m "your message"
```

which appends:

```
Signed-off-by: Your Name <your.email@example.com>
```

<details>
<summary>Developer Certificate of Origin 1.1 (full text)</summary>

```
By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I have the right
    to submit it under the open source license indicated in the file; or
(b) The contribution is based upon previous work that, to the best of my
    knowledge, is covered under an appropriate open source license and I have
    the right under that license to submit that work with modifications,
    whether created in whole or in part by me, under the same open source
    license (unless I am permitted to submit under a different license), as
    indicated in the file; or
(c) The contribution was provided directly to me by some other person who
    certified (a), (b) or (c) and I have not modified it.
(d) I understand and agree that this project and the contribution are public and
    that a record of the contribution (including all personal information I
    submit with it, including my sign-off) is maintained indefinitely and may be
    redistributed consistent with this project or the open source license(s)
    involved.
```
</details>

## Building & testing

This repository contains two Go modules (the main module and
`tools/mock-fv-ssh-server`); a `go.work` file ties them together for local
development. Requires Go 1.26.12+.

```bash
go build ./...
go vet ./...
go test ./...
go test -tags keyring ./...   # exercise the keyring credential backend
go test -race ./...
govulncheck ./...
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
```

Please make sure `go build`, `go vet`, and `go test` all pass before opening a
pull request. New code should include tests where practical.

### Coverage regression gate

CI measures aggregate statement coverage on Linux in plain module mode. The
minimums intentionally leave room for small platform-specific differences
while preventing an unnoticed broad regression:

| Module | CI floor |
| --- | ---: |
| Main module | 70% |
| `tools/mock-fv-ssh-server` | 70% |

Run the same measurements locally from the repository root:

```bash
GOWORK=off go test -count=1 -covermode=atomic -coverprofile=main.cover ./...
go tool cover -func=main.cover

(
  cd tools/mock-fv-ssh-server
  GOWORK=off go test -count=1 -covermode=atomic -coverprofile=../../mock.cover ./...
  go tool cover -func=../../mock.cover
)
```

The final `total:` line in each report is the aggregate enforced by CI.
`main.cover` and `mock.cover` are ignored local reports and can be removed
after inspection.

### Build script

```bash
./build.sh            # default binary
./build.sh --keyring  # with OS keyring support
./build.sh --mock     # also build the mock test server
```

## License headers

New source files should carry the standard SPDX header:

```go
// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 ncdents, LLC.
```

## Submitting changes

- Fork the repo and create a feature branch.
- Make your changes and add tests.
- Run `go build`, `go vet`, and `go test -race`, and `govulncheck` (with and
  without `-tags keyring`).
- Sign off your commits (`git commit -s`).
- Open a PR with a clear description of your changes.

## Reporting security issues

Because this tool handles disk-encryption passwords, please report security
issues privately rather than in a public issue. Follow the contact and
disclosure guidance in [SECURITY.md](SECURITY.md).

## Release signing and containers

Use a semantic-version tag such as `v1.2.3` or `v1.2.3-rc.1` only after the
exact source commit has passed release checks. Maintainers may push a signed
Git tag, or use the GitHub-driven preparation workflow to create a lightweight
tag on a validated main commit, like Takeout Helper. CI-created tags are not
signed Git tag objects; checksum and container artifact signing remains
mandatory. Never move or reuse a published tag; issue the next patch or
release-candidate version instead. See [Tagged releases](docs/releasing.md)
for the GitHub UI, CLI, connector request-branch path, and recovery procedure.

Tags matching `v*` run two independent workflows:

- The Release workflow uses GoReleaser to build archives for macOS, Linux, and
  Windows on AMD64 and ARM64 plus DEB/RPM packages for both Linux
  architectures, creates checksums and archive/package SBOMs, and publishes the
  GitHub release. Cosign signs the checksum file through GitHub OIDC.
- The Container workflow verifies the minimal runtime contract, builds the
  public `shoonimages/fv-ssh-unlock:<tag>` image for `linux/amd64` and
  `linux/arm64`, attaches SPDX SBOM and maximal provenance attestations, signs
  the multi-platform digest through GitHub OIDC, verifies the exact workflow
  identity, and reports the immutable digest in the job summary.

Both publishers accept a version-tag push or an explicit `workflow_dispatch`
on an existing version tag with a matching full `expected_sha`. Branch
dispatches remain verification-only. Every publishing path checks that the
tag, checkout, event SHA, and a commit on `origin/main` resolve to the same
source; the remote tag is refreshed before verification and publication. The
Release workflow still builds, tests, scans, and runs `goreleaser check` before
its separate write-enabled publishing job can run. The preparation workflow
uses a repository-scoped Actions token to create an unused tag and explicitly
dispatch both publishers; it never force-updates refs or rewrites source.
The repository requires `DOCKERHUB_USERNAME` and a narrowly scoped
`DOCKERHUB_TOKEN` with read/write but no delete or administrative permission.
Give the token a finite lifetime, record its expiry in maintainer operations,
and replace the Actions secret before it expires.
The Docker Hub repository must already exist and be public; the workflow does
not change registry visibility. Docker Hub's immutable-tag policy protects
`v*` release tags from overwrite; do not disable or broaden that rule as part
of an ordinary release.

The GitHub release checksum signature and the container signature cover
different artifacts. Verify the native archives as documented in
`docs/getting-started.md`, and verify the digest-pinned image as documented in
`docs/containers-and-services.md`. No long-lived signing key is stored in
repository secrets.

Dependabot checks the main Go module, mock-server Go module, and GitHub Actions
weekly. CI also scans every build variant for reachable vulnerabilities and
builds a package snapshot. The package job installs and executes the AMD64 DEB
and inspects both DEB/RPM architectures before a release tag is accepted.
CI additionally runs `golangci-lint` (including `gosec` and `errorlint`) over
the default and keyring build tags, exercises the keyring backend on Linux,
macOS, and Windows, enforces aggregate Linux statement-coverage floors of 70%
for both the main module and mock server. GitHub CodeQL default setup analyzes
Go and workflow sources, and pull requests also run dependency review. Run the
linter locally with:

```bash
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2 run
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2 run --build-tags=keyring
```

The Homebrew tap and Scoop bucket are separate public repositories so their
automation tokens remain scoped to their own package metadata. Homebrew and
Scoop may carry release candidates because users explicitly opt into those
project-owned sources. Submit the first `Shoon.fv-ssh-unlock` WinGet community
manifest only after stable `v0.2.0` exists and has passed Windows Sandbox
installation and removal testing. Do not promote a release candidate through
the normal WinGet identifier.
