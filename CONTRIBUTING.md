# Contributing to QSafe

Thanks for helping. QSafe is a public, non-commercial open-source initiative
under the name Techroka, licensed under the [Apache License 2.0](LICENSE). By
contributing you agree that your contribution is licensed under the same terms.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) and the
[Acceptable Use Policy](AUP.md) first. Report security problems privately as
described in [SECURITY.md](SECURITY.md), not in public issues.

## Build and test

You need Docker (with the compose plugin). Go 1.25 is optional: the Makefile
runs Go inside `golang:1.25-bookworm` when no local `go` is installed. The web
dashboard needs Node 22+ and npm.

```sh
make build                 # bin/qsafe (make install copies it to ~/.local/bin)
make lint                  # SPDX headers, go vet, gofmt (+ web type-check)
make test                  # Go unit tests (+ web tests)
make e2e                   # full end-to-end run against the qsafe-dev compose project
npm --prefix web ci        # once, for the web dashboard
npm --prefix web test
npm --prefix web run lint
npm --prefix web run build
```

`make e2e` uses only the `qsafe-dev` compose project, binds everything to
127.0.0.1, and brings compose down again if it started it.

Before you open a pull request, make sure `make lint`, `make test` and the web
commands pass. CI (`../.github/workflows/qsafe.yml`) runs the same checks plus
the DCO check below (`../.github/workflows/dco.yml`).

## Developer Certificate of Origin (DCO)

QSafe uses the [Developer Certificate of Origin](https://developercertificate.org)
instead of a contributor licence agreement. The DCO is a short statement that
you wrote the contribution, or otherwise have the right to submit it under the
project's open-source licence. You agree to it by adding a `Signed-off-by:` line
to **every commit**:

```
Signed-off-by: Your Name <you@example.com>
```

Git adds this line for you when you commit with `-s`:

```sh
git commit -s -m "agent: explain what changed"
```

The name and email must match the commit's author (your `user.name` and
`user.email`). Use your real name or the name you are publicly known by.

Forgot to sign off? Fix the commits on your branch and force-push:

```sh
git rebase --signoff origin/main      # adds the trailer to every commit since main
git commit --amend --signoff          # or just the last commit
```

Check a range locally the same way CI does:

```sh
make check-dco RANGE=origin/main..HEAD
# or: scripts/check-dco.sh origin/main..HEAD
```

The check skips merge commits.

## SPDX headers

Every source file we own starts with exactly these two lines, in the file's
comment syntax (after a shebang line, if there is one):

```go
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors
```

```sh
#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
```

This applies to Go, TypeScript/TSX, shell, Python, SQL, YAML, Makefiles and
Dockerfiles. JSON, lockfiles, Markdown, `testdata/` fixtures and generated
files are exempt. `make check-spdx` (part of `make lint` and CI) lists any file
that is missing the header. "The Techroka Authors" is a placeholder until the
Techroka legal entity exists (see [NOTICE](NOTICE)).

## What we accept: authorised use, no attack features

QSafe is a discovery and reporting tool for cryptographic inventory. We will
not merge contributions that turn it into an attack tool. In particular:

* **No exploitation**: no exploit code, payloads, or proof-of-concept attacks
  against the weaknesses QSafe reports.
* **No brute force or credential attacks**: no password guessing, key
  cracking, or reading of private keys, keystore contents or secrets. QSafe
  never reads or sends private key material (see
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#private-key-rule)).
* **No denial of service**, stress testing, evasion or stealth features.
* **No new outbound network calls by default.** QSafe sends nothing anywhere
  except to endpoints the operator configures. The test in
  `internal/netpolicy` fails when non-test Go code makes outbound connections
  outside a reviewed allow-list; extending that list needs a clear reason in
  the pull request. No telemetry, analytics or update checks.
* **Network scanning stays gated.** Anything that touches systems other than
  the local host must be off by default and go through the authorisation gate
  in `agent/authz` (explicit targets, confirmation, audit log).
* **Tests must not scan real systems.** Use fixtures in `testdata/`, fake
  binaries, and reserved names such as `example.test` and documentation
  address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
* **No secrets in the repository**, including realistic-looking fake keys.
  Generate test keys at runtime (see `internal/testkeys` and `scripts/e2e.sh`).

Use QSafe, and test your changes, only on systems you own or are permitted to
assess. See [AUP.md](AUP.md).

## Pull requests

* Keep changes focused, explain *why* in the description, and add tests.
* Record notable design decisions in [docs/REVISIONS.md](docs/REVISIONS.md).
* Add user-visible changes under `Unreleased` in [CHANGELOG.md](CHANGELOG.md). A
  release tag fails unless its version has a section there; that section becomes
  the GitHub release notes.
* Do not use any agency's or regulator's name to describe QSafe or its output as official,
  approved, certified or endorsed. QSafe is unofficial; see the README notices.
