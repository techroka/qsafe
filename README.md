<img src="docs/assets/qsafe-banner.png" alt="QSafe: post-quantum readiness for the systems you run" width="100%">

# QSafe

QSafe builds a quantum-safe cryptography inventory. A host **agent** collects
cryptographic metadata (SSH, VPN, keystores) and runs external scanners
(Syft, CBOMkit-theia, optionally Grype, testssl.sh and Zeek log import), signs
the result and sends it to **ingest**, which stores the raw payload in an
S3-compatible bucket, **normalises** everything into a CycloneDX 1.6 CBOM with
a quantum-risk classification per component, and writes it to Postgres for the
dashboard in `web/`.

> **Hard rule:** QSafe never reads or sends private key contents. See
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#private-key-rule).

QSafe is a public, non-commercial open-source initiative under the name
Techroka, licensed under the [Apache License 2.0](LICENSE).

## Important notices

* **Self-assessment aid only.** QSafe is not an official NACSA form, submission
  or certification, and nothing it produces is one. Verify everything yourself
  before you submit anything to NACSA.
* **Unofficial.** QSafe is aligned with NACSA's published requirements;
  unofficial; not affiliated with or endorsed by NACSA. No NACSA logos are used.
* **Output stays local by default.** No telemetry, no upload, no phone-home.
  The agent sends its signed job only to the ingest URL you configure
  (default `http://127.0.0.1:8080`), and ingest stores it only in the Postgres
  and S3-compatible store you configure. Grype, if you enable it, downloads its
  vulnerability database from Anchore (use `-grype-offline` to stop that), and
  the docker fallbacks may pull images. Treat reports as sensitive: they map
  your cryptographic weaknesses.
* **Authorised use only.** Scan only systems you own or are permitted to
  assess. QSafe does discovery and reporting only: no exploits, no brute force,
  no attack features. Network scanning (testssl.sh, Zeek import) is off by
  default and needs an explicit target list plus confirmation; see
  [Network scanning](#network-scanning-off-by-default) and [AUP.md](AUP.md).
* **testssl.sh** (GPLv2) runs only as a separate, unmodified process that you
  install yourself. Attribution, the upstream source link and the source offer
  are in [THIRD_PARTY.md](THIRD_PARTY.md).
* **Other products.** IBM Guardium and other products may be named for
  comparison or compatibility only. No affiliation is implied; trademarks
  belong to their owners.

Project documents: [CONTRIBUTING.md](CONTRIBUTING.md) ·
[SECURITY.md](SECURITY.md) · [AUP.md](AUP.md) (acceptable use) ·
[TRADEMARKS.md](TRADEMARKS.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## Layout

| Path | What |
| --- | --- |
| `cmd/qsafe` | The `qsafe` CLI: `qsafe agent identity\|scan\|submit`, `qsafe ingest serve\|register-agent\|list-agents\|revoke-agent\|restore-agent\|delete-agent\|blob-get`, `qsafe migrate up\|down\|status` |
| `agent/` | Job building, Ed25519 identity, submission |
| `agent/authz/` | Network-scan gate: enable flags, target lists, confirmation, audit log |
| `agent/collectors/` | SSH, VPN (OpenVPN/WireGuard/strongSwan) and keystore collectors |
| `agent/guard/` | Central private-key guard every output passes through |
| `agent/tools/` | Syft and CBOMkit-theia subprocess wrappers (docker fallback) |
| `scanners/testssl/` | Runs testssl.sh as a separate unmodified process, parses `--jsonfile` |
| `scanners/zeek/` | Parses Zeek `ssl.log` / `x509.log` (TSV and JSON) |
| `scanners/grype/` | Runs Grype on a Syft SBOM, parses its JSON |
| `normaliser/` | All inputs to a CycloneDX 1.6 CBOM; dedupe; quantum classification |
| `ingest/` | HTTP API, signature verification, replay protection |
| `store/` | SQL migrations (embedded), migration runner, Postgres repository |
| `blob/` | Raw payload storage: S3 (SigV4, path-style) or local directory |
| `job/` | Signed scan-job envelope shared by agent and ingest |
| `connectors/guardium/` | Optional stub only (returns `ErrNotConfigured`) |
| `export/nacsa/` | Placeholder schema only; the real NACSA form has not been obtained. Unofficial; not a NACSA form |
| `testdata/` | Sample scanner outputs and the e2e sample host tree |
| `web/` | Dashboard (Vite + React + TypeScript), built separately |
| `docs/` | Architecture overview and revision log |

## What QSafe covers

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/client-coverage-dark.png">
  <img src="docs/assets/client-coverage-light.png" alt="Where QSafe looks in your environment: VPN gateways and, when enabled, public TLS endpoints at the edge; SSH, keys and certificates, software libraries and crypto files on every host running the agent; application dependencies, known CVEs and shipped crypto config, tagged per app and owner; Zeek traffic logs when enabled. Everything goes to your own QSafe server. Source code analysis, mobile apps, SaaS, cloud KMS, HSMs and database encryption are not covered yet." width="100%">
</picture>

### From scan to risk report

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/coverage-dark.png">
  <img src="docs/assets/coverage-light.png" alt="What QSafe covers: it looks at SSH, VPN, keys and certificates, software libraries and known CVEs on the host, plus TLS endpoints and Zeek traffic logs on the network when enabled; runs them through a private-key guard, a signed job, ingest and the normaliser into a CycloneDX 1.6 CBOM; and classifies each component as quantum-vulnerable, quantum-weakened, quantum-resistant, PQC, PQC hybrid or unknown." width="100%">
</picture>

## Prerequisites

* Docker (with the compose plugin). Images used: `postgres:16-alpine`,
  `chrislusf/seaweedfs:4.56`, `golang:1.25-bookworm`, `anchore/syft:latest`,
  optionally `anchore/grype:latest`.
* Go 1.25 is optional: the Makefile uses a local `go` if present, otherwise it
  runs Go inside `golang:1.25-bookworm` with caches in `.cache/`.
* `python3` and `curl` for `make e2e`.
* Node 22+ and npm for `web/`.

## Quick start

```sh
cp .env.example .env        # dev placeholders only; .env is git-ignored
make dev                    # compose up (Postgres + SeaweedFS S3), build, migrate
make install                # copy qsafe to ~/.local/bin so it runs from anywhere
make ingest                 # API on http://127.0.0.1:8080 (foreground)
```

In another terminal:

```sh
set -a; source .env; set +a                     # export the QSAFE_* settings for qsafe ingest/migrate
qsafe agent identity                            # creates the key under your user config dir
qsafe ingest register-agent                     # paste the public_key when asked
qsafe agent scan -root testdata/e2e-sample -host demo-host -app demo-app -owner platform-team
curl -s http://127.0.0.1:8080/v1/components | python3 -m json.tool | head
```

Without `make install`, run the same commands as `./bin/qsafe ...`.

`make down` stops the `qsafe-dev` compose project (volumes are kept; add
`-v` to `docker compose -p qsafe-dev down` to wipe them).

### Ports (all bound to 127.0.0.1)

| Service | Host port |
| --- | --- |
| Postgres | 127.0.0.1:55432 |
| SeaweedFS S3 gateway | 127.0.0.1:58333 |
| qsafe ingest | 127.0.0.1:8080 |

## Make targets

| Target | Does |
| --- | --- |
| `make build` | Static `bin/qsafe` for this machine |
| `make dist` | Server release files in `dist/`: Linux `amd64`/`arm64` binaries, `SHA256SUMS` and `install.sh` |
| `make install` / `make uninstall` | Copy `qsafe` to / remove it from `~/.local/bin` (`PREFIX=/usr/local` to change) |
| `make up` / `make down` | Start / stop the `qsafe-dev` compose project |
| `make dev` | `up` + `build` + `migrate` |
| `make migrate` | Apply embedded migrations |
| `make ingest` | Run the API in the foreground |
| `make test` | `go test ./...` (+ `npm --prefix web test` if `web/package.json` exists) |
| `make test-integration` | Store integration test against the dev database |
| `make lint` | SPDX header check + `go vet` + gofmt check (+ `npm --prefix web run lint`) |
| `make check-spdx` | Fail if a source file lacks the SPDX/copyright header |
| `make check-dco RANGE=a..b` | Check every commit in the range is signed off (DCO) |
| `make e2e` | Full end-to-end run, see below |

## The qsafe CLI

Everything ships as one binary: `qsafe <tool> <command> [flags]`.

| Command | Does |
| --- | --- |
| `qsafe agent identity` | Print (and create if missing) the agent id and public key |
| `qsafe agent scan -root DIR` | Scan DIR, sign the job and POST it to ingest |
| `qsafe agent submit -file JOB.json` | Re-sign and POST a job written by `scan -out` |
| `qsafe ingest serve` | Run the ingest API |
| `qsafe ingest register-agent [KEY] [NAME]` | Allow an agent to submit jobs; prompts for the key when omitted |
| `qsafe ingest list-agents` | Show agents with their status, last contact and job count |
| `qsafe ingest revoke-agent AGENT` | Stop accepting jobs from an agent (id or name); its history stays |
| `qsafe ingest restore-agent AGENT` | Accept jobs from a revoked agent again |
| `qsafe ingest delete-agent AGENT` | Remove an agent that never submitted a job |
| `qsafe ingest blob-get -key KEY` | Print a stored raw payload |
| `qsafe migrate up\|down\|status` | Apply all, revert the last, or list migrations |
| `qsafe version` | Print the build version |

`qsafe help`, `qsafe <tool> help` and `qsafe <tool> <command> -h` show usage and
flags. `make` targets read `.env` themselves; when you call `qsafe ingest` or
`qsafe migrate` directly, export the settings first (`set -a; source .env; set +a`)
or pass `-database-url`. `qsafe agent` needs no database settings.

## Running each piece

### Installing the agent on a server

`make dist` writes everything a server needs into `dist/`. Copy it over and run the
installer, which picks the binary for the server's CPU, checks it against
`SHA256SUMS` and installs `/usr/local/bin/qsafe`:

```sh
make dist
scp dist/* user@server:/tmp/qsafe/
ssh user@server 'sudo sh /tmp/qsafe/install.sh'
```

Once release assets are published, `install.sh` downloads them itself when the
binaries are not next to it (`QSAFE_RELEASE_URL` overrides the download base,
`QSAFE_PREFIX` the install prefix, `--from DIR` a local directory).

### Agent

```sh
qsafe agent scan -root DIR [flags]
```

Key flags (each also has an env var, see `-h`):

* `-org`, `-host`, `-app`, `-owner`, `-env`: asset context linked to every component.
* `-identity PATH`: Ed25519 identity key (default `<user config dir>/qsafe/agent_ed25519.pem`, created with mode 0600).
  This is the agent's own signing identity, not collected data.
* `-syft-bin` / `-syft-docker-image` (default `anchore/syft:latest`) / `-syft-force-docker` / `-no-syft`.
* `-cbomkit-bin` / `-cbomkit-docker-image` / `-no-cbomkit`. There is no default docker image; if the
  binary is missing the job records `cbomkit-theia: unavailable` and continues.
* `-grype`: run Grype on the Syft SBOM (off by default). Grype downloads its vulnerability
  database from Anchore on first use and when it is stale (cached in the `qsafe-grype-db`
  docker volume for the docker fallback). `-grype-offline` runs it with
  `GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_VALIDATE_AGE=false`: no download, an
  already cached database is used, and results are only as current as that database.
* Syft and Grype always run with their update checks disabled
  (`SYFT_CHECK_FOR_APP_UPDATE=false`, `GRYPE_CHECK_FOR_APP_UPDATE=false`).
* Network scanning flags (testssl.sh, Zeek): see the next section.
* `-out FILE`: also write the signed payload; `-dry-run`: do not POST.
* `-dev-send-public-key`: dev only, for an ingest started with `-dev-auto-enrol`.

Paths in findings are relative to the scan root (`/etc/ssh/sshd_config`), the same convention as Syft.

Host-local collection (SSH/VPN/keystore config files, Syft and CBOMkit-theia on the
local filesystem) needs no extra flags.

### Network scanning (off by default)

testssl.sh connects to remote TLS endpoints, and Zeek logs describe traffic of other
machines on a monitored network. Both are **disabled** unless you turn them on, and
each run needs three things:

1. **An enable flag:** `-enable-testssl` and/or `-enable-zeek`. Passing
   `-testssl-target`, `-targets-file`, `-zeek-log-dir` or `-zeek-scope` without it is
   an error.
2. **An explicit target list.**
   * testssl.sh: `-testssl-target host:port` (repeatable) and/or `-targets-file FILE`
     (one target per line, `#` comments).
   * Zeek: `-zeek-log-dir DIR` plus `-zeek-scope` declaring the networks the sensor
     monitors (CIDRs or a description; repeatable or comma-separated).
3. **Confirmation.** On an interactive terminal the agent prints the targets and you
   type `yes`. Without a terminal (scripts, CI) it refuses unless you pass
   `--i-am-authorised`, which states that you own or are permitted to assess every
   target.

Every authorised run appends one JSON line per scanner to a local audit log before
anything is scanned: UTC timestamp, local OS user, hostname, scanner, targets, how it
was authorised (`interactive` or `flag`), agent version and job id. The default is
`<user config dir>/qsafe/audit.log` (`-audit-log` or `QSAFE_AUDIT_LOG` to change it;
file mode 0600, directory 0700). If the audit log cannot be written, the scan is
refused.

```sh
qsafe agent scan -root / -enable-testssl -testssl-target app.example.test:443 \
  -targets-file targets.txt                      # prompts: type "yes"
qsafe agent scan -root / -enable-zeek -zeek-log-dir /var/log/zeek/current \
  -zeek-scope 10.20.0.0/16 --i-am-authorised     # non-interactive
```

### Ingest

```sh
QSAFE_DATABASE_URL=... qsafe ingest serve [-addr 127.0.0.1:8080] [-dev-auto-enrol] [-migrate]
```

* `POST /v1/jobs`: signed scan job. Headers `X-QSafe-Agent-Id` and
  `X-QSafe-Signature` (base64 Ed25519 signature over the exact body bytes).
  Rejects unknown or revoked agents, bad signatures, an `agent_id` that does not
  match the signer, timestamps outside ±5 minutes, replayed `job_id`s (409), and
  any payload that contains private key material (422).
* `GET /healthz`, `GET /v1/assets`, `GET /v1/components[?asset_id=&risk=&include=libraries]`,
  `GET /v1/findings[?asset_id=]`. Listings return `{"items": [...]}` with camelCase
  fields that match `web/src/api/types.ts`.
* `GET /v1/agents` lists agents. `POST /v1/agents` (`{"publicKey", "name"}`),
  `POST /v1/agents/{id}/revoke`, `POST /v1/agents/{id}/restore` and `DELETE /v1/agents/{id}`
  manage them and need `Authorization: Bearer $QSAFE_ADMIN_TOKEN`. Without the variable
  (or with one under 16 characters) agent management is CLI-only; the dashboard's
  **Agents** page asks for the token and keeps it in that browser tab only.
* CORS: GET endpoints and agent management allow `http://127.0.0.1:5173` and
  `http://localhost:5173` (`-cors-origins`). `POST /v1/jobs` is never exposed to web pages.
* **mTLS is stubbed.** `-mtls-mode dev-loopback` (default) binds loopback only and accepts
  job submissions only from loopback clients. `-mtls-mode required` is a TODO and refuses to
  start. Production needs TLS with client-certificate verification bound to agent ids.
* Agent enrolment: `qsafe ingest register-agent` (prompts), `qsafe ingest register-agent KEY NAME`,
  `ssh host sudo qsafe agent identity | qsafe ingest register-agent NAME`, or the dashboard.
  Remove an agent with `qsafe ingest revoke-agent` (kept for history, can be restored); only
  agents that never sent a job can be deleted. `-dev-auto-enrol`
  trusts loopback agents on first use (dev only, logs a warning).
* Raw payloads go to S3 when `QSAFE_S3_ENDPOINT` is set and the bucket is reachable at
  startup; otherwise to `QSAFE_BLOB_DIR` (default `.data/blobs`). `/healthz` shows which.

### Migrations

`qsafe migrate up|down|status`, or `qsafe ingest serve -migrate` to apply them at
startup. The SQL lives in `store/migrations/` and is embedded in the binary.

## Tests

* `make test`: unit tests. Besides the list below they cover the network-scan gate
  (disabled by default, enable flags, target lists, TTY confirmation, `--i-am-authorised`,
  audit log content and permissions, refusal when the audit log cannot be written), a
  local scan run with all Go network entry points guarded (no outbound call), Syft/Grype
  update checks disabled in the subprocess environment, and a source scan that fails on
  outbound network code outside a reviewed allow-list (`internal/netpolicy`). The web
  tests check that the dashboard fetches only from its configured API base and that
  `web/src` has no other absolute URLs. They also cover every fixture → CBOM (spec 1.6, expected assets,
  classification, cross-source dedupe, asset/owner linking), the private-key guard
  (each pattern rejected, public material allowed), a fixture tree of real generated
  private keys run through all collectors with the serialised job checked for any key
  material, signature verification (valid, tampered, unknown agent, replay, stale,
  agent-id binding, dev auto-enrol), and the zeek/testssl/grype parsers.
* `make test-integration` (or set `QSAFE_TEST_DATABASE_URL`): store integration test.
  Skipped when the variable is unset.

## End-to-end

`make e2e` runs `scripts/e2e.sh`. It starts the compose project if it is not already
running, migrates, starts ingest (and records its PID in `.e2e/ingest.pid`), registers a
fresh agent identity kept in `.e2e/`, copies `testdata/e2e-sample` to `.e2e/sample` and
writes its `wg0.conf` from `wg0.conf.template` with a **fake** WireGuard `PrivateKey`
generated for that run (no key is committed), scans the copy (Syft via docker if no
binary), re-submits the same job to show replay rejection, then prints Postgres row
counts, the API listings, and checks that the generated key appears nowhere in the sent
job, the stored raw payload, or Postgres. It also checks the network-scan gate with dry
runs (Zeek import refused without `-enable-zeek`, refused on a non-TTY without
confirmation, allowed with `--i-am-authorised` and written to `.e2e/audit.log`). It
stops only the ingest PID it started, and brings compose down only if it started it
(`E2E_KEEP_COMPOSE=1` keeps it; `E2E_GRYPE=1` also runs Grype).

## Licence

QSafe is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for the
copyright notice and third-party notices, and [THIRD_PARTY.md](THIRD_PARTY.md) for every
third-party component, its licence and how QSafe uses it. testssl.sh (GPLv2) is only
ever executed as a separate, unmodified process. Every source file carries an SPDX
header (`make check-spdx`).

Contributions are welcome under the Developer Certificate of Origin: see
[CONTRIBUTING.md](CONTRIBUTING.md). Also see [SECURITY.md](SECURITY.md),
[AUP.md](AUP.md), [TRADEMARKS.md](TRADEMARKS.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
