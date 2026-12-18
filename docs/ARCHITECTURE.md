# QSafe architecture

## Data flow

```
 host / image / sample dir                                   ingest (127.0.0.1:8080)
┌────────────────────────────────────┐   signed JSON    ┌──────────────────────────────────────┐
│ qsafe agent scan                    │ ───────────────▶ │ POST /v1/jobs                         │
│  collectors: ssh vpn keystore pgp   │  X-QSafe-Agent-Id│  1. agent lookup (agents table)       │
│  tools: syft, cbomkit-theia         │  X-QSafe-Signature  2. Ed25519 verify over body bytes  │
│  optional: grype, testssl.sh, zeek  │                  │  3. agent_id binding, ±5 min window   │
│        │                            │                  │  4. private-key guard (422 on match)  │
│        ▼                            │                  │  5. job_id claim (replay → 409)       │
│  guard.SanitizeJob + final check    │                  │  6. raw payload → S3 / local dir      │
│  sign with Ed25519 identity         │                  │  7. normaliser → CycloneDX 1.6 CBOM   │
└────────────────────────────────────┘                  │  8. Postgres (one transaction)        │
                                                         │  9. new findings ─▶ notifier (async)  │ ─▶ webhook / SMTP
                                                         │ GET /v1/assets|components|findings ──▶ web/  (off by default)
                                                         │ admin: exports, CBOM, triage ◀─────── web/, qsafe report
                                                         └──────────────────────────────────────┘
```

1. **Agent** (`qsafe agent`, `agent/`) walks the scan root without following
   symlinks. Collectors emit `job.Finding`s: SSH algorithm directives and public
   host keys, PEM public keys in `.pub` files, OpenPGP public keys from system
   keyrings, OpenVPN/WireGuard/strongSwan crypto settings, and keystore type by
   magic bytes. Syft and CBOMkit-theia run as subprocesses (Syft falls back to
   `docker run anchore/syft`). A missing tool becomes a `tool_outputs[]` entry
   with status `unavailable`; it never fails the scan.
2. The job (`job.ScanJob`) is sanitised by the guard, serialised, checked once
   more (fail closed), signed with the agent's Ed25519 identity key, and POSTed.
3. **Ingest** (`qsafe ingest`, `ingest/`) verifies, stores the exact signed bytes as
   `jobs/<agent_id>/<job_id>.json`, normalises, and persists.
4. **Normaliser** (`normaliser/`) turns every input into one CycloneDX 1.6 BOM:
   * `cryptographic-asset` components with `cryptoProperties.assetType`
     `algorithm` / `certificate` / `protocol` / `related-crypto-material`,
     `algorithmProperties` (primitive, parameterSetIdentifier,
     nistQuantumSecurityLevel), `protocolProperties.cipherSuites`,
     `certificateProperties`;
   * `library` components from the Syft SBOM, flagged `qsafe:crypto-library`;
   * `vulnerabilities` from Grype, linked to library components.

   Components are **deduplicated** by a stable key (asset type + canonical name
   + parameters, e.g. `algorithm|aes-256-gcm`). Each source location becomes an
   `evidence.occurrences[]` entry, and source names and aliases are kept as
   properties. Every component carries `qsafe:organisation/host/application/owner`
   properties from the job's asset context, and `qsafe:quantum-risk` and reason.
5. **Store** (`store/`) upserts organisation → owner → host asset → application
   asset, then writes the snapshot (full CBOM as JSONB), components,
   occurrences, raw agent findings with their risk, and vulnerabilities.
   Listings read each asset's latest snapshot.
6. **Reporting** (`export/`, `ingest/report.go`, `qsafe report`): CSV/JSON exports,
   CBOM downloads, post-scan triage with an audit history, and optional
   notifications (`notify/`) for new findings. See [Reporting and
   export](#reporting-and-export), [Triage](#triage) and
   [Notifications](#notifications).

## Quantum-risk classification

`normaliser/classify.go` maps names from every tool (SSH, OpenSSL, IANA,
strongSwan, Zeek, CBOMkit) to canonical algorithms:

| Class | Examples |
| --- | --- |
| `quantum-vulnerable` (Shor) | RSA, DSA, DH/FFDHE, ECDH, ECDSA, Ed25519/Ed448, X25519/X448 |
| `quantum-weakened` (Grover/BHT) | AES-128/192, SHA-256, SHA-1, MD5, 3DES, RC4 |
| `quantum-resistant` | AES-256, ChaCha20-Poly1305, SHA-384/512, HMAC, PRF |
| `pqc` | ML-KEM, ML-DSA, SLH-DSA, FN-DSA |
| `pqc-hybrid` | X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519 |

Protocols, certificates and keys take the worst class of what they reference.
See docs/REVISIONS.md for the reasoning behind the extended taxonomy.

## Private key rule

QSafe never reads or sends private key contents. This is enforced in layers:

1. **Collectors avoid private key files.** The walker refuses to hand likely
   private-key paths (`id_*`, `*_key`, `*.key`, `*.pem`, `*.ppk`, `ipsec.secrets`,
   WireGuard `privatekey`, ...) to any collector. Host keys are read only from
   `.pub` files. `HostKey`, OpenVPN `key`/`tls-auth` and similar directives record
   the *path* only. WireGuard parsing inspects key *names* and never slices the
   `PrivateKey` value. OpenVPN inline `<key>`/`<tls-crypt>` blocks are skipped.
   Keystores are identified from their first 16 bytes; entries are never parsed
   and no password is used. `.gpg`/`.asc` files are skipped too, except under
   known public keyring locations (`/etc/apt/trusted.gpg.d/`, `/etc/apt/keyrings/`,
   `/usr/share/keyrings/`, `/usr/share/postgresql-common/pgdg/`,
   `/usr/share/gnupg/`, `/etc/pki/rpm-gpg/` and `/etc/apt/trusted.gpg`,
   matched as a prefix of the root-relative path). A keyring there that
   contains any secret key packet, or armour the guard flags, produces no
   findings; GnuPG keybox files are not parsed.
2. **Central guard** (`agent/guard`). Every finding, note and tool output passes
   through it. It detects PEM/RFC 7468 private key armour (including RSA, EC, DSA,
   OPENSSH, ENCRYPTED, PGP and SSH2), PuTTY key files, WireGuard
   `PrivateKey=`/`PresharedKey=`, base64/hex/raw DER private keys (PKCS#1,
   PKCS#8, SEC1, encrypted PKCS#8, PKCS#12) by structure, and the OpenSSH key
   magic. A matching value is replaced wholesale. CycloneDX
   `relatedCryptoMaterialProperties.value` for secret types is dropped.
3. **Fail closed.** The agent refuses to send a payload the guard still flags,
   and ingest rejects one with 422 before storing anything.
4. **Tests.** `agent/noleak_test.go` builds a tree of real generated keys (RSA,
   ECDSA, Ed25519, OpenSSH, PKCS#8, encrypted PKCS#8, PuTTY, WireGuard, PKCS#12,
   JKS) and fails if any key material, in any base64 alignment or hex, appears in
   the job JSON. `make e2e` generates a fake WireGuard key at runtime (no key is
   committed; the sample holds a `wg0.conf.template` placeholder) and shows it
   absent from the sent job, the S3 object and Postgres.

The agent's own Ed25519 identity key is not collected data. It lives outside the
repository by default (`<user config dir>/qsafe/agent_ed25519.pem`, mode 0600)
and is never placed in a job.

## Network scanning gate

Host-local collection (config files, keystores, Syft and CBOMkit-theia on the
local filesystem) runs by default. The two network scanners do not:

* **testssl.sh** connects to remote endpoints;
* **Zeek import** carries traffic metadata about other machines, so it is
  treated as network scanning and gated the same way.

`agent/authz` turns flags into a `Plan` (enable flag required; explicit
testssl.sh targets via `-testssl-target`/`-targets-file`; Zeek log dir plus a
declared `-zeek-scope`), then `Gate.Authorise` asks for confirmation (typing
`yes` on a TTY, or `--i-am-authorised`; a non-TTY without the flag is refused)
and appends one JSON line per scanner to the audit log
(`<user config dir>/qsafe/audit.log`, 0600 in a 0700 directory) **before**
returning a `Grant`. If the audit write fails, there is no grant. `BuildJob`
runs network scanners only for the targets in the `Grant`; a zero or nil grant
permits nothing, and the grant's fields are unexported, so library callers
cannot skip the gate.

## Local-only output

QSafe makes outbound connections only to endpoints the operator configures:

| From | To | Why |
| --- | --- | --- |
| agent | `-ingest-url` (default `http://127.0.0.1:8080`) | submit the signed job (`agent.Submit`) |
| agent → testssl.sh | the listed, authorised targets | TLS scan (only when enabled) |
| agent (`agent/dbscan`) | the listed, authorised PostgreSQL servers | read TLS and password settings (only when enabled) |
| ingest | `QSAFE_DATABASE_URL`, `QSAFE_S3_ENDPOINT` | Postgres and raw payload storage |
| ingest, `qsafe crypto` | `QSAFE_OPENBAO_ADDR` (only with `QSAFE_ENCRYPTION_ENABLED=true` or a `qsafe crypto` command) | OpenBao Transit: data keys, unwrap, rewrap, blind-index HMAC, operator key rotation (`crypto/openbao`) |
| web dashboard | `VITE_QSAFE_API` (default `http://127.0.0.1:8080`) | listings; with the admin token: agent management, triage changes, export and CBOM downloads (saved through a browser Blob URL, no other host) |
| ingest (`notify/webhook.go`), `qsafe report notify-test` | `QSAFE_NOTIFY_WEBHOOK_URLS` (only with `QSAFE_NOTIFY_ENABLED=true`) | POST a JSON summary of new findings; https only (http for loopback), no redirects, no proxy |
| ingest (`notify/smtp.go`), `qsafe report notify-test` | `QSAFE_NOTIFY_SMTP_ADDR` (only with `QSAFE_NOTIFY_ENABLED=true`) | e-mail the same summary; STARTTLS or TLS required except to a loopback relay |

There is no telemetry or update check. Syft and Grype run with
`SYFT_CHECK_FOR_APP_UPDATE=false` / `GRYPE_CHECK_FOR_APP_UPDATE=false`. The one
documented exception is Grype's vulnerability database, which Grype downloads
from Anchore when Grype is enabled; `-grype-offline` sets
`GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_VALIDATE_AGE=false`. Docker
fallbacks may pull their image if it is missing locally.

Tests keep this true: `internal/netpolicy` parses all non-test Go code and
fails on outbound network APIs (`net/http` clients and requests, `net.Dial*`,
`tls.Dial*`, pgx connections, any `net/smtp` import) outside an allow-list (`agent/agent.go`,
`blob/blob.go`, `store/store.go`, `cmd/qsafe/migrate.go`, `agent/dbscan/postgres.go`,
`crypto/openbao/client.go`, `notify/webhook.go`, `notify/smtp.go`);
`agent/nonet_test.go` runs a full local scan with Go's HTTP transport and DNS
resolver guarded; tool tests check the update-check variables reach the
subprocess; and `web/src/api/network.test.ts` checks the dashboard only
fetches under its API base and `web/src` has no other absolute URLs.

## Trust and transport

* Agents are identified by `ag_` + the first 12 bytes of SHA-256(public key),
  registered with `qsafe ingest register-agent` or the dashboard. `-dev-auto-enrol` allows
  trust-on-first-use from loopback only.
* Revoking sets `agents.revoked_at`; ingest then rejects the agent's jobs with 401
  while its past jobs and results stay. Re-registering a revoked key is refused so
  it can only come back through an explicit restore. Agents that have jobs cannot be
  deleted, because `scan_jobs` references them.
* The **admin API** (agent management, exports, CBOM downloads, triage changes) needs a
  bearer token (`QSAFE_ADMIN_TOKEN`, at least 16 characters, compared in constant time)
  and, in dev-loopback mode, a loopback client. Without the token those endpoints answer
  403 and the same operations stay in the CLI, which works directly against the
  database. The read endpoints (`/v1/assets`, `/v1/components`, `/v1/findings`,
  `/v1/findings/{id}/history`, `/v1/agents`) are open in `dev-loopback` mode and need
  the same token in `required` mode (see Transport).
* **There is no per-user authentication.** Everyone holding the admin token is the same
  principal; triage history records it as `admin-token` (`cli` for `qsafe report`,
  `system` for automatic reopening). An optional `X-QSafe-Actor` header (CLI: `-actor`,
  default the OS user) is stored as `claimedActor` and is **self-asserted and not
  verified**: it is a note, not an identity. Per-user accounts (OIDC or similar) with
  roles are future work; until then, hand the token only to people who may change
  triage and download every finding.
* Replay protection: `scan_jobs.id` (the agent's random job id) is the primary key;
  timestamps must fall within ±5 minutes.
* **Transport.** `dev-loopback` (default) is plain HTTP on loopback only. `required`
  is HTTPS (TLS 1.3) on any address (`ingest/tls.go`). The agent presents a
  self-signed certificate over its Ed25519 identity key; `POST /v1/jobs` needs
  that certificate and refuses it unless `AgentIDFromPublicKey(cert key)` equals
  `X-QSafe-Agent-Id`, before the signature is checked against the registered key.
  The registry of agent keys is the only trust list: there is no client CA, and
  revoking an agent closes both checks. The TLS layer only *requests* a client
  certificate so that the dashboard can read over the same listener.
* **Reads.** `GET /v1/assets|components|findings|agents` and the triage history are
  open in `dev-loopback` mode, where only this machine reaches them. In `required`
  mode they need the admin token (`Server.readable`), and ingest refuses to start
  without one: listening on the network, they would otherwise map an estate's weak
  cryptography for anyone who can reach the port. `/healthz` stays open.

## Data model (store/migrations/)

`organisations` → `owners` → `assets` (kind `host` | `application`, an application
has a parent host) · `agents` (public keys) · `scan_jobs` (replay guard, raw
object URI, status) · `snapshots` (CBOM JSONB per job) · `crypto_components`
(per snapshot, unique dedupe key) → `component_occurrences` · `findings` (raw
agent findings with risk) · `vulnerabilities` (Grype) · `finding_triage` (status
per stable finding identity) → `finding_triage_events` (audit history).

`0002_encryption_at_rest` adds, for each encrypted field `X`, a sibling
`X_enc jsonb` (the envelope), drops `NOT NULL` from `X` and adds a check that
one of the two is set; `assets.name_bidx` (blind index, unique per
`(organisation_id, kind, name_bidx)` plus a plain index); `scan_jobs.raw_kek_version`
(KEK version of the raw payload envelope, `NULL` = plaintext blob); and the
one-row `encryption_state` table. See [Encryption at rest](#encryption-at-rest).
`0003_triage` adds `finding_key` (stable identity, see [Triage](#triage)) to
`findings` and `vulnerabilities` with an `(asset_id, finding_key)` index, and the
`finding_triage` / `finding_triage_events` tables. Its down migration drops all
triage state and history (export first if it must be kept). Ingest, `qsafe crypto`
and `qsafe report` refuse to start until 0003 is applied (`qsafe migrate up`).

## Encryption at rest

Optional, off by default (`QSAFE_ENCRYPTION_ENABLED=false` keeps the exact
pre-encryption behaviour). When on, sensitive database fields and the raw
signed job payloads are envelope-encrypted with keys held in
OpenBao Transit. Code: `crypto/envelope` (format,
seal/open, rewrap, blind index), `crypto/openbao` (Transit client),
`store/crypto*.go` (field wiring and maintenance), `blob/encrypted.go`,
`cmd/qsafe/crypto.go`.

### Key hierarchy

```
OpenBao Transit (never leaves OpenBao)          QSafe (process memory, briefly)        Postgres / blob store
┌──────────────────────────────────────┐  datakey/plaintext  ┌──────────────────┐     ┌───────────────────────┐
│ KEK  qsafe-kek   aes256-gcm96         │ ──────────────────▶ │ DEK (256-bit)     │ ──▶ │ envelope:              │
│      exportable=false                 │  plaintext + wrapped│ AES-256-GCM, once │     │  wrapped_dek (vault:vN)│
│      allow_plaintext_backup=false     │ ◀────────────────── │ then zeroed       │     │  nonce, ct+tag         │
│      deletion_allowed=false           │  decrypt (batch)    └──────────────────┘     └───────────────────────┘
│ HMAC qsafe-hmac  type hmac (same flags)│ ── hmac ──▶ blind index  assets.name_bidx
└──────────────────────────────────────┘
```

* **KEK**: Transit key `qsafe-kek`. QSafe never sees it; it only asks OpenBao
  to wrap and unwrap data keys.
* **DEK**: a fresh 256-bit key per field value per row, from
  `POST <mount>/datakey/plaintext/qsafe-kek` (`bits=256`). It encrypts that one
  value, then its plaintext bytes are zeroed (`clear`). Only the wrapped DEK
  (`vault:vN:...`) is stored. Reads unwrap with `POST <mount>/decrypt/qsafe-kek`.
  There is **no DEK cache**: every read unwraps again. List endpoints unwrap a
  whole page with one Transit `batch_input` call (the client splits batches
  above 1000 items). Zeroing is best effort: Go's AES key schedule and
  OpenBao's JSON response buffers are not under QSafe's control beyond
  clearing the buffers it owns.
* **Blind-index key**: separate Transit key `qsafe-hmac` (type `hmac`), so the
  KEK is never used for HMAC and the HMAC key cannot decrypt.

### Envelope format and AAD

Each encrypted value is stored as JSON (in a `jsonb` column, or as the object
body in blob storage):

```json
{"v":1,"kek":"qsafe-kek","kek_version":3,"wrapped_dek":"vault:v3:...","nonce":"<base64 96-bit>","ct":"<base64 ciphertext || 128-bit tag>"}
```

The cipher is AES-256-GCM (`crypto/aes` + `cipher.NewGCM`) with a random
96-bit nonce from `crypto/rand`. The AAD is

```
qsafe:v1:<table>:<column>:<row primary key>      e.g. qsafe:v1:findings:path:6f1c...
qsafe:v1:blob:raw:<object key>                    e.g. qsafe:v1:blob:raw:jobs/ag_x/job_y.json
```

so a ciphertext copied to another row, column or object key does not
decrypt. Row ids are generated in Go before insert for this reason. Table and
column names may not contain `:`, which keeps the AAD unambiguous.

Everything **fails closed**: a tag mismatch, unknown `v`, unknown fields,
trailing data, a `kek` other than the configured one, a `kek_version` that
disagrees with the `vault:vN:` prefix, a short nonce or ciphertext, or the
wrong location is an error. No partial plaintext is returned and a failed
envelope never falls back to the plaintext column. A listing with one bad
envelope fails as a whole (HTTP 500), and with encryption disabled an
encrypted row is an error (`store.ErrEncryptionDisabled`), not a skipped row.

### Field inventory

| Field | Encrypted | Blind index | Reason |
| --- | --- | --- | --- |
| raw job payload (blob `jobs/<agent>/<job>.json`, S3 or local dir) | yes | no | The complete signed job: hostnames, paths, configs, tool output. AAD binds the object key. |
| `assets.name` | yes | yes (`name_bidx`) | Host names (and internal application names). Used in the `(organisation_id, kind, name)` upsert, so encrypted rows are unique on `(organisation_id, kind, name_bidx)`; `GET /v1/assets?name=` looks up by HMAC. Host names are normalised (trim, lower-case, no trailing dot) before HMAC; application names are indexed exactly. |
| `findings.path` | yes | no | File paths on the scanned host. |
| `findings.evidence` | yes | no | Configuration excerpts. |
| `findings.params` (jsonb) | yes | no | Referenced paths, host key paths, directive values. |
| `component_occurrences.location` | yes | no | File paths and `host:port` targets. |
| `component_occurrences.context` | yes | no | Surrounding config lines. |
| `crypto_components.properties` (jsonb) | yes | no | Carries `qsafe:host`, `qsafe:application`, `qsafe:owner`, sources. Not queried in SQL. |
| `snapshots.cbom` (jsonb) | yes | no | The full CBOM repeats every host name, path and occurrence. It is written once and never filtered in SQL (listings read the normalised tables), so encrypting it costs one DEK per job; the price is that SQL/JSON queries over the CBOM are no longer possible. CBOM downloads decrypt it through `store.Store.Enc` (`store/cbom.go`). |
| `scan_jobs.notes` (jsonb) | yes | no | Collector/tool notes can mention paths and hosts. (A job claimed but never processed keeps the empty default `[]` in plaintext; `status` counts it until `encrypt-existing` runs.) |
| `owners.contact` | yes | no | Contact details (email/phone). Not written by ingest today; covered so any writer must use the envelope. |
| `organisations.name`, `owners.name` | no | — | Tenant and team labels used in unique keys and joins; low sensitivity. |
| `assets.environment`, `kind`, timestamps | no | — | Low-sensitivity enums used in filters. |
| `crypto_components.name`, `bom_ref`, `dedupe_key`, `version`, `purl`, risk columns | no | — | Algorithm/protocol/library identifiers needed for sorting, dedupe and risk queries. **Residual risk:** certificate components use the certificate subject as name and in `dedupe_key`, which can contain a host name (the subject is presented to every TLS client, but internal names leak). Encrypting these would need application-side sorting and a keyed dedupe key; left as follow-up. |
| `component_occurrences.sources`, `line` | no | — | Tool names and line numbers. |
| `findings.type`, `collector`, `algorithm`, `quantum_risk`, `risk_reason` | no | — | Classification used for severity and filtering; no host data. |
| `vulnerabilities.*` | no | — | Public CVE ids, package names and advisory URLs. |
| `scan_jobs.error` | no | — | QSafe's own error strings, needed for operations without OpenBao. |
| `scan_jobs.raw_object_uri` | no | — | Contains only agent id and job id. |
| `agents.public_key` | no | — | Public keys only; private keys never reach ingest. |
| `agents.name` | no | — | Operator-chosen label used by `ResolveAgent` lookups; choose labels that are not sensitive. |
| S3 secret key (`QSAFE_S3_SECRET_KEY`), admin token | n/a | — | Configuration (environment), never stored in Postgres. Keep them in a secret manager / `.env` with tight permissions. |
| `finding_triage.reason`, `finding_triage.assignee` | yes | no | Free text and names; may describe compensating controls, people or internal systems. |
| `finding_triage_events.detail` (jsonb) | yes | no | Audit detail: reason, previous/new assignee and the self-asserted actor name. |
| `finding_triage.status`, `updated_by`, timestamps; `finding_triage_events.actor`, `from_status`, `to_status`, `finding_id`, `scan_job_id` | no | — | Workflow enums, principals (`admin-token`, `cli`, `system`), ids and times, needed for filtering and audit without OpenBao. |
| `findings.finding_key`, `vulnerabilities.finding_key`, `finding_triage.finding_key` | n/a (keyed) | it is one | With encryption on it is `hmac:` + a Transit HMAC (domain `findings.finding_key`) of the finding identity, so encrypted paths are not exposed by a guessable hash. With encryption off it is `sha256:` + a plain SHA-256 (the path is plaintext in the same row anyway). `encrypt-existing` re-keys `sha256:` keys to `hmac:` and `decrypt-all` back; `status` counts both. |
| notification settings (webhook URLs, webhook secret, SMTP password) | n/a | — | Not stored in Postgres: they come from the environment or 0600 files (`QSAFE_NOTIFY_*_FILE`), like the admin token. Any future secret column must use `envelope.Encryptor.Encrypt(ctx, table, column, pk, plaintext)` / `Decrypt` and be added to `store.EncryptedColumns` so `status`, `encrypt-existing`, `rewrap`, `decrypt-all` and `set-min-version` cover it. |

Leakage that remains by design: ciphertext length reveals plaintext length
(no padding), `NULL` vs set reveals whether an optional field was empty, and
equal blind indexes reveal equal host names within an organisation.

### Legacy rows and migration

A value lives in exactly one place: `X` (plaintext; legacy or encryption
disabled) or `X_enc` (envelope, `X` is `NULL`). Readers decrypt `X_enc` when it
is set and use `X` only when `X_enc` is `NULL`, so a database can hold both
during migration. With encryption on, an ingest for a host that still has a
legacy plaintext row reuses that row (matched by normalised name) instead of
creating a duplicate. Raw payloads are told apart by content: an object that
looks like an envelope must decrypt; anything else is a legacy plaintext
payload. `scan_jobs.raw_kek_version` records which is which.

Turning encryption on for an existing database:

```
qsafe migrate up                     # adds the *_enc / *_bidx columns (0002)
QSAFE_ENCRYPTION_ENABLED=true qsafe ingest serve ...   # new data is encrypted
qsafe crypto encrypt-existing        # converts legacy rows + raw payloads; idempotent, batched
qsafe crypto status                  # plaintext column and SHA256 finding keys should be 0 everywhere
```

`encrypt-existing` runs one transaction per batch (`-batch`, default 200),
locks the rows it converts, and can be re-run after an interruption. It first
refuses if two plaintext host assets differ only in case/whitespace (they
would share a blind index; merge them first). Raw payloads are located from
`scan_jobs.raw_object_uri` (`file://` or `s3://`), never by falling back to
another store; `-skip-blob-errors` reports unreadable objects and continues.
Payloads of jobs that failed before this change were not recorded in
`raw_object_uri` and are not converted; ingest now records the object as soon
as it is written. A payload whose `raw_kek_version` is set must be an envelope:
`qsafe ingest blob-get` (which then needs `QSAFE_DATABASE_URL`) and `rewrap`
refuse a plaintext object in its place instead of returning it.

`encrypt-existing` then re-keys finding keys. A `sha256:` key is an unkeyed
hash of the finding identity, which includes the path, so after the paths are
encrypted it would still let anyone with a list of common paths confirm them.
For every `(asset_id, finding_key)` with a `sha256:` key it reads one
`findings` (or `vulnerabilities`) row, decrypts its path and params, rebuilds
the identity, checks that it hashes to the stored key, and moves the rows in
`findings`, `vulnerabilities` and `finding_triage` with that key to the
`hmac:` key ingest now writes, so triage stays attached and the next scan is
compared normally (not a baseline). One transaction per batch of keys;
re-running changes nothing. If the same finding was already triaged again
under its `hmac:` key, `finding_triage`'s `(asset_id, finding_key)` uniqueness
makes the batch fail with both triage ids: delete one (its history goes with
it) and re-run. Triage of a finding that has no row left in any snapshot has
nothing to rebuild the identity from and keeps its `sha256:` key; `qsafe crypto
status` counts the keys left per scheme. `decrypt-all` does the reverse
(`hmac:` to `sha256:`) so triage still attaches after encryption is turned off.

Once ingest has run with encryption on, the `encryption_state` row makes
ingest refuse to start with encryption off (the encrypted rows would be
unreadable) until `decrypt-all` has completed.

### Rotation

```
qsafe crypto rotate-kek          # OPERATOR token: transit/keys/qsafe-kek/rotate
qsafe crypto rewrap              # runtime AppRole: transit/rewrap/qsafe-kek, batched
qsafe crypto set-min-version     # OPERATOR token: transit/keys/qsafe-kek/config min_decryption_version
```

1. **rotate-kek** creates a new KEK version; new DEKs are wrapped with it,
   old envelopes still open.
2. **rewrap** asks Transit to re-encrypt every wrapped DEK below the latest
   version (learned from a data-key call, since the runtime cannot read key
   metadata) and updates only `wrapped_dek` and `kek_version` in each envelope
   (columns and raw payloads). Nonce and ciphertext are untouched; DEKs never
   leave OpenBao in plaintext during rewrap. Idempotent and resumable.
3. **set-min-version** sets `min_decryption_version`, after which old KEK
   versions cannot decrypt. It needs a **more privileged token than the
   runtime AppRole**: an operator runs it with a short-lived token for the
   `qsafe-operator` policy (`QSAFE_OPENBAO_OPERATOR_TOKEN_FILE`), never the
   runtime credentials. It refuses while any stored envelope still uses a
   lower version (run `rewrap` first).

The blind-index key `qsafe-hmac` must **not** be rotated: HMACs carry their
key version and lookups would stop matching (this includes finding keys, so
triage would stop carrying over). Re-indexing is future work.

### OpenBao policies and auth

The runtime authenticates with **AppRole** (`auth/approle/login`, role_id +
secret_id; prefer `QSAFE_OPENBAO_SECRET_ID_FILE`, re-read at each login). The
client renews its token at two thirds of its TTL, logs in again when renewal
fails or the token is revoked (a 403 triggers one re-login), never follows
redirects, ignores proxy variables, and refuses plain `http://` to anything
but a loopback address. A static token (`QSAFE_OPENBAO_AUTH=token`) exists
**only for local dev/tests**: it is accepted only for a loopback address, and
any token whose policies include `root` is refused at startup.

`scripts/openbao/qsafe-runtime.hcl` (bound to role `qsafe-ingest`, created with
`token_no_default_policy=true`) allows only:

| Path | Capability |
| --- | --- |
| `transit/datakey/plaintext/qsafe-kek` | update |
| `transit/decrypt/qsafe-kek` | update |
| `transit/rewrap/qsafe-kek` | update |
| `transit/hmac/qsafe-hmac` | update |
| `auth/token/lookup-self`, `auth/token/renew-self` | read, update |

No encrypt, no wrapped data keys, no key read/write/rotate/config, no export
or backup. `scripts/openbao/qsafe-operator.hcl` adds, for people only: read
both keys, rotate `qsafe-kek`, and update its config restricted to
`min_decryption_version` (`allowed_parameters`), so even the operator token
cannot make the key exportable or deletable, and cannot decrypt anything.
`make test-openbao` checks these denials against a real OpenBao.

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `QSAFE_ENCRYPTION_ENABLED` | `false` | Turn encryption at rest on. |
| `QSAFE_OPENBAO_ADDR` | — | `https://host:port`; `http://` only for loopback. |
| `QSAFE_OPENBAO_AUTH` | `approle` | `approle`, or `token` (dev/test only, loopback only). |
| `QSAFE_OPENBAO_ROLE_ID` | — | AppRole role_id. |
| `QSAFE_OPENBAO_SECRET_ID_FILE` / `QSAFE_OPENBAO_SECRET_ID` | — | AppRole secret_id (exactly one; the file is preferred). |
| `QSAFE_OPENBAO_TOKEN` | — | Static token for `auth=token` (dev/test only). |
| `QSAFE_OPENBAO_TRANSIT_MOUNT` | `transit` | Transit mount path. |
| `QSAFE_OPENBAO_KEK_NAME` | `qsafe-kek` | KEK name (recorded in every envelope). |
| `QSAFE_OPENBAO_HMAC_KEY_NAME` | `qsafe-hmac` | Blind-index key name. |
| `QSAFE_OPENBAO_CACERT` | — | PEM CA bundle for a private CA. |
| `QSAFE_OPENBAO_OPERATOR_TOKEN_FILE` / `_OPERATOR_TOKEN` | — | Operator token for `rotate-kek` / `set-min-version` only. |

Local dev: `make openbao-up` (OpenBao in dev mode on `127.0.0.1:58200`,
in-memory, fake root token), `make openbao-setup` (enables Transit, creates
both keys with the flags above, writes both policies, creates the AppRole and
prints `.env` lines), `make test-openbao`, `make openbao-down`.

### Failure modes

| Situation | Behaviour |
| --- | --- |
| OpenBao unreachable / wrong credentials / missing permission at startup | `qsafe ingest serve` exits with `encryption is enabled ... but OpenBao is not usable: ... openbao <addr>: ...`. |
| Root token configured | Startup refused. |
| OpenBao down while running | Job submission fails: the job id is claimed (replay guard), sealing the raw payload fails (HTTP 502) and the job is marked `failed`; no payload, snapshot or finding is written. Listings return 500. Nothing falls back to plaintext. |
| Tampered / moved ciphertext, wrong KEK name, unknown version | Read fails (`envelope.ErrAuth`, `ErrMalformed`, ...); the listing returns 500. |
| Encryption disabled on an encrypted database | Startup refused while `encryption_state` exists; store reads of encrypted rows return `ErrEncryptionDisabled`. |
| `min_decryption_version` raised before rewrap | `set-min-version` refuses; if forced in OpenBao directly, reads of old envelopes fail closed. |
| KEK name changed | Startup refused (`encryption_state.kek_name` mismatch); envelopes name their KEK. |
| Losing the KEK (OpenBao storage lost; dev mode is in memory) | Encrypted data is unrecoverable. Production OpenBao needs durable, backed-up storage and an unseal/recovery plan. |

### Rollback

1. Keep OpenBao and the runtime AppRole available.
2. `qsafe crypto decrypt-all` (batched, idempotent): writes every value back to
   its plaintext column, clears `*_enc` / `*_bidx`, rewrites encrypted raw
   payloads as plaintext and, when nothing encrypted remains, deletes the
   `encryption_state` row.
3. `qsafe crypto status` shows no encrypted values.
4. Restart ingest with `QSAFE_ENCRYPTION_ENABLED=false`.
5. Optionally `qsafe migrate down` to drop the 0002 columns. The down migration
   refuses (and changes nothing) while any encrypted value or encrypted raw
   payload remains, so it cannot destroy data.

## Reporting and export

Exports and CBOM downloads return **decrypted** data in bulk (paths, evidence,
host names, triage notes): the most sensitive output QSafe has. They are
therefore part of the admin API and need `QSAFE_ADMIN_TOKEN`, while the
paginated read listings are open only on loopback (dev-loopback) and need the
token in mtls mode 'required'. Every download is logged (what, format, asset, row count,
client address), never its content.

| Endpoint | CLI | Output |
| --- | --- | --- |
| `GET /v1/export/findings?format=csv\|json[&asset_id=]` | `qsafe report export -what findings [-format] [-asset]` | Agent findings and Grype vulnerabilities from each asset's latest scan, with triage status, reason, assignee and last change. |
| `GET /v1/export/inventory?format=csv\|json[&asset_id=][&include=libraries]` | `qsafe report export -what inventory [-include-libraries]` | Crypto components (all of them, no page limit) with risk class and occurrences (`location:line; ...`). |
| `GET /v1/assets/{id}/cbom` | `qsafe report cbom -asset ID\|NAME` | The latest snapshot's CycloneDX document. |
| `GET /v1/snapshots/{id}/cbom` | `qsafe report cbom -snapshot ID` | One snapshot's CycloneDX document. |

* Content types: `text/csv; charset=utf-8`, `application/json`, and
  `application/vnd.cyclonedx+json; version=<spec>` for CBOMs. Every download has
  `Content-Disposition: attachment; filename="qsafe-<kind>[-<asset>]-<UTC time>.<ext>"`,
  `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. The CBOM is
  served as stored (`snapshots.cbom`, or `cbom_enc` opened through the
  store's encryptor; a failed decryption is a 500, never partial output).
  `jsonb` normalises whitespace and key order, so the bytes differ from what
  the normaliser produced while the document is the same.
* CSV is written with `encoding/csv`. Any cell starting with `=`, `+`, `-`, `@`,
  tab or carriage return is prefixed with `'` so spreadsheets show it as text
  (formula injection: agents report paths and evidence from scanned hosts).
  JSON keeps values verbatim in a `{"kind","generatedAt","assetId","count","items"}`
  envelope; items have the same shape as the listings.
* The CLI writes to stdout or `-o FILE` (created 0600, never overwriting an
  existing file without `-force`). It reads the database directly with the
  same encryption settings as ingest.
* The dashboard's download buttons fetch with the `Authorization` header (the
  token is never put in a URL) and save through a short-lived Blob URL.

## Triage

Each finding (agent finding or Grype vulnerability) has a triage status:
`open` (default, also for findings never triaged), `acknowledged`,
`in_progress`, `resolved` or `suppressed`, plus a reason, an assignee, created /
updated timestamps and the principal of the last change. `resolved` and
`suppressed` require a reason. Reason is at most 2000 characters, assignee 200,
and control characters are refused (except newlines and tabs in the reason).

**Stable identity.** `findings` and `vulnerabilities` rows belong to one
snapshot, so every scan creates new rows. Ingest therefore computes a
`finding_key` per row and triage state is keyed on `(asset_id, finding_key)`,
so it applies to the same finding in every later scan of that asset:

```
finding:       "finding/v1" | type | collector | lower(algorithm) | path.Clean(trim(path)) |
               directive= | connection= | kind= | role= | referenced_path= | host_key_path=
vulnerability: "vulnerability/v1" | vuln_id | package | component bom-ref
finding_key  = "sha256:" + hex(SHA-256(identity))                 encryption off
             = "hmac:"   + Transit HMAC(qsafe-hmac, "findings.finding_key", identity)   encryption on
```

Line numbers and the `algorithms` / `proposals` params are left out (they
change when a file is edited); two findings that differ only in those share one
triage entry. The `algorithm` field is part of the identity as the collector
reports it: for configuration directives (e.g. `KexAlgorithms`) it is the
configured list, so editing the list produces a new finding to review (and to
notify about), while unrelated edits elsewhere in the file keep the triage. With encryption on, a plain hash of a path
would be guessable from a list of common paths, so the key is a keyed HMAC
(the same blind-index key as `assets.name_bidx`). Switching encryption on or
off changes the scheme: until the keys are re-keyed, triage made under the old
scheme does not attach to new scans. `qsafe crypto encrypt-existing` re-keys
`sha256:` to `hmac:` and `decrypt-all` re-keys back (see [Legacy rows and
migration](#legacy-rows-and-migration)). Rows written before 0003 have no key; one is computed (from
the decrypted values) when such a row is triaged.

**History.** Every change appends a `finding_triage_events` row: time, actor
(`admin-token` for the HTTP API, `cli`, or `system`), from → to status, and an
encrypted-when-enabled `detail` with the reason, previous → new assignee and the
self-asserted `claimedActor`. History is append-only by convention (the
application never updates or deletes events; `qsafe crypto` maintenance only
re-encrypts them; deleting an asset cascades). `GET /v1/findings/{id}/history`
and `qsafe report history` list it newest first, for any row id of the same
identity.

**Reopen rule.** `resolved` means "gone". When a later scan still contains a
resolved finding, ingest sets it back to `open` (clearing the reason, keeping
the assignee) and records a `system` event with the scan job id. Use
`suppressed` for accepted findings that remain present.

**Writes** are `PATCH /v1/findings/{id}/triage` with `{"status", "reason",
"assignee"}` (omit `assignee` to keep it, `""` clears it; unknown fields are
refused) and the admin token, or `qsafe report triage`. Without
`QSAFE_ADMIN_TOKEN` the endpoint answers 403. Logs record the finding id, new
status and actor, not the reason or assignee text. See the per-user
authentication caveat in [Trust and transport](#trust-and-transport).

## Notifications

Optional and **off by default** (`QSAFE_NOTIFY_ENABLED=false`; channel
variables are ignored until it is true). Code: `notify/` (configuration,
queue, threshold and payload in `config.go` / `notify.go`; the only network
code in `webhook.go` and `smtp.go`, both on the `internal/netpolicy`
allow-list).

**Trigger.** After a job is saved, the store reports the job's findings whose
`finding_key` was never seen on that asset before (new), plus resolved findings
that reappeared and were reopened. Findings at or above `QSAFE_NOTIFY_MIN_RISK`
(quantum-risk order: `quantum-vulnerable` > `quantum-weakened` > `unknown` >
`pqc-hybrid` > `quantum-resistant` > `pqc`; default `quantum-vulnerable`)
produce **one notification per job**. An identical rescan sends nothing. When
the asset's previous scan has no comparable keys (written before 0003, or
encryption was switched since) the job is a *baseline* and nothing counts as
new, so an upgrade does not flood every channel. Grype vulnerabilities are not
notified (they have a severity, not a quantum-risk class).

**Delivery.** Ingest hands the event to a bounded in-memory queue (32 events)
and returns; a single worker sends it, so a slow or dead endpoint never delays
or fails ingest (a full queue drops the event with a warning). Each channel
gets at most 3 attempts (2 s and 4 s backoff), each limited by
`QSAFE_NOTIFY_TIMEOUT` (default 10 s); redirects, 4xx (except 408/429) and
refused recipients are not retried. Failures are logged with the channel's
redacted name (scheme and host only, never the webhook path or query, which
often carry tokens). Queued events are lost if ingest stops; this is a
best-effort alert, not a delivery guarantee.

**Content** (webhook JSON body; the e-mail is the same as plain text):

```json
{"event":"qsafe.findings.new","version":1,"sentAt":"...","jobId":"job_...",
 "asset":{"id":"<uuid>","name":"web-01","kind":"host"},"minRisk":"quantum-vulnerable",
 "newFindings":2,"reopened":1,"byRisk":{"quantum-vulnerable":3},"truncated":false,
 "top":[{"id":"<finding uuid>","type":"ssh-host-key","collector":"ssh","algorithm":"ssh-rsa",
         "quantumRisk":"quantum-vulnerable","severity":"high","reopened":true}]}
```

Included: asset id, name and kind (and host name for an application), counts per
risk class, and the top `QSAFE_NOTIFY_TOP_N` (default 10) findings' id, type,
collector, algorithm, risk and severity. **Never included:** paths, params,
evidence, titles (they can contain paths), triage text, raw payloads or any
configuration secret. Host names do leave QSafe to the configured endpoints;
choose endpoints accordingly.

**Configuration** (environment or files, never the database):

| Variable | Default | Meaning |
| --- | --- | --- |
| `QSAFE_NOTIFY_ENABLED` | `false` | Turn notifications on (needs at least one channel). |
| `QSAFE_NOTIFY_MIN_RISK` | `quantum-vulnerable` | Lowest risk class that notifies. |
| `QSAFE_NOTIFY_TOP_N` | `10` | Findings listed per notification (1–50). |
| `QSAFE_NOTIFY_TIMEOUT` | `10s` | Per-attempt timeout (up to 2m). |
| `QSAFE_NOTIFY_CACERT` | — | PEM CA bundle for a private CA (webhook and SMTP). |
| `QSAFE_NOTIFY_WEBHOOK_URLS` / `_FILE` | — | Comma- (or, in the file, line-) separated URLs. `https://` only; `http://` only for loopback; no `user:pass@`. Prefer the 0600 file: such URLs often embed tokens. |
| `QSAFE_NOTIFY_WEBHOOK_SECRET` / `_FILE` | — | Signs each body: `X-QSafe-Signature: sha256=<hex HMAC-SHA256>`. |
| `QSAFE_NOTIFY_SMTP_ADDR` | — | `host:port` of the relay. |
| `QSAFE_NOTIFY_SMTP_TLS` | `starttls` | `starttls` (required unless the relay is loopback), `tls` (implicit TLS, port 465) or `none` (loopback relay only). |
| `QSAFE_NOTIFY_SMTP_FROM`, `QSAFE_NOTIFY_SMTP_TO` | — | Sender and comma-separated plain recipient addresses. |
| `QSAFE_NOTIFY_SMTP_USERNAME`, `QSAFE_NOTIFY_SMTP_PASSWORD` / `_FILE` | — | Optional PLAIN auth, sent only over TLS or to loopback. |

Invalid settings stop `qsafe ingest serve` at startup. `qsafe report
notify-test` sends a sample notification synchronously to check them. The
webhook client ignores proxy environment variables, never follows redirects and
requires TLS 1.2+; header values in e-mails are stripped of control characters.
