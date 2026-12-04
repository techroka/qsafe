# QSafe architecture

## Data flow

```
 host / image / sample dir                                   ingest (127.0.0.1:8080)
┌────────────────────────────────────┐   signed JSON    ┌──────────────────────────────────────┐
│ qsafe agent scan                    │ ───────────────▶ │ POST /v1/jobs                         │
│  collectors: ssh, vpn, keystore     │  X-QSafe-Agent-Id│  1. agent lookup (agents table)       │
│  tools: syft, cbomkit-theia         │  X-QSafe-Signature  2. Ed25519 verify over body bytes  │
│  optional: grype, testssl.sh, zeek  │                  │  3. agent_id binding, ±5 min window   │
│        │                            │                  │  4. private-key guard (422 on match)  │
│        ▼                            │                  │  5. job_id claim (replay → 409)       │
│  guard.SanitizeJob + final check    │                  │  6. raw payload → S3 / local dir      │
│  sign with Ed25519 identity         │                  │  7. normaliser → CycloneDX 1.6 CBOM   │
└────────────────────────────────────┘                  │  8. Postgres (one transaction)        │
                                                         │ GET /v1/assets|components|findings ──▶ web/
                                                         └──────────────────────────────────────┘
```

1. **Agent** (`qsafe agent`, `agent/`) walks the scan root without following
   symlinks. Collectors emit `job.Finding`s: SSH algorithm directives and public
   host keys, OpenVPN/WireGuard/strongSwan crypto settings, and keystore type by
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
   and no password is used.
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
| ingest | `QSAFE_DATABASE_URL`, `QSAFE_S3_ENDPOINT` | Postgres and raw payload storage |
| web dashboard | `VITE_QSAFE_API` (default `http://127.0.0.1:8080`) | read-only listings |

There is no telemetry or update check. Syft and Grype run with
`SYFT_CHECK_FOR_APP_UPDATE=false` / `GRYPE_CHECK_FOR_APP_UPDATE=false`. The one
documented exception is Grype's vulnerability database, which Grype downloads
from Anchore when Grype is enabled; `-grype-offline` sets
`GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_VALIDATE_AGE=false`. Docker
fallbacks may pull their image if it is missing locally.

Tests keep this true: `internal/netpolicy` parses all non-test Go code and
fails on outbound network APIs (`net/http` clients and requests, `net.Dial*`,
`tls.Dial*`) outside an allow-list (`agent/agent.go`, `blob/blob.go`);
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
* Agent management over HTTP needs a bearer token (`QSAFE_ADMIN_TOKEN`, at least 16
  characters, compared in constant time) and, in dev-loopback mode, a loopback client.
  Without the token those endpoints answer 403 and management stays in the CLI, which
  works directly against the database. The read endpoints stay unauthenticated, as
  before.
* Replay protection: `scan_jobs.id` (the agent's random job id) is the primary key;
  timestamps must fall within ±5 minutes.
* **mTLS is a TODO.** Dev mode binds loopback only and accepts submissions only
  from loopback. A production deployment must add TLS with client certificates
  mapped to agent ids before ingest listens on any non-loopback interface.

## Data model (store/migrations/0001_init.up.sql)

`organisations` → `owners` → `assets` (kind `host` | `application`, an application
has a parent host) · `agents` (public keys) · `scan_jobs` (replay guard, raw
object URI, status) · `snapshots` (CBOM JSONB per job) · `crypto_components`
(per snapshot, unique dedupe key) → `component_occurrences` · `findings` (raw
agent findings with risk) · `vulnerabilities` (Grype).
