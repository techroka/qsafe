# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately**. Do not open a public issue, pull
request or discussion for a security problem.

* **Preferred:** GitHub private vulnerability reporting ("Report a
  vulnerability" under the repository's Security tab). This will be enabled
  once the public repository exists.
* **Security contact:** TODO: a dedicated security contact will be published
  here before the public release. There is no email address yet.

Please include:

* the QSafe version or commit, and how you run it (agent, ingest, dashboard);
* what you found and its impact;
* steps to reproduce, using your own systems or the fixtures in `testdata/`;
* whether you plan to disclose publicly, and when.

We aim to acknowledge reports within 7 days and to agree a disclosure timeline
with you. QSafe is a volunteer, non-commercial project, so these are goals, not
guarantees. We will credit reporters who want to be credited.

## Supported versions

QSafe has not had a release yet. Until 1.0, only the latest commit on the
`main` branch receives security fixes.

| Version | Supported |
| --- | --- |
| `main` (latest) | yes |
| anything older | no |

## Scope

In scope: code in this repository.

* The agent (`qsafe agent`, `agent/`): for example private key material
  reaching a job despite the guard, the network-scan authorisation gate or audit
  log being bypassed, command or argument injection into the scanners it runs,
  or unexpected outbound network calls.
* Ingest (`qsafe ingest`, `ingest/`, `store/`, `blob/`): signature
  verification, replay protection, agent enrolment, injection, or exposure
  beyond loopback in the default configuration.
* Encryption at rest (`crypto/envelope`, `crypto/openbao`, `store/crypto*.go`,
  `blob/encrypted.go`, `qsafe crypto`, `scripts/openbao/`): for example
  sensitive fields or raw payloads reaching storage in plaintext while
  encryption is enabled, a ciphertext that decrypts in another row, column or
  object (AAD bypass), partial plaintext or a plaintext fallback after a
  failed decryption, data keys kept or logged after use, the OpenBao client
  accepting plain HTTP to a non-loopback address, following redirects or
  running with a root token, or the shipped `qsafe-runtime` / `qsafe-operator`
  policies granting more than documented in docs/ARCHITECTURE.md.
* Reporting (`export/`, `ingest/report.go`, `qsafe report`): for example an
  export, CBOM or triage write reachable without the admin token, a CSV export
  that a spreadsheet evaluates as a formula, triage reason/assignee text or
  history stored in plaintext while encryption is enabled, finding keys that
  reveal encrypted paths, or audit history that the application changes or
  loses.
* Notifications (`notify/`): for example a notification sent while
  `QSAFE_NOTIFY_ENABLED` is false or to an endpoint that was not configured,
  paths, evidence or secrets in a notification, plain HTTP or plaintext SMTP to
  a non-loopback endpoint, a followed redirect, a webhook URL or password in
  logs, or a slow endpoint that blocks or fails ingest.
* The web dashboard (`web/`): for example XSS, requests to hosts other than
  the configured API base, or the admin token reaching a URL, localStorage or
  a log.
* The normaliser, scanner parsers and the build/CI configuration.

Out of scope:

* Vulnerabilities in third-party tools QSafe runs or reads (Syft, Grype,
  CBOMkit-theia, testssl.sh, Zeek), in Postgres, the S3 store or OpenBao, or in
  dependencies. Report those upstream (tell us too if QSafe is affected).
* Known limitations already documented: in `dev-loopback` mode ingest's read
  endpoints need no login (only this machine can reach them), and `-dev-auto-enrol` is a development-only trust-on-first-use mode. **There is
  no per-user authentication**: agent management, exports, CBOM downloads and
  triage changes all use one shared `QSAFE_ADMIN_TOKEN`, every holder is the
  same principal (`admin-token`), and the `X-QSafe-Actor` name in triage history
  is self-asserted and unverified. In `-mtls-mode required` the read listings
  (including triage status and history) need that same token.
  Changing the encryption setting changes the finding key scheme; earlier
  triage attaches to new scans again once `qsafe crypto encrypt-existing` (or
  `decrypt-all`) has re-keyed it, except triage of findings no longer in any
  snapshot (documented in docs/ARCHITECTURE.md "Triage"). For
  encryption at rest: the fields listed as not encrypted in the field
  inventory (including certificate subjects in `crypto_components`), length
  and equality leakage (ciphertext length, blind indexes), the dev-mode
  OpenBao from `make openbao-up` with its fake root token, and an attacker who
  controls the ingest process or the runtime AppRole credentials (they can
  decrypt by design).
* Findings QSafe reports about *your* systems. Those are your weaknesses to
  fix, not QSafe vulnerabilities.

## Please test responsibly

* **Do not test against systems you do not own** or are not explicitly
  permitted to assess. Use your own machines, a local `make dev` / `make e2e`
  environment, or the fixtures in `testdata/`.
* Do not run denial-of-service, brute-force or social-engineering tests.
* Do not access, change or keep other people's data.

See also the [Acceptable Use Policy](AUP.md).

## Handling QSafe output

Scan jobs, CBOMs and dashboard data map an organisation's cryptographic
weaknesses. Treat them as sensitive: keep ingest bound to loopback (the
default) or behind proper access control, and do not attach real reports to
public issues. Exports and CBOM downloads contain decrypted paths, evidence and
triage notes: store them like the database itself (`qsafe report` writes `-o`
files with mode 0600), and give the admin token only to people who may see and
change everything. Notifications, when enabled, send asset names and finding
classifications (no paths or evidence) to the endpoints you configure; keep
webhook URLs and SMTP passwords in 0600 files (`QSAFE_NOTIFY_*_FILE`).

For stored data, enable encryption at rest (`QSAFE_ENCRYPTION_ENABLED=true`
with an OpenBao Transit KEK, see docs/ARCHITECTURE.md "Encryption at rest"):
host names, paths, evidence, CBOMs and the raw signed payloads are then
envelope-encrypted in Postgres and the blob store, and a database or bucket
backup alone does not reveal them. It does not protect data the API returns
to its callers, so access control on ingest still matters. Run the runtime
with the `qsafe-runtime` AppRole only, keep the operator token for rotation
steps, never use the dev-mode OpenBao or its placeholder root token for real
data, and back up OpenBao: losing the KEK makes the encrypted data
unrecoverable.
