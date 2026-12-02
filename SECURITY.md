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

* The agent (`cmd/qsafe-agent`, `agent/`): for example private key material
  reaching a job despite the guard, the network-scan authorisation gate or audit
  log being bypassed, command or argument injection into the scanners it runs,
  or unexpected outbound network calls.
* Ingest (`cmd/qsafe-ingest`, `ingest/`, `store/`, `blob/`): signature
  verification, replay protection, agent enrolment, injection, or exposure
  beyond loopback in the default configuration.
* The web dashboard (`web/`): for example XSS, or requests to hosts other than
  the configured API base.
* The normaliser, scanner parsers and the build/CI configuration.

Out of scope:

* Vulnerabilities in third-party tools QSafe runs or reads (Syft, Grype,
  CBOMkit-theia, testssl.sh, Zeek), in Postgres or the S3 store, or in
  dependencies. Report those upstream (tell us too if QSafe is affected).
* Known limitations already documented: mTLS for ingest is a TODO, and
  `-dev-auto-enrol` is a development-only trust-on-first-use mode.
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
public issues.
