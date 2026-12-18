# Changelog

All notable changes to QSafe are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, a
minor version may change the CLI, the scan-job schema or the database schema;
the release notes say when it does.

Each release's notes on GitHub are taken from its section below, so add your
change under `Unreleased` in the same pull request.

## [Unreleased]

### Added

- `qsafe agent`: OpenPGP keyring collector. Public keyrings in known system
  locations (`/etc/apt/trusted.gpg`, `/etc/apt/trusted.gpg.d/`,
  `/etc/apt/keyrings/`, `/usr/share/keyrings/`,
  `/usr/share/postgresql-common/pgdg/`, `/usr/share/gnupg/`,
  `/etc/pki/rpm-gpg/`) are now read instead of being skipped as likely
  private keys. Each primary key and subkey becomes a CBOM public-key
  component with its algorithm, size, curve and fingerprint. Armored and
  binary keyrings with v4 and v6 keys are supported. A keyring that holds any
  secret key packet produces no findings, and `.gpg`/`.asc` files anywhere
  else (including `~/.gnupg`) stay unopened.
- `qsafe agent`: PEM public keys (`BEGIN PUBLIC KEY` and `BEGIN RSA PUBLIC
  KEY`) in `.pub` files, such as Alpine apk signing keys in `/etc/apk/keys/`,
  are now reported instead of being dropped as unparseable OpenSSH keys.
- Classifier and `qsafe export cbom`: more Ruj_CryptoMap algorithms are
  recognised and placed on their rows: SM2, SM3, SM4, LMS, XMSS, XMSS^MT,
  RSA-OAEP, RSA-KEM, ECIES, FrodoKEM, eFrodoKEM, HQC, Classic McEliece,
  NTRU-HPS/HRSS (alone or in hybrid TLS groups), XChaCha20-Poly1305, ChaCha20,
  KMAC, SHA-512/224, SHA-512/256, PBKDF2, scrypt, bcrypt, Argon2, HKDF and the
  SP 800-90A DRBGs.
- `qsafe export cbom -out FILE.xlsx` writes the sheet as an XLSX workbook
  (standard library only), with English technical terms in the Catatan
  column set in italics.

### Changed

- `qsafe export cbom`: Catatan notes are rewritten in formal Malay, keeping
  English technical terms such as *public key* and *forward secrecy*
  untranslated. Locations no longer list every path: one location is shown
  in full, more are summarised per directory with counts and "+N lagi".

### Fixed

- Classifier: ECDSA keys on brainpool curves are no longer reported as
  ECDSA-P256, and ElGamal and EdDSA are recognised as quantum-vulnerable.
- Classifier: AES-GCM-SIV is no longer reported as AES-GCM, AES-SIV is
  authenticated encryption rather than a CMAC, and a CTR_DRBG is no longer an
  AES-CTR cipher.
- Classifier: PostgreSQL `scram-sha-256` password storage is reported as
  `SCRAM-SHA-256` (PBKDF2-HMAC-SHA-256) instead of a bare SHA-256 hash.
- CBOM: cipher modes CycloneDX 1.6 does not list (XTS, OCB, SIV, GCM-SIV) are
  written as `other`, so the CBOM stays schema-valid.
- `qsafe export cbom`: ElGamal and EdDSA keys are placed under Asymmetric
  Encryption and Digital Signature instead of `n/a`.
- `qsafe export cbom`: the RSA note about RSA-PSS handshake signatures in
  TLS 1.3 is given only for X.509 and TLS keys. OpenPGP keyring keys are
  noted as package-signing keys, SSH and PEM keys by their format.

## [0.1.0] - 2026-12-16

First public release.

### Added

- `qsafe agent`: host agent that collects SSH, VPN (OpenVPN, WireGuard,
  strongSwan) and keystore metadata, runs Syft and CBOMkit-theia, and
  optionally Grype, testssl.sh and Zeek log import. Jobs are signed with an
  Ed25519 agent identity.
- Private-key guard on every agent output and on every ingest payload. QSafe
  never reads or sends private key contents.
- Network scanning (testssl.sh, Zeek import, the PostgreSQL collector) is off
  by default. It needs an enable flag, an explicit target list and
  confirmation, and each authorised run is written to a local audit log.
- `qsafe ingest`: HTTP API with signature verification and replay protection.
  It stores raw payloads in an S3-compatible bucket or a local directory and
  normalises them into a CycloneDX 1.6 CBOM with a quantum-risk class per
  component.
- Optional envelope encryption of stored data (AES-256-GCM, per-value data
  keys) with OpenBao Transit support and key rotation (`qsafe crypto`).
- `qsafe report`: findings and inventory exports (CSV or JSON), a CycloneDX
  CBOM, triage, history and optional new-finding notifications.
- `qsafe export cbom|assets`: CBOM spreadsheet export mapped to the
  Ruj_CryptoMap reference, following CyberSecurity Malaysia's PQC Migration
  Framework and MySEAL. Self-assessment aid only, not an official form.
- Web dashboard in English and Bahasa Melayu: inventory, findings, triage,
  asset reports and agent administration.
- Release binaries for Linux and macOS (amd64, arm64) with SHA256SUMS, build
  provenance attestations and an `install.sh` that verifies the checksum.

[Unreleased]: https://github.com/techroka/qsafe/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/techroka/qsafe/releases/tag/v0.1.0
