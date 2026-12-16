-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 The Techroka Authors

-- QSafe initial schema.
CREATE TABLE organisations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE owners (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id  uuid NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    name             text NOT NULL,
    contact          text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organisation_id, name)
);

-- Hosts and applications. An application may run on a parent host.
CREATE TABLE assets (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id  uuid NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    owner_id         uuid REFERENCES owners(id) ON DELETE SET NULL,
    parent_asset_id  uuid REFERENCES assets(id) ON DELETE SET NULL,
    kind             text NOT NULL CHECK (kind IN ('host', 'application')),
    name             text NOT NULL,
    environment      text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_scan_at     timestamptz,
    UNIQUE (organisation_id, kind, name)
);

-- Agent identities: Ed25519 public keys only.
CREATE TABLE agents (
    id            text PRIMARY KEY,
    name          text NOT NULL DEFAULT '',
    public_key    bytea NOT NULL CHECK (length(public_key) = 32),
    enrolled_via  text NOT NULL DEFAULT 'register-agent',
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz,
    revoked_at    timestamptz
);

-- One row per accepted job; the primary key doubles as replay protection.
CREATE TABLE scan_jobs (
    id                text PRIMARY KEY,
    agent_id          text NOT NULL REFERENCES agents(id),
    asset_id          uuid REFERENCES assets(id) ON DELETE SET NULL,
    status            text NOT NULL DEFAULT 'received' CHECK (status IN ('received', 'processed', 'failed')),
    agent_created_at  timestamptz NOT NULL,
    received_at       timestamptz NOT NULL DEFAULT now(),
    processed_at      timestamptz,
    raw_object_uri    text,
    payload_sha256    text NOT NULL,
    payload_bytes     integer NOT NULL,
    notes             jsonb NOT NULL DEFAULT '[]'::jsonb,
    error             text
);

CREATE TABLE snapshots (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id  text NOT NULL UNIQUE REFERENCES scan_jobs(id) ON DELETE CASCADE,
    asset_id     uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    spec_version text NOT NULL,
    cbom         jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX snapshots_asset_created_idx ON snapshots (asset_id, created_at DESC);

CREATE TABLE crypto_components (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id        uuid NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    asset_id           uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    bom_ref            text NOT NULL,
    component_type     text NOT NULL,           -- cryptographic-asset | library
    asset_type         text,                    -- algorithm | certificate | protocol | related-crypto-material
    name               text NOT NULL,
    version            text,
    purl               text,
    primitive          text,
    parameter_set      text,
    nist_quantum_level integer,
    quantum_risk       text,
    classical_status   text,
    dedupe_key         text NOT NULL,
    properties         jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (snapshot_id, dedupe_key)
);
CREATE INDEX crypto_components_asset_idx ON crypto_components (asset_id);
CREATE INDEX crypto_components_risk_idx ON crypto_components (quantum_risk);

CREATE TABLE component_occurrences (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    component_id  uuid NOT NULL REFERENCES crypto_components(id) ON DELETE CASCADE,
    location      text NOT NULL,
    line          integer,
    context       text,
    sources       text
);
CREATE INDEX component_occurrences_component_idx ON component_occurrences (component_id);

-- Raw agent collector findings (metadata only, never key material).
CREATE TABLE findings (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id   uuid NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    scan_job_id   text NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    asset_id      uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    type          text NOT NULL,
    collector     text NOT NULL,
    path          text NOT NULL,
    algorithm     text,
    params        jsonb NOT NULL DEFAULT '{}'::jsonb,
    evidence      text,
    quantum_risk  text NOT NULL DEFAULT 'unknown',
    risk_reason   text,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX findings_asset_idx ON findings (asset_id);

CREATE TABLE vulnerabilities (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id      uuid NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    asset_id         uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    vuln_id          text NOT NULL,
    severity         text,
    package          text,
    component_bom_ref text,
    recommendation   text,
    source_url       text,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX vulnerabilities_asset_idx ON vulnerabilities (asset_id);
