-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 The Techroka Authors

-- Encryption at rest (OpenBao Transit envelope encryption), see
-- docs/ARCHITECTURE.md "Encryption at rest".
--
-- Each encrypted field X gets a sibling X_enc jsonb holding the envelope.
-- A row stores a value in exactly one place: X (legacy plaintext, or
-- encryption disabled) or X_enc (encrypted; X is NULL). Readers use X_enc
-- when present and fall back to X only when X_enc is NULL.
-- 'qsafe crypto encrypt-existing' moves legacy values into X_enc;
-- 'qsafe crypto decrypt-all' moves them back before this migration is reverted.
-- Searchable fields also get X_bidx: an HMAC blind index (Transit qsafe-hmac).

ALTER TABLE assets
    ADD COLUMN name_enc jsonb,
    ADD COLUMN name_bidx text,
    ALTER COLUMN name DROP NOT NULL,
    ADD CONSTRAINT assets_name_present CHECK (name IS NOT NULL OR name_enc IS NOT NULL),
    ADD CONSTRAINT assets_name_bidx_with_enc CHECK (name_bidx IS NULL OR name_enc IS NOT NULL),
    -- Keeps the (organisation, kind, name) upsert working for encrypted names.
    ADD CONSTRAINT assets_organisation_id_kind_name_bidx_key UNIQUE (organisation_id, kind, name_bidx);
CREATE INDEX assets_name_bidx_idx ON assets (name_bidx);

ALTER TABLE owners
    ADD COLUMN contact_enc jsonb;

ALTER TABLE scan_jobs
    ADD COLUMN notes_enc jsonb,
    -- KEK version of the raw payload envelope in blob storage; NULL = plaintext blob.
    ADD COLUMN raw_kek_version integer,
    ALTER COLUMN notes DROP NOT NULL,
    ADD CONSTRAINT scan_jobs_notes_present CHECK (notes IS NOT NULL OR notes_enc IS NOT NULL);

ALTER TABLE snapshots
    ADD COLUMN cbom_enc jsonb,
    ALTER COLUMN cbom DROP NOT NULL,
    ADD CONSTRAINT snapshots_cbom_present CHECK (cbom IS NOT NULL OR cbom_enc IS NOT NULL);

ALTER TABLE crypto_components
    ADD COLUMN properties_enc jsonb,
    ALTER COLUMN properties DROP NOT NULL,
    ADD CONSTRAINT crypto_components_properties_present CHECK (properties IS NOT NULL OR properties_enc IS NOT NULL);

ALTER TABLE component_occurrences
    ADD COLUMN location_enc jsonb,
    ADD COLUMN context_enc jsonb,
    ALTER COLUMN location DROP NOT NULL,
    ADD CONSTRAINT component_occurrences_location_present CHECK (location IS NOT NULL OR location_enc IS NOT NULL);

ALTER TABLE findings
    ADD COLUMN path_enc jsonb,
    ADD COLUMN params_enc jsonb,
    ADD COLUMN evidence_enc jsonb,
    ALTER COLUMN path DROP NOT NULL,
    ALTER COLUMN params DROP NOT NULL,
    ADD CONSTRAINT findings_path_present CHECK (path IS NOT NULL OR path_enc IS NOT NULL),
    ADD CONSTRAINT findings_params_present CHECK (params IS NOT NULL OR params_enc IS NOT NULL);

-- One row once 'qsafe ingest serve' has run with encryption enabled. Ingest
-- refuses to start with encryption disabled while it exists, so encrypted
-- rows are never silently unreadable; 'qsafe crypto decrypt-all' removes it.
CREATE TABLE encryption_state (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    kek_name    text NOT NULL,
    enabled_at  timestamptz NOT NULL DEFAULT now()
);
