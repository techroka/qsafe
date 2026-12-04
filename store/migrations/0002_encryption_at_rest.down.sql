-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 The Techroka Authors

-- Reverts 0002. Dropping the *_enc columns would destroy encrypted data, so
-- this refuses to run while any encrypted value (or encrypted raw payload)
-- remains: run 'qsafe crypto decrypt-all' first (docs/ARCHITECTURE.md,
-- "Rollback"). The migration runs in one transaction, so a refusal changes nothing.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM assets WHERE name_enc IS NOT NULL)
        OR EXISTS (SELECT 1 FROM owners WHERE contact_enc IS NOT NULL)
        OR EXISTS (SELECT 1 FROM scan_jobs WHERE notes_enc IS NOT NULL OR raw_kek_version IS NOT NULL)
        OR EXISTS (SELECT 1 FROM snapshots WHERE cbom_enc IS NOT NULL)
        OR EXISTS (SELECT 1 FROM crypto_components WHERE properties_enc IS NOT NULL)
        OR EXISTS (SELECT 1 FROM component_occurrences WHERE location_enc IS NOT NULL OR context_enc IS NOT NULL)
        OR EXISTS (SELECT 1 FROM findings WHERE path_enc IS NOT NULL OR params_enc IS NOT NULL OR evidence_enc IS NOT NULL)
    THEN
        RAISE EXCEPTION 'encrypted data present: run "qsafe crypto decrypt-all" before reverting migration 0002';
    END IF;
END
$$;

DROP TABLE IF EXISTS encryption_state;

ALTER TABLE findings
    DROP CONSTRAINT findings_path_present,
    DROP CONSTRAINT findings_params_present,
    DROP COLUMN path_enc,
    DROP COLUMN params_enc,
    DROP COLUMN evidence_enc,
    ALTER COLUMN path SET NOT NULL,
    ALTER COLUMN params SET NOT NULL;

ALTER TABLE component_occurrences
    DROP CONSTRAINT component_occurrences_location_present,
    DROP COLUMN location_enc,
    DROP COLUMN context_enc,
    ALTER COLUMN location SET NOT NULL;

ALTER TABLE crypto_components
    DROP CONSTRAINT crypto_components_properties_present,
    DROP COLUMN properties_enc,
    ALTER COLUMN properties SET NOT NULL;

ALTER TABLE snapshots
    DROP CONSTRAINT snapshots_cbom_present,
    DROP COLUMN cbom_enc,
    ALTER COLUMN cbom SET NOT NULL;

ALTER TABLE scan_jobs
    DROP CONSTRAINT scan_jobs_notes_present,
    DROP COLUMN notes_enc,
    DROP COLUMN raw_kek_version,
    ALTER COLUMN notes SET NOT NULL;

ALTER TABLE owners
    DROP COLUMN contact_enc;

DROP INDEX IF EXISTS assets_name_bidx_idx;
ALTER TABLE assets
    DROP CONSTRAINT assets_organisation_id_kind_name_bidx_key,
    DROP CONSTRAINT assets_name_bidx_with_enc,
    DROP CONSTRAINT assets_name_present,
    DROP COLUMN name_enc,
    DROP COLUMN name_bidx,
    ALTER COLUMN name SET NOT NULL;
