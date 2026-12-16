-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 The Techroka Authors

-- Reverts 0003. This deletes all triage state and its audit history
-- (encrypted or not); export it first if it must be kept
-- ('qsafe report export -what findings' includes the current status).
DROP TABLE IF EXISTS finding_triage_events;
DROP TABLE IF EXISTS finding_triage;

DROP INDEX IF EXISTS vulnerabilities_asset_key_idx;
ALTER TABLE vulnerabilities DROP COLUMN IF EXISTS finding_key;

DROP INDEX IF EXISTS findings_asset_key_idx;
ALTER TABLE findings DROP COLUMN IF EXISTS finding_key;
