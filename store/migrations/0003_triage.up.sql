-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 The Techroka Authors

-- Post-scan triage, see docs/ARCHITECTURE.md "Triage".
--
-- findings and vulnerabilities rows are per snapshot, so every scan creates
-- new rows. finding_key is a stable identity computed by ingest from the
-- finding's type, collector, algorithm, identifying params and normalised
-- path: 'sha256:<hex>' with encryption off, or 'hmac:<blind index>' (OpenBao
-- Transit HMAC) with encryption on, so encrypted paths are not exposed by a
-- guessable hash. Triage state is keyed on (asset_id, finding_key) and so
-- carries over to the same finding in later scans. Rows written before this
-- migration have finding_key NULL until they are triaged.

ALTER TABLE findings ADD COLUMN finding_key text;
CREATE INDEX findings_asset_key_idx ON findings (asset_id, finding_key);

ALTER TABLE vulnerabilities ADD COLUMN finding_key text;
CREATE INDEX vulnerabilities_asset_key_idx ON vulnerabilities (asset_id, finding_key);

-- Current triage state per (asset, stable finding identity). reason and
-- assignee follow the X / X_enc scheme of 0002 (encrypted when encryption at
-- rest is on).
CREATE TABLE finding_triage (
    id            uuid PRIMARY KEY,
    asset_id      uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    finding_key   text NOT NULL,
    status        text NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open', 'acknowledged', 'in_progress', 'resolved', 'suppressed')),
    reason        text,
    reason_enc    jsonb,
    assignee      text,
    assignee_enc  jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    text NOT NULL,
    UNIQUE (asset_id, finding_key),
    CONSTRAINT finding_triage_reason_one CHECK (reason IS NULL OR reason_enc IS NULL),
    CONSTRAINT finding_triage_assignee_one CHECK (assignee IS NULL OR assignee_enc IS NULL)
);

-- Append-only audit history: one row per change. actor is the authenticated
-- principal ('admin-token' for the HTTP API, 'cli' for the CLI, 'system' when
-- a scan reopens a resolved finding). detail is JSON
-- {"reason","fromAssignee","toAssignee","claimedActor"} (encrypted as
-- detail_enc when encryption at rest is on); claimedActor is self-asserted
-- (X-QSafe-Actor header or the CLI -actor flag) and not authenticated.
CREATE TABLE finding_triage_events (
    id           uuid PRIMARY KEY,
    triage_id    uuid NOT NULL REFERENCES finding_triage(id) ON DELETE CASCADE,
    finding_id   uuid,            -- the finding row the change was made through (no FK: snapshots may be pruned)
    scan_job_id  text,            -- set when a scan caused the change (actor 'system')
    actor        text NOT NULL,
    from_status  text,
    to_status    text NOT NULL,
    detail       jsonb,
    detail_enc   jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT finding_triage_events_detail_one CHECK (detail IS NULL OR detail_enc IS NULL)
);
CREATE INDEX finding_triage_events_triage_idx ON finding_triage_events (triage_id, created_at);
