-- Derived work only; raw scan observations and upload receipts are unchanged.
CREATE TABLE IF NOT EXISTS web_detection_outbox (
    execution_id INTEGER NOT NULL REFERENCES scan_task_execution(id) ON DELETE CASCADE,
    ruleset_revision BIGINT NOT NULL CHECK (ruleset_revision > 0),
    job_source TEXT NOT NULL DEFAULT 'live' CHECK (job_source IN ('live','legacy')),
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claim_token UUID,
    lease_expires_at TIMESTAMPTZ,
    cursor JSONB,
    processed_at TIMESTAMPTZ,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (execution_id, ruleset_revision)
);
CREATE INDEX IF NOT EXISTS web_detection_outbox_pending_idx
    ON web_detection_outbox (ruleset_revision, available_at, execution_id)
    WHERE processed_at IS NULL;

CREATE TABLE IF NOT EXISTS web_detection_backfill (
    ruleset_revision BIGINT PRIMARY KEY CHECK (ruleset_revision > 0),
    last_execution_id INTEGER NOT NULL DEFAULT 0 CHECK (last_execution_id >= 0)
);

-- Stop pre-upgrade automatic historical work without changing its receipts.
-- New completions admitted after this migration use the live default.
ALTER TABLE web_detection_outbox ADD COLUMN IF NOT EXISTS job_source TEXT NOT NULL
    DEFAULT 'legacy' CHECK (job_source IN ('live','legacy'));
ALTER TABLE web_detection_outbox ALTER COLUMN job_source SET DEFAULT 'live';
CREATE INDEX IF NOT EXISTS web_detection_outbox_live_pending_idx
    ON web_detection_outbox (ruleset_revision, available_at, execution_id)
    WHERE processed_at IS NULL AND job_source='live';
