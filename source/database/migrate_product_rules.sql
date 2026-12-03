-- The library is the sole source of published product/JARM rules.
CREATE TABLE IF NOT EXISTS product_rule_version (
    revision INT PRIMARY KEY CHECK (revision >= 6),
    document TEXT NOT NULL CHECK (octet_length(document) <= 524288),
    sha256 TEXT NOT NULL,
    author TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS product_rule_library (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    active_revision INT NOT NULL REFERENCES product_rule_version(revision),
    draft TEXT NOT NULL CHECK (octet_length(draft) <= 524288),
    generation BIGINT NOT NULL DEFAULT 1,
    draft_author TEXT NOT NULL DEFAULT 'startup',
    draft_reason TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS product_rule_backfill (
    revision INT PRIMARY KEY REFERENCES product_rule_version(revision),
    cursor JSONB,
    processed BIGINT NOT NULL DEFAULT 0,
    skipped BIGINT NOT NULL DEFAULT 0,
    completed BOOLEAN NOT NULL DEFAULT FALSE,
    claim_token UUID,
    lease_expires_at TIMESTAMPTZ,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Upgrades deliberately cancel the previous implicit full-history jobs.
ALTER TABLE product_rule_version ADD COLUMN IF NOT EXISTS apply_mode TEXT NOT NULL DEFAULT 'new_only'
    CHECK (apply_mode IN ('new_only','existing','all'));
ALTER TABLE product_rule_backfill ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'new_only'
    CHECK (mode IN ('new_only','existing','all'));
ALTER TABLE product_rule_backfill ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'cancelled'
    CHECK (status IN ('queued','running','paused','completed','cancelled','superseded'));
ALTER TABLE product_rule_backfill ADD COLUMN IF NOT EXISTS run_id UUID;
ALTER TABLE product_rule_backfill ADD COLUMN IF NOT EXISTS updated_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE product_rule_backfill ADD COLUMN IF NOT EXISTS page_size INT NOT NULL DEFAULT 512 CHECK (page_size BETWEEN 64 AND 2000);
ALTER TABLE product_rule_backfill ADD COLUMN IF NOT EXISTS delay_ms INT NOT NULL DEFAULT 100 CHECK (delay_ms BETWEEN 0 AND 10000);
UPDATE product_rule_backfill SET status='completed' WHERE completed AND status='cancelled' AND run_id IS NULL;
