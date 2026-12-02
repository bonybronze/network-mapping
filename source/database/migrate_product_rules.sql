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
