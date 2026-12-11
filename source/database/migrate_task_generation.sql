-- Scanner generation policies are administrator-managed, immutable per revision.
CREATE TABLE IF NOT EXISTS task_generation_policy (
    id UUID PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    revision BIGINT NOT NULL DEFAULT 1,
    archived BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS task_generation_policy_revision (
    policy_id UUID NOT NULL REFERENCES task_generation_policy(id),
    revision BIGINT NOT NULL,
    document JSONB NOT NULL,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(policy_id, revision)
);
CREATE TABLE IF NOT EXISTS scanner_generation_binding (
    scanner_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL DEFAULT 'global' CHECK (mode IN ('global','custom','disabled')),
    policy_id UUID,
    policy_revision BIGINT,
    accept_global BOOLEAN NOT NULL DEFAULT FALSE,
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1,
    task_revision BIGINT NOT NULL DEFAULT 1,
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY(policy_id, policy_revision) REFERENCES task_generation_policy_revision(policy_id, revision),
    CHECK ((mode='custom' AND policy_id IS NOT NULL AND policy_revision IS NOT NULL)
        OR (mode<>'custom' AND policy_id IS NULL AND policy_revision IS NULL))
);
CREATE TABLE IF NOT EXISTS task_generation_catalogue (
    id TEXT PRIMARY KEY,
    document JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS task_generation_state (
    scanner_id TEXT NOT NULL REFERENCES scanner_generation_binding(scanner_id),
    address_family TEXT NOT NULL CHECK(address_family IN ('ipv4','ipv6')),
    snapshot TEXT,
    cursor NUMERIC(39,0) NOT NULL DEFAULT 0,
    coverage_round BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'waiting',
    detail TEXT,
    pending BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(scanner_id,address_family)
);
CREATE TABLE IF NOT EXISTS task_generation_run (
    id UUID PRIMARY KEY,
    scanner_id TEXT NOT NULL,
    policy_id UUID,
    policy_revision BIGINT,
    address_family TEXT NOT NULL,
    snapshot TEXT,
    generated INTEGER NOT NULL DEFAULT 0,
    addresses BIGINT NOT NULL DEFAULT 0,
    skipped_recent INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_generation_run_scanner ON task_generation_run(scanner_id,created_at DESC,id);
CREATE INDEX IF NOT EXISTS idx_generation_run_daily ON task_generation_run(created_at) INCLUDE(generated,addresses);
CREATE TABLE IF NOT EXISTS task_generation_history (
    owner_id INTEGER NOT NULL REFERENCES users(id),
    target INET NOT NULL,
    plan_key TEXT NOT NULL,
    last_success_at BIGINT,
    next_refresh_at BIGINT NOT NULL DEFAULT 0,
    next_attempt_at BIGINT NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    signature TEXT,
    PRIMARY KEY(owner_id,target,plan_key)
);
CREATE TABLE IF NOT EXISTS task_generation_outcome (
    task_id INTEGER PRIMARY KEY
);
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_policy_id UUID;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_policy_revision BIGINT;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_binding_id TEXT;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_binding_revision BIGINT;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_snapshot TEXT;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_run_id UUID;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS generation_plan_key TEXT;
CREATE INDEX IF NOT EXISTS idx_task_generation_binding ON scan_task(generation_binding_id,task_status)
    WHERE generation_binding_id IS NOT NULL;

-- Evaluated again at claim/recovery/heartbeat/upload; absent bindings preserve old behavior.
CREATE OR REPLACE FUNCTION generation_scan_task_enabled(task scan_task, scanner TEXT)
RETURNS BOOLEAN LANGUAGE SQL STABLE AS $function$
    SELECT CASE
      WHEN task.task_source<>'automatic' THEN TRUE
      WHEN task.generation_binding_id IS NULL THEN (task.task_status='running' AND EXISTS(SELECT 1 FROM scan_task_execution e WHERE e.task_id=task.id AND e.execution_status='running' AND e.assigned_scanner_id=scanner)) OR NOT EXISTS(
          SELECT 1 FROM scanner_generation_binding b WHERE b.scanner_id=scanner
          AND (b.mode='disabled' OR (b.mode='custom' AND NOT b.accept_global)))
      ELSE task.generation_binding_id=scanner AND EXISTS(
          SELECT 1 FROM runtime_configuration cfg WHERE cfg.namespace='automatic_target'
          AND cardinality(task.task_target)>0 AND NOT EXISTS(
              SELECT 1 FROM unnest(task.task_target) t(net) WHERE
                NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(cfg.document->CASE WHEN family(t.net)=4 THEN 'authorized_cidrs' ELSE 'ipv6_authorized_cidrs' END) a(net)
                           WHERE t.net <<= a.net::INET)
                OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(cfg.document->CASE WHEN family(t.net)=4 THEN 'excluded_cidrs' ELSE 'ipv6_excluded_cidrs' END) x(net)
                          WHERE t.net && x.net::INET)
                OR t.net && '0.0.0.0/8'::INET OR t.net && '::ffff:0:0/96'::INET
          )) AND (task.task_status='running' OR EXISTS(
              SELECT 1 FROM scanner_generation_binding b JOIN task_generation_policy p ON p.id=b.policy_id
              WHERE b.scanner_id=scanner AND b.mode='custom' AND NOT p.archived
                AND b.policy_id=task.generation_policy_id AND b.policy_revision=task.generation_policy_revision
                AND b.task_revision=task.generation_binding_revision
                AND EXISTS(SELECT 1 FROM task_generation_state s WHERE s.scanner_id=scanner AND s.address_family=task.address_family AND s.snapshot=task.generation_snapshot)
                AND NOT EXISTS(SELECT 1 FROM jsonb_each(COALESCE(task.generation_metadata->'data_versions','{}'::JSONB)) v
                    JOIN task_generation_policy_revision r ON r.policy_id=b.policy_id AND r.revision=b.policy_revision
                    WHERE (v.value->>'build_epoch')::BIGINT < EXTRACT(EPOCH FROM NOW()) - (r.document->>'max_data_age_days')::BIGINT*86400)))
    END;
$function$;
