-- Run explicitly after starting the server with domain scopes and the retired
-- task guard. Historical jobs, task metadata and configuration revisions stay readable.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

LOCK TABLE domain_discovery_job, scan_task, runtime_configuration IN SHARE ROW EXCLUSIVE MODE;

DO $$
DECLARE
    guard_definition TEXT;
BEGIN
    guard_definition := pg_get_functiondef('dns_scan_task_enabled(scan_task)'::regprocedure);
    IF to_regprocedure('domain_scope_resolvers(text)') IS NULL
        OR position('domain_scope_task_enabled' IN guard_definition) = 0
        OR position('automatic_domain_rule_active' IN guard_definition) > 0 THEN
        RAISE EXCEPTION 'Start the updated domain scope server before retiring the old policy';
    END IF;

    IF (to_regclass('automatic_domain_candidate') IS NOT NULL
        OR to_regclass('automatic_domain_port_target') IS NOT NULL
        OR EXISTS (
            SELECT 1 FROM runtime_configuration
            WHERE namespace = 'automatic_target' AND document ? 'domain_discovery'
        )) AND NOT EXISTS (
            SELECT 1 FROM domain_scope_migration WHERE key = 'legacy_automatic_domain'
        ) THEN
        RAISE EXCEPTION 'The legacy automatic domain migration has not completed';
    END IF;

    IF EXISTS (SELECT 1 FROM domain_discovery_job
               WHERE automatic_rule IS NOT NULL AND status IN ('pending', 'running'))
        OR EXISTS (SELECT 1 FROM scan_task
                   WHERE (generation_strategy = 'automatic_domain'
                          OR generation_metadata ? 'automatic_domain')
                     AND task_status IN ('pending', 'running')) THEN
        RAISE EXCEPTION 'Legacy automatic domain jobs or tasks are still pending or running';
    END IF;

    IF to_regclass('automatic_domain_candidate') IS NOT NULL THEN
        LOCK TABLE automatic_domain_candidate IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM automatic_domain_candidate) THEN
            RAISE EXCEPTION 'Legacy automatic domain candidates still exist';
        END IF;
    END IF;
    IF to_regclass('automatic_domain_port_target') IS NOT NULL THEN
        LOCK TABLE automatic_domain_port_target IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM automatic_domain_port_target) THEN
            RAISE EXCEPTION 'Legacy automatic domain port links still exist';
        END IF;
    END IF;
END $$;

WITH changed AS (
    UPDATE runtime_configuration
    SET document = document - 'domain_discovery',
        revision = revision + 1,
        updated_at = NOW(),
        updated_by_user_id = NULL
    WHERE namespace = 'automatic_target' AND document ? 'domain_discovery'
    RETURNING namespace, revision, schema_version, document
)
INSERT INTO runtime_configuration_revision
    (namespace, revision, schema_version, document, change_reason)
SELECT namespace, revision, schema_version, document, 'Retired legacy automatic domain discovery'
FROM changed;

DROP FUNCTION IF EXISTS automatic_domain_candidate_current(JSONB, TEXT);
DROP FUNCTION IF EXISTS automatic_domain_name_allowed(JSONB, TEXT);
DROP FUNCTION IF EXISTS automatic_domain_rule_active(JSONB);
DROP FUNCTION IF EXISTS automatic_domain_effective_rules(JSONB);
DROP FUNCTION IF EXISTS automatic_domain_resolvers(JSONB);
DROP FUNCTION IF EXISTS automatic_domain_ip_allowed(JSONB, JSONB, INET);
DROP TABLE IF EXISTS automatic_domain_port_target, automatic_domain_candidate;
DROP INDEX IF EXISTS automatic_domain_job_seed_idx, automatic_domain_active_task_idx, automatic_domain_task_root_idx;

COMMIT;
