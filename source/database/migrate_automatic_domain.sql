-- System-owned discovery jobs reuse the existing evidence and lease worker.
ALTER TABLE domain_discovery_job ADD COLUMN IF NOT EXISTS automatic_rule JSONB;
CREATE INDEX IF NOT EXISTS automatic_domain_job_seed_idx
    ON domain_discovery_job (seed, created_at DESC) WHERE automatic_rule IS NOT NULL;

CREATE TABLE IF NOT EXISTS automatic_domain_candidate (
    root TEXT NOT NULL,
    domain TEXT NOT NULL,
    discovery_job_id UUID REFERENCES domain_discovery_job(id) ON DELETE SET NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dns_task_id INT REFERENCES scan_task(id) ON DELETE SET NULL,
    PRIMARY KEY (root, domain)
);

CREATE TABLE IF NOT EXISTS automatic_domain_port_target (
    root TEXT NOT NULL,
    ip_address INET NOT NULL,
    task_id INT NOT NULL REFERENCES scan_task(id) ON DELETE CASCADE,
    PRIMARY KEY (root, ip_address)
);
CREATE INDEX IF NOT EXISTS automatic_domain_candidate_job_idx
    ON automatic_domain_candidate (discovery_job_id) WHERE discovery_job_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS automatic_domain_candidate_task_idx
    ON automatic_domain_candidate (dns_task_id) WHERE dns_task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS automatic_domain_port_task_idx
    ON automatic_domain_port_target (task_id);

CREATE INDEX IF NOT EXISTS automatic_domain_active_task_idx
    ON scan_task (task_kind, task_status, id)
    WHERE generation_strategy = 'automatic_domain' AND task_status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS automatic_domain_task_root_idx
    ON scan_task ((generation_metadata #>> '{automatic_domain,rule,root}'), task_kind, task_create_time DESC)
    WHERE generation_strategy = 'automatic_domain';

CREATE OR REPLACE FUNCTION automatic_domain_effective_rules(config JSONB) RETURNS SETOF JSONB
LANGUAGE SQL IMMUTABLE AS $$
    SELECT value FROM jsonb_array_elements(config->'rules')
    WHERE COALESCE(config->>'source', 'roots') = 'roots'
    UNION ALL
    SELECT (config->'inventory') || '{"root":"","source":"inventory"}'::JSONB
    WHERE config->>'source' = 'inventory' AND jsonb_typeof(config->'inventory') = 'object';
$$;

CREATE OR REPLACE FUNCTION automatic_domain_rule_active(rule JSONB) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT rule IS NOT NULL AND (rule->>'root' = '' OR NOT dns_domain_excluded(rule->>'root')) AND EXISTS (
        SELECT 1 FROM runtime_configuration c
        WHERE c.namespace = 'automatic_target'
          AND c.document #>> '{domain_discovery,enabled}' = 'true'
          AND rule->>'mode' IN ('discover', 'dns', 'scan')
          AND EXISTS (
              SELECT 1 FROM automatic_domain_effective_rules(c.document->'domain_discovery') current_rule
              WHERE current_rule = rule
          )
    );
$$;

CREATE OR REPLACE FUNCTION automatic_domain_name_allowed(rule JSONB, candidate TEXT) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT (COALESCE(rule->>'source', 'roots') = 'inventory'
        OR candidate = rule->>'root'
        OR right(candidate, length(rule->>'root') + 1) = '.' || (rule->>'root'))
        AND NOT dns_domain_excluded(candidate)
        AND NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(rule->'excluded_domains') AS x(name)
            WHERE candidate = x.name OR right(candidate, length(x.name) + 1) = '.' || x.name
        );
$$;

CREATE OR REPLACE FUNCTION automatic_domain_candidate_current(rule JSONB, candidate TEXT) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT automatic_domain_name_allowed(rule, candidate) AND (
        COALESCE(rule->>'source', 'roots') <> 'inventory' OR EXISTS (
            SELECT 1 FROM automatic_domain_candidate c
            JOIN domain_discovery_job j ON j.id = c.discovery_job_id
            WHERE c.root = rule->>'root' AND c.domain = candidate
              AND j.automatic_rule = rule AND j.status IN ('succeeded', 'partial')
        )
    );
$$;

CREATE OR REPLACE FUNCTION automatic_domain_resolvers(rule JSONB) RETURNS JSONB
LANGUAGE SQL STABLE AS $$
    SELECT CASE WHEN rule->>'resolver_id' = '' THEN '[]'::JSONB ELSE (
        SELECT jsonb_build_array(jsonb_build_object(
            'id', lower(btrim(r->>'id')), 'label', btrim(r->>'label'),
            'ip', host(btrim(r->>'ip')::INET), 'port', r->'port',
            'transport', lower(btrim(r->>'transport'))))
        FROM runtime_configuration c, LATERAL jsonb_array_elements(c.document->'resolvers') r
        WHERE c.namespace = 'dns_resolvers'
          AND lower(btrim(r->>'id')) = lower(rule->>'resolver_id')
          AND COALESCE(r->>'enabled', 'true') = 'true'
        LIMIT 1
    ) END;
$$;

CREATE OR REPLACE FUNCTION automatic_domain_ip_allowed(rule JSONB, policy JSONB, ip INET) RETURNS BOOLEAN
LANGUAGE SQL IMMUTABLE AS $$
    SELECT COALESCE(policy->>'enabled' = 'true', FALSE)
        AND NOT (ip <<= '::ffff:0:0/96'::INET)
        AND EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(rule->'authorized_cidrs') n WHERE ip <<= n::INET
        )
        AND EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(policy->'authorized_cidrs') n WHERE ip <<= n::INET
        )
        AND NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(policy->'excluded_cidrs') n WHERE ip <<= n::INET
        );
$$;

-- The existing claims, lease renewal and ingestion paths all pass this guard.
CREATE OR REPLACE FUNCTION dns_scan_task_enabled(task scan_task) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM unnest(task.dns_targets) d WHERE dns_domain_excluded(d)
    ) AND NOT EXISTS (
        SELECT 1 FROM scan_task_lineage l JOIN scan_task p ON p.id=l.parent_task_id,
            LATERAL unnest(p.dns_targets) d
        WHERE l.child_task_id=task.id AND dns_domain_excluded(d)
    ) AND CASE WHEN task.generation_strategy = 'automatic_domain'
        OR task.generation_metadata ? 'automatic_domain' THEN COALESCE((
        SELECT task.generation_strategy = 'automatic_domain' AND automatic_domain_rule_active(rule)
           AND CASE WHEN task.task_kind = 'dns' THEN
               rule->>'mode' IN ('dns', 'scan')
               AND task.dns_resolvers = automatic_domain_resolvers(rule)
               AND cardinality(task.dns_targets) > 0
               AND NOT EXISTS (
                   SELECT 1 FROM unnest(task.dns_targets) d
                   WHERE automatic_domain_candidate_current(rule, d) IS NOT TRUE
               )
           ELSE
               rule->>'mode' = 'scan' AND task.scan_profile = 'port_only'
               AND task.task_port = COALESCE(NULLIF(rule->>'ports', ''), (
                   SELECT NULLIF(document->>'common_ports', '') FROM runtime_configuration WHERE namespace = 'automatic_target'
               ), task.task_port)
               AND cardinality(task.task_target) > 0
               AND task.generation_metadata #> '{automatic_domain,resolvers}' = automatic_domain_resolvers(rule)
               AND (COALESCE(rule->>'source', 'roots') <> 'inventory' OR EXISTS (
                   SELECT 1 FROM scan_task_lineage l JOIN scan_task p ON p.id = l.parent_task_id
                   WHERE l.child_task_id = task.id AND cardinality(p.dns_targets) > 0
                     AND NOT EXISTS (
                         SELECT 1 FROM unnest(p.dns_targets) d
                         WHERE automatic_domain_candidate_current(rule, d) IS NOT TRUE
                     )
               ))
               AND NOT EXISTS (
                   SELECT 1 FROM unnest(task.task_target) ip
                   WHERE NOT automatic_domain_ip_allowed(rule, (
                       SELECT document FROM runtime_configuration WHERE namespace = 'dns_follow_up'
                   ), ip)
               )
           END
        FROM (SELECT task.generation_metadata #> '{automatic_domain,rule}' AS rule) r
    ), FALSE) ELSE TRUE END;
$$;
