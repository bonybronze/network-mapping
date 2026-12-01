use super::Evidence;
use super::automatic_config::{AutomaticDomainConfig, Mode, Source};
use crate::{
    audit::{AuditContext, AuditEvent},
    clock::get_unix_epoch_ms,
    config::DEFAULT_COMMON_SCAN_PORTS,
    scan_control::{creation::build_scan_plan, dispatch::refresh_task_aggregate},
    system_maintenance::SystemMaintenanceState,
};
use actix_web::web;
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde_json::{Value, json};
use std::{collections::HashSet, time::Duration};
use tokio_postgres::Row;
use uuid::Uuid;

const STRATEGY: &str = "automatic_domain";
const DNS_PROFILE: &str = "dns_records";
const PORT_PROFILE: &str = "port_only";
const MAX_TASKS_PER_REFILL: i64 = 8;
type Error = Box<dyn std::error::Error + Send + Sync>;

pub(crate) async fn run(
    pool: Pool,
    maintenance: web::Data<SystemMaintenanceState>,
    discovery_available: bool,
) {
    loop {
        let paused = maintenance.snapshot().await.enabled;
        if let Err(error) = tick(&pool, paused, discovery_available).await {
            tracing::warn!(event = "AutomaticDomainTickFailed", %error, "自动域名调度稍后重试");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn tick(pool: &Pool, paused: bool, discovery_available: bool) -> Result<(), Error> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    tx.batch_execute("SET LOCAL lock_timeout = '2s'; SET LOCAL statement_timeout = '8s';")
        .await?;
    let locked: bool = tx
        .query_one("SELECT pg_try_advisory_xact_lock(831919, 0)", &[])
        .await?
        .get(0);
    if !locked {
        return Ok(());
    }
    let Some(row) = tx
        .query_opt(
            "SELECT document->'domain_discovery', document->>'common_ports' FROM runtime_configuration
             WHERE namespace = 'automatic_target' FOR SHARE",
            &[],
        )
        .await?
    else {
        return Ok(());
    };
    let config = row
        .get::<_, Option<Value>>(0)
        .map(serde_json::from_value::<AutomaticDomainConfig>)
        .transpose()?
        .unwrap_or_default();
    let common_ports: Option<String> = row.get(1);
    let common_ports = common_ports
        .as_deref()
        .filter(|ports| !ports.is_empty())
        .unwrap_or(DEFAULT_COMMON_SCAN_PORTS);
    revoke_pending(&tx).await?;
    if paused || !config.enabled {
        return Ok(tx.commit().await?);
    }
    let Some(row) = tx
        .query_opt(
            "SELECT id FROM users WHERE role = 0 AND disabled_at IS NULL AND deleted_at IS NULL ORDER BY id LIMIT 1",
            &[],
        )
        .await?
    else {
        return Ok(tx.commit().await?);
    };
    let owner: i32 = row.get(0);

    if config.source == Source::Roots {
        for rule in config
            .rules
            .iter()
            .filter(|rule| rule.policy.mode != Mode::Paused)
        {
            tx.execute(
                "INSERT INTO automatic_domain_candidate (root, domain)
                 SELECT $1, $1 WHERE NOT dns_domain_excluded($1)
                 ON CONFLICT (root, domain) DO NOTHING",
                &[&rule.root],
            )
            .await?;
        }
    }
    if discovery_available {
        schedule_discovery(&tx, &config, owner).await?;
    }

    let counts = tx
        .query_one(
            "SELECT COUNT(*) FILTER (WHERE task_kind = 'dns') AS dns,
                    COUNT(*) FILTER (WHERE task_kind = 'ip') AS ip
             FROM scan_task WHERE generation_strategy = 'automatic_domain'
               AND task_status IN ('pending','running')",
            &[],
        )
        .await?;
    let dns_slots = i64::from(config.max_active_dns_tasks) - counts.get::<_, i64>("dns");
    for _ in 0..dns_slots.clamp(0, MAX_TASKS_PER_REFILL) {
        if !refill_dns(&tx, &config, owner, common_ports).await? {
            break;
        }
    }
    let port_slots = i64::from(config.max_active_port_tasks) - counts.get::<_, i64>("ip");
    for _ in 0..port_slots.clamp(0, MAX_TASKS_PER_REFILL) {
        if !refill_ports(&tx, &config, owner, common_ports).await? {
            break;
        }
    }
    tx.commit().await?;
    Ok(())
}

async fn revoke_pending(tx: &Transaction<'_>) -> Result<(), tokio_postgres::Error> {
    let tasks = tx
        .query(
            "WITH revoked AS (
                 SELECT e.id FROM scan_task t JOIN scan_task_execution e ON e.task_id = t.id
                 WHERE t.generation_strategy = 'automatic_domain'
                   AND t.task_status IN ('pending','running')
                   AND (e.execution_status = 'pending'
                     OR (e.execution_status = 'running' AND NOT e.cancel_requested))
                   AND NOT dns_scan_task_enabled(t)
                 FOR UPDATE OF e SKIP LOCKED
             )
             UPDATE scan_task_execution e
             SET execution_status = CASE WHEN e.execution_status = 'pending' THEN 'cancelled'
                                          ELSE e.execution_status END,
                 task_end_time = CASE WHEN e.execution_status = 'pending' THEN $1 ELSE e.task_end_time END,
                 cancel_requested = (e.execution_status = 'running')
             FROM revoked WHERE e.id = revoked.id RETURNING e.task_id",
            &[&get_unix_epoch_ms()],
        )
        .await?;
    for id in tasks
        .into_iter()
        .map(|row| row.get(0))
        .collect::<HashSet<i32>>()
    {
        refresh_task_aggregate(tx, id).await?;
    }
    tx.execute(
        "UPDATE domain_discovery_job SET status='cancelled', last_error='policy_changed',
             claim_token=NULL, lease_until=NULL, updated_at=NOW()
         WHERE automatic_rule IS NOT NULL AND status IN ('pending','running')
           AND NOT automatic_domain_rule_active(automatic_rule)",
        &[],
    )
    .await?;
    Ok(())
}

async fn schedule_discovery(
    tx: &Transaction<'_>,
    config: &AutomaticDomainConfig,
    owner: i32,
) -> Result<(), tokio_postgres::Error> {
    // Share the admission lock with interactive discovery and reserve capacity for it.
    let admitted: bool = tx
        .query_one("SELECT pg_try_advisory_xact_lock(831918, 0)", &[])
        .await?
        .get(0);
    if !admitted {
        return Ok(());
    }
    let active = tx
        .query_one(
            "SELECT COUNT(*) FILTER (WHERE automatic_rule IS NOT NULL) AS managed, COUNT(*) AS total
             FROM domain_discovery_job WHERE status IN ('pending','running')",
            &[],
        )
        .await?;
    if active.get::<_, i64>("managed") >= i64::from(config.max_active_discoveries)
        || active.get::<_, i64>("total") >= 100
    {
        return Ok(());
    }
    let id = Uuid::now_v7();
    let document = json!(config);
    let scheduled = tx
        .query_opt(
            "SELECT rule->>'root' AS root, rule
             FROM automatic_domain_effective_rules($1) rule
             LEFT JOIN LATERAL (
                 SELECT status, automatic_rule, updated_at FROM domain_discovery_job j
                 WHERE j.seed = rule->>'root' AND j.automatic_rule IS NOT NULL
                 ORDER BY j.created_at DESC, j.id DESC LIMIT 1
             ) last ON TRUE
             WHERE (rule->>'source' = 'inventory' OR rule->>'certificate_transparency' = 'true')
               AND automatic_domain_rule_active(rule)
               AND (last.status IS NULL OR last.status NOT IN ('pending','running') AND (
                    last.automatic_rule IS DISTINCT FROM rule OR
                    last.updated_at + (CASE WHEN last.status = 'failed' THEN $3::BIGINT ELSE $2::BIGINT END)
                       * INTERVAL '1 second' <= NOW()))
             ORDER BY last.updated_at NULLS FIRST, rule->>'root'
             LIMIT 1",
            &[
                &document,
                &i64::from(config.discovery_interval_seconds),
                &i64::from(config.retry_seconds),
            ],
        )
        .await?;
    if let Some(row) = scheduled {
        let root: String = row.get("root");
        let rule: Value = row.get("rule");
        tx.execute(
            "INSERT INTO domain_discovery_job (id, owner_id, seed, automatic_rule) VALUES ($1,$2,$3,$4)",
            &[&id, &owner, &root, &rule],
        )
        .await?;
        audit(
            tx,
            "domain.automatic_discovery",
            "domain_discovery",
            &id.to_string(),
            json!({"root":root, "source":rule["source"].as_str().unwrap_or("roots")}),
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn save_candidates(
    tx: &Transaction<'_>,
    job: Uuid,
    rule: &Value,
    evidence: &Evidence,
    limit: usize,
) -> Result<(), tokio_postgres::Error> {
    let domains = evidence
        .candidates
        .iter()
        .filter(|candidate| candidate.relation != "wildcard")
        .map(|candidate| candidate.name.as_str())
        .collect::<Vec<_>>();
    if rule["source"] == "inventory" {
        // A complete snapshot removes absent names while an incomplete one only adds evidence.
        if !evidence.truncated {
            tx.execute(
                "DELETE FROM automatic_domain_candidate
                 WHERE root = $1 AND NOT (domain = ANY($2::TEXT[]))",
                &[&evidence.seed, &domains],
            )
            .await?;
        }
        tx.execute(
            "INSERT INTO automatic_domain_candidate (root, domain, discovery_job_id)
             SELECT $1, domain, $2 FROM unnest($3::TEXT[]) AS d(domain)
             WHERE automatic_domain_name_allowed($4, domain)
             ON CONFLICT (root, domain) DO UPDATE SET
                 discovery_job_id = EXCLUDED.discovery_job_id, last_seen_at = NOW()",
            &[&evidence.seed, &job, &domains, rule],
        )
        .await?;
        return Ok(());
    }
    tx.execute(
        "WITH capacity AS (
             SELECT GREATEST($4 - COUNT(*), 0) AS remaining
             FROM automatic_domain_candidate WHERE root = $1
         ), candidates AS (
             SELECT domain FROM unnest($3::TEXT[]) AS d(domain)
             WHERE automatic_domain_name_allowed($5, domain)
               AND NOT EXISTS (
                   SELECT 1 FROM automatic_domain_candidate c WHERE c.root = $1 AND c.domain = d.domain
               )
             ORDER BY domain LIMIT (SELECT remaining FROM capacity)
         )
         INSERT INTO automatic_domain_candidate (root, domain, discovery_job_id)
         SELECT $1, domain, $2 FROM candidates ON CONFLICT (root, domain) DO NOTHING",
        &[&evidence.seed, &job, &domains, &(limit as i64), rule],
    )
    .await?;
    tx.execute(
        "UPDATE automatic_domain_candidate SET discovery_job_id = $2, last_seen_at = NOW()
         WHERE root = $1 AND domain = ANY($3::TEXT[]) AND automatic_domain_name_allowed($4, domain)",
        &[&evidence.seed, &job, &domains, rule],
    )
    .await?;
    Ok(())
}

async fn ordered_rules(
    tx: &Transaction<'_>,
    config: &AutomaticDomainConfig,
    kind: &str,
) -> Result<Vec<Row>, tokio_postgres::Error> {
    tx.query(
        "SELECT rule, automatic_domain_resolvers(rule) AS resolvers
         FROM automatic_domain_effective_rules($1) rule
         LEFT JOIN LATERAL (
             SELECT id AS admitted
             FROM scan_task WHERE generation_strategy = 'automatic_domain' AND task_kind = $2
               AND generation_metadata #>> '{automatic_domain,rule,root}' = rule->>'root'
             ORDER BY task_create_time DESC, id DESC LIMIT 1
         ) last ON TRUE
         WHERE automatic_domain_rule_active(rule)
           AND (rule->>'mode' = 'scan' OR ($2 = 'dns' AND rule->>'mode' = 'dns'))
         ORDER BY last.admitted NULLS FIRST, rule->>'root'",
        &[&json!(config), &kind],
    )
    .await
}

async fn scanner_available(
    tx: &Transaction<'_>,
    family: &str,
    profile: &str,
    plan: &Value,
    resolvers: &Value,
    owner: i32,
) -> Result<bool, tokio_postgres::Error> {
    let engine_gate = crate::scanner_config::required_stage_engine_gate("s", "$2::jsonb");
    let health_seconds = crate::scanner_health::seconds_sql();
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM scanner_info s
            WHERE s.is_enable AND s.deleted_at IS NULL AND s.accepting_tasks
              AND s.runtime_state NOT IN ('stopping','offline')
              AND s.last_seen_at >= NOW() - ({health_seconds}) * INTERVAL '1 second'
              AND (s.dispatch_scope = 'shared' OR (s.dispatch_scope = 'dedicated' AND s.dispatch_owner_id = $4))
              AND s.supports_{family} AND s.{family}_ready AND s.scan_capabilities->'profiles' ? $1
              AND (jsonb_array_length($3::jsonb) = 0
                OR COALESCE((s.scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE))
              AND (NOT EXISTS(SELECT 1 FROM jsonb_array_elements($3::jsonb) r WHERE r->>'ip' LIKE '%:%')
                OR (s.supports_ipv6 AND s.ipv6_ready))
              {engine_gate})"
    );
    Ok(tx
        .query_one(&sql, &[&profile, plan, resolvers, &owner])
        .await?
        .get(0))
}

async fn refill_dns(
    tx: &Transaction<'_>,
    config: &AutomaticDomainConfig,
    owner: i32,
    common_ports: &str,
) -> Result<bool, Error> {
    let plan = build_scan_plan(DNS_PROFILE)?;
    for row in ordered_rules(tx, config, "dns").await? {
        let rule: Value = row.get("rule");
        let Some(resolvers) = row.get::<_, Option<Value>>("resolvers") else {
            continue;
        };
        let root = rule["root"]
            .as_str()
            .ok_or("Missing automatic discovery root")?;
        let rows = tx.query(
            "SELECT c.domain, c.discovery_job_id FROM automatic_domain_candidate c
             LEFT JOIN scan_task t ON t.id = c.dns_task_id
             WHERE c.root = $1 AND automatic_domain_candidate_current($2, c.domain)
               AND (t.id IS NULL OR t.task_status NOT IN ('pending','running') AND (
                   t.generation_metadata #> '{automatic_domain,rule}' IS DISTINCT FROM $2 OR
                   t.dns_resolvers IS DISTINCT FROM $3 OR COALESCE(t.task_end_time,t.task_create_time)
                   <= $4::BIGINT - (CASE WHEN t.task_status = 'succeeded' THEN $5::BIGINT ELSE $6::BIGINT END) * 1000))
             ORDER BY (t.id IS NOT NULL), (c.domain <> c.root),
                      COALESCE(t.task_end_time,t.task_create_time) NULLS FIRST, c.domain
             LIMIT $7",
            &[&root, &rule, &resolvers, &get_unix_epoch_ms(), &i64::from(config.dns_refresh_seconds),
              &i64::from(config.retry_seconds), &i64::from(config.dns_batch_size)],
        ).await?;
        if rows.is_empty()
            || !scanner_available(tx, "ipv4", DNS_PROFILE, &plan, &resolvers, owner).await?
        {
            continue;
        }
        let domains: Vec<String> = rows.iter().map(|row| row.get("domain")).collect();
        let discovery_jobs: std::collections::BTreeSet<Uuid> = rows
            .iter()
            .filter_map(|row| row.get("discovery_job_id"))
            .collect();
        let task_id = Uuid::now_v7().to_string();
        let follow_up = rule["mode"] == "scan";
        let port = if follow_up {
            scan_ports(&rule, common_ports)
        } else {
            "53"
        };
        let mut metadata = json!({
            "automatic_domain": {"rule":rule,"stage":"dns","discovery_job_ids":discovery_jobs}
        });
        if follow_up {
            metadata["dns_follow_up"] = json!({"enabled":true,"scan_profile":PORT_PROFILE});
        }
        let id: i32 = tx.query_one(
            "INSERT INTO scan_task (
                 user_id, task_id, task_initiator, task_target, dns_targets, task_kind, task_port,
                 scan_profile, scan_plan, dns_resolvers, task_source, generation_strategy, generation_metadata, remarks
             ) VALUES ($1,$2,'system',ARRAY[]::INET[],$3,'dns',$4,$5,$6,$7,'automatic',$8,$9,'系统域名自动发现 DNS 验证')
             RETURNING id",
            &[&owner,&task_id,&domains,&port,&DNS_PROFILE,&plan,&resolvers,&STRATEGY,&metadata],
        ).await?.get(0);
        insert_execution(tx, id).await?;
        tx.execute(
            "UPDATE automatic_domain_candidate SET dns_task_id = $3 WHERE root = $1 AND domain = ANY($2)",
            &[&root, &domains, &id],
        ).await?;
        tx.execute(
            "INSERT INTO domain_discovery_dns_target (job_id,domain,task_id)
             SELECT discovery_job_id,domain,$3 FROM automatic_domain_candidate
             WHERE root = $1 AND domain = ANY($2) AND discovery_job_id IS NOT NULL
             ON CONFLICT (job_id,domain) DO NOTHING",
            &[&root, &domains, &task_id],
        )
        .await?;
        audit(
            tx,
            "domain.automatic_dns",
            "task",
            &task_id,
            json!({"root":root,"domains":domains.len()}),
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}

async fn refill_ports(
    tx: &Transaction<'_>,
    config: &AutomaticDomainConfig,
    owner: i32,
    common_ports: &str,
) -> Result<bool, Error> {
    let Some(row) = tx
        .query_opt(
            "SELECT document FROM runtime_configuration WHERE namespace='dns_follow_up' FOR SHARE",
            &[],
        )
        .await?
    else {
        return Ok(false);
    };
    let policy: Value = row.get(0);
    if policy["enabled"] != true {
        return Ok(false);
    }
    let plan = build_scan_plan(PORT_PROFILE)?;
    let no_resolvers = json!([]);
    let mut families = Vec::new();
    for (family, number) in [("ipv4", 4_i32), ("ipv6", 6_i32)] {
        if scanner_available(tx, family, PORT_PROFILE, &plan, &no_resolvers, owner).await? {
            families.push(number);
        }
    }
    if families.is_empty() {
        return Ok(false);
    }
    let now = get_unix_epoch_ms();
    let platform_batch_size = policy["max_targets_per_task"].as_i64().unwrap_or_else(|| {
        i64::from(crate::dns_follow_up::DnsFollowUpConfig::default().max_targets_per_task)
    });
    let batch_size = i64::from(config.port_batch_size).min(platform_batch_size.clamp(1, 500));
    for row in ordered_rules(tx, config, "ip").await? {
        let rule: Value = row.get("rule");
        let Some(resolvers) = row.get::<_, Option<Value>>("resolvers") else {
            continue;
        };
        let root = rule["root"]
            .as_str()
            .ok_or("Missing automatic discovery root")?;
        let port = scan_ports(&rule, common_ports);
        let candidate_query =
            include_str!("../../source/database/automatic_domain_port_candidates.sql");
        let Some(source) = tx
            .query_opt(
                candidate_query,
                &[
                    &root,
                    &rule,
                    &policy,
                    &resolvers,
                    &families,
                    &now,
                    &i64::from(config.dns_refresh_seconds),
                    &i64::from(config.port_refresh_seconds),
                    &i64::from(config.retry_seconds),
                    &batch_size,
                    &port,
                ],
            )
            .await?
        else {
            continue;
        };
        let parent: i32 = source.get("parent");
        let execution: i32 = source.get("execution");
        let execution_id: String = source.get("execution_id");
        let parent_id: String = source.get("parent_id");
        let family = if source.get::<_, i32>("family") == 4 {
            "ipv4"
        } else {
            "ipv6"
        };
        let addresses: Vec<String> = source.get("addresses");
        let task_id = Uuid::now_v7().to_string();
        let metadata = json!({
            "automatic_domain": {"rule":rule,"stage":"port","resolvers":resolvers,"dns_task_id":parent_id},
            "dns_follow_up": {"parent_task_id":parent, "parent_execution_id":execution_id, "source":"dns_a_aaaa_answer"}
        });
        let id: i32 = tx.query_one(
            "INSERT INTO scan_task (
                 user_id,task_id,task_initiator,task_target,task_port,scan_profile,scan_plan,
                 address_family,task_source,generation_strategy,generation_metadata,remarks,task_group_id
             ) VALUES ($1,$2,'system',ARRAY(SELECT value::INET FROM unnest($3::TEXT[]) value),
                       $4,$5,$6,$7,'automatic',$8,$9,'系统域名发现解析后端口扫描',$10)
             RETURNING id",
            &[&owner,&task_id,&addresses,&port,&PORT_PROFILE,&plan,&family,&STRATEGY,&metadata,
              &Uuid::parse_str(&execution_id).ok()],
        ).await?.get(0);
        insert_execution(tx, id).await?;
        tx.execute(
            "INSERT INTO scan_task_lineage (parent_task_id,parent_execution_id,child_task_id,source_addresses)
             VALUES ($1,$2,$3,ARRAY(SELECT value::INET FROM unnest($4::TEXT[]) value))",
            &[&parent,&execution,&id,&addresses],
        ).await?;
        tx.execute(
            "INSERT INTO automatic_domain_port_target (root,ip_address,task_id)
             SELECT $1,value::INET,$3 FROM unnest($2::TEXT[]) value
             ON CONFLICT (root,ip_address) DO UPDATE SET task_id=EXCLUDED.task_id",
            &[&root, &addresses, &id],
        )
        .await?;
        tx.execute(
            "INSERT INTO dns_follow_up_generation (execution_id,status,eligible_ip_count,created_task_count)
             VALUES ($1,'succeeded',$2,1)
             ON CONFLICT (execution_id) DO UPDATE SET
                 eligible_ip_count = dns_follow_up_generation.eligible_ip_count + EXCLUDED.eligible_ip_count,
                 created_task_count = dns_follow_up_generation.created_task_count + 1",
            &[&execution,&(addresses.len() as i32)],
        ).await?;
        audit(
            tx,
            "domain.automatic_port",
            "task",
            &task_id,
            json!({"root":root,"parent_task_id":parent_id,"addresses":addresses.len()}),
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}

fn scan_ports<'a>(rule: &'a Value, common_ports: &'a str) -> &'a str {
    rule["ports"]
        .as_str()
        .filter(|ports| !ports.is_empty())
        .unwrap_or(common_ports)
}

async fn insert_execution(tx: &Transaction<'_>, task: i32) -> Result<(), tokio_postgres::Error> {
    tx.execute(
        "INSERT INTO scan_task_execution (execution_id,task_id) VALUES ($1,$2)",
        &[&Uuid::now_v7().to_string(), &task],
    )
    .await?;
    Ok(())
}

async fn audit(
    tx: &Transaction<'_>,
    action: &str,
    kind: &str,
    id: &str,
    metadata: Value,
) -> Result<(), tokio_postgres::Error> {
    let context = AuditContext {
        request_id: Uuid::new_v4(),
        source_ip: None,
        user_agent: None,
        http_method: "SYSTEM".into(),
        request_path: "system://automatic-domain-discovery".into(),
    };
    let mut event = AuditEvent::system("task", action, "success").resource(kind, id);
    event.actor_name = Some("system".into());
    event.metadata = metadata;
    crate::audit::write(tx, &context, &event).await
}

pub(crate) async fn status(
    client: &deadpool_postgres::Client,
    config: &AutomaticDomainConfig,
) -> Result<Value, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT (SELECT COUNT(*) FROM domain_discovery_job
                     WHERE automatic_rule IS NOT NULL AND status IN ('pending','running')) AS discovery,
                    COUNT(*) FILTER (WHERE task_kind = 'dns') AS dns,
                    COUNT(*) FILTER (WHERE task_kind = 'ip') AS port
             FROM scan_task WHERE generation_strategy = 'automatic_domain'
               AND task_status IN ('pending','running')",
            &[],
        )
        .await?;
    let queues = json!({
        "discovery": row.get::<_, i64>("discovery"),
        "dns": row.get::<_, i64>("dns"),
        "port": row.get::<_, i64>("port"),
    });
    let rows = client.query(
        "SELECT rule->>'root' AS root, COALESCE(rule->>'source','roots') AS source,
                j.status AS discovery_status, j.last_error,
                j.updated_at AS discovery_at, j.id AS discovery_job_id,
                CASE WHEN $5 AND (rule->>'certificate_transparency'='true' OR rule->>'source'='inventory')
                       AND automatic_domain_rule_active(rule)
                       AND COALESCE(j.status,'') NOT IN ('pending','running')
                     THEN CASE WHEN j.automatic_rule IS DISTINCT FROM rule THEN NOW()
                          ELSE j.updated_at + (CASE WHEN j.status='failed' THEN $3::BIGINT
                                                    ELSE $2::BIGINT END) * INTERVAL '1 second' END
                END AS next_discovery_at,
                CASE WHEN $5 AND rule->>'mode' IN ('dns','scan') THEN
                    CASE WHEN rule->>'root' <> '' AND dns_domain_excluded(rule->>'root') THEN 'domain_excluded'
                         WHEN automatic_domain_resolvers(rule) IS NULL THEN 'resolver_unavailable'
                         WHEN rule->>'mode' = 'scan' AND NOT EXISTS (
                             SELECT 1 FROM runtime_configuration WHERE namespace='dns_follow_up'
                               AND document->>'enabled'='true'
                         ) THEN 'port_policy_disabled'
                    END
                END AS blocked_reason,
                candidates.known, candidates.waiting,
                dns.task_id AS dns_task_id, port.task_id AS port_task_id
         FROM automatic_domain_effective_rules($1) rule
         LEFT JOIN LATERAL (
             SELECT j.* FROM domain_discovery_job j
             WHERE j.seed = rule->>'root' AND j.automatic_rule IS NOT NULL
             ORDER BY j.created_at DESC, j.id DESC LIMIT 1
         ) j ON TRUE
         LEFT JOIN LATERAL (
             SELECT COUNT(*) AS known, COUNT(*) FILTER (
                 WHERE rule->>'mode' IN ('dns','scan') AND (t.id IS NULL
                    OR t.task_status NOT IN ('pending','running') AND (
                       t.generation_metadata #> '{automatic_domain,rule}' IS DISTINCT FROM rule
                       OR t.dns_resolvers IS DISTINCT FROM automatic_domain_resolvers(rule)
                       OR COALESCE(t.task_end_time,t.task_create_time) <= $4::BIGINT -
                           (CASE WHEN t.task_status='succeeded' THEN $6::BIGINT ELSE $3::BIGINT END) * 1000
                    ))
             ) AS waiting
             FROM automatic_domain_candidate c LEFT JOIN scan_task t ON t.id=c.dns_task_id
             WHERE c.root=rule->>'root' AND automatic_domain_candidate_current(rule,c.domain)
         ) candidates ON TRUE
         LEFT JOIN LATERAL (
             SELECT t.task_id FROM scan_task t
             WHERE t.generation_strategy='automatic_domain' AND t.task_kind='dns'
               AND t.generation_metadata #>> '{automatic_domain,rule,root}'=rule->>'root'
             ORDER BY t.task_create_time DESC,t.id DESC LIMIT 1
         ) dns ON TRUE
         LEFT JOIN LATERAL (
             SELECT t.task_id FROM scan_task t
             WHERE t.generation_strategy='automatic_domain' AND t.task_kind='ip'
               AND t.generation_metadata #>> '{automatic_domain,rule,root}'=rule->>'root'
             ORDER BY t.task_create_time DESC,t.id DESC LIMIT 1
         ) port ON TRUE
         ORDER BY root",
        &[&json!(config), &i64::from(config.discovery_interval_seconds),
          &i64::from(config.retry_seconds), &get_unix_epoch_ms(), &config.enabled,
          &i64::from(config.dns_refresh_seconds)],
    ).await?;
    let rules: Vec<_> = rows
        .iter()
        .map(|row| {
            json!({
                "root": row.get::<_, String>("root"),
                "source": row.get::<_, String>("source"),
                "discovery_status": row.get::<_, Option<String>>("discovery_status"),
                "discovery_job_id": row.get::<_, Option<Uuid>>("discovery_job_id"),
                "discovery_at": row.get::<_, Option<chrono::DateTime<chrono::Utc>>>("discovery_at"),
                "next_discovery_at": row.get::<_, Option<chrono::DateTime<chrono::Utc>>>("next_discovery_at"),
                "last_error": row.get::<_, Option<String>>("last_error"),
                "blocked_reason": row.get::<_, Option<String>>("blocked_reason"),
                "known_domains": row.get::<_, i64>("known"),
                "waiting_dns": row.get::<_, i64>("waiting"),
                "dns_task_id": row.get::<_, Option<String>>("dns_task_id"),
                "port_task_id": row.get::<_, Option<String>>("port_task_id"),
            })
        })
        .collect();
    Ok(json!({"queues":queues,"rules":rules}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn automatic_domain_respects_batch_limits_scope_and_pause() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("automatic_domain_{}", Uuid::new_v4().simple());
        admin
            .batch_execute(&format!(
                "CREATE SCHEMA {schema}; SET search_path TO {schema}"
            ))
            .await
            .unwrap();
        admin
            .batch_execute(include_str!("../../source/database/init.sql"))
            .await
            .unwrap();
        admin
            .batch_execute(include_str!(
                "../../source/database/migrate_scanner_diagnostics.sql"
            ))
            .await
            .unwrap();
        for _ in 0..2 {
            admin
                .batch_execute(include_str!(
                    "../../source/database/migrate_automatic_domain.sql"
                ))
                .await
                .unwrap();
        }
        connection.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            connection,
            tokio_postgres::NoTls,
        ))
        .max_size(3)
        .build()
        .unwrap();

        let config: AutomaticDomainConfig = serde_json::from_value(json!({
            "enabled":true,
            "max_active_discoveries":1,
            "max_active_dns_tasks":1,
            "max_active_port_tasks":1,
            "dns_batch_size":2,
            "port_batch_size":1,
            "rules":[{
                "root":"Example.COM.", "mode":"scan", "certificate_transparency":true,
                "excluded_domains":["private.example.com"], "authorized_cidrs":["192.0.2.0/25"],
                "resolver_id":"site-dns"
            }]
        }))
        .unwrap();
        config.validate().unwrap();
        let mut document = json!({"domain_discovery":config,"common_ports":"80,443,8443"});
        let dns_policy = json!({
            "enabled":true, "authorized_cidrs":["192.0.2.0/24"], "excluded_cidrs":["192.0.2.9/32"],
            "excluded_domains":[], "max_targets_per_task":10
        });
        let resolver_policy = json!({"resolvers":[{
            "id":"site-dns","label":"Site","ip":"192.0.2.53","port":53,"transport":"udp","enabled":true
        }]});
        admin
            .execute(
                "INSERT INTO runtime_configuration(namespace,document)
             VALUES ('automatic_target',$1),('dns_follow_up',$2),('dns_resolvers',$3)
             ON CONFLICT (namespace) DO UPDATE SET document=EXCLUDED.document",
                &[&document, &dns_policy, &resolver_policy],
            )
            .await
            .unwrap();
        admin.batch_execute(
            "INSERT INTO users(id,username,password,role) VALUES (42,'domain-system','unused',0);
             INSERT INTO scanner_info(scanner_id,name,create_user,is_enable,accepting_tasks,runtime_state,
                 last_seen_at,supports_ipv4,ipv4_ready,scan_capabilities,dispatch_scope)
             VALUES ('domain-worker','test scanner',42,true,true,'idle',NOW(),true,true,
                 '{\"profiles\":[\"dns_records\",\"port_only\"],\"explicit_dns_resolvers\":true}','shared')",
        ).await.unwrap();

        let (first, second) = tokio::join!(tick(&pool, false, true), tick(&pool, false, true));
        first.unwrap();
        second.unwrap();
        let job = admin
            .query_one("SELECT id, automatic_rule FROM domain_discovery_job", &[])
            .await
            .unwrap();
        let seed = admin
            .query_one(
                "SELECT id,dns_targets,dns_resolvers FROM scan_task WHERE task_kind='dns'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(seed.get::<_, Vec<String>>("dns_targets"), ["example.com"]);
        assert_eq!(seed.get::<_, Value>("dns_resolvers")[0]["id"], "site-dns");

        let mut evidence = Evidence::empty("example.com");
        super::super::client::parse_rows(
            br#"[{"id":8,"name_value":"api.example.com\npublic.example.com\nprivate.example.com\nx.private.example.com\n*.example.com\nother-example.com"}]"#,
            &mut evidence,
            crate::limits::Limits::default(),
        ).unwrap();
        evidence.rebuild(false, crate::limits::Limits::default().discovery_names);
        let mut writer = pool.get().await.unwrap();
        let tx = writer.transaction().await.unwrap();
        save_candidates(
            &tx,
            job.get("id"),
            &job.get("automatic_rule"),
            &evidence,
            crate::limits::Limits::default().discovery_names,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        admin
            .execute(
                "UPDATE domain_discovery_job SET status='partial' WHERE id=$1",
                &[&job.get::<_, Uuid>("id")],
            )
            .await
            .unwrap();
        tick(&pool, false, true).await.unwrap();
        assert_eq!(
            admin
                .query_one("SELECT COUNT(*) FROM scan_task", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            1
        );

        let now = get_unix_epoch_ms();
        admin
            .execute(
                "UPDATE scan_task SET task_status='succeeded',task_end_time=$1 WHERE id=$2",
                &[&now, &seed.get::<_, i32>("id")],
            )
            .await
            .unwrap();
        tick(&pool, false, true).await.unwrap();
        let dns = admin.query_one(
            "SELECT t.id,t.dns_targets,e.id AS execution FROM scan_task t JOIN scan_task_execution e ON e.task_id=t.id
             WHERE t.task_kind='dns' AND t.task_status='pending'",
            &[],
        ).await.unwrap();
        assert_eq!(
            dns.get::<_, Vec<String>>("dns_targets"),
            ["api.example.com", "public.example.com"]
        );
        let parent: i32 = dns.get("id");
        let execution: i32 = dns.get("execution");
        admin
            .execute(
                "UPDATE scan_task SET task_status='succeeded',task_end_time=$1 WHERE id=$2",
                &[&now, &parent],
            )
            .await
            .unwrap();
        admin.execute("UPDATE scan_task_execution SET execution_status='succeeded',task_end_time=$1 WHERE id=$2", &[&now,&execution]).await.unwrap();
        admin.execute(
            "INSERT INTO dns_resolved_address (execution_id,task_id,ip_address)
             SELECT $1,$2,ip FROM unnest(ARRAY['192.0.2.5','192.0.2.6','192.0.2.9','192.0.2.140','2001:db8::1']::INET[]) ip",
            &[&execution,&parent],
        ).await.unwrap();

        tick(&pool, false, true).await.unwrap();
        tick(&pool, false, true).await.unwrap();
        let port = admin
            .query_one(
                "SELECT id,host(task_target[1]) AS address,task_port FROM scan_task WHERE task_kind='ip'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(port.get::<_, String>("address"), "192.0.2.5");
        assert_eq!(port.get::<_, String>("task_port"), "80,443,8443");
        admin
            .execute(
                "UPDATE scan_task SET task_status='succeeded',task_end_time=$1 WHERE id=$2",
                &[&now, &port.get::<_, i32>("id")],
            )
            .await
            .unwrap();
        tick(&pool, false, true).await.unwrap();
        let port = admin.query_one(
            "SELECT t.id,host(t.task_target[1]) AS address,l.parent_task_id FROM scan_task t
             JOIN scan_task_lineage l ON l.child_task_id=t.id WHERE t.task_status='pending' AND t.task_kind='ip'",
            &[],
        ).await.unwrap();
        assert_eq!(port.get::<_, String>("address"), "192.0.2.6");
        assert_eq!(port.get::<_, i32>("parent_task_id"), parent);

        let client = pool.get().await.unwrap();
        let state = status(&client, &config).await.unwrap();
        assert_eq!(state["queues"]["port"], 1);
        assert_eq!(state["rules"][0]["known_domains"], 3);

        document["domain_discovery"]["enabled"] = json!(false);
        admin
            .execute(
                "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
                &[&document],
            )
            .await
            .unwrap();
        let id: i32 = port.get("id");
        assert!(
            !admin
                .query_one(
                    "SELECT dns_scan_task_enabled(t) FROM scan_task t WHERE id=$1",
                    &[&id]
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
        );
        tick(&pool, false, true).await.unwrap();
        assert_eq!(
            admin
                .query_one("SELECT task_status FROM scan_task WHERE id=$1", &[&id])
                .await
                .unwrap()
                .get::<_, String>(0),
            "cancelled"
        );

        document["domain_discovery"]["enabled"] = json!(true);
        document["domain_discovery"]["rules"][0]["mode"] = json!("dns");
        admin
            .execute(
                "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
                &[&document],
            )
            .await
            .unwrap();
        admin
            .execute(
                "UPDATE scanner_info SET dispatch_scope='pending_review'",
                &[],
            )
            .await
            .unwrap();
        tick(&pool, false, false).await.unwrap();
        assert!(
            admin
                .query_opt(
                    "SELECT id FROM scan_task WHERE task_status='pending' AND task_kind='dns'",
                    &[],
                )
                .await
                .unwrap()
                .is_none()
        );
        admin
            .execute("UPDATE scanner_info SET dispatch_scope='shared'", &[])
            .await
            .unwrap();
        tick(&pool, false, false).await.unwrap();
        let dns_only = admin.query_one(
            "SELECT task_port, generation_metadata FROM scan_task WHERE task_status='pending' AND task_kind='dns'",
            &[],
        ).await.unwrap();
        assert_eq!(dns_only.get::<_, String>("task_port"), "53");
        assert!(
            dns_only
                .get::<_, Value>("generation_metadata")
                .get("dns_follow_up")
                .is_none()
        );

        document["domain_discovery"]["source"] = json!("inventory");
        document["domain_discovery"]["rules"] = json!([]);
        document["domain_discovery"]["inventory"] =
            json!(super::super::automatic_config::DomainPolicy {
                mode: Mode::Dns,
                authorized_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
                excluded_domains: ["private.example.net".into()].into_iter().collect(),
                ..Default::default()
            });
        let inventory: AutomaticDomainConfig =
            serde_json::from_value(document["domain_discovery"].clone()).unwrap();
        inventory.validate().unwrap();
        admin
            .execute(
                "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
                &[&document],
            )
            .await
            .unwrap();
        tick(&pool, false, true).await.unwrap();
        assert!(
            admin
                .query_opt(
                    "SELECT id FROM scan_task WHERE task_status='pending' AND task_kind='dns'",
                    &[],
                )
                .await
                .unwrap()
                .is_none()
        );
        let job = admin
            .query_one(
                "SELECT id, automatic_rule FROM domain_discovery_job
             WHERE status='pending' AND automatic_rule->>'source'='inventory'",
                &[],
            )
            .await
            .unwrap();
        let job_id: Uuid = job.get("id");
        let rule: Value = job.get("automatic_rule");
        let mut evidence = Evidence::empty("");
        evidence.candidates = [
            "visible.example.net",
            "private.example.net",
            "a.private.example.net",
        ]
        .into_iter()
        .map(|name| super::super::Candidate {
            name: name.into(),
            relation: "inventory".into(),
            certificate_ids: vec![],
        })
        .collect();
        let tx = writer.transaction().await.unwrap();
        tx.execute(
            "UPDATE domain_discovery_job SET status='succeeded' WHERE id=$1",
            &[&job_id],
        )
        .await
        .unwrap();
        save_candidates(
            &tx,
            job_id,
            &rule,
            &evidence,
            crate::limits::Limits::default().discovery_names,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        tick(&pool, false, true).await.unwrap();
        let enumerated = admin
            .query_one(
                "SELECT id, dns_targets, dns_scan_task_enabled(t) AS allowed FROM scan_task t
             WHERE task_status='pending' AND task_kind='dns'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            enumerated.get::<_, Vec<String>>("dns_targets"),
            ["visible.example.net"]
        );
        assert!(enumerated.get::<_, bool>("allowed"));
        let inventory_status = status(&client, &inventory).await.unwrap();
        assert_eq!(inventory_status["rules"][0]["known_domains"], 1);

        let tx = writer.transaction().await.unwrap();
        save_candidates(
            &tx,
            job_id,
            &rule,
            &Evidence::empty(""),
            crate::limits::Limits::default().discovery_names,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(
            !admin
                .query_one(
                    "SELECT dns_scan_task_enabled(t) FROM scan_task t WHERE id=$1",
                    &[&enumerated.get::<_, i32>("id")],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
        );

        document["domain_discovery"]["max_active_dns_tasks"] = json!(2);
        admin
            .execute(
                "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
                &[&document],
            )
            .await
            .unwrap();
        evidence.candidates = (0..5)
            .map(|id| super::super::Candidate {
                name: format!("inventory-{id}.example.net"),
                relation: "inventory".into(),
                certificate_ids: vec![],
            })
            .collect();
        let tx = writer.transaction().await.unwrap();
        save_candidates(
            &tx,
            job_id,
            &rule,
            &evidence,
            crate::limits::Limits::default().discovery_names,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        tick(&pool, false, true).await.unwrap();
        let active = admin
            .query(
                "SELECT dns_targets FROM scan_task WHERE task_status='pending' AND task_kind='dns'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(active.len(), 2);
        let targets = active
            .iter()
            .flat_map(|row| row.get::<_, Vec<String>>(0))
            .collect::<HashSet<_>>();
        assert_eq!(targets.len(), 4);

        drop(client);
        drop(writer);
        pool.close();
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}
