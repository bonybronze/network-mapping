//! Scope CRUD and run requests (PostgreSQL control plane).
use super::{Error, MODULES, Result, ScopeConfig, Viewer};
use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent};
use actix_web::http::StatusCode;
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::Row;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeInput {
    pub name: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    pub config: ScopeConfig,
    /// Required on update (optimistic concurrency).
    #[serde(default)]
    pub revision: Option<i64>,
}

fn enabled() -> bool {
    true
}

#[derive(Clone, Debug)]
pub struct Scope {
    pub id: Uuid,
    pub name: String,
    pub owner_id: i32,
    pub enabled: bool,
    pub config: ScopeConfig,
    pub revision: i64,
}

impl Scope {
    pub fn from_row(row: &Row) -> Result<Self> {
        Ok(Self {
            id: row.get("id"),
            name: row.get("name"),
            owner_id: row.get("owner_id"),
            enabled: row.get("enabled"),
            config: serde_json::from_value(row.get("config")).map_err(|_| Error::unavailable())?,
            revision: row.get("revision"),
        })
    }
}

pub(super) fn scope_json(row: &Row) -> Value {
    json!({
        "id": row.get::<_, Uuid>("id"),
        "name": row.get::<_, String>("name"),
        "owner_id": row.get::<_, i32>("owner_id"),
        "owner": row.try_get::<_, Option<String>>("owner_name").ok().flatten(),
        "enabled": row.get::<_, bool>("enabled"),
        "config": row.get::<_, Value>("config"),
        "revision": row.get::<_, i64>("revision"),
        "legacy": row.get::<_, Option<String>>("legacy_key").is_some(),
        "created_at": row.get::<_, DateTime<Utc>>("created_at"),
        "updated_at": row.get::<_, DateTime<Utc>>("updated_at"),
    })
}

pub(super) fn job_json(row: &Row) -> Value {
    json!({
        "id": row.get::<_, Uuid>("id"),
        "module": row.get::<_, Option<String>>("module"),
        "seed": row.get::<_, String>("seed"),
        "trigger": row.get::<_, Option<String>>("run_trigger"),
        "status": row.get::<_, String>("status"),
        "attempts": row.get::<_, i32>("attempts"),
        "summary": row.get::<_, Value>("summary"),
        "last_error": row.get::<_, Option<String>>("last_error"),
        "created_at": row.get::<_, DateTime<Utc>>("created_at"),
        "updated_at": row.get::<_, DateTime<Utc>>("updated_at"),
    })
}

const SELECT: &str = "SELECT s.*, u.username AS owner_name FROM domain_scope s LEFT JOIN users u ON u.id = s.owner_id";

pub(super) async fn load(client: &impl GenericClient, id: Uuid) -> Result<Row> {
    client
        .query_opt(
            &format!("{SELECT} WHERE s.id = $1 AND s.deleted_at IS NULL"),
            &[&id],
        )
        .await?
        .ok_or_else(Error::missing)
}

pub(super) async fn visible(client: &impl GenericClient, viewer: &Viewer, id: Uuid) -> Result<Row> {
    let row = load(client, id).await?;
    if !viewer.sees_scope(row.get("owner_id")) {
        return Err(Error::missing());
    }
    Ok(row)
}

pub(super) async fn list(pool: &Pool, viewer: &Viewer) -> Result<Vec<Row>> {
    let all = viewer.admin || viewer.search_all;
    Ok(pool
        .get()
        .await?
        .query(
            &format!(
                "{SELECT} WHERE s.deleted_at IS NULL AND ($1 OR s.owner_id = $2) ORDER BY s.created_at DESC"
            ),
            &[&all, &viewer.user_id],
        )
        .await?)
}

/// `(id, name)` of the scopes the viewer may see, optionally narrowed to one.
pub(crate) async fn visible_scopes(
    pool: &Pool,
    viewer: &Viewer,
    only: Option<Uuid>,
) -> Result<Vec<(Uuid, String)>> {
    Ok(list(pool, viewer)
        .await?
        .iter()
        .map(|row| (row.get::<_, Uuid>("id"), row.get::<_, String>("name")))
        .filter(|(id, _)| only.is_none_or(|only| only == *id))
        .collect())
}

async fn ensure_wordlist(client: &impl GenericClient, config: &ScopeConfig) -> Result<()> {
    if let Some(id) = config.active.wordlist_id {
        let exists: bool = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM discovery_wordlist WHERE id=$1)",
                &[&id],
            )
            .await?
            .get(0);
        if !exists {
            return Err(Error::bad("wordlist_not_found"));
        }
    }
    Ok(())
}

fn validate(input: ScopeInput) -> Result<(String, bool, ScopeConfig)> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(Error::bad("invalid_scope_name"));
    }
    let config = input.config.normalize().map_err(Error::invalid)?;
    Ok((name, input.enabled, config))
}

async fn audit(
    client: &impl GenericClient,
    context: &AuditContext,
    user: &UserBaseI,
    action: &str,
    id: Uuid,
    metadata: Value,
) -> Result<()> {
    let mut event = AuditEvent::user("configuration", action, "success", user)
        .resource("domain_scope", id.to_string());
    event.metadata = metadata;
    crate::audit::write(client, context, &event).await?;
    Ok(())
}

pub(super) async fn create(
    pool: &Pool,
    viewer: &Viewer,
    user: &UserBaseI,
    input: ScopeInput,
    context: &AuditContext,
) -> Result<Value> {
    if !viewer.can_manage {
        return Err(Error::forbidden());
    }
    let (name, enabled, config) = validate(input)?;
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    if config.mode.resolves() || config.active_enabled() {
        ensure_scan_authorized(&tx, viewer.user_id).await?;
    }
    ensure_wordlist(&tx, &config).await?;
    let id = Uuid::now_v7();
    let row = tx
        .query_one(
            "INSERT INTO domain_scope (id, name, owner_id, enabled, config) VALUES ($1,$2,$3,$4,$5) RETURNING id",
            &[&id, &name, &viewer.user_id, &enabled, &json!(config)],
        )
        .await?;
    audit(&tx, context, user, "domain_scope.create", row.get(0),
        json!({"name": name, "mode": config.mode, "domains": config.domains.len(), "networks": config.networks.len()})).await?;
    let row = load(&tx, id).await?;
    tx.commit().await?;
    Ok(scope_json(&row))
}

pub(super) async fn update(
    pool: &Pool,
    viewer: &Viewer,
    user: &UserBaseI,
    id: Uuid,
    input: ScopeInput,
    context: &AuditContext,
) -> Result<Value> {
    let expected = input.revision.ok_or(Error::bad("revision_required"))?;
    let (name, enabled, mut config) = validate(input)?;
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let current = tx
        .query_opt(
            "SELECT owner_id, revision, config FROM domain_scope WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
            &[&id],
        )
        .await?
        .ok_or_else(Error::missing)?;
    let owner: i32 = current.get("owner_id");
    if !viewer.sees_scope(owner) {
        return Err(Error::missing());
    }
    if !viewer.manages_scope(owner) {
        return Err(Error::forbidden());
    }
    if current.get::<_, i64>("revision") != expected {
        return Err(Error::status(
            StatusCode::CONFLICT,
            "scope_revision_conflict",
        ));
    }
    if config.mode.resolves() || config.active_enabled() {
        ensure_scan_authorized(&tx, owner).await?;
    }
    // Admitted related roots are system-managed (see `related`); a form edit
    // never adds or removes them, so concurrent auto-inclusion is not lost.
    let previous: ScopeConfig =
        serde_json::from_value(current.get("config")).map_err(|_| Error::unavailable())?;
    config.included_roots = previous.included_roots;
    let config = config.normalize().map_err(Error::invalid)?;
    ensure_wordlist(&tx, &config).await?;
    tx.execute(
        "UPDATE domain_scope SET name=$2, enabled=$3, config=$4, revision=revision+1, updated_at=NOW() WHERE id=$1",
        &[&id, &name, &enabled, &json!(config)],
    )
    .await?;
    audit(
        &tx,
        context,
        user,
        "domain_scope.update",
        id,
        json!({"name": name, "enabled": enabled, "mode": config.mode, "revision": expected + 1}),
    )
    .await?;
    let row = load(&tx, id).await?;
    tx.commit().await?;
    Ok(scope_json(&row))
}

pub(super) async fn delete(
    pool: &Pool,
    viewer: &Viewer,
    user: &UserBaseI,
    id: Uuid,
    context: &AuditContext,
) -> Result<()> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let row = visible(&tx, viewer, id).await?;
    if !viewer.manages_scope(row.get("owner_id")) {
        return Err(Error::forbidden());
    }
    tx.execute(
        "UPDATE domain_scope SET deleted_at=NOW(), enabled=FALSE, revision=revision+1, updated_at=NOW() WHERE id=$1",
        &[&id],
    )
    .await?;
    tx.execute(
        "UPDATE domain_discovery_job SET status='cancelled', last_error='scope_deleted', claim_token=NULL,
             lease_until=NULL, updated_at=NOW() WHERE scope_id=$1 AND status IN ('pending','running')",
        &[&id],
    )
    .await?;
    audit(
        &tx,
        context,
        user,
        "domain_scope.delete",
        id,
        json!({"name": row.get::<_, String>("name")}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn ensure_scan_authorized_for(
    client: &impl GenericClient,
    owner: i32,
) -> Result<()> {
    ensure_scan_authorized(client, owner).await
}

async fn ensure_scan_authorized(client: &impl GenericClient, owner: i32) -> Result<()> {
    match crate::access::ensure_scan_authorized(client, owner, None).await {
        Ok(()) => Ok(()),
        Err(crate::access::UpdateError::Forbidden) => Err(Error::status(
            StatusCode::FORBIDDEN,
            "authorization_required",
        )),
        Err(crate::access::UpdateError::Database(error)) => Err(error.into()),
        Err(_) => Err(Error::unavailable()),
    }
}

/// Queues an immediate run of the requested modules (reusing active jobs).
pub(super) async fn run_now(
    pool: &Pool,
    viewer: &Viewer,
    user: &UserBaseI,
    id: Uuid,
    modules: Vec<String>,
    context: &AuditContext,
) -> Result<Value> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let row = visible(&tx, viewer, id).await?;
    let scope = super::store::Scope::from_row(&row)?;
    if !viewer.manages_scope(scope.owner_id) {
        return Err(Error::forbidden());
    }
    if !scope.enabled || scope.config.mode == super::config::Mode::Paused {
        return Err(Error::status(StatusCode::CONFLICT, "scope_paused"));
    }
    let modules: Vec<&str> = if modules.is_empty() {
        MODULES
            .into_iter()
            .filter(|module| scope.config.modules.get(module).is_some_and(|m| m.enabled))
            .collect()
    } else {
        let mut selected = Vec::new();
        for module in &modules {
            let known = MODULES
                .iter()
                .find(|known| *known == module)
                .ok_or(Error::bad("unknown_module"))?;
            selected.push(*known);
        }
        selected
    };
    tx.query_one("SELECT pg_advisory_xact_lock(831918,0)", &[])
        .await?;
    if !super::runtime::read_from(&tx).await?.enabled {
        return Err(Error::status(StatusCode::CONFLICT, "discovery_paused"));
    }
    let passive_roots = super::modules::passive_roots(&tx, scope.id).await?;
    let mut queued = Vec::new();
    for module in modules {
        for seed in super::modules::seeds(&scope.config, module, &passive_roots) {
            if !super::modules::applicable(&scope.config, module, &seed) {
                continue;
            }
            if let Some(job) =
                super::scheduler::queue_job(&tx, &scope, module, &seed, "manual").await?
            {
                queued.push(job);
            }
        }
    }
    let mut event = AuditEvent::user("task", "domain_scope.run", "success", user)
        .resource("domain_scope", id.to_string());
    event.metadata = json!({"jobs": queued.len()});
    crate::audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    Ok(json!({"jobs": queued}))
}

pub(super) async fn runs(
    pool: &Pool,
    viewer: &Viewer,
    id: Uuid,
    limit: i64,
    offset: i64,
) -> Result<Value> {
    let client = pool.get().await?;
    visible(&client, viewer, id).await?;
    let total: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM domain_discovery_job WHERE scope_id=$1",
            &[&id],
        )
        .await?
        .get(0);
    let items: Vec<Value> = client.query(
        "SELECT * FROM domain_discovery_job WHERE scope_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3",
        &[&id, &limit, &offset],
    ).await?.iter().map(job_json).collect();
    Ok(json!({"items": items, "total": total}))
}

/// Latest job per module/seed plus active scanner tasks, for the overview tab.
pub(super) async fn activity(client: &impl GenericClient, id: Uuid) -> Result<Value> {
    let modules = client
        .query(
            "SELECT DISTINCT ON (module) * FROM domain_discovery_job WHERE scope_id=$1
             ORDER BY module, created_at DESC",
            &[&id],
        )
        .await?;
    let tasks = client
        .query_one(
            "SELECT COUNT(*) FILTER (WHERE st.stage='dns' AND t.task_status IN ('pending','running')) AS dns_active,
                    COUNT(*) FILTER (WHERE st.stage='port' AND t.task_status IN ('pending','running')) AS port_active,
                    COUNT(*) FILTER (WHERE st.stage='dns') AS dns_total,
                    COUNT(*) FILTER (WHERE st.stage='port') AS port_total
             FROM domain_scope_task st JOIN scan_task t ON t.id = st.task_id WHERE st.scope_id=$1",
            &[&id],
        )
        .await?;
    let recent = client
        .query(
            "SELECT t.task_id, st.stage, t.task_status, cardinality(st.domains) AS domains, t.task_create_time
             FROM domain_scope_task st JOIN scan_task t ON t.id = st.task_id
             WHERE st.scope_id=$1 ORDER BY st.created_at DESC LIMIT 20",
            &[&id],
        )
        .await?;
    Ok(json!({
        "modules": modules.iter().map(job_json).collect::<Vec<_>>(),
        "tasks": {
            "dns_active": tasks.get::<_, i64>("dns_active"), "port_active": tasks.get::<_, i64>("port_active"),
            "dns_total": tasks.get::<_, i64>("dns_total"), "port_total": tasks.get::<_, i64>("port_total"),
        },
        "recent_tasks": recent.iter().map(|row| json!({
            "task_id": row.get::<_, String>("task_id"), "stage": row.get::<_, String>("stage"),
            "status": row.get::<_, String>("task_status"), "domains": row.get::<_, Option<i32>>("domains"),
            "created_at": row.get::<_, i64>("task_create_time"),
        })).collect::<Vec<_>>(),
    }))
}
