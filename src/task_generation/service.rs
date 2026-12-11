use super::Policy;
use crate::{
    admin::UserBaseI,
    audit::{AuditContext, AuditEvent},
    config::AutomaticTargetConfig,
    maxmind::MaxMindState,
};
use actix_web::http::StatusCode;
use deadpool_postgres::Pool;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub(crate) struct Error {
    pub status: StatusCode,
    pub message: String,
}
impl Error {
    pub fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    pub fn conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: "配置已变化，请重新加载后重试".into(),
        }
    }
    pub fn missing() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: "扫描器或生成策略不存在".into(),
        }
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        tracing::error!(event="TaskGenerationDatabaseError",code=?error.code(),"任务生成数据库操作失败");
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "任务生成服务暂时不可用".into(),
        }
    }
}
impl From<deadpool_postgres::PoolError> for Error {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "任务生成服务暂时不可用".into(),
        }
    }
}
pub(crate) fn admin(user: &UserBaseI) -> Result<()> {
    if user.role != 1 {
        return Err(Error {
            status: StatusCode::FORBIDDEN,
            message: "仅管理员可以管理任务生成策略".into(),
        });
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyInput {
    pub name: String,
    pub document: Policy,
    pub expected_revision: i64,
    #[serde(default)]
    pub apply_to_bindings: bool,
}

pub(crate) async fn list(pool: &Pool, user: &UserBaseI) -> Result<Value> {
    admin(user)?;
    let c = pool.get().await?;
    let rows = c.query("SELECT p.*,r.document,(SELECT COUNT(*) FROM scanner_generation_binding b WHERE b.policy_id=p.id AND b.mode='custom') AS bindings FROM task_generation_policy p JOIN task_generation_policy_revision r ON r.policy_id=p.id AND r.revision=p.revision WHERE NOT p.archived ORDER BY p.updated_at DESC,p.id LIMIT 500", &[]).await?;
    let items = rows.iter().map(|r| json!({"id":r.get::<_,Uuid>("id"),"name":r.get::<_,String>("name"),"owner_id":r.get::<_,i32>("owner_id"),"revision":r.get::<_,i64>("revision"),"document":r.get::<_,Value>("document"),"bindings":r.get::<_,i64>("bindings")})).collect::<Vec<_>>();
    Ok(json!({"items":items,"defaults":Policy::default()}))
}

pub(crate) async fn cancel_pending(
    tx: &deadpool_postgres::Transaction<'_>,
) -> std::result::Result<(), tokio_postgres::Error> {
    let rows = tx.query("UPDATE scan_task_execution e SET execution_status='cancelled',task_end_time=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT,failure_reason='generation policy superseded' FROM scan_task t WHERE e.task_id=t.id AND e.execution_status='pending' AND t.generation_binding_id IS NOT NULL AND NOT generation_scan_task_enabled(t,t.generation_binding_id) RETURNING e.task_id", &[]).await?;
    for row in rows {
        crate::scan_control::dispatch::refresh_task_aggregate(tx, row.get(0)).await?;
    }
    Ok(())
}

pub(crate) async fn save(
    pool: &Pool,
    user: &UserBaseI,
    id: Option<Uuid>,
    mut input: PolicyInput,
    context: &AuditContext,
) -> Result<Value> {
    admin(user)?;
    input.document.validate().map_err(Error::bad)?;
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(Error::bad("策略名称须为 1 至 80 个字符"));
    }
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    let id = match id {
        Some(id) => {
            let row = tx.query_opt("SELECT revision FROM task_generation_policy WHERE id=$1 AND NOT archived FOR UPDATE", &[&id]).await?.ok_or_else(Error::missing)?;
            if row.get::<_, i64>(0) != input.expected_revision {
                return Err(Error::conflict());
            }
            tx.execute("UPDATE task_generation_policy SET name=$2,revision=revision+1,updated_at=NOW() WHERE id=$1", &[&id,&name]).await?;
            id
        }
        None => {
            if input.expected_revision != 0 {
                return Err(Error::conflict());
            }
            let count: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM task_generation_policy WHERE NOT archived",
                    &[],
                )
                .await?
                .get(0);
            if count >= 500 {
                return Err(Error::bad("生成策略数量已达上限"));
            }
            let id = Uuid::now_v7();
            tx.execute(
                "INSERT INTO task_generation_policy(id,owner_id,name) VALUES($1,$2,$3)",
                &[&id, &user.id, &name],
            )
            .await?;
            id
        }
    };
    let revision = input.expected_revision + 1;
    let document = serde_json::to_value(&input.document).map_err(|_| Error::bad("策略文档无效"))?;
    tx.execute("INSERT INTO task_generation_policy_revision(policy_id,revision,document,changed_by) VALUES($1,$2,$3,$4)", &[&id,&revision,&document,&user.id]).await?;
    if input.apply_to_bindings {
        tx.execute("UPDATE scanner_generation_binding SET policy_revision=$2,revision=revision+1,task_revision=task_revision+1,next_run_at=NOW(),updated_at=NOW() WHERE policy_id=$1 AND mode='custom'", &[&id,&revision]).await?;
        cancel_pending(&tx).await?;
    }
    let mut event = AuditEvent::user(
        "automatic_target",
        "generation.policy.save",
        "success",
        user,
    )
    .resource("generation_policy", id.to_string());
    event.metadata = json!({"revision":revision,"apply_to_bindings":input.apply_to_bindings});
    crate::audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    Ok(json!({"id":id,"revision":revision}))
}

pub(crate) async fn archive(
    pool: &Pool,
    user: &UserBaseI,
    id: Uuid,
    revision: i64,
    context: &AuditContext,
) -> Result<()> {
    admin(user)?;
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    let row = tx
        .query_opt(
            "SELECT revision FROM task_generation_policy WHERE id=$1 AND NOT archived FOR UPDATE",
            &[&id],
        )
        .await?
        .ok_or_else(Error::missing)?;
    if row.get::<_, i64>(0) != revision {
        return Err(Error::conflict());
    }
    tx.execute("UPDATE task_generation_policy SET archived=true,revision=revision+1,updated_at=NOW() WHERE id=$1", &[&id]).await?;
    tx.execute("UPDATE scanner_generation_binding SET mode='disabled',policy_id=NULL,policy_revision=NULL,revision=revision+1,task_revision=task_revision+1,updated_at=NOW() WHERE policy_id=$1", &[&id]).await?;
    cancel_pending(&tx).await?;
    crate::audit::write(
        &tx,
        context,
        &AuditEvent::user(
            "automatic_target",
            "generation.policy.archive",
            "success",
            user,
        )
        .resource("generation_policy", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindingInput {
    pub mode: String,
    pub policy_id: Option<Uuid>,
    pub policy_revision: Option<i64>,
    #[serde(default)]
    pub accept_global: bool,
    #[serde(default)]
    pub paused: bool,
    pub expected_revision: i64,
}

pub(crate) async fn bind(
    pool: &Pool,
    user: &UserBaseI,
    scanner: Uuid,
    input: BindingInput,
    context: &AuditContext,
) -> Result<()> {
    admin(user)?;
    if !matches!(input.mode.as_str(), "global" | "custom" | "disabled") {
        return Err(Error::bad("任务生成模式无效"));
    }
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    // Consistent order with publishing: policy, then binding. Scanner locking is
    // unnecessary; the active-scanner recheck at dispatch handles deletion.
    let owner = if input.mode == "custom" {
        let id = input
            .policy_id
            .ok_or_else(|| Error::bad("请选择生成策略"))?;
        let revision = input
            .policy_revision
            .ok_or_else(|| Error::bad("请选择策略版本"))?;
        let r=tx.query_opt("SELECT p.owner_id FROM task_generation_policy p JOIN task_generation_policy_revision r ON r.policy_id=p.id WHERE p.id=$1 AND NOT p.archived AND r.revision=$2 FOR SHARE OF p", &[&id,&revision]).await?.ok_or_else(Error::missing)?;
        Some(r.get::<_, i32>(0))
    } else {
        if input.policy_id.is_some() || input.policy_revision.is_some() {
            return Err(Error::bad("全局或关闭模式不能绑定策略"));
        }
        None
    };
    let scanner = scanner.to_string();
    let s=tx.query_opt("SELECT dispatch_scope,dispatch_owner_id FROM scanner_info WHERE scanner_id=$1 AND deleted_at IS NULL", &[&scanner]).await?.ok_or_else(Error::missing)?;
    if owner.is_some()
        && s.get::<_, String>("dispatch_scope") == "dedicated"
        && s.get::<_, Option<i32>>("dispatch_owner_id") != owner
    {
        return Err(Error::bad("专属扫描器只能绑定其所属用户的生成策略"));
    }
    tx.execute(
        "INSERT INTO scanner_generation_binding(scanner_id) VALUES($1) ON CONFLICT DO NOTHING",
        &[&scanner],
    )
    .await?;
    let old = tx
        .query_one(
            "SELECT * FROM scanner_generation_binding WHERE scanner_id=$1 FOR UPDATE",
            &[&scanner],
        )
        .await?;
    let actual = old.get::<_, i64>("revision");
    // A newly inserted default binding is externally revision zero.
    if input.expected_revision != actual
        && !(input.expected_revision == 0
            && actual == 1
            && old.get::<_, String>("mode") == "global")
    {
        return Err(Error::conflict());
    }
    let changed = old.get::<_, String>("mode") != input.mode
        || old.get::<_, Option<Uuid>>("policy_id") != input.policy_id
        || old.get::<_, Option<i64>>("policy_revision") != input.policy_revision;
    tx.execute("UPDATE scanner_generation_binding SET mode=$2,policy_id=$3,policy_revision=$4,accept_global=$5,paused=$6,revision=revision+1,task_revision=task_revision+CASE WHEN $7 THEN 1 ELSE 0 END,next_run_at=NOW(),updated_at=NOW() WHERE scanner_id=$1", &[&scanner,&input.mode,&input.policy_id,&input.policy_revision,&input.accept_global,&input.paused,&changed]).await?;
    cancel_pending(&tx).await?;
    if input.mode == "disabled" {
        let rows=tx.query("UPDATE scan_task_execution e SET execution_status='cancelled',task_end_time=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT FROM scan_task t WHERE t.id=e.task_id AND t.generation_binding_id=$1 AND e.execution_status='pending' RETURNING e.task_id", &[&scanner]).await?;
        for r in rows {
            crate::scan_control::dispatch::refresh_task_aggregate(&tx, r.get(0)).await?;
        }
    }
    let mut event = AuditEvent::user(
        "automatic_target",
        "generation.scanner.bind",
        "success",
        user,
    )
    .resource("scanner", scanner);
    event.metadata = json!({"mode":input.mode,"policy_id":input.policy_id,"policy_revision":input.policy_revision,"paused":input.paused});
    crate::audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn binding(pool: &Pool, user: &UserBaseI, scanner: Uuid) -> Result<Value> {
    admin(user)?;
    let c = pool.get().await?;
    let scanner = scanner.to_string();
    let s = c
        .query_opt(
            "SELECT name FROM scanner_info WHERE scanner_id=$1 AND deleted_at IS NULL",
            &[&scanner],
        )
        .await?
        .ok_or_else(Error::missing)?;
    let row = c
        .query_opt(
            "SELECT to_jsonb(b) AS binding FROM scanner_generation_binding b WHERE scanner_id=$1",
            &[&scanner],
        )
        .await?;
    let binding=row.map(|r|r.get::<_,Value>(0)).unwrap_or_else(||json!({"mode":"global","policy_id":null,"policy_revision":null,"accept_global":false,"paused":false,"revision":0}));
    let states=c.query("SELECT to_jsonb(s) FROM task_generation_state s WHERE scanner_id=$1 ORDER BY address_family", &[&scanner]).await?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
    let runs=c.query("SELECT to_jsonb(r) FROM task_generation_run r WHERE scanner_id=$1 ORDER BY created_at DESC,id DESC LIMIT 30", &[&scanner]).await?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
    let effective=c.query_opt("SELECT p.name,r.revision,r.document FROM scanner_generation_binding b JOIN task_generation_policy p ON p.id=b.policy_id JOIN task_generation_policy_revision r ON r.policy_id=b.policy_id AND r.revision=b.policy_revision WHERE b.scanner_id=$1", &[&scanner]).await?.map(|r|json!({"name":r.get::<_,String>(0),"revision":r.get::<_,i64>(1),"document":r.get::<_,Value>(2)}));
    let queue=c.query_one("SELECT COUNT(*) FILTER (WHERE e.execution_status='pending') AS pending,COUNT(*) FILTER(WHERE e.execution_status='running') AS running FROM scan_task t JOIN scan_task_execution e ON e.task_id=t.id WHERE t.generation_binding_id=$1", &[&scanner]).await?;
    Ok(
        json!({"scanner_name":s.get::<_,Option<String>>(0),"effective_policy":effective,"binding":binding,"states":states,"runs":runs,"queue":{"pending":queue.get::<_,i64>(0),"running":queue.get::<_,i64>(1)}}),
    )
}

pub(crate) async fn preview(
    mut policy: Policy,
    global: AutomaticTargetConfig,
    maxmind: actix_web::web::Data<MaxMindState>,
) -> Result<Value> {
    policy.validate().map_err(Error::bad)?;
    let catalogue = super::resources::compile(policy.clone(), global, maxmind)
        .await
        .map_err(Error::bad)?;
    let samples = (0..catalogue.task_count.min(10))
        .map(|i| catalogue.target(&policy, i).map(|n| n.to_string()))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Error::bad)?;
    Ok(
        json!({"total_tasks":catalogue.total_tasks,"total_addresses":catalogue.total_addresses,"snapshot":catalogue.snapshot,"data_versions":catalogue.data_versions,"block_count":catalogue.blocks.len(),"samples":samples,"exact":true,"preview_only":true}),
    )
}
