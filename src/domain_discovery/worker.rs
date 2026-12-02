use super::*;
use crate::network_proxy::GlobalProxyState;
use crate::outbound_proxy::settings;
use crate::outbound_proxy::settings::{DOMAIN_DISCOVERY_SCOPE, SettingsError};
use crate::system_maintenance::SystemMaintenanceState;
use std::time::Duration;

pub(crate) async fn run(
    pool: Pool,
    es: ElasticsearchService,
    maintenance: actix_web::web::Data<SystemMaintenanceState>,
    encryption_key: String,
    network_proxy: GlobalProxyState,
) {
    loop {
        if !maintenance.snapshot().await.enabled
            && es.enabled()
            && process_one(&pool, &es, &encryption_key, &network_proxy)
                .await
                .is_err()
        {
            tracing::warn!(
                event = "DomainDiscoveryWorkerFailed",
                "域名发现作业稍后重试"
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
pub(super) async fn process_one(
    pool: &Pool,
    es: &ElasticsearchService,
    encryption_key: &str,
    network_proxy: &GlobalProxyState,
) -> Result<bool> {
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    tx.execute("UPDATE domain_discovery_job SET status='failed',last_error='attempts_exhausted',updated_at=NOW() WHERE attempts>=3 AND (status='pending' OR (status='running' AND lease_until<NOW()))", &[]).await?;
    tx.execute("UPDATE domain_discovery_job j SET status='cancelled',last_error='owner_unavailable',claim_token=NULL,lease_until=NULL,updated_at=NOW() FROM users u WHERE j.owner_id=u.id AND (u.disabled_at IS NOT NULL OR u.deleted_at IS NOT NULL) AND j.status IN ('pending','running')", &[]).await?;
    let row=tx.query_opt("SELECT j.* FROM domain_discovery_job j JOIN users u ON u.id=j.owner_id WHERE u.disabled_at IS NULL AND u.deleted_at IS NULL AND ((j.status='pending' AND j.available_at<=NOW()) OR (j.status='running' AND j.lease_until<NOW())) AND j.attempts<3 AND (j.automatic_rule IS NULL OR automatic_domain_rule_active(j.automatic_rule)) ORDER BY j.created_at FOR UPDATE OF j SKIP LOCKED LIMIT 1", &[]).await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    let id: Uuid = row.get("id");
    let owner: i32 = row.get("owner_id");
    let seed: String = row.get("seed");
    let related: bool = row.get("include_related");
    let automatic_rule: Option<Value> = row.get("automatic_rule");
    let attempt: i64 = i64::from(row.get::<_, i32>("attempts")) + 1;
    let token = Uuid::new_v4();
    let limits_document: Option<Value> = row.get("limits_snapshot");
    let limits = match limits_document {
        Some(document) => crate::limits::parse(document),
        None => crate::limits::read(&tx)
            .await
            .map(|settings| settings.value),
    }
    .map_err(|_| Error::unavailable())?;
    let limits_document = json!(limits);
    tx.execute("UPDATE domain_discovery_job SET status='running',attempts=attempts+1,claim_token=$2,lease_until=NOW()+INTERVAL '3 minutes',updated_at=NOW(),limits_snapshot=$3 WHERE id=$1", &[&id,&token,&limits_document]).await?;
    tx.commit().await?;
    drop(c);
    let result = if let Some(rule) = automatic_rule
        .as_ref()
        .filter(|rule| rule["source"] == "inventory")
    {
        let (domains, truncated) = match es
            .automatic_inventory_domains(rule, limits.discovery_names)
            .await
        {
            Ok(evidence) => evidence,
            Err(error) => {
                tracing::warn!(event = "DomainInventoryReadFailed", %error, "自动枚举域名稍后重试");
                retry(pool, id, token, "inventory_search_failed").await?;
                return Ok(true);
            }
        };
        let mut evidence = Evidence::empty(&seed);
        if truncated {
            evidence.truncate("discovery_names");
        }
        evidence.candidates = domains
            .into_iter()
            .map(|name| Candidate {
                name,
                relation: "inventory".into(),
                certificate_ids: vec![],
            })
            .collect();
        Ok(evidence)
    } else {
        let stored = match settings::load(pool, DOMAIN_DISCOVERY_SCOPE).await {
            Ok(stored) => stored,
            Err(SettingsError::Database) => return Err(Error::from(SettingsError::Database)),
            Err(error) => {
                fail(pool, id, token, error.code()).await?;
                return Ok(true);
            }
        };
        let local = match stored.proxy_config(encryption_key) {
            Ok(proxy) => proxy,
            Err(error) => {
                fail(pool, id, token, error.code).await?;
                return Ok(true);
            }
        };
        let proxy = match network_proxy.resolve(&local).await {
            Ok(proxy) => proxy,
            Err(error) => {
                fail(pool, id, token, error.code).await?;
                return Ok(true);
            }
        };
        let client = match client::http_client(&proxy) {
            Ok(client) => client,
            Err(error) => {
                fail(pool, id, token, error.code).await?;
                return Ok(true);
            }
        };
        client::collect(&client, &seed, related, proxy.mode, limits).await
    };
    match result {
        Ok(evidence) => {
            if es
                .discovery_write(id, owner, attempt, &evidence)
                .await
                .is_err()
            {
                retry(pool, id, token, "evidence_storage").await?;
                return Ok(true);
            }
            let state = if evidence.truncated
                || evidence.incomplete_certificates > 0
                || !evidence.source_errors.is_empty()
            {
                "partial"
            } else {
                "succeeded"
            };
            let mut connection = pool.get().await?;
            let tx = connection.transaction().await?;
            let completed = tx.execute("UPDATE domain_discovery_job SET status=$3,summary=$4,last_error=NULL,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW() AND (automatic_rule IS NULL OR automatic_domain_rule_active(automatic_rule))", &[&id,&token,&state,&json!({"domains":evidence.candidates.len(),"certificates":evidence.certificates.len(),"truncated":evidence.truncated,"incomplete_certificates":evidence.incomplete_certificates,"source_errors":evidence.source_errors})]).await?;
            if completed == 1
                && let Some(rule) = &automatic_rule
            {
                super::automatic::save_candidates(&tx, id, rule, &evidence, limits.discovery_names)
                    .await?;
            }
            tx.commit().await?;
        }
        Err(error) if error.retryable => retry(pool, id, token, error.code).await?,
        Err(error) => fail(pool, id, token, error.code).await?,
    }
    Ok(true)
}
async fn fail(pool: &Pool, id: Uuid, token: Uuid, reason: &'static str) -> Result<()> {
    pool.get().await?.execute("UPDATE domain_discovery_job SET status='failed',last_error=$3,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW()", &[&id,&token,&reason]).await?;
    Ok(())
}
async fn retry(pool: &Pool, id: Uuid, token: Uuid, reason: &'static str) -> Result<()> {
    pool.get().await?.execute("UPDATE domain_discovery_job SET status=CASE WHEN attempts>=3 THEN 'failed' ELSE 'pending' END,last_error=$3,available_at=NOW()+INTERVAL '30 seconds'*attempts,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW()", &[&id,&token,&reason]).await?;
    Ok(())
}
