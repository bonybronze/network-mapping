//! 目标监控：周期复扫 + 基线 diff + 变化通知。与系统健康 `monitor` 模块相互独立。
pub mod diff;
mod routes;
mod rules;
mod worker;

pub use routes::configure;
pub(crate) use worker::run;
#[cfg(test)]
mod tests;

/// Serialize task creation and result confirmation against policy changes.
pub(crate) async fn lock_policy(
    tx: &deadpool_postgres::Transaction<'_>,
) -> Result<(), tokio_postgres::Error> {
    tx.query(
        "SELECT namespace FROM runtime_configuration
         WHERE namespace IN ('automatic_target','dns_follow_up') ORDER BY namespace FOR SHARE;",
        &[],
    )
    .await?;
    tx.query(
        "SELECT key FROM setting WHERE item_type='notification' AND key='monitor_user_enabled' FOR SHARE;",
        &[],
    ).await?;
    Ok(())
}
