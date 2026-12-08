use clap::{Args, Subcommand};
use deadpool_postgres::{GenericClient, Pool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit::{AuditContext, AuditEvent, write_standalone};
use crate::runtime_config::{RuntimeConfig, Versioned, load_namespace, persist_with_actor};

pub const NAMESPACE: &str = "discovery_evidence_limits";
pub(crate) const DEFAULT_EXCERPT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub discovery_names: usize,
    pub certificate_names: usize,
    pub evidence_excerpt_bytes: usize,
    #[serde(default = "default_ct_response_mib")]
    pub ct_response_mib: usize,
    #[serde(default = "default_ct_source_rows")]
    pub ct_source_rows: usize,
    #[serde(default = "default_ct_certificates")]
    pub ct_certificates: usize,
    #[serde(default = "default_ct_concurrency")]
    pub ct_concurrency: usize,
}

const fn default_ct_response_mib() -> usize {
    32
}

const fn default_ct_source_rows() -> usize {
    50_000
}

const fn default_ct_certificates() -> usize {
    1_000
}

const fn default_ct_concurrency() -> usize {
    8
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            discovery_names: 10_000,
            certificate_names: 20_000,
            evidence_excerpt_bytes: DEFAULT_EXCERPT_BYTES,
            ct_response_mib: default_ct_response_mib(),
            ct_source_rows: default_ct_source_rows(),
            ct_certificates: default_ct_certificates(),
            ct_concurrency: default_ct_concurrency(),
        }
    }
}

impl Limits {
    fn validate(&self) -> Result<(), String> {
        for (name, value, minimum, maximum) in [
            ("discovery_names", self.discovery_names, 1, 20_000),
            ("certificate_names", self.certificate_names, 1, 40_000),
            (
                "evidence_excerpt_bytes",
                self.evidence_excerpt_bytes,
                128,
                4096,
            ),
            ("ct_response_mib", self.ct_response_mib, 1, 64),
            ("ct_source_rows", self.ct_source_rows, 1, 100_000),
            ("ct_certificates", self.ct_certificates, 1, 2_000),
            ("ct_concurrency", self.ct_concurrency, 1, 16),
        ] {
            if !(minimum..=maximum).contains(&value) {
                return Err(format!("{name} 必须介于 {minimum} 和 {maximum} 之间"));
            }
        }
        if self.certificate_names < self.discovery_names {
            return Err("证书 SAN 名称上限必须大于或等于发现名称上限".into());
        }
        Ok(())
    }
}

pub(crate) fn parse(document: Value) -> Result<Limits, String> {
    let value: Limits = serde_json::from_value(document).map_err(|error| error.to_string())?;
    value.validate()?;
    Ok(value)
}

pub(crate) async fn initialize(
    pool: &Pool,
) -> Result<RuntimeConfig<Limits>, Box<dyn std::error::Error + Send + Sync>> {
    load_namespace(
        pool,
        NAMESPACE,
        Limits::default(),
        Limits::default(),
        Limits::validate,
    )
    .await
}

pub(crate) async fn read(client: &impl GenericClient) -> Result<Versioned<Limits>, String> {
    let row = client
        .query_opt(
            "SELECT document, revision FROM runtime_configuration WHERE namespace = $1",
            &[&NAMESPACE],
        )
        .await
        .map_err(|error| error.to_string())?;
    match row {
        Some(row) => Ok(Versioned {
            value: parse(row.get("document"))?,
            revision: row.get("revision"),
        }),
        None => Ok(Versioned {
            value: Limits::default(),
            revision: 0,
        }),
    }
}

pub(crate) fn excerpt(text: &str, bytes: usize) -> &str {
    &text[..text.floor_char_boundary(bytes.min(text.len()))]
}

#[derive(Debug, Args)]
pub struct LimitsPatch {
    #[arg(long)]
    discovery_names: Option<usize>,
    #[arg(long)]
    certificate_names: Option<usize>,
    #[arg(long)]
    evidence_excerpt_bytes: Option<usize>,
    #[arg(long, help = "每个 crt.sh JSON 响应的 MiB 上限（1–64）")]
    ct_response_mib: Option<usize>,
    #[arg(long, help = "每个 crt.sh JSON 响应的处理行数（1–100000）")]
    ct_source_rows: Option<usize>,
    #[arg(long, help = "每份快照保留的证书记录数（1–2000）")]
    ct_certificates: Option<usize>,
    #[arg(long, help = "每项发现作业的 crt.sh 请求并发数（1–16）")]
    ct_concurrency: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub enum LimitsCommand {
    /// 查看生效值和配置修订
    Show,
    /// 更新指定的发现或证据上限
    Set {
        #[command(flatten)]
        patch: LimitsPatch,
        #[arg(long, default_value = "")]
        change_reason: String,
    },
    /// 发布内置默认值
    Reset {
        #[arg(long, default_value = "restore defaults")]
        change_reason: String,
    },
}

pub(crate) async fn execute(
    pool: &Pool,
    command: &LimitsCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let current = initialize(pool)
        .await
        .map_err(std::io::Error::other)?
        .get()
        .await;
    let (value, revision) = match command {
        LimitsCommand::Show => (current.value, current.revision),
        LimitsCommand::Set {
            patch,
            change_reason,
        } => {
            if patch.discovery_names.is_none()
                && patch.certificate_names.is_none()
                && patch.evidence_excerpt_bytes.is_none()
                && patch.ct_response_mib.is_none()
                && patch.ct_source_rows.is_none()
                && patch.ct_certificates.is_none()
                && patch.ct_concurrency.is_none()
            {
                return Err("请至少指定一个上限参数".into());
            }
            let value = Limits {
                discovery_names: patch
                    .discovery_names
                    .unwrap_or(current.value.discovery_names),
                certificate_names: patch
                    .certificate_names
                    .unwrap_or(current.value.certificate_names),
                evidence_excerpt_bytes: patch
                    .evidence_excerpt_bytes
                    .unwrap_or(current.value.evidence_excerpt_bytes),
                ct_response_mib: patch
                    .ct_response_mib
                    .unwrap_or(current.value.ct_response_mib),
                ct_source_rows: patch.ct_source_rows.unwrap_or(current.value.ct_source_rows),
                ct_certificates: patch
                    .ct_certificates
                    .unwrap_or(current.value.ct_certificates),
                ct_concurrency: patch.ct_concurrency.unwrap_or(current.value.ct_concurrency),
            };
            (
                value,
                publish(pool, value, current.revision, change_reason, "limits set").await?,
            )
        }
        LimitsCommand::Reset { change_reason } => {
            let value = Limits::default();
            (
                value,
                publish(pool, value, current.revision, change_reason, "limits reset").await?,
            )
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"namespace":NAMESPACE,"revision":revision,"document":value})
        )?
    );
    Ok(())
}

async fn publish(
    pool: &Pool,
    value: Limits,
    previous: i64,
    reason: &str,
    command: &str,
) -> Result<i64, Box<dyn std::error::Error>> {
    value.validate()?;
    if reason.len() > 500 || reason.chars().any(char::is_control) {
        return Err("变更原因最多 500 字节，且不能包含控制字符".into());
    }
    let revision = persist_with_actor(pool, NAMESPACE, previous, &value, reason, None).await?;
    let mut event = AuditEvent::system("configuration", "runtime_config_update", "success")
        .resource("setting", NAMESPACE);
    event.metadata = json!({"namespace":NAMESPACE,"revision":revision,"change_reason":reason});
    write_standalone(pool, &AuditContext::cli(command), &event).await;
    Ok(revision)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_budgets_and_clips_at_utf8_boundaries() {
        let mut limits = Limits::default();
        assert!(limits.validate().is_ok());
        limits.discovery_names = 20_001;
        assert!(limits.validate().is_err());
        limits.discovery_names = 20_000;
        limits.certificate_names = 19_999;
        assert!(limits.validate().is_err());
        assert_eq!(excerpt("a证据", 5), "a证");
    }

    #[test]
    fn older_job_snapshots_and_runtime_documents_get_new_ct_defaults() {
        let mut limits = parse(json!({
            "discovery_names": 8_000,
            "certificate_names": 18_000,
            "evidence_excerpt_bytes": 512
        }))
        .unwrap();
        assert_eq!(limits.discovery_names, 8_000);
        assert_eq!(limits.certificate_names, 18_000);
        assert_eq!(limits.evidence_excerpt_bytes, 512);
        assert_eq!(limits.ct_response_mib, 32);
        assert_eq!(limits.ct_source_rows, 50_000);
        assert_eq!(limits.ct_certificates, 1_000);
        assert_eq!(limits.ct_concurrency, 8);
        limits.ct_concurrency = 0;
        assert!(limits.validate().is_err());
    }
}
