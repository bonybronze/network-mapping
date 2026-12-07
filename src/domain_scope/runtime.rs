//! Global domain discovery limits: runtime configuration namespace
//! `domain_discovery` (plan §8). Read straight from PostgreSQL by the
//! scheduler and module workers, so every instance sees a published revision
//! without waiting for the in-memory snapshot refresh.
use deadpool_postgres::{GenericClient, Pool};
use serde::{Deserialize, Serialize};

pub const NAMESPACE: &str = "domain_discovery";
const MAX_SHARED: usize = 1_000;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainDiscoveryConfig {
    /// Global switch: false stops new runs and scanner tasks of every scope.
    pub enabled: bool,
    /// Concurrent scheduled discovery runs.
    pub max_active_runs: u32,
    pub max_active_dns_tasks: u32,
    pub max_active_port_tasks: u32,
    pub max_active_enum_tasks: u32,
    /// Scanner tasks created per scheduler round and kind.
    pub tasks_per_tick: u32,
    /// Operator additions to the built-in shared-infrastructure list (CDN,
    /// cloud and mail providers…): never auto-included as related roots.
    pub shared_infrastructure: Vec<String>,
}

impl Default for DomainDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_active_runs: 8,
            max_active_dns_tasks: 100,
            max_active_port_tasks: 100,
            max_active_enum_tasks: 100,
            tasks_per_tick: 8,
            shared_infrastructure: Vec::new(),
        }
    }
}

impl DomainDiscoveryConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value, max) in [
            ("max_active_runs", self.max_active_runs, 64),
            ("max_active_dns_tasks", self.max_active_dns_tasks, 1_000),
            ("max_active_port_tasks", self.max_active_port_tasks, 1_000),
            ("max_active_enum_tasks", self.max_active_enum_tasks, 1_000),
            ("tasks_per_tick", self.tasks_per_tick, 100),
        ] {
            if !(1..=max).contains(&value) {
                return Err(format!("{name} 须在 1..={max}"));
            }
        }
        if self.shared_infrastructure.len() > MAX_SHARED {
            return Err(format!("shared_infrastructure 最多 {MAX_SHARED} 项"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for domain in &self.shared_infrastructure {
            if !valid_domain(domain) {
                return Err(format!(
                    "shared_infrastructure 项 {domain:?} 不是小写域名（不含通配符、首尾点）"
                ));
            }
            if !seen.insert(domain) {
                return Err(format!("shared_infrastructure 项 {domain:?} 重复"));
            }
        }
        Ok(())
    }
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The published configuration; defaults when missing or invalid so a bad
/// document never stops discovery.
pub(crate) async fn read(pool: &Pool) -> DomainDiscoveryConfig {
    let Ok(client) = pool.get().await else {
        return DomainDiscoveryConfig::default();
    };
    read_from(&client).await.unwrap_or_default()
}

pub(crate) async fn read_from(
    client: &impl GenericClient,
) -> Result<DomainDiscoveryConfig, tokio_postgres::Error> {
    Ok(client
        .query_opt(
            "SELECT document FROM runtime_configuration WHERE namespace=$1",
            &[&NAMESPACE],
        )
        .await?
        .and_then(|row| {
            serde_json::from_value::<DomainDiscoveryConfig>(row.get(0))
                .ok()
                .filter(|config| config.validate().is_ok())
        })
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_match_the_previous_constants_and_validate() {
        let config = DomainDiscoveryConfig::default();
        assert_eq!(
            (
                config.max_active_runs,
                config.max_active_dns_tasks,
                config.max_active_port_tasks,
                config.max_active_enum_tasks,
                config.tasks_per_tick
            ),
            (8, 100, 100, 100, 8)
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn bounds_and_shared_infrastructure_are_enforced() {
        let with = |patch: serde_json::Value| -> Result<(), String> {
            serde_json::from_value::<DomainDiscoveryConfig>(patch)
                .map_err(|e| e.to_string())?
                .validate()
        };
        assert!(with(json!({"max_active_runs": 0})).is_err());
        assert!(with(json!({"max_active_runs": 65})).is_err());
        assert!(with(json!({"max_active_dns_tasks": 1001})).is_err());
        assert!(with(json!({"tasks_per_tick": 101})).is_err());
        assert!(with(json!({"unknown": 1})).is_err());
        assert!(with(json!({"shared_infrastructure": ["cdn.example.net", "x.org"]})).is_ok());
        for bad in [
            "Example.com",
            "*.example.com",
            ".example.com",
            "example.com.",
            "localhost",
            "a_b.com",
            "-a.com",
        ] {
            assert!(
                with(json!({"shared_infrastructure": [bad]})).is_err(),
                "{bad}"
            );
        }
        assert!(with(json!({"shared_infrastructure": ["a.com", "a.com"]})).is_err());
        let many: Vec<String> = (0..=MAX_SHARED)
            .map(|i| format!("h{i}.example.com"))
            .collect();
        assert!(with(json!({"shared_infrastructure": many})).is_err());
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_DATABASE_URL (isolated schema)"]
    async fn live_read_follows_the_published_document() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("domain_runtime_{}", uuid::Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        connection.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            connection,
            tokio_postgres::NoTls,
        ))
        .max_size(3)
        .build()
        .unwrap();
        let init = concat!(env!("CARGO_MANIFEST_DIR"), "/source/database/init.sql");
        let task_pool = pool.clone();
        let outcome = tokio::spawn(async move {
            let pool = task_pool;
            crate::db::init_database_table(&pool, init).await.unwrap();
            assert_eq!(read(&pool).await, DomainDiscoveryConfig::default());
            // Loading the settings seeds the namespace at revision 1.
            let loaded = crate::runtime_config::load_namespace(
                &pool,
                NAMESPACE,
                DomainDiscoveryConfig::default(),
                DomainDiscoveryConfig::default(),
                DomainDiscoveryConfig::validate,
            )
            .await
            .unwrap();
            assert_eq!(loaded.get().await.revision, 1);
            let client = pool.get().await.unwrap();
            let publish = |document: serde_json::Value| {
                let client = &client;
                async move {
                    client
                        .execute(
                            "UPDATE runtime_configuration SET document=$2, revision=revision+1 WHERE namespace=$1",
                            &[&NAMESPACE, &document],
                        )
                        .await
                        .unwrap();
                }
            };
            publish(json!({"max_active_runs": 3, "shared_infrastructure": ["cdn.example.net"]})).await;
            let config = read(&pool).await;
            assert_eq!(config.max_active_runs, 3);
            assert_eq!(config.shared_infrastructure, vec!["cdn.example.net"]);
            assert_eq!(
                crate::domain_scope::related::global_shared_extra(&pool).await,
                vec!["cdn.example.net"]
            );
            // An invalid document never stops discovery.
            publish(json!({"max_active_runs": 0})).await;
            assert_eq!(read(&pool).await, DomainDiscoveryConfig::default());
        })
        .await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }
}
