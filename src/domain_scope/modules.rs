//! Discovery modules executed by the shared `domain_discovery_job` worker.
//! `ct_crtsh` reuses the crt.sh client unchanged; `local_inventory` reads the
//! local DNS record index. Results become ES assets via [`store_names`].
use super::config::{ScopeConfig, within};
use super::{
    AssetUpsert, MODULE_BRUTEFORCE, MODULE_CT_CRTSH, MODULE_DNS_GRAPH, MODULE_FEDERATION,
    MODULE_INVENTORY_QUERY, MODULE_LOCAL_INVENTORY, MODULE_PERMUTATION, MODULE_REVERSE_PTR,
    MODULE_TLS_SAN, MODULE_WEB_HARVEST,
};
use crate::elasticsearch::ElasticsearchService;
use deadpool_postgres::{GenericClient, Pool};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Network-inventory seed marker (a scope-wide run, not per suffix).
pub const SCOPE_SEED: &str = "*";
const SUFFIX_CHUNK: usize = 64;

/// The job seeds a module expands to: one crt.sh query per suffix, one
/// inventory pass per scope.
pub fn seeds(config: &ScopeConfig, module: &str, passive_roots: &[String]) -> Vec<String> {
    match module {
        MODULE_CT_CRTSH => config.suffixes.iter().cloned().collect(),
        MODULE_BRUTEFORCE => config
            .suffixes
            .iter()
            .filter(|suffix| allows_active_name(suffix, passive_roots))
            .cloned()
            .collect(),
        MODULE_PERMUTATION
            if !config
                .suffixes
                .iter()
                .any(|suffix| allows_active_name(suffix, passive_roots)) =>
        {
            Vec::new()
        }
        MODULE_FEDERATION => config
            .suffixes
            .iter()
            .cloned()
            .chain(config.networks.iter().map(ToString::to_string))
            .collect(),
        MODULE_LOCAL_INVENTORY
        | MODULE_DNS_GRAPH
        | MODULE_TLS_SAN
        | MODULE_WEB_HARVEST
        | MODULE_INVENTORY_QUERY
        | MODULE_PERMUTATION
        | MODULE_REVERSE_PTR => {
            vec![SCOPE_SEED.to_owned()]
        }
        _ => Vec::new(),
    }
}

pub(crate) async fn passive_roots(
    client: &impl GenericClient,
    scope: Uuid,
) -> Result<Vec<String>, tokio_postgres::Error> {
    Ok(client
        .query(
            "SELECT root FROM domain_related_root WHERE scope_id=$1 AND status='auto_included' AND passive_only",
            &[&scope],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect())
}

pub(crate) fn allows_active_name(name: &str, passive_roots: &[String]) -> bool {
    !passive_roots.iter().any(|root| within(name, root))
}

/// False when the module has nothing to work on for this scope/seed.
pub fn applicable(config: &ScopeConfig, module: &str, seed: &str) -> bool {
    match module {
        MODULE_FEDERATION => {
            config.modules.federation.enabled
                && (config.suffixes.contains(seed)
                    || seed
                        .parse()
                        .is_ok_and(|network| config.networks.contains(&network)))
        }
        MODULE_LOCAL_INVENTORY => {
            seed != SCOPE_SEED || !(config.suffixes.is_empty() && config.networks.is_empty())
        }
        MODULE_TLS_SAN | MODULE_WEB_HARVEST => {
            !(config.authorized_cidrs.is_empty() && config.networks.is_empty())
        }
        MODULE_DNS_GRAPH => config.budget.max_depth > 0,
        MODULE_INVENTORY_QUERY => !config.inventory_queries.is_empty(),
        MODULE_BRUTEFORCE | MODULE_PERMUTATION => {
            config.active.authorized && config.mode != super::config::Mode::Paused
        }
        MODULE_REVERSE_PTR => {
            config.active.authorized
                && config.mode != super::config::Mode::Paused
                && !config.networks.is_empty()
        }
        _ => true,
    }
}

pub(crate) async fn load_scope(
    pool: &Pool,
    scope: Uuid,
) -> Result<Option<(ScopeConfig, i32)>, String> {
    let row = pool
        .get()
        .await
        .map_err(|error| error.to_string())?
        .query_opt(
            "SELECT config, owner_id FROM domain_scope WHERE id=$1 AND deleted_at IS NULL",
            &[&scope],
        )
        .await
        .map_err(|error| error.to_string())?;
    row.map(|row| {
        serde_json::from_value::<ScopeConfig>(row.get("config"))
            .map(|config| (config, row.get("owner_id")))
            .map_err(|error| error.to_string())
    })
    .transpose()
}

/// Inventory names split by why they are in scope.
#[derive(Debug, Default)]
pub(crate) struct InventoryNames {
    /// Under a scope suffix.
    pub suffix: BTreeSet<String>,
    /// Resolving into a seed network (kept only with `network_domains` or a suffix).
    pub network: BTreeSet<String>,
    pub truncated: bool,
}

/// Names under the scope suffixes plus names resolving into the seed
/// networks, read from current DNS records.
pub(crate) async fn local_inventory(
    es: &ElasticsearchService,
    config: &ScopeConfig,
    limit: usize,
) -> Result<InventoryNames, String> {
    let view = if config.resolver_id.is_empty() {
        "system".to_owned()
    } else {
        config.resolver_id.clone()
    };
    let mut names = BTreeSet::new();
    let mut truncated = false;
    let suffixes: Vec<&String> = config.suffixes.iter().collect();
    for chunk in suffixes.chunks(SUFFIX_CHUNK) {
        let remaining = limit.saturating_sub(names.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let should: Vec<Value> = chunk
            .iter()
            .flat_map(|suffix| {
                [
                    json!({"term": {"domain": suffix}}),
                    json!({"wildcard": {"domain": format!("*.{suffix}")}}),
                ]
            })
            .collect();
        let query = json!({
            "size": 0, "track_total_hits": false,
            "query": {"bool": {"filter": [
                {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
                {"term": {"dns_view_id": view}},
                {"bool": {"should": should, "minimum_should_match": 1}}
            ]}},
            "aggs": {"domains": {"composite": {"size": 1000, "sources": [{"name": {"terms": {"field": "domain"}}}]}}}
        });
        let (found, cut) = es.record_domains(query, remaining).await?;
        truncated |= cut;
        names.extend(found);
    }
    let mut network = BTreeSet::new();
    if !config.networks.is_empty() && names.len() < limit {
        let rule = json!({
            "authorized_cidrs": config.networks.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "resolver_id": config.resolver_id,
            "excluded_domains": config.excluded_domains,
        });
        let (found, cut) = es
            .automatic_inventory_domains(&rule, limit - names.len())
            .await?;
        truncated |= cut;
        network.extend(found.into_iter().filter(|name| {
            !names.contains(name)
                && (config.network_domains || config.matching_suffix(name).is_some())
        }));
    }
    Ok(InventoryNames {
        suffix: names,
        network,
        truncated,
    })
}

/// Maps raw names to asset upserts: canonical, inside the scope (or network
/// matched), not globally excluded. Scope exclusions are kept as `excluded`.
pub(crate) fn to_assets(
    config: &ScopeConfig,
    names: impl IntoIterator<Item = String>,
    source: &str,
    depth: u8,
    network_matched: bool,
) -> Vec<AssetUpsert> {
    let mut seen = BTreeSet::new();
    names
        .into_iter()
        .filter_map(|name| crate::dns::canonical_scan_domain(&name).ok())
        .filter(|name| seen.insert(name.clone()))
        .filter_map(|domain| {
            let suffix = config.matching_suffix(&domain).map(str::to_owned);
            if suffix.is_none() && !(network_matched && config.network_domains) {
                return None;
            }
            Some(AssetUpsert {
                excluded: config.excluded(&domain),
                suffix: suffix.unwrap_or_default(),
                source: source.to_owned(),
                depth,
                domain,
            })
        })
        .collect()
}

/// Drops names excluded by the global DNS policy (`dns_domain_excluded`).
pub(crate) async fn drop_globally_excluded(
    pool: &Pool,
    assets: Vec<AssetUpsert>,
) -> Result<Vec<AssetUpsert>, String> {
    if assets.is_empty() {
        return Ok(assets);
    }
    let names: Vec<&str> = assets.iter().map(|asset| asset.domain.as_str()).collect();
    let excluded: BTreeSet<String> = pool
        .get()
        .await
        .map_err(|error| error.to_string())?
        .query(
            "SELECT d FROM unnest($1::TEXT[]) d WHERE dns_domain_excluded(d)",
            &[&names],
        )
        .await
        .map_err(|error| error.to_string())?
        .iter()
        .map(|row| row.get(0))
        .collect();
    Ok(assets
        .into_iter()
        .filter(|asset| !excluded.contains(&asset.domain))
        .collect())
}

/// Filters and writes names discovered by a module; returns (stored, new).
#[allow(clippy::too_many_arguments)] // scope identity + filter context
pub(crate) async fn store_names(
    pool: &Pool,
    es: &ElasticsearchService,
    scope: Uuid,
    owner: i32,
    config: &ScopeConfig,
    names: Vec<String>,
    source: &str,
    network_matched: bool,
) -> Result<(usize, usize), String> {
    let assets =
        drop_globally_excluded(pool, to_assets(config, names, source, 0, network_matched)).await?;
    let outcome = es.upsert_domain_assets(scope, owner, &assets).await?;
    Ok((assets.len(), outcome.created.len()))
}

/// Names a crt.sh evidence snapshot contributes (wildcards stay evidence only).
pub(crate) fn certificate_names(
    candidates: &[crate::domain_discovery::Candidate],
    seed: &str,
) -> Vec<String> {
    candidates
        .iter()
        .filter(|candidate| candidate.relation != "wildcard" && within(&candidate.name, seed))
        .map(|candidate| candidate.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ScopeConfig {
        ScopeConfig {
            domains: ["example.com".into()].into(),
            excluded_domains: ["old.example.com".into()].into(),
            networks: vec!["203.0.113.0/24".parse().unwrap()],
            ..Default::default()
        }
        .normalize()
        .unwrap()
    }

    #[test]
    fn seeds_expand_per_suffix_and_per_scope() {
        let config = config();
        assert_eq!(seeds(&config, MODULE_CT_CRTSH, &[]), vec!["example.com"]);
        assert_eq!(
            seeds(&config, MODULE_LOCAL_INVENTORY, &[]),
            vec![SCOPE_SEED]
        );
        assert!(seeds(&config, "unknown", &[]).is_empty());
    }

    #[test]
    fn passive_roots_and_descendants_are_not_active_seeds() {
        let mut config = config();
        config.included_roots.extend([
            "passive.example.net".into(),
            "sub.passive.example.net".into(),
        ]);
        let config = config.normalize().unwrap();
        let passive = vec!["passive.example.net".into()];
        assert_eq!(seeds(&config, MODULE_BRUTEFORCE, &passive), ["example.com"]);
        assert!(seeds(&config, MODULE_CT_CRTSH, &passive).contains(&passive[0]));
        assert!(allows_active_name("notpassive.example.net", &passive));
    }

    #[test]
    fn assets_keep_scope_and_mark_exclusions() {
        let config = config();
        let assets = to_assets(
            &config,
            [
                "WWW.Example.com".to_owned(),
                "www.example.com".to_owned(),
                "a.old.example.com".to_owned(),
                "other.net".to_owned(),
            ],
            MODULE_CT_CRTSH,
            0,
            false,
        );
        assert_eq!(assets.len(), 2);
        assert_eq!(assets[0].domain, "www.example.com");
        assert_eq!(assets[0].suffix, "example.com");
        assert!(!assets[0].excluded);
        assert!(assets[1].excluded);
    }

    #[test]
    fn network_matched_names_need_opt_in() {
        let mut config = config();
        let names = || vec!["host.other.net".to_owned()];
        assert!(to_assets(&config, names(), MODULE_LOCAL_INVENTORY, 0, true).is_empty());
        config.network_domains = true;
        let assets = to_assets(&config, names(), MODULE_LOCAL_INVENTORY, 0, true);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].suffix, "");
    }
}
