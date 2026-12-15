//! Validated scope configuration stored as JSONB in `domain_scope.config`.
//! SQL guards read `mode`, `suffixes`, `excluded_domains`, `network_domains`,
//! `authorized_cidrs` and `excluded_cidrs` directly, so their shape is stable.
use crate::dns::canonical_scan_domain;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_DOMAIN_SEEDS: usize = 1_000;
pub const MAX_NETWORKS: usize = 256;
pub const MAX_EXCLUDED_DOMAINS: usize = 1_024;
pub const MAX_INVENTORY_QUERIES: usize = 10;
pub const MAX_INVENTORY_QUERY_LENGTH: usize = 512;
pub const MAX_AUTO_ROOTS_PER_DAY: u32 = 100_000;
pub const DEFAULT_AUTO_ROOTS_PER_DAY: u32 = 1_000;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Paused,
    #[default]
    Discover,
    Resolve,
    Scan,
}

impl Mode {
    pub fn resolves(self) -> bool {
        matches!(self, Self::Resolve | Self::Scan)
    }
}

/// How related roots found outside the scope are admitted (see plan §6.5).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootInclusion {
    #[default]
    Auto,
    AutoPassive,
    Manual,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleSchedule {
    pub enabled: bool,
    pub interval_seconds: u32,
}

impl Default for ModuleSchedule {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_seconds: 86_400,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Modules {
    pub ct_crtsh: ModuleSchedule,
    pub local_inventory: ModuleSchedule,
    pub dns_graph: ModuleSchedule,
    pub tls_san: ModuleSchedule,
    pub web_harvest: ModuleSchedule,
    pub inventory_query: ModuleSchedule,
    pub federation: ModuleSchedule,
    /// Active modules stay off until the scope owner confirms authorization.
    pub bruteforce: ModuleSchedule,
    pub permutation: ModuleSchedule,
    /// Reverse lookups of the seed networks (needs `networks`).
    pub reverse_ptr: ModuleSchedule,
}

impl Default for Modules {
    fn default() -> Self {
        let active = ModuleSchedule {
            enabled: false,
            interval_seconds: 604_800,
        };
        Self {
            ct_crtsh: ModuleSchedule::default(),
            local_inventory: ModuleSchedule::default(),
            dns_graph: ModuleSchedule::default(),
            tls_san: ModuleSchedule::default(),
            web_harvest: ModuleSchedule::default(),
            inventory_query: ModuleSchedule::default(),
            federation: ModuleSchedule {
                enabled: false,
                ..ModuleSchedule::default()
            },
            bruteforce: active.clone(),
            permutation: active.clone(),
            reverse_ptr: active,
        }
    }
}

/// Settings shared by the active enumeration modules (plan §5, §9).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ActiveEnumeration {
    /// Legacy field retained for compatibility with saved scope configurations.
    pub authorized: bool,
    /// `None` = the built-in small wordlist.
    pub wordlist_id: Option<uuid::Uuid>,
    /// Queries per second per scanner task.
    pub qps: u32,
    /// Query budget per module run (and per suffix).
    pub max_queries_per_run: u64,
}

impl Default for ActiveEnumeration {
    fn default() -> Self {
        Self {
            authorized: false,
            wordlist_id: None,
            qps: 100,
            max_queries_per_run: 200_000,
        }
    }
}

impl Modules {
    pub fn get(&self, module: &str) -> Option<&ModuleSchedule> {
        match module {
            super::MODULE_CT_CRTSH => Some(&self.ct_crtsh),
            super::MODULE_LOCAL_INVENTORY => Some(&self.local_inventory),
            super::MODULE_DNS_GRAPH => Some(&self.dns_graph),
            super::MODULE_TLS_SAN => Some(&self.tls_san),
            super::MODULE_WEB_HARVEST => Some(&self.web_harvest),
            super::MODULE_INVENTORY_QUERY => Some(&self.inventory_query),
            super::MODULE_FEDERATION => Some(&self.federation),
            super::MODULE_BRUTEFORCE => Some(&self.bruteforce),
            super::MODULE_PERMUTATION => Some(&self.permutation),
            super::MODULE_REVERSE_PTR => Some(&self.reverse_ptr),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Budget {
    pub max_depth: u8,
    pub dns_refresh_seconds: u32,
    pub port_refresh_seconds: u32,
    pub retry_seconds: u32,
    pub dns_batch_size: u16,
    pub port_batch_size: u16,
    /// Days without any sighting before an unresolved asset becomes `stale`.
    pub stale_days: u16,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_depth: 2,
            dns_refresh_seconds: 86_400,
            port_refresh_seconds: 604_800,
            retry_seconds: 900,
            dns_batch_size: 250,
            port_batch_size: 500,
            stale_days: 30,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeConfig {
    pub mode: Mode,
    /// Root domains supplied by the user; each becomes an in-scope suffix.
    pub domains: BTreeSet<String>,
    /// Networks whose locally known DNS names are discovery seeds.
    pub networks: Vec<IpNet>,
    /// Search statements over the owner's local asset inventory; the certificate
    /// names of the endpoints they match are discovery seeds.
    pub inventory_queries: Vec<String>,
    /// Derived: `domains` plus included related roots. Read by SQL guards.
    pub suffixes: BTreeSet<String>,
    /// Related roots admitted automatically or manually (P1 fills this).
    pub included_roots: BTreeSet<String>,
    /// Names whose A/AAAA answers land in `networks` are in scope even without a suffix.
    pub network_domains: bool,
    pub excluded_domains: BTreeSet<String>,
    pub authorized_cidrs: Vec<IpNet>,
    pub excluded_cidrs: Vec<IpNet>,
    pub resolver_id: String,
    pub ports: String,
    pub modules: Modules,
    pub root_inclusion: RootInclusion,
    pub max_auto_roots_per_day: u32,
    pub budget: Budget,
    pub active: ActiveEnumeration,
    pub federation: FederationBudget,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct FederationBudget {
    pub quota_reserve: u32,
    pub max_pages_per_source: u32,
}

impl Default for FederationBudget {
    fn default() -> Self {
        Self {
            quota_reserve: 100,
            max_pages_per_source: 3,
        }
    }
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Discover,
            domains: BTreeSet::new(),
            networks: Vec::new(),
            inventory_queries: Vec::new(),
            suffixes: BTreeSet::new(),
            included_roots: BTreeSet::new(),
            network_domains: false,
            excluded_domains: BTreeSet::new(),
            authorized_cidrs: Vec::new(),
            excluded_cidrs: Vec::new(),
            resolver_id: String::new(),
            ports: String::new(),
            modules: Modules::default(),
            root_inclusion: RootInclusion::Auto,
            max_auto_roots_per_day: DEFAULT_AUTO_ROOTS_PER_DAY,
            budget: Budget::default(),
            active: ActiveEnumeration::default(),
            federation: FederationBudget::default(),
        }
    }
}

fn canonical_set(values: &BTreeSet<String>, label: &str) -> Result<BTreeSet<String>, String> {
    values
        .iter()
        .map(|value| canonical_scan_domain(value).map_err(|_| format!("{label}无效：{value}")))
        .collect()
}

fn canonical_networks(values: &[IpNet]) -> Vec<IpNet> {
    let mut networks: Vec<IpNet> = values.iter().map(IpNet::trunc).collect();
    networks.sort();
    networks.dedup();
    networks
}

/// Trims, deduplicates and syntax-checks the asset-query seeds.
fn normalize_queries(values: &[String]) -> Result<Vec<String>, String> {
    let mut queries: Vec<String> = Vec::new();
    for value in values {
        let query = value.trim();
        if query.is_empty() || queries.iter().any(|known| known == query) {
            continue;
        }
        if query.chars().count() > MAX_INVENTORY_QUERY_LENGTH {
            return Err(format!(
                "资产查询不能超过 {MAX_INVENTORY_QUERY_LENGTH} 个字符"
            ));
        }
        use crate::handlers::search_dsl::{
            ElasticsearchCompilation, parse_and_compile_elasticsearch,
        };
        match parse_and_compile_elasticsearch(query) {
            Ok(ElasticsearchCompilation::Unsupported) => {
                return Err(format!("资产查询暂不受支持：{query}"));
            }
            Ok(_) => {}
            Err(error) => return Err(format!("资产查询语法错误（{query}）：{}", error.message)),
        }
        queries.push(query.to_owned());
    }
    if queries.len() > MAX_INVENTORY_QUERIES {
        return Err(format!("资产查询最多 {MAX_INVENTORY_QUERIES} 条"));
    }
    Ok(queries)
}

fn in_range<T: PartialOrd + Copy>(value: T, min: T, max: T) -> bool {
    value >= min && value <= max
}

impl ScopeConfig {
    /// Canonicalizes names/networks, derives `suffixes` and checks every bound.
    pub fn normalize(mut self) -> Result<Self, String> {
        self.domains = canonical_set(&self.domains, "根域")?;
        self.included_roots = canonical_set(&self.included_roots, "关联根域")?;
        self.excluded_domains = canonical_set(&self.excluded_domains, "排除域名")?;
        self.networks = canonical_networks(&self.networks);
        self.authorized_cidrs = canonical_networks(&self.authorized_cidrs);
        self.excluded_cidrs = canonical_networks(&self.excluded_cidrs);
        self.resolver_id = self.resolver_id.trim().to_ascii_lowercase();
        self.ports = self.ports.trim().to_owned();
        self.suffixes = self
            .domains
            .iter()
            .chain(self.included_roots.iter())
            .cloned()
            .collect();
        self.inventory_queries = normalize_queries(&self.inventory_queries)?;
        if self.domains.is_empty() && self.networks.is_empty() && self.inventory_queries.is_empty()
        {
            return Err("至少需要一个根域、网段或资产查询种子".into());
        }
        if self.domains.len() > MAX_DOMAIN_SEEDS
            || self.included_roots.len() > MAX_DOMAIN_SEEDS * 10
        {
            return Err(format!("根域最多 {MAX_DOMAIN_SEEDS} 个"));
        }
        if self.excluded_domains.len() > MAX_EXCLUDED_DOMAINS {
            return Err(format!("排除域名最多 {MAX_EXCLUDED_DOMAINS} 条"));
        }
        if [&self.networks, &self.authorized_cidrs, &self.excluded_cidrs]
            .iter()
            .any(|list| list.len() > MAX_NETWORKS)
        {
            return Err(format!("每类网段最多 {MAX_NETWORKS} 条"));
        }
        if self.network_domains && self.networks.is_empty() {
            return Err("纳入网段内域名需要配置网段种子".into());
        }
        if self.mode == Mode::Scan && self.authorized_cidrs.is_empty() {
            return Err("端口扫描模式需要配置授权网段".into());
        }
        if self.resolver_id.len() > 64
            || !self
                .resolver_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err("DNS 解析器预设 ID 无效".into());
        }
        if !self.ports.is_empty() {
            crate::config::validate_port_list(&self.ports).map_err(|error| error.to_string())?;
        }
        for (name, schedule) in [
            ("证书透明度", &self.modules.ct_crtsh),
            ("本地资产库", &self.modules.local_inventory),
            ("DNS 关系图", &self.modules.dns_graph),
            ("证书 SAN", &self.modules.tls_san),
            ("网页链接", &self.modules.web_harvest),
            ("资产查询", &self.modules.inventory_query),
            ("联测平台", &self.modules.federation),
            ("字典爆破", &self.modules.bruteforce),
            ("变异组合", &self.modules.permutation),
            ("PTR 反查", &self.modules.reverse_ptr),
        ] {
            if !in_range(schedule.interval_seconds, 300, 2_592_000) {
                return Err(format!("{name}模块的运行周期须为 300～2592000 秒"));
            }
        }
        if !in_range(self.federation.quota_reserve, 0, 1_000_000) {
            return Err("联测平台额度保留阈值须为 0～1000000".into());
        }
        if !in_range(self.federation.max_pages_per_source, 1, 10) {
            return Err("联测平台每数据源最大页数须为 1～10".into());
        }
        if !in_range(self.active.qps, 1, 1_000)
            || !in_range(self.active.max_queries_per_run, 1, 1_000_000)
        {
            return Err("主动枚举限速须为 1～1000 QPS，单次查询预算须为 1～1000000".into());
        }
        if (self.modules.bruteforce.enabled || self.modules.permutation.enabled)
            && self.domains.is_empty()
            && self.included_roots.is_empty()
        {
            return Err("字典爆破与变异组合需要至少一个根域".into());
        }
        if self.modules.reverse_ptr.enabled && self.networks.is_empty() {
            return Err("PTR 反查需要至少一个网段种子".into());
        }
        if !in_range(self.max_auto_roots_per_day, 1, MAX_AUTO_ROOTS_PER_DAY) {
            return Err(format!(
                "每日自动纳入根域上限须为 1～{MAX_AUTO_ROOTS_PER_DAY}"
            ));
        }
        let budget = &self.budget;
        if budget.max_depth > 5
            || !in_range(budget.dns_refresh_seconds, 300, 2_592_000)
            || !in_range(budget.port_refresh_seconds, 300, 31_536_000)
            || !in_range(budget.retry_seconds, 30, 86_400)
            || !in_range(budget.dns_batch_size, 1, 1_000)
            || !in_range(budget.port_batch_size, 1, 500)
            || !in_range(budget.stale_days, 1, 3650)
        {
            return Err("预算参数超出范围：深度 0～5，DNS 复查 300～2592000 秒，端口复扫 300～31536000 秒，重试 30～86400 秒，DNS 批量 1～1000，端口批量 1～500".into());
        }
        Ok(self)
    }

    /// Suffix that makes `name` in scope, longest match first.
    pub fn matching_suffix(&self, name: &str) -> Option<&str> {
        self.suffixes
            .iter()
            .filter(|suffix| within(name, suffix))
            .max_by_key(|suffix| suffix.len())
            .map(String::as_str)
    }

    /// Whether any active (querying) module is switched on.
    pub fn active_enabled(&self) -> bool {
        self.modules.bruteforce.enabled
            || self.modules.permutation.enabled
            || self.modules.reverse_ptr.enabled
    }

    pub fn excluded(&self, name: &str) -> bool {
        self.excluded_domains.iter().any(|item| within(name, item))
    }

    pub fn ip_authorized(&self, ip: std::net::IpAddr) -> bool {
        crate::dns_follow_up::safe_automatic_address(ip)
            && self.authorized_cidrs.iter().any(|net| net.contains(&ip))
            && !self.excluded_cidrs.iter().any(|net| net.contains(&ip))
    }

    pub fn in_networks(&self, ip: std::net::IpAddr) -> bool {
        self.networks.iter().any(|net| net.contains(&ip))
    }
}

pub fn within(name: &str, suffix: &str) -> bool {
    name == suffix
        || (name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> ScopeConfig {
        ScopeConfig {
            domains: ["Example.COM".into()].into(),
            ..Default::default()
        }
    }

    #[test]
    fn active_module_does_not_require_legacy_confirmation() {
        let mut config = base();
        config.modules.bruteforce.enabled = true;
        assert!(!config.active.authorized);
        assert!(config.normalize().is_ok());
    }

    #[test]
    fn normalize_derives_suffixes_and_defaults_to_auto_inclusion() {
        let config = base().normalize().unwrap();
        assert_eq!(config.suffixes, ["example.com".to_owned()].into());
        assert_eq!(config.root_inclusion, RootInclusion::Auto);
        assert_eq!(config.max_auto_roots_per_day, DEFAULT_AUTO_ROOTS_PER_DAY);
    }

    #[test]
    fn auto_root_quota_is_user_configurable_within_bounds() {
        let mut config = base();
        config.max_auto_roots_per_day = MAX_AUTO_ROOTS_PER_DAY;
        assert!(config.clone().normalize().is_ok());
        config.max_auto_roots_per_day = 0;
        assert!(config.clone().normalize().is_err());
        config.max_auto_roots_per_day = MAX_AUTO_ROOTS_PER_DAY + 1;
        assert!(config.normalize().is_err());
    }

    #[test]
    fn scan_mode_requires_authorized_networks() {
        let mut config = base();
        config.mode = Mode::Scan;
        assert!(config.clone().normalize().is_err());
        config.authorized_cidrs = vec!["203.0.113.7/24".parse().unwrap()];
        let config = config.normalize().unwrap();
        assert_eq!(config.authorized_cidrs[0].to_string(), "203.0.113.0/24");
    }

    #[test]
    fn requires_a_seed_and_rejects_invalid_names() {
        assert!(ScopeConfig::default().normalize().is_err());
        let mut config = base();
        config.domains.insert("bad name".into());
        assert!(config.normalize().is_err());
    }

    #[test]
    fn suffix_matching_respects_label_boundaries() {
        let mut config = base();
        config.included_roots.insert("corp.example.net".into());
        let config = config.normalize().unwrap();
        assert_eq!(config.matching_suffix("a.example.com"), Some("example.com"));
        assert_eq!(config.matching_suffix("badexample.com"), None);
        assert_eq!(
            config.matching_suffix("x.corp.example.net"),
            Some("corp.example.net")
        );
        assert!(within("example.com", "example.com"));
    }

    #[test]
    fn inventory_queries_are_checked_trimmed_and_deduplicated() {
        let mut config = ScopeConfig {
            inventory_queries: vec![
                "  port = 443  ".into(),
                "port = 443".into(),
                "".into(),
                "tag = \"生产环境\"".into(),
            ],
            ..Default::default()
        };
        // A query alone is a valid seed.
        config = config.normalize().unwrap();
        assert_eq!(
            config.inventory_queries,
            vec!["port = 443", "tag = \"生产环境\""]
        );

        let mut bad = base();
        bad.inventory_queries = vec!["port =".into()];
        assert!(bad.normalize().unwrap_err().contains("语法错误"));
        let mut long = base();
        long.inventory_queries = vec![format!("banner ~ \"{}\"", "a".repeat(600))];
        assert!(long.normalize().is_err());
        let mut many = base();
        many.inventory_queries = (1..=11).map(|port| format!("port = {port}")).collect();
        assert!(many.normalize().is_err());
    }
}
