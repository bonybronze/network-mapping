use super::within_seed;
use crate::dns::canonical_scan_domain;
use serde::{Deserialize, Serialize, de};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct AutomaticDomainConfig {
    pub enabled: bool,
    pub source: Source,
    pub inventory: DomainPolicy,
    pub discovery_interval_seconds: u32,
    pub dns_refresh_seconds: u32,
    pub port_refresh_seconds: u32,
    pub retry_seconds: u32,
    pub max_active_discoveries: u16,
    pub max_active_dns_tasks: u16,
    pub max_active_port_tasks: u16,
    pub dns_batch_size: u16,
    pub port_batch_size: u16,
    pub rules: Vec<AutomaticDomainRule>,
}

impl Default for AutomaticDomainConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            source: Source::Roots,
            inventory: DomainPolicy::default(),
            discovery_interval_seconds: 86_400,
            dns_refresh_seconds: 86_400,
            port_refresh_seconds: 604_800,
            retry_seconds: 900,
            max_active_discoveries: 8,
            max_active_dns_tasks: 100,
            max_active_port_tasks: 100,
            dns_batch_size: 250,
            port_batch_size: 500,
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    #[default]
    Roots,
    Inventory,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Paused,
    Discover,
    Dns,
    Scan,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AutomaticDomainRule {
    #[serde(deserialize_with = "domain")]
    pub root: String,
    #[serde(default)]
    pub certificate_transparency: bool,
    #[serde(flatten)]
    pub policy: DomainPolicy,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct DomainPolicy {
    pub mode: Mode,
    #[serde(deserialize_with = "domains")]
    pub excluded_domains: BTreeSet<String>,
    pub authorized_cidrs: Vec<ipnet::IpNet>,
    pub resolver_id: String,
    pub ports: String,
}

fn domain<'de, D: de::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    canonical_scan_domain(&String::deserialize(d)?).map_err(de::Error::custom)
}

fn domains<'de, D: de::Deserializer<'de>>(d: D) -> Result<BTreeSet<String>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|name| canonical_scan_domain(name).map_err(de::Error::custom))
        .collect()
}

impl Default for DomainPolicy {
    fn default() -> Self {
        Self {
            mode: Mode::Discover,
            excluded_domains: BTreeSet::new(),
            authorized_cidrs: Vec::new(),
            resolver_id: String::new(),
            ports: String::new(),
        }
    }
}

impl AutomaticDomainConfig {
    pub(crate) fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        if self.enabled && self.source == Source::Roots && self.rules.is_empty() {
            return Err("启用域名自动发现时至少需要配置一个根域".into());
        }
        if self.enabled
            && self.source == Source::Inventory
            && self.inventory.mode != Mode::Paused
            && self.inventory.authorized_cidrs.is_empty()
        {
            return Err("自动枚举需配置用于匹配资产的授权网段".into());
        }
        validate_policy(&self.inventory, "自动枚举")?;
        if self.rules.len() > 32 {
            return Err("域名自动发现最多配置 32 个根域".into());
        }
        if !(300..=2_592_000).contains(&self.discovery_interval_seconds)
            || !(300..=2_592_000).contains(&self.dns_refresh_seconds)
            || !(300..=31_536_000).contains(&self.port_refresh_seconds)
            || !(30..=86_400).contains(&self.retry_seconds)
        {
            return Err("发现周期和 DNS 复查为 300～2592000 秒，端口复扫为 300～31536000 秒，失败重试为 30～86400 秒".into());
        }
        if !(1..=32).contains(&self.max_active_discoveries)
            || !(1..=1000).contains(&self.max_active_dns_tasks)
            || !(1..=1000).contains(&self.max_active_port_tasks)
            || !(1..=1000).contains(&self.dns_batch_size)
            || !(1..=500).contains(&self.port_batch_size)
        {
            return Err(
                "发现作业上限为 1～32，DNS 和端口任务上限为 1～1000，每批 DNS 域名数为 1～1000，每批端口扫描地址数为 1～500".into(),
            );
        }
        let mut roots = BTreeSet::new();
        for rule in &self.rules {
            if !roots.insert(&rule.root) {
                return Err(format!("域名自动发现根域重复：{}", rule.root).into());
            }
            if rule
                .policy
                .excluded_domains
                .iter()
                .any(|name| !within_seed(name, &rule.root) || name == &rule.root)
            {
                return Err(format!("{} 的排除项须为其下属子域", rule.root).into());
            }
            if self.source == Source::Roots
                && rule.policy.mode == Mode::Scan
                && rule.policy.authorized_cidrs.is_empty()
            {
                return Err(format!("{} 的端口扫描需配置授权网段", rule.root).into());
            }
            validate_policy(&rule.policy, &rule.root)?;
        }
        Ok(())
    }
}

fn validate_policy(policy: &DomainPolicy, label: &str) -> Result<(), Box<dyn std::error::Error>> {
    if policy.excluded_domains.len() > 256 {
        return Err(format!("{label}最多允许 256 条域名排除规则").into());
    }
    if policy.authorized_cidrs.len() > 128 {
        return Err(format!("{label}最多配置 128 条授权网段").into());
    }
    if policy.resolver_id.len() > 64
        || !policy
            .resolver_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(format!("{label}的 DNS 解析器预设 ID 无效").into());
    }
    if policy.ports.is_empty() {
        return Ok(());
    }
    crate::config::validate_port_list(&policy.ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enlarged_queue_limits_are_valid_and_bounded() {
        let mut config = AutomaticDomainConfig {
            max_active_dns_tasks: 1000,
            max_active_port_tasks: 1000,
            dns_batch_size: 1000,
            port_batch_size: 500,
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        config.dns_batch_size += 1;
        assert!(config.validate().is_err());
    }
}
