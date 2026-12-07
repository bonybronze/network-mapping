//! Collect names from observations already indexed by configured platforms.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use deadpool_postgres::Pool;
use ipnet::IpNet;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::adapters::{self, Adapter, SearchRequest};
use super::model::{FieldSelection, PageRequest, SourceKind};
use super::storage::{self, Source};
use super::translate::PlatformQuery;
use crate::network_proxy::GlobalProxyState;
use crate::outbound_proxy::{ProxyConfig, ProxyMode};

const FUTURE_TOLERANCE_MS: i64 = 300_000;
const COLLECTION_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) enum Seed<'a> {
    Domain(&'a str),
    Network(IpNet),
}

impl Seed<'_> {
    fn query(&self, kind: SourceKind) -> String {
        match self {
            Self::Domain(suffix) => domain_query(kind, suffix),
            Self::Network(net) => match kind {
                SourceKind::Hunter | SourceKind::Fofa => format!("ip=\"{net}\""),
                SourceKind::Quake => format!("ip:\"{net}\""),
                SourceKind::Shodan => format!("net:{net}"),
            },
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Collection {
    pub names: BTreeSet<String>,
    /// 每个数据源的结果摘要（状态、额度、页数）。
    pub sources: Vec<Value>,
    pub fetched: usize,
    /// 因页数/额度上限被截断。
    pub truncated: bool,
}

pub(crate) struct Options<'a> {
    pub reserve: i64,
    pub max_pages: u32,
    pub max_names: usize,
    pub excluded_networks: &'a [IpNet],
}

fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|float| float.floor() as i64)),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// 账号剩余额度的约束值；`None` = 未知，`Some(i64::MAX)` = 平台声明不限量。
pub(crate) fn remaining_quota(kind: SourceKind, capabilities: &Value) -> Option<i64> {
    let get = |key: &str| capabilities.get(key).and_then(number);
    match kind {
        // 权益积分；-1 = 无限制（官方《账号信息》）。
        SourceKind::Hunter => match get("rest_equity_point") {
            Some(-1) => Some(i64::MAX),
            value => value.filter(|v| *v >= 0),
        },
        SourceKind::Quake => {
            let credit = get("credit").filter(|v| *v >= 0)?;
            Some(credit.saturating_add(get("persistent_credit").filter(|v| *v >= 0).unwrap_or(0)))
        }
        SourceKind::Fofa => [get("remain_api_query"), get("fofa_point")]
            .into_iter()
            .flatten()
            .filter(|v| *v >= 0)
            .min(),
        SourceKind::Shodan => get("query_credits").filter(|v| *v >= 0),
    }
}

/// 平台域名查询串（子域名都应命中，不带本地残余过滤）。
pub(crate) fn domain_query(kind: SourceKind, suffix: &str) -> String {
    match kind {
        SourceKind::Hunter | SourceKind::Fofa => format!("domain=\"{suffix}\""),
        SourceKind::Quake => format!("domain:\"{suffix}\""),
        SourceKind::Shodan => format!("hostname:{suffix}"),
    }
}

fn skipped(source: &Source, reason: &str, remaining: Option<i64>) -> Value {
    json!({"source_id": source.id, "name": source.name, "kind": source.kind.as_str(),
           "status": "skipped", "reason": reason, "remaining": remaining.filter(|v| *v != i64::MAX)})
}

fn failed(source: &Source, code: &str) -> Value {
    json!({"source_id": source.id, "name": source.name, "kind": source.kind.as_str(),
           "status": "error", "error_code": code})
}

fn page_size(source: &Source, adapter: &Adapter, budget: i64) -> Option<u32> {
    let capabilities = adapter.capabilities();
    if source.kind == SourceKind::Shodan {
        return Some(capabilities.max_page_size);
    }
    let budget = u32::try_from(budget.clamp(0, i64::from(u32::MAX))).unwrap_or(u32::MAX);
    let desired = source.page_size.min(capabilities.max_page_size).min(budget);
    match capabilities.page_size_choices {
        Some(choices) => choices
            .iter()
            .copied()
            .filter(|choice| *choice <= desired)
            .max(),
        None => (desired > 0).then_some(desired),
    }
}

fn page_cost(kind: SourceKind, size: u32) -> i64 {
    match kind {
        // The API always returns up to 100 results for one query credit.
        SourceKind::Shodan => 1,
        _ => i64::from(size),
    }
}

fn insert_name(names: &mut BTreeSet<String>, seed: &Seed<'_>, raw: &str, limit: usize) {
    if names.len() >= limit {
        return;
    }
    if let Ok(name) = crate::dns::canonical_scan_domain(raw)
        && name.parse::<IpAddr>().is_err()
        && match seed {
            Seed::Domain(suffix) => crate::domain_scope::config::within(&name, suffix),
            Seed::Network(_) => true,
        }
    {
        names.insert(name);
    }
}

fn record_names(
    names: &mut BTreeSet<String>,
    seed: &Seed<'_>,
    raw: &Value,
    normalized: super::model::NormalizedRecord,
    options: &Options<'_>,
) {
    let Ok(ip) = normalized.ip.parse::<IpAddr>() else {
        return;
    };
    if matches!(seed, Seed::Network(net) if !net.contains(&ip))
        || options
            .excluded_networks
            .iter()
            .any(|net| net.contains(&ip))
    {
        return;
    }
    let mut insert = |value: &str| insert_name(names, seed, value, options.max_names);
    if let Some(domain) = normalized.domain.as_deref() {
        insert(domain);
    }
    for host in ["hostnames", "domains"]
        .into_iter()
        .filter_map(|key| raw.get(key).and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
    {
        insert(host);
    }
    for address in ["url", "host", "hostname"]
        .into_iter()
        .filter_map(|key| raw.get(key).and_then(Value::as_str))
        .chain(raw.pointer("/service/http/host").and_then(Value::as_str))
    {
        if let Ok(url) = reqwest::Url::parse(address)
            && let Some(host) = url.host_str()
        {
            insert(host);
            continue;
        }
        insert(address.split([':', '/']).next().unwrap_or_default());
    }
    if let Some(cn) = raw.pointer("/ssl/cert/subject/CN").and_then(Value::as_str) {
        insert(cn);
    }
    for field in ["cert.subject.cn", "cert.domain"] {
        if let Some(value) = raw[field].as_str() {
            insert(value);
        }
    }
    for san in raw
        .pointer("/ssl/cert/extensions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|extension| extension["name"] == "subjectAltName")
        .filter_map(|extension| extension["data"].as_str())
        .flat_map(|data| data.split(','))
        .filter_map(|value| value.trim().strip_prefix("DNS:"))
    {
        insert(san);
    }
    for pem in [raw.get("ssl_certificate"), raw.pointer("/service/cert")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|pem| pem.len() <= 64 * 1024 && pem.starts_with("-----BEGIN CERTIFICATE-----"))
    {
        if let Ok(cert) = openssl::x509::X509::from_pem(pem.as_bytes())
            && let Some(sans) = cert.subject_alt_names()
        {
            for san in sans.iter().filter_map(|san| san.dnsname()) {
                insert(san);
            }
        }
    }
}

async fn query_source(
    encrypt_key: &str,
    network_proxy: &GlobalProxyState,
    source: &Source,
    seed: &Seed<'_>,
    options: &Options<'_>,
    collection: &mut Collection,
) -> Value {
    let reserve = options.reserve;
    let credential =
        match storage::decrypt_json(source.credential_ciphertext.as_deref(), encrypt_key) {
            Ok(Some(credential)) => credential,
            _ => return failed(source, "credential_missing"),
        };
    let local_proxy = ProxyConfig {
        mode: source
            .proxy_mode
            .parse::<ProxyMode>()
            .unwrap_or(ProxyMode::System),
        url: storage::decrypt_json(source.proxy_ciphertext.as_deref(), encrypt_key)
            .ok()
            .flatten()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
    };
    let proxy = match network_proxy.resolve(&local_proxy).await {
        Ok(proxy) => proxy,
        Err(error) => return failed(source, error.code),
    };
    let client = match adapters::http_client(
        &proxy,
        Duration::from_secs(u64::from(source.timeout_seconds)),
    ) {
        Ok(client) => client,
        Err(error) => return failed(source, error.code),
    };
    let adapter = Adapter::for_kind(source.kind);

    // 先取最新额度（免费接口）；失败即不查询，避免在未知额度下消耗。
    let probed = match adapter.probe(&client, &credential).await {
        Ok(raw) => storage::public_capabilities(source.kind, &raw),
        Err(error) => return failed(source, error.code),
    };
    let Some(remaining) = remaining_quota(source.kind, &probed) else {
        return skipped(source, "quota_unknown", None);
    };
    let mut spendable = remaining.saturating_sub(reserve);
    if spendable <= 0 {
        return skipped(source, "quota_reserved", Some(remaining));
    }

    let query = PlatformQuery {
        text: seed.query(source.kind),
        residual: None,
        version_ignored: false,
    };
    let fields = FieldSelection {
        domain: true,
        service: false,
        tech: false,
        title: false,
        banner: false,
    };
    let Some(size) = page_size(source, &adapter, spendable) else {
        return skipped(source, "quota_reserved", Some(remaining));
    };
    // Keep size fixed across pages. The adapters calculate offsets from it.
    let cost = page_cost(source.kind, size);
    let pages = options.max_pages.min(source.max_pages);
    let mut fields_for_names = match source.kind {
        SourceKind::Hunter => Some(
            ["ip", "port", "domain", "url", "ssl_certificate"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        ),
        SourceKind::Fofa => {
            let mut selected = adapters::fofa::basic_fields(&fields);
            selected.extend(["cert.subject.cn".into(), "cert.domain".into()]);
            Some(selected)
        }
        SourceKind::Quake => {
            let mut selected: Vec<String> = adapters::quake::BASIC_INCLUDE
                .iter()
                .map(|name| (*name).into())
                .collect();
            if adapters::quake::advanced_membership(&probed) {
                selected.push("service.cert".into());
            }
            Some(selected)
        }
        SourceKind::Shodan => Some(
            ["ip_str", "port", "hostnames", "domains", "ssl.cert"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        ),
    };
    let pause = Duration::from_secs_f64(1.0 / source.rate_limit_qps.clamp(0.1, 10.0));
    let now_ms = chrono::Utc::now().timestamp_millis();
    let (mut fetched, mut done, mut error_code, mut cut) = (0usize, 0u32, None::<String>, false);
    for index in 0..pages {
        if spendable < cost || collection.names.len() >= options.max_names {
            cut = true;
            break;
        }
        if index > 0 {
            tokio::time::sleep(pause).await;
        }
        let mut request = SearchRequest {
            query: &query,
            page: PageRequest { index, size },
            window_days: None,
            fields: &fields,
            single_ip: None,
            field_override: fields_for_names.clone(),
        };
        spendable -= cost;
        let mut result = adapter.search(&client, &credential, &request).await;
        // Some FOFA plans only permit the basic fields.
        if source.kind == SourceKind::Fofa
            && fields_for_names
                .as_ref()
                .is_some_and(|fields| fields.iter().any(|field| field == "cert.subject.cn"))
            && result
                .as_ref()
                .is_err_and(|error| matches!(error.code, "query_rejected" | "field_permission"))
            && spendable >= cost
        {
            spendable -= cost;
            tokio::time::sleep(pause).await;
            fields_for_names = Some(adapters::fofa::basic_fields(&fields));
            request.field_override = fields_for_names.clone();
            result = adapter.search(&client, &credential, &request).await;
        }
        let page = match result {
            Ok(page) => page,
            Err(error) => {
                error_code = Some(error.code.to_owned());
                break;
            }
        };
        done += 1;
        let count = page.records.len();
        fetched += count;
        for raw in &page.records {
            if let Some(record) = adapter.normalize(raw, &fields, now_ms, FUTURE_TOLERANCE_MS) {
                record_names(&mut collection.names, seed, raw, record, options);
            }
        }
        if collection.names.len() >= options.max_names {
            cut = true;
            break;
        }
        if count < size as usize {
            break;
        }
        cut = index + 1 == pages;
    }
    collection.fetched += fetched;
    collection.truncated |= cut;
    json!({
        "source_id": source.id, "name": source.name, "kind": source.kind.as_str(),
        "status": match (&error_code, done) { (Some(_), 0) => "error", (Some(_), _) => "partial", _ => "completed" },
        "error_code": error_code, "pages": done, "fetched": fetched, "page_size": size,
        "remaining": (remaining != i64::MAX).then_some(remaining), "reserve": reserve,
    })
}

/// 向全部启用且有凭据的数据源查询 `suffix` 下的名称。
pub(crate) async fn collect_domains(
    pool: &Pool,
    encrypt_key: &str,
    network_proxy: &GlobalProxyState,
    seed: &Seed<'_>,
    options: &Options<'_>,
) -> Result<Collection, String> {
    let sources = storage::list_sources(pool)
        .await
        .map_err(|error| error.to_string())?;
    let mut collection = Collection::default();
    let deadline = Instant::now() + COLLECTION_TIMEOUT;
    for source in sources
        .iter()
        .filter(|source| source.enabled && source.credential_ciphertext.is_some())
    {
        if collection.names.len() >= options.max_names {
            collection.truncated = true;
            break;
        }
        let report = tokio::time::timeout_at(deadline, async {
            // Serialize budget checks and searches for the same configured data source.
            let mut connection = pool.get().await.map_err(|_| "storage_unavailable")?;
            let tx = connection.transaction().await.map_err(|_| "storage_unavailable")?;
            let id = source.id.to_string();
            let locked: bool = tx
                .query_one("SELECT pg_try_advisory_xact_lock(hashtextextended('domain_federation:' || $1, 0))", &[&id])
                .await
                .map_err(|_| "storage_unavailable")?
                .get(0);
            if !locked {
                return Ok(skipped(source, "source_busy", None));
            }
            let report = query_source(encrypt_key, network_proxy, source, seed, options, &mut collection).await;
            tx.commit().await.map_err(|_| "storage_unavailable")?;
            Ok::<_, &'static str>(report)
        }).await;
        let report = match report {
            Ok(Ok(report)) => report,
            Ok(Err(code)) => failed(source, code),
            Err(_) => {
                collection.truncated = true;
                collection.sources.push(failed(source, "timeout"));
                break;
            }
        };
        collection.sources.push(report);
    }
    Ok(collection)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_quota_follows_each_platform() {
        let q = |kind, value: Value| remaining_quota(kind, &value);
        assert_eq!(
            q(SourceKind::Hunter, json!({"rest_equity_point": 340})),
            Some(340)
        );
        assert_eq!(
            q(SourceKind::Hunter, json!({"rest_equity_point": -1})),
            Some(i64::MAX)
        );
        assert_eq!(
            q(SourceKind::Hunter, json!({"rest_equity_point": -2})),
            None
        );
        assert_eq!(q(SourceKind::Hunter, json!({"rest_free_point": 500})), None);
        assert_eq!(
            q(
                SourceKind::Quake,
                json!({"credit": 80, "persistent_credit": 50})
            ),
            Some(130)
        );
        assert_eq!(q(SourceKind::Quake, json!({"persistent_credit": 50})), None);
        assert_eq!(
            q(
                SourceKind::Fofa,
                json!({"remain_api_query": 900, "fofa_point": 40})
            ),
            Some(40),
            "the scarcer FOFA balance binds"
        );
        assert_eq!(
            q(SourceKind::Fofa, json!({"remain_api_query": "12"})),
            Some(12)
        );
        assert_eq!(
            q(SourceKind::Shodan, json!({"query_credits": 100})),
            Some(100)
        );
        assert_eq!(q(SourceKind::Shodan, json!({})), None);
        assert_eq!(q(SourceKind::Shodan, Value::Null), None);
    }

    #[test]
    fn platform_queries_match_subdomains_without_a_residual_filter() {
        assert_eq!(
            domain_query(SourceKind::Hunter, "example.com"),
            "domain=\"example.com\""
        );
        assert_eq!(
            domain_query(SourceKind::Quake, "example.com"),
            "domain:\"example.com\""
        );
        assert_eq!(
            domain_query(SourceKind::Fofa, "example.com"),
            "domain=\"example.com\""
        );
        assert_eq!(
            domain_query(SourceKind::Shodan, "example.com"),
            "hostname:example.com"
        );
        let network = Seed::Network("203.0.113.0/24".parse().unwrap());
        assert_eq!(network.query(SourceKind::Hunter), "ip=\"203.0.113.0/24\"");
        assert_eq!(network.query(SourceKind::Fofa), "ip=\"203.0.113.0/24\"");
        assert_eq!(network.query(SourceKind::Quake), "ip:\"203.0.113.0/24\"");
        assert_eq!(network.query(SourceKind::Shodan), "net:203.0.113.0/24");
    }

    #[test]
    fn collects_certificate_and_host_names_with_seed_boundaries() {
        let raw = json!({
            "ip_str": "203.0.113.24", "port": 443, "domains": ["example.com"],
            "hostnames": ["WWW.example.com.", "unrelated.net", "falseexample.com"],
            "ssl": {"cert": {
                "subject": {"CN": "tls.example.com"},
                "extensions": [{"name": "subjectAltName", "data": "DNS:api.example.com, DNS:*.example.com, DNS:203.0.113.24"}]
            }}
        });
        let record = Adapter::for_kind(SourceKind::Shodan)
            .normalize(
                &raw,
                &FieldSelection {
                    domain: true,
                    ..FieldSelection::default()
                },
                1000,
                0,
            )
            .unwrap();
        let mut names = BTreeSet::new();
        let options = Options {
            reserve: 100,
            max_pages: 3,
            max_names: 10,
            excluded_networks: &[],
        };
        record_names(
            &mut names,
            &Seed::Domain("example.com"),
            &raw,
            record.clone(),
            &options,
        );
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            [
                "api.example.com",
                "example.com",
                "tls.example.com",
                "www.example.com"
            ]
        );

        let mut names = BTreeSet::new();
        let net = Seed::Network("203.0.113.128/25".parse().unwrap());
        record_names(&mut names, &net, &raw, record.clone(), &options);
        assert!(names.is_empty());
        let net = Seed::Network("203.0.113.0/24".parse().unwrap());
        let excluded = Options {
            excluded_networks: &["203.0.113.0/27".parse().unwrap()],
            ..options
        };
        record_names(&mut names, &net, &raw, record.clone(), &excluded);
        assert!(names.is_empty());
        record_names(&mut names, &net, &raw, record, &options);
        assert!(names.contains("unrelated.net"));
    }

    #[test]
    fn page_size_never_exceeds_the_spendable_budget() {
        let source = |page_size| Source {
            id: uuid::Uuid::nil(),
            kind: SourceKind::Hunter,
            name: "h".into(),
            enabled: true,
            credential_ciphertext: None,
            proxy_mode: "system".into(),
            proxy_ciphertext: None,
            fields: vec![],
            pagination_mode: Default::default(),
            page_size,
            max_pages: 5,
            window_mode: Default::default(),
            window_days: 30,
            timeout_seconds: 30,
            rate_limit_qps: 0.5,
            detected_capabilities: None,
            revision: 1,
        };
        let hunter = Adapter::for_kind(SourceKind::Hunter);
        assert_eq!(page_size(&source(100), &hunter, 10_000), Some(100));
        assert_eq!(
            page_size(&source(100), &hunter, 60),
            Some(50),
            "Hunter only offers 1/10/50/100"
        );
        assert_eq!(page_size(&source(100), &hunter, 3), Some(1));
        assert_eq!(page_size(&source(100), &hunter, 0), None);
        let shodan = Adapter::for_kind(SourceKind::Shodan);
        let mut fixed = source(100);
        fixed.kind = SourceKind::Shodan;
        assert_eq!(page_size(&fixed, &shodan, 7), Some(100));
        assert_eq!(page_cost(fixed.kind, 100), 1);
    }
}
