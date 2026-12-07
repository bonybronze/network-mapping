//! Active enumeration modules (`bruteforce`, `permutation`). They do not query
//! DNS themselves: a module run turns a wordlist or generated names into
//! `dns_enum` scanner tasks, and the scheduler later reconciles each finished
//! task's hits into assets (see `scheduler::reconcile_enumeration`).
//! Both modules only target names under the scope's suffixes and require the
//! owner's written authorization (`active.authorized`).
use super::config::{ActiveEnumeration, ScopeConfig};
use super::scheduler::{insert_execution, scanner_available};
use super::store::Scope;
use super::{MODULE_BRUTEFORCE, MODULE_PERMUTATION, MODULE_REVERSE_PTR, TASK_STRATEGY};
use crate::elasticsearch::ElasticsearchService;
use crate::scan_control::creation::build_scan_plan;
use deadpool_postgres::Pool;
use ipnet::IpNet;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const BUILTIN_WORDLIST: &str = include_str!("../../source/wordlists/subdomains-small.txt");
pub const MAX_WORDLIST_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_WORDLIST_LINES: usize = 2_000_000;
const WORDS_PER_TASK: usize = 2_000;
const NAMES_PER_TASK: usize = 2_000;
const PROBES: u64 = 3;
const RECORD_TYPES: [&str; 2] = ["A", "AAAA"];
const MAX_TASKS_PER_RUN: usize = 100;
/// Active enumeration tasks (pending or running) across all scopes.
const PERMUTATION_BASES: usize = 20_000;

/// Why a run could not create its tasks. `Retry` reasons are transient.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RunError {
    Paused,
    Retry(&'static str),
    Fail(&'static str),
    Storage(String),
}

impl From<tokio_postgres::Error> for RunError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<deadpool_postgres::PoolError> for RunError {
    fn from(error: deadpool_postgres::PoolError) -> Self {
        Self::Storage(error.to_string())
    }
}

pub(crate) fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Parses an uploaded wordlist: one label per line, `#` comments allowed;
/// lower-cased and de-duplicated in order. Any invalid line rejects the file.
pub fn parse_wordlist(content: &[u8]) -> Result<Vec<String>, String> {
    if content.len() > MAX_WORDLIST_BYTES {
        return Err("字典不能超过 20 MiB".into());
    }
    let text = std::str::from_utf8(content).map_err(|_| "字典必须是 UTF-8 文本".to_owned())?;
    let mut seen = BTreeSet::new();
    let mut words = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if index >= MAX_WORDLIST_LINES {
            return Err("字典不能超过 200 万行".into());
        }
        let word = line.to_ascii_lowercase();
        if !valid_label(&word) {
            return Err(format!("第 {} 行不是合法的 DNS 标签", index + 1));
        }
        if seen.insert(word.clone()) {
            words.push(word);
        }
    }
    if words.is_empty() {
        return Err("字典没有可用的标签".into());
    }
    Ok(words)
}

pub fn builtin_words() -> Vec<String> {
    parse_wordlist(BUILTIN_WORDLIST.as_bytes()).expect("built-in wordlist is valid")
}

pub(crate) async fn load_words(pool: &Pool, id: Option<Uuid>) -> Result<Vec<String>, RunError> {
    let Some(id) = id else {
        return Ok(builtin_words());
    };
    let row = pool
        .get()
        .await?
        .query_opt("SELECT content FROM discovery_wordlist WHERE id=$1", &[&id])
        .await?
        .ok_or(RunError::Fail("wordlist_missing"))?;
    parse_wordlist(&row.get::<_, Vec<u8>>(0)).map_err(|_| RunError::Fail("wordlist_invalid"))
}

const ENV_TOKENS: [&str; 10] = [
    "dev", "test", "stage", "staging", "uat", "qa", "beta", "prod", "old", "new",
];
const PREFIX_LABELS: [&str; 6] = ["dev", "test", "stage", "uat", "qa", "internal"];

/// Variants of known names: environment tokens joined with `-`, numeric
/// neighbours and environment sub-labels. Existing and excluded names are
/// dropped; the result is sorted and at most `limit` long.
pub fn permutations(
    config: &ScopeConfig,
    known: &[String],
    limit: usize,
    passive_roots: &[String],
) -> Vec<String> {
    let known_set: BTreeSet<&str> = known.iter().map(String::as_str).collect();
    let mut found = BTreeSet::new();
    'bases: for name in known {
        let Some(suffix) = config.matching_suffix(name) else {
            continue;
        };
        if name.len() <= suffix.len() || !super::modules::allows_active_name(name, passive_roots) {
            continue;
        }
        let sub = &name[..name.len() - suffix.len() - 1];
        let (first, rest) = sub.split_once('.').map_or((sub, ""), |(a, b)| (a, b));
        let tail = if rest.is_empty() {
            suffix.to_owned()
        } else {
            format!("{rest}.{suffix}")
        };
        let mut labels: Vec<String> = Vec::new();
        for token in ENV_TOKENS {
            if first != token {
                labels.push(format!("{token}-{first}"));
                labels.push(format!("{first}-{token}"));
            }
        }
        let stem = first.trim_end_matches(|c: char| c.is_ascii_digit());
        let digits = &first[stem.len()..];
        if let Ok(number) = digits.parse::<u32>() {
            let width = digits.len();
            for next in [number.saturating_sub(1), number + 1, number + 2] {
                if next != number {
                    labels.push(format!("{stem}{next:0width$}"));
                }
            }
        } else {
            labels.extend([
                format!("{first}1"),
                format!("{first}01"),
                format!("{first}2"),
            ]);
        }
        for label in labels {
            if valid_label(&label) {
                found.insert(format!("{label}.{tail}"));
            }
        }
        for prefix in PREFIX_LABELS {
            if !first.eq(prefix) {
                found.insert(format!("{prefix}.{name}"));
            }
        }
        if found.len() > limit * 2 {
            break 'bases;
        }
    }
    found
        .into_iter()
        .filter(|candidate| {
            !known_set.contains(candidate.as_str())
                && !config.excluded(candidate)
                && super::modules::allows_active_name(candidate, passive_roots)
                && candidate.len() <= 253
                && candidate.split('.').all(valid_label)
        })
        .take(limit)
        .collect()
}

/// One scanner task worth of enumeration work.
#[derive(Clone, Debug, PartialEq)]
pub struct EnumTask {
    pub parents: Vec<String>,
    /// The `dns_enum` object of the scan plan.
    pub options: Value,
    pub queries: u64,
}

fn enum_options(
    mode: &str,
    key: &str,
    items: &[String],
    active: &ActiveEnumeration,
) -> (Value, u64) {
    let queries = (items.len() as u64 + PROBES) * RECORD_TYPES.len() as u64;
    (
        json!({
            "mode": mode, key: items, "record_types": RECORD_TYPES,
            "wildcard_probes": PROBES, "max_qps": active.qps, "max_queries": queries,
        }),
        queries,
    )
}

/// Splits `items` into tasks within the run's query budget. Returns the tasks
/// and whether the budget (or the task cap) cut the list short.
fn chunk_tasks(
    parents: &[String],
    mode: &str,
    key: &str,
    items: &[String],
    per_task: usize,
    active: &ActiveEnumeration,
) -> (Vec<EnumTask>, bool) {
    let types = RECORD_TYPES.len() as u64;
    let overhead = PROBES * types;
    let mut remaining = active.max_queries_per_run;
    let mut tasks = Vec::new();
    for chunk in items.chunks(per_task) {
        if tasks.len() >= MAX_TASKS_PER_RUN || remaining <= overhead {
            return (tasks, true);
        }
        let take = chunk.len().min(((remaining - overhead) / types) as usize);
        if take == 0 {
            return (tasks, true);
        }
        let (options, queries) = enum_options(mode, key, &chunk[..take], active);
        remaining = remaining.saturating_sub(queries);
        tasks.push(EnumTask {
            parents: parents.to_vec(),
            options,
            queries,
        });
        if take < chunk.len() {
            return (tasks, true);
        }
    }
    (tasks, false)
}

pub fn plan_bruteforce(
    parent: &str,
    words: &[String],
    active: &ActiveEnumeration,
) -> (Vec<EnumTask>, bool) {
    chunk_tasks(
        &[parent.to_owned()],
        "bruteforce",
        "words",
        words,
        WORDS_PER_TASK,
        active,
    )
}

/// Groups candidate names under their most specific suffix, one task set each.
pub fn plan_names(
    config: &ScopeConfig,
    names: &[String],
    active: &ActiveEnumeration,
) -> (Vec<EnumTask>, bool) {
    let mut by_suffix: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for name in names {
        if let Some(suffix) = config.matching_suffix(name) {
            by_suffix.entry(suffix).or_default().push(name.clone());
        }
    }
    let mut tasks = Vec::new();
    let mut truncated = false;
    let mut budget = active.clone();
    for (suffix, group) in by_suffix {
        let (planned, cut) = chunk_tasks(
            &[suffix.to_owned()],
            "names",
            "names",
            &group,
            NAMES_PER_TASK,
            &budget,
        );
        let used: u64 = planned.iter().map(|task| task.queries).sum();
        budget.max_queries_per_run = budget.max_queries_per_run.saturating_sub(used);
        truncated |= cut;
        tasks.extend(planned);
        if tasks.len() >= MAX_TASKS_PER_RUN {
            return (tasks, true);
        }
    }
    (tasks, truncated)
}

/// Reverse zones are cut at /24 (IPv4) and /120 (IPv6) pieces; one task covers a few pieces.
const PTR_PIECES_PER_TASK: usize = 8;
const MIN_PTR_PREFIX_V6: u8 = 120;

/// `c.b.a.in-addr.arpa` / nibble `ip6.arpa` zone containing the whole network.
pub fn reverse_zone(net: &IpNet) -> String {
    match net {
        IpNet::V4(net) => {
            let o = net.network().octets();
            let keep = usize::from((net.prefix_len() / 8).min(3));
            let labels: Vec<String> = o[..keep].iter().rev().map(u8::to_string).collect();
            format!("{}.in-addr.arpa", labels.join("."))
        }
        IpNet::V6(net) => {
            let nibbles = usize::from(net.prefix_len() / 4);
            let hex = format!("{:032x}", u128::from(net.network()));
            let labels: Vec<String> = hex[..nibbles].chars().rev().map(String::from).collect();
            format!("{}.ip6.arpa", labels.join("."))
        }
    }
}

fn address_count(net: &IpNet) -> u64 {
    let bits = match net {
        IpNet::V4(net) => 32 - net.prefix_len(),
        IpNet::V6(net) => 128 - net.prefix_len(),
    };
    1u64 << bits
}

/// Seed networks cut into /24 (IPv4) or ≤/120 (IPv6) pieces; pieces inside an
/// excluded network are dropped. The flag is true when a network was skipped
/// (IPv6 wider than /120).
pub fn ptr_pieces(config: &ScopeConfig) -> (Vec<IpNet>, bool) {
    let mut pieces = BTreeSet::new();
    let mut skipped = false;
    for net in &config.networks {
        match net {
            IpNet::V4(v4) if v4.prefix_len() < 24 => {
                if let Ok(subnets) = v4.subnets(24) {
                    pieces.extend(subnets.map(IpNet::V4));
                }
            }
            IpNet::V6(v6) if v6.prefix_len() < MIN_PTR_PREFIX_V6 => {
                let _ = v6;
                skipped = true;
            }
            _ => {
                pieces.insert(*net);
            }
        }
    }
    let pieces = pieces
        .into_iter()
        .filter(|piece| !config.excluded_cidrs.iter().any(|ex| ex.contains(piece)))
        .collect();
    (pieces, skipped)
}

pub fn plan_ptr(config: &ScopeConfig, active: &ActiveEnumeration) -> (Vec<EnumTask>, bool) {
    let (pieces, mut truncated) = ptr_pieces(config);
    let mut remaining = active.max_queries_per_run;
    let mut tasks = Vec::new();
    for group in pieces.chunks(PTR_PIECES_PER_TASK) {
        let mut chosen: Vec<&IpNet> = Vec::new();
        let mut queries = 0;
        for piece in group {
            let count = address_count(piece);
            if count > remaining.saturating_sub(queries) {
                truncated = true;
                break;
            }
            queries += count;
            chosen.push(piece);
        }
        if chosen.is_empty() || tasks.len() >= MAX_TASKS_PER_RUN {
            return (tasks, true);
        }
        remaining -= queries;
        let parents: BTreeSet<String> = chosen.iter().map(|piece| reverse_zone(piece)).collect();
        tasks.push(EnumTask {
            parents: parents.into_iter().collect(),
            options: json!({
                "mode": "ptr", "cidrs": chosen.iter().map(|piece| piece.to_string()).collect::<Vec<_>>(),
                "record_types": RECORD_TYPES, "wildcard_probes": 1,
                "max_qps": active.qps, "max_queries": queries,
            }),
            queries,
        });
        if chosen.len() < group.len() {
            return (tasks, true);
        }
    }
    (tasks, truncated)
}

async fn load_scope(pool: &Pool, id: Uuid) -> Result<Scope, RunError> {
    let row = pool
        .get()
        .await?
        .query_opt(
            "SELECT * FROM domain_scope WHERE id=$1 AND deleted_at IS NULL AND enabled",
            &[&id],
        )
        .await?
        .ok_or(RunError::Fail("scope_deleted"))?;
    Scope::from_row(&row).map_err(|_| RunError::Fail("scope_invalid"))
}

/// Creates the scanner tasks of a run; all-or-nothing.
async fn create_tasks(
    pool: &Pool,
    scope: &Scope,
    module: &str,
    depth: u8,
    tasks: &[EnumTask],
) -> Result<usize, RunError> {
    if tasks.is_empty() {
        return Ok(0);
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let limits = super::runtime::read_from(&tx).await?;
    if !limits.enabled {
        return Err(RunError::Paused);
    }
    let resolvers: Option<Value> = tx
        .query_one(
            "SELECT domain_scope_resolvers($1::TEXT)",
            &[&scope.config.resolver_id],
        )
        .await?
        .get(0);
    let resolvers = resolvers.ok_or(RunError::Fail("resolver_unavailable"))?;
    let active: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM scan_task WHERE generation_strategy=$1 AND scan_profile='dns_enum'
               AND task_status IN ('pending','running')",
            &[&TASK_STRATEGY],
        )
        .await?
        .get(0);
    if active + tasks.len() as i64 > i64::from(limits.max_active_enum_tasks) {
        return Err(RunError::Retry("enum_queue_full"));
    }
    let base_plan = build_scan_plan("dns_enum").map_err(|_| RunError::Fail("plan_invalid"))?;
    if !scanner_available(
        &tx,
        "ipv4",
        "dns_enum",
        &base_plan,
        &resolvers,
        scope.owner_id,
    )
    .await?
    {
        return Err(RunError::Retry("no_enum_scanner"));
    }
    let metadata = json!({"domain_scope": {
        "scope_id": scope.id, "revision": scope.revision.to_string(), "stage": "enum",
        "module": module, "scope_name": scope.name,
    }});
    for task in tasks {
        let mut plan = base_plan.clone();
        plan["dns_enum"] = task.options.clone();
        let task_id = Uuid::now_v7().to_string();
        let id: i32 = tx
            .query_one(
                "INSERT INTO scan_task (
                     user_id, task_id, task_initiator, task_target, dns_targets, task_kind, task_port,
                     scan_profile, scan_plan, dns_resolvers, task_source, generation_strategy, generation_metadata, remarks
                 ) VALUES ($1,$2,'system',ARRAY[]::INET[],$3,'dns','53','dns_enum',$4,$5,'automatic',$6,$7,$8)
                 RETURNING id",
                &[&scope.owner_id, &task_id, &task.parents, &plan, &resolvers, &TASK_STRATEGY,
                  &metadata, &format!("域名发现范围「{}」主动枚举（{module}）", scope.name)],
            )
            .await?
            .get(0);
        insert_execution(&tx, id).await?;
        tx.execute(
            "INSERT INTO domain_scope_task (task_id, scope_id, stage, domains, module, depth)
             VALUES ($1,$2,'enum',$3,$4,$5)",
            &[&id, &scope.id, &task.parents, &module, &i16::from(depth)],
        )
        .await?;
    }
    super::scheduler::system_audit(
        &tx,
        "domain_scope.enum_tasks",
        &scope.id.to_string(),
        json!({"module": module, "tasks": tasks.len(),
               "queries": tasks.iter().map(|task| task.queries).sum::<u64>()}),
    )
    .await?;
    tx.commit().await?;
    Ok(tasks.len())
}

/// Executes one module job: generate work, create scanner tasks, summarise.
pub(crate) async fn run(
    pool: &Pool,
    es: &ElasticsearchService,
    module: &str,
    seed: &str,
    scope_id: Uuid,
) -> Result<Value, RunError> {
    let scope = load_scope(pool, scope_id).await?;
    let config = &scope.config;
    if !config.active.authorized || !config.modules.get(module).is_some_and(|m| m.enabled) {
        return Err(RunError::Fail("active_modules_disabled"));
    }
    let (tasks, truncated, candidates, depth) = match module {
        MODULE_BRUTEFORCE => {
            let passive_roots = super::modules::passive_roots(&pool.get().await?, scope.id).await?;
            if config.matching_suffix(seed) != Some(seed) {
                return Err(RunError::Fail("seed_outside_scope"));
            }
            if !super::modules::allows_active_name(seed, &passive_roots) {
                return Ok(json!({"skipped": "passive_root"}));
            }
            let mut words = load_words(pool, config.active.wordlist_id).await?;
            if !passive_roots.is_empty() {
                words.retain(|word| {
                    super::modules::allows_active_name(&format!("{word}.{seed}"), &passive_roots)
                });
            }
            let (tasks, cut) = plan_bruteforce(seed, &words, &config.active);
            (tasks, cut, words.len(), 0)
        }
        MODULE_PERMUTATION => {
            let passive_roots = super::modules::passive_roots(&pool.get().await?, scope.id).await?;
            let mut known = Vec::new();
            let mut after: Option<String> = None;
            loop {
                let page = es
                    .feedback_origins(scope.id, 6, after.as_deref(), 1_000)
                    .await
                    .map_err(RunError::Storage)?;
                after = page.last().map(|(domain, _)| domain.clone());
                let done = page.len() < 1_000;
                known.extend(page.into_iter().map(|(domain, _)| domain));
                if done || known.len() >= PERMUTATION_BASES {
                    break;
                }
            }
            let limit = (config.active.max_queries_per_run / RECORD_TYPES.len() as u64) as usize;
            let names = permutations(config, &known, limit, &passive_roots);
            let (tasks, cut) = plan_names(config, &names, &config.active);
            (tasks, cut, names.len(), 1)
        }
        MODULE_REVERSE_PTR => {
            if config.networks.is_empty() {
                return Err(RunError::Fail("no_seed_networks"));
            }
            let (tasks, cut) = plan_ptr(config, &config.active);
            let addresses = tasks.iter().map(|task| task.queries).sum::<u64>() as usize;
            (tasks, cut, addresses, 0)
        }
        _ => return Err(RunError::Fail("unknown_module")),
    };
    let queries: u64 = tasks.iter().map(|task| task.queries).sum();
    let created = create_tasks(pool, &scope, module, depth, &tasks).await?;
    Ok(json!({
        "candidates": candidates, "tasks": created, "queries": queries,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ScopeConfig {
        ScopeConfig {
            domains: ["example.com".into()].into(),
            excluded_domains: ["secret.example.com".into()].into(),
            ..Default::default()
        }
        .normalize()
        .unwrap()
    }

    #[test]
    fn wordlists_are_validated_and_deduplicated() {
        let words = parse_wordlist(b"# comment\nWWW\napi\n\nwww\ndev-1\n_dmarc\n").unwrap();
        assert_eq!(words, vec!["www", "api", "dev-1", "_dmarc"]);
        assert!(
            parse_wordlist(b"ok\nbad label\n")
                .unwrap_err()
                .contains("第 2 行")
        );
        assert!(parse_wordlist(b"-lead\n").is_err());
        assert!(parse_wordlist(b"# only comments\n").is_err());
        assert!(parse_wordlist(&[0xff, 0xfe]).is_err());
        assert!(parse_wordlist(format!("{}\n", "a".repeat(64)).as_bytes()).is_err());
    }

    #[test]
    fn the_builtin_wordlist_is_valid_and_sizeable() {
        let words = builtin_words();
        assert!(words.len() > 500, "{}", words.len());
        assert!(words.contains(&"www".to_owned()) && words.contains(&"staging".to_owned()));
    }

    #[test]
    fn permutations_mutate_labels_skip_known_and_excluded() {
        let config = config();
        let known = vec![
            "api.example.com".to_owned(),
            "web01.example.com".to_owned(),
            "dev-api.example.com".to_owned(),
            "example.com".to_owned(),
            "x.secret.example.com".to_owned(),
        ];
        let out = permutations(&config, &known, 10_000, &[]);
        assert!(out.contains(&"api-dev.example.com".to_owned()));
        assert!(out.contains(&"api1.example.com".to_owned()));
        assert!(
            out.contains(&"web02.example.com".to_owned()),
            "numeric neighbours keep width"
        );
        assert!(out.contains(&"web00.example.com".to_owned()));
        assert!(out.contains(&"test.api.example.com".to_owned()));
        assert!(
            !out.contains(&"dev-api.example.com".to_owned()),
            "known names are not re-asked"
        );
        assert!(
            out.iter().all(|name| !name.contains("secret.example.com")),
            "exclusions hold"
        );
        assert!(out.iter().all(|name| name.ends_with(".example.com")));
        assert!(permutations(&config, &known, 5, &[]).len() == 5);
    }

    #[test]
    fn bruteforce_chunks_respect_the_query_budget() {
        let active = ActiveEnumeration {
            max_queries_per_run: 5_000,
            qps: 50,
            ..Default::default()
        };
        let words: Vec<String> = (0..10_000).map(|i| format!("w{i}")).collect();
        let (tasks, truncated) = plan_bruteforce("example.com", &words, &active);
        assert!(truncated);
        let total: u64 = tasks.iter().map(|task| task.queries).sum();
        assert!(total <= 5_000, "{total}");
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].options["words"].as_array().unwrap().len(), 2_000);
        assert_eq!(tasks[1].options["words"].as_array().unwrap().len(), 494);
        assert_eq!(tasks[0].options["max_qps"], 50);
        assert_eq!(tasks[0].options["max_queries"], tasks[0].queries);
        assert_eq!(tasks[0].parents, vec!["example.com"]);
        let (all, truncated) =
            plan_bruteforce("example.com", &words[..10], &ActiveEnumeration::default());
        assert!(!truncated && all.len() == 1);
        assert_eq!(all[0].queries, (10 + 3) * 2);
    }

    #[test]
    fn plans_a_hundred_thousand_synthetic_dictionary_labels() {
        use std::fmt::Write as _;
        use std::time::Instant;

        let mut dictionary = String::new();
        for index in 0..100_000 {
            writeln!(&mut dictionary, "synthetic-{index:05}").unwrap();
        }
        let started = Instant::now();
        let words = parse_wordlist(dictionary.as_bytes()).unwrap();
        let parse_time = started.elapsed();
        assert_eq!(words.len(), 100_000);

        let defaults = ActiveEnumeration::default();
        let started = Instant::now();
        let (default_tasks, truncated) = plan_bruteforce("benchmark.test", &words, &defaults);
        let default_plan_time = started.elapsed();
        assert!(truncated);
        assert_eq!(default_tasks.len(), 50);
        assert_eq!(
            default_tasks.iter().map(|task| task.queries).sum::<u64>(),
            defaults.max_queries_per_run
        );
        assert_eq!(
            default_tasks[49].options["words"].as_array().unwrap().len(),
            1_850
        );

        let adjusted = ActiveEnumeration {
            max_queries_per_run: 200_300,
            ..defaults
        };
        let started = Instant::now();
        let (tasks, truncated) = plan_bruteforce("benchmark.test", &words, &adjusted);
        let full_plan_time = started.elapsed();
        assert!(!truncated);
        assert_eq!(tasks.len(), 50);
        assert_eq!(tasks.iter().map(|task| task.queries).sum::<u64>(), 200_300);
        assert!(
            tasks
                .iter()
                .flat_map(|task| task.options["words"].as_array().unwrap())
                .map(|word| word.as_str().unwrap())
                .eq(words.iter().map(String::as_str))
        );
        println!(
            "100000 labels: parse={parse_time:.1?}, default_plan={default_plan_time:.1?}, full_plan={full_plan_time:.1?}"
        );
    }

    #[test]
    fn name_tasks_group_by_the_most_specific_suffix() {
        let mut config = config();
        config.included_roots.insert("lab.example.com".into());
        let config = config.normalize().unwrap();
        let names = vec![
            "a.example.com".to_owned(),
            "b.lab.example.com".to_owned(),
            "outside.net".to_owned(),
        ];
        let (tasks, truncated) = plan_names(&config, &names, &ActiveEnumeration::default());
        assert!(!truncated);
        let parents: Vec<&str> = tasks.iter().map(|t| t.parents[0].as_str()).collect();
        assert_eq!(parents, vec!["example.com", "lab.example.com"]);
        assert_eq!(tasks[1].options["names"], json!(["b.lab.example.com"]));
        assert_eq!(tasks[0].options["mode"], "names");
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn enumeration_tasks_are_valid_only_while_authorized_and_enabled() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("enumeration_{}", Uuid::new_v4().simple());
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
        let result = async move {
            crate::db::init_database_table(&pool, init).await.unwrap();
            let client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO users(id,username,password,role) VALUES (42,'owner','unused',2)",
                )
                .await
                .unwrap();
            let mut config = ScopeConfig {
                mode: crate::domain_scope::config::Mode::Discover,
                domains: ["example.com".into()].into(),
                ..Default::default()
            };
            config.active.authorized = true;
            config.modules.bruteforce.enabled = true;
            let config = config.normalize().unwrap();
            let id = Uuid::now_v7();
            client
                .execute(
                    "INSERT INTO domain_scope (id,name,owner_id,config) VALUES ($1,'t',42,$2)",
                    &[&id, &json!(config)],
                )
                .await
                .unwrap();
            let metadata = json!({"domain_scope": {
                "scope_id": id, "revision": "1", "stage": "enum", "module": "bruteforce",
            }});
            let insert = |profile: &'static str, stage: &'static str| {
                let client = &client;
                let mut metadata = metadata.clone();
                metadata["domain_scope"]["stage"] = json!(stage);
                async move {
                    client
                        .query_one(
                            "INSERT INTO scan_task (user_id,task_id,task_initiator,task_target,dns_targets,task_kind,
                                 task_port,scan_profile,generation_strategy,generation_metadata)
                             VALUES (42,$1,'system',ARRAY[]::INET[],ARRAY['example.com'],'dns','53',$2,'domain_scope',$3)
                             RETURNING id",
                            &[&Uuid::now_v7().to_string(), &profile, &metadata],
                        )
                        .await
                        .unwrap()
                        .get::<_, i32>(0)
                }
            };
            let enabled = |task: i32| {
                let client = &client;
                async move {
                    client
                        .query_one(
                            "SELECT dns_scan_task_enabled(t) FROM scan_task t WHERE id=$1",
                            &[&task],
                        )
                        .await
                        .unwrap()
                        .get::<_, bool>(0)
                }
            };
            let enum_task = insert("dns_enum", "enum").await;
            let plain_dns = insert("dns_records", "dns").await;
            assert!(
                enabled(enum_task).await,
                "enumeration runs in discover mode once authorized"
            );
            assert!(
                !enabled(plain_dns).await,
                "ordinary DNS tasks still need a resolving mode"
            );
            let mislabelled = insert("dns_records", "enum").await;
            assert!(
                !enabled(mislabelled).await,
                "the enum stage requires the dns_enum profile"
            );
            client
                .execute(
                    "INSERT INTO domain_related_root (scope_id,root,status,passive_only)
                 VALUES ($1,'passive.example.com','auto_included',TRUE)",
                    &[&id],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE scan_task SET scan_plan = $2 WHERE id=$1",
                    &[&enum_task, &json!({"dns_enum": {"words": ["passive"]}})],
                )
                .await
                .unwrap();
            assert!(
                !enabled(enum_task).await,
                "queued work must respect a passive child of its seed"
            );
            client
                .execute(
                    "UPDATE scan_task SET scan_plan = $2 WHERE id=$1",
                    &[&enum_task, &json!({"dns_enum": {"words": ["notpassive"]}})],
                )
                .await
                .unwrap();
            assert!(
                enabled(enum_task).await,
                "the check respects DNS label boundaries"
            );
            for (patch, why) in [
                (
                    "jsonb_set(config, '{active,authorized}', 'false')",
                    "authorization withdrawn",
                ),
                (
                    "jsonb_set(config, '{modules,bruteforce,enabled}', 'false')",
                    "module switched off",
                ),
            ] {
                client
                    .execute(
                        &format!("UPDATE domain_scope SET config={patch} WHERE id=$1"),
                        &[&id],
                    )
                    .await
                    .unwrap();
                assert!(!enabled(enum_task).await, "{why}");
                client
                    .execute(
                        "UPDATE domain_scope SET config=$2 WHERE id=$1",
                        &[&id, &json!(config)],
                    )
                    .await
                    .unwrap();
            }
            client
                .execute(
                    "INSERT INTO runtime_configuration(namespace,document)
                     VALUES ('domain_discovery','{\"enabled\":false}')
                     ON CONFLICT (namespace) DO UPDATE SET document=EXCLUDED.document",
                    &[],
                )
                .await
                .unwrap();
            let scope = load_scope(&pool, id).await.unwrap();
            let (tasks, _) = plan_bruteforce("example.com", &["unused".into()], &config.active);
            assert_eq!(
                create_tasks(&pool, &scope, MODULE_BRUTEFORCE, 0, &tasks).await,
                Err(RunError::Paused),
                "a run already being planned may not create tasks after the global pause"
            );
            // Wordlists are unique by normalised content.
            client
                .execute(
                    "INSERT INTO discovery_wordlist (id,name,sha256,line_count,size_bytes,content)
                     VALUES ($1,'a','h',1,2,'\\x6161')",
                    &[&Uuid::now_v7()],
                )
                .await
                .unwrap();
            assert!(client
                .execute(
                    "INSERT INTO discovery_wordlist (id,name,sha256,line_count,size_bytes,content)
                     VALUES ($1,'b','h',1,2,'\\x6161')",
                    &[&Uuid::now_v7()],
                )
                .await
                .is_err());
        };
        let outcome = tokio::spawn(result).await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }

    #[test]
    fn reverse_zones_cover_their_networks() {
        let zone = |net: &str| reverse_zone(&net.parse().unwrap());
        assert_eq!(zone("203.0.113.0/24"), "113.0.203.in-addr.arpa");
        assert_eq!(zone("203.0.113.16/28"), "113.0.203.in-addr.arpa");
        // /120 keeps 30 nibbles: 2001:0db8 followed by 22 zero nibbles.
        assert_eq!(
            zone("2001:db8::/120"),
            format!("{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(22))
        );
    }

    #[test]
    fn ptr_plans_split_networks_respect_exclusions_and_budget() {
        let config = ScopeConfig {
            networks: vec![
                "203.0.112.0/23".parse().unwrap(),
                "198.51.100.64/28".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
            ],
            excluded_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            domains: ["example.com".into()].into(),
            ..Default::default()
        }
        .normalize()
        .unwrap();
        let (pieces, skipped) = ptr_pieces(&config);
        assert!(skipped, "an IPv6 /64 is too wide to sweep");
        let names: Vec<String> = pieces.iter().map(ToString::to_string).collect();
        assert_eq!(names, vec!["198.51.100.64/28", "203.0.112.0/24"]);

        let (tasks, truncated) = plan_ptr(&config, &ActiveEnumeration::default());
        assert!(truncated, "skipped networks are reported");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].queries, 16 + 256);
        assert_eq!(
            tasks[0].parents,
            vec!["100.51.198.in-addr.arpa", "112.0.203.in-addr.arpa"]
        );
        assert_eq!(tasks[0].options["mode"], "ptr");
        assert_eq!(tasks[0].options["max_queries"], 272);
        assert_eq!(
            tasks[0].options["cidrs"],
            json!(["198.51.100.64/28", "203.0.112.0/24"])
        );

        let tight = ActiveEnumeration {
            max_queries_per_run: 100,
            ..Default::default()
        };
        let (tasks, truncated) = plan_ptr(&config, &tight);
        assert!(truncated);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].queries, 16, "the /24 no longer fits the budget");
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn ptr_tasks_are_valid_only_for_reverse_zones_while_enabled() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("ptr_{}", Uuid::new_v4().simple());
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
        let result = async move {
            crate::db::init_database_table(&pool, init).await.unwrap();
            let client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO users(id,username,password,role) VALUES (42,'owner','unused',2)",
                )
                .await
                .unwrap();
            let mut config = ScopeConfig {
                networks: vec!["203.0.113.0/24".parse().unwrap()],
                ..Default::default()
            };
            config.active.authorized = true;
            config.modules.reverse_ptr.enabled = true;
            let config = config.normalize().unwrap();
            let id = Uuid::now_v7();
            client
                .execute(
                    "INSERT INTO domain_scope (id,name,owner_id,config) VALUES ($1,'t',42,$2)",
                    &[&id, &json!(config)],
                )
                .await
                .unwrap();
            let metadata = json!({"domain_scope": {"scope_id": id, "revision": "1",
                "stage": "enum", "module": "reverse_ptr"}});
            let insert = |zones: Vec<&'static str>| {
                let (client, metadata) = (&client, metadata.clone());
                async move {
                    let zones: Vec<String> = zones.into_iter().map(String::from).collect();
                    client
                        .query_one(
                            "INSERT INTO scan_task (user_id,task_id,task_initiator,task_target,dns_targets,task_kind,
                                 task_port,scan_profile,generation_strategy,generation_metadata)
                             VALUES (42,$1,'system',ARRAY[]::INET[],$2,'dns','53','dns_enum','domain_scope',$3)
                             RETURNING id",
                            &[&Uuid::now_v7().to_string(), &zones, &metadata],
                        )
                        .await
                        .unwrap()
                        .get::<_, i32>(0)
                }
            };
            let enabled = |task: i32| {
                let client = &client;
                async move {
                    client
                        .query_one(
                            "SELECT dns_scan_task_enabled(t) FROM scan_task t WHERE id=$1",
                            &[&task],
                        )
                        .await
                        .unwrap()
                        .get::<_, bool>(0)
                }
            };
            let ptr = insert(vec!["113.0.203.in-addr.arpa"]).await;
            let forward = insert(vec!["example.com"]).await;
            let mixed = insert(vec!["113.0.203.in-addr.arpa", "example.com"]).await;
            assert!(enabled(ptr).await);
            assert!(
                !enabled(forward).await,
                "PTR sweeps only target reverse zones"
            );
            assert!(!enabled(mixed).await);
            for patch in [
                "jsonb_set(config, '{modules,reverse_ptr,enabled}', 'false')",
                "jsonb_set(config, '{active,authorized}', 'false')",
                "jsonb_set(config, '{networks}', '[]')",
            ] {
                client
                    .execute(
                        &format!("UPDATE domain_scope SET config={patch} WHERE id=$1"),
                        &[&id],
                    )
                    .await
                    .unwrap();
                assert!(!enabled(ptr).await, "{patch}");
                client
                    .execute(
                        "UPDATE domain_scope SET config=$2 WHERE id=$1",
                        &[&id, &json!(config)],
                    )
                    .await
                    .unwrap();
                assert!(enabled(ptr).await, "restored after {patch}");
            }
        };
        let outcome = tokio::spawn(result).await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }
}
