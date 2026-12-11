use super::{Location, Policy, hash};
use crate::{
    config::AutomaticTargetConfig,
    maxmind::{GenerationIntel, MaxMindState},
};
use ipnet::IpNet;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_VISITS: usize = 200_000;
const MAX_BLOCKS: usize = 20_000;
const CHECKPOINT_STRIDE: usize = 16;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Catalogue {
    pub blocks: Vec<IpNet>,
    pub total_tasks: String,
    pub total_addresses: String,
    pub snapshot: String,
    pub data_versions: serde_json::Value,
    #[serde(skip)]
    pub task_count: u128,
    #[serde(skip)]
    task_checkpoints: Vec<u128>,
    #[serde(skip)]
    ipv4_blocks: usize,
    #[serde(skip)]
    ipv4_tasks: u128,
    #[serde(skip)]
    task_prefixes: [u8; 2],
}

pub(super) struct CatalogueView<'a> {
    catalogue: &'a Catalogue,
    pub blocks: &'a [IpNet],
    pub task_count: u128,
    base: u128,
}

pub(crate) fn intersect(a: IpNet, b: IpNet) -> Option<IpNet> {
    if a.contains(&b) {
        Some(b)
    } else if b.contains(&a) {
        Some(a)
    } else {
        None
    }
}

fn unique_roots(mut roots: Vec<IpNet>) -> Vec<IpNet> {
    roots.sort_by_key(|n| (n.network(), n.prefix_len()));
    let mut unique = Vec::<IpNet>::new();
    for root in roots {
        if unique.last().is_none_or(|n| !n.contains(&root)) {
            unique.push(root);
        }
    }
    unique
}

/// Both inputs are sorted, disjoint CIDRs. An overlap is always containment,
/// so advancing the more specific network cannot skip another intersection.
pub(super) fn intersect_sorted(left: &[IpNet], right: &[IpNet]) -> Vec<IpNet> {
    let (mut i, mut j) = (0, 0);
    let mut result = Vec::new();
    while let (Some(a), Some(b)) = (left.get(i), right.get(j)) {
        if let Some(net) = intersect(*a, *b) {
            result.push(net);
            match a.prefix_len().cmp(&b.prefix_len()) {
                std::cmp::Ordering::Greater => i += 1,
                std::cmp::Ordering::Less => j += 1,
                std::cmp::Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
            }
        } else if a.network() < b.network() {
            i += 1;
        } else {
            j += 1;
        }
    }
    result
}

pub(crate) fn split(net: IpNet) -> Option<[IpNet; 2]> {
    let bits = if net.addr().is_ipv4() { 32 } else { 128 };
    let prefix = net.prefix_len().checked_add(1)?;
    if prefix > bits {
        return None;
    }
    let first = IpNet::new(net.network(), prefix).ok()?;
    let second = match net.network() {
        IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) | (1 << (32 - prefix)))),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) | (1 << (128 - prefix)))),
    };
    Some([first, IpNet::new(second, prefix).ok()?])
}

fn location_matches(loc: &Location, intel: &GenerationIntel) -> bool {
    intel.country.as_deref() == Some(loc.country.as_str())
        && loc
            .region
            .as_ref()
            .is_none_or(|r| intel.region.as_ref() == Some(r))
        && loc.city_id.is_none_or(|id| intel.city_id == Some(id))
}

pub(crate) fn matches(policy: &Policy, intel: &GenerationIntel) -> bool {
    if (!policy.asns.is_empty() || !policy.excluded_asns.is_empty()) && intel.asn.is_none() {
        return false;
    }
    if (!policy.locations.is_empty() || !policy.excluded_locations.is_empty())
        && intel.country.is_none()
    {
        return false;
    }
    if policy.excluded_locations.iter().any(|l| {
        intel.country.as_deref() == Some(l.country.as_str())
            && ((l.region.is_some() && intel.region.is_none())
                || (l.city_id.is_some() && intel.city_id.is_none()))
    }) {
        return false;
    }
    (policy.asns.is_empty() || intel.asn.is_some_and(|a| policy.asns.contains(&a)))
        && (policy.locations.is_empty()
            || policy.locations.iter().any(|l| location_matches(l, intel)))
        && !intel.asn.is_some_and(|a| policy.excluded_asns.contains(&a))
        && !policy
            .excluded_locations
            .iter()
            .any(|l| location_matches(l, intel))
}

pub(crate) fn compile(
    policy: &Policy,
    global: &AutomaticTargetConfig,
    maxmind: &MaxMindState,
) -> Result<Catalogue, String> {
    let versions = maxmind.generation_versions(policy)?;
    let candidates = if policy.asns.is_empty() {
        None
    } else {
        Some(maxmind.generation_asn_networks(&policy.asns, &policy.excluded_asns)?)
    };
    compile_with_candidates(
        policy,
        global,
        versions,
        candidates.as_deref(),
        |ip, filters| maxmind.generation_lookup(ip, filters),
    )
}

#[cfg(test)]
pub(crate) fn compile_with(
    policy: &Policy,
    global: &AutomaticTargetConfig,
    versions: serde_json::Value,
    mut locate: impl FnMut(IpAddr) -> Result<GenerationIntel, String>,
) -> Result<Catalogue, String> {
    compile_with_candidates(policy, global, versions, None, |ip, _| locate(ip))
}

pub(super) fn compile_with_candidates(
    policy: &Policy,
    global: &AutomaticTargetConfig,
    versions: serde_json::Value,
    asn_networks: Option<&[IpNet]>,
    mut locate: impl FnMut(IpAddr, &Policy) -> Result<GenerationIntel, String>,
) -> Result<Catalogue, String> {
    if policy.cidrs.is_empty() && policy.asns.is_empty() {
        return Err("目标网段和包含 ASN 至少填写一项".into());
    }
    let parse = |values: &[String]| {
        values
            .iter()
            .map(|s| {
                s.parse::<IpNet>()
                    .map(|n| n.trunc())
                    .map_err(|_| "授权范围格式无效".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let allowed = unique_roots(
        parse(&global.authorized_cidrs)?
            .into_iter()
            .chain(parse(&global.ipv6_authorized_cidrs)?)
            .collect::<Vec<_>>(),
    );
    let requested = if policy.cidrs.is_empty() {
        allowed.clone()
    } else {
        unique_roots(parse(&policy.cidrs)?)
    };
    let mut excluded = parse(&global.excluded_cidrs)?;
    excluded.extend(parse(&global.ipv6_excluded_cidrs)?);
    excluded.extend(parse(&policy.excluded_cidrs)?);
    for cidr in ["0.0.0.0/8", "::ffff:0:0/96"] {
        excluded.push(cidr.parse().expect("constant network"));
    }
    // Keep adjacent authorization entries separate: dispatch requires every
    // task to fit inside one configured authorization CIDR.
    let mut roots = intersect_sorted(&requested, &allowed);
    let mut filters = policy.clone();
    if let Some(networks) = asn_networks {
        roots = intersect_sorted(&roots, &unique_roots(networks.to_vec()));
        // The index already applied both ASN filters. Do not split these exact
        // unions again on record boundaries that differ only in organization.
        filters.asns.clear();
        filters.excluded_asns.clear();
    }
    let mut stack = roots;
    let mut blocks = vec![];
    let mut visits = 0;
    while let Some(net) = stack.pop() {
        visits += 1;
        if visits > MAX_VISITS {
            return Err("所选目标范围的边界访问超过 200000 次，请缩小目标网段或地理条件".into());
        }
        if excluded.iter().any(|x| x.contains(&net)) {
            continue;
        }
        let mut divide = excluded.iter().any(|x| net.contains(x));
        let intel = locate(net.network(), &filters)?;
        divide |= intel.coverage.iter().any(|c| !c.contains(&net));
        if divide {
            if let Some(children) = split(net) {
                stack.extend(children);
                continue;
            }
            return Err("目标数据网段边界无效".into());
        }
        if matches(&filters, &intel) {
            if blocks.len() >= MAX_BLOCKS {
                return Err("所选目标范围超过 20000 个结果网段，请缩小目标网段或地理条件".into());
            }
            blocks.push(net);
        }
    }
    Catalogue::build(blocks, policy, versions)
}

pub(crate) fn size(net: IpNet) -> Result<u128, String> {
    let bits = if net.addr().is_ipv4() { 32 } else { 128 };
    1_u128
        .checked_shl(u32::from(bits - net.prefix_len()))
        .ok_or_else(|| "目标地址空间超出范围".into())
}

fn subnets(net: IpNet, policy: &Policy) -> Result<u128, String> {
    let prefix = if net.addr().is_ipv4() {
        policy.ipv4_task_prefix
    } else {
        policy.ipv6_task_prefix
    };
    1_u128
        .checked_shl(u32::from(prefix.saturating_sub(net.prefix_len())))
        .ok_or_else(|| "目标任务空间超出范围".into())
}

impl Catalogue {
    pub(super) fn build(
        mut blocks: Vec<IpNet>,
        policy: &Policy,
        versions: serde_json::Value,
    ) -> Result<Self, String> {
        blocks.sort_by_key(|n| (n.network(), n.prefix_len()));
        let (mut count, mut addresses) = (0_u128, 0_u128);
        let (mut ipv4_blocks, mut ipv4_tasks) = (0, 0);
        let mut checkpoints = Vec::with_capacity(blocks.len().div_ceil(CHECKPOINT_STRIDE));
        for (position, block) in blocks.iter().enumerate() {
            count = count
                .checked_add(subnets(*block, policy)?)
                .ok_or("目标任务空间超出范围")?;
            addresses = addresses
                .checked_add(size(*block)?)
                .ok_or("目标地址空间超出范围")?;
            if block.addr().is_ipv4() {
                ipv4_blocks += 1;
                ipv4_tasks = count;
            }
            if (position + 1) % CHECKPOINT_STRIDE == 0 || position + 1 == blocks.len() {
                checkpoints.push(count);
            }
        }
        let snapshot = hash(&(
            &blocks,
            &versions,
            policy.ipv4_task_prefix,
            policy.ipv6_task_prefix,
        ));
        Ok(Self {
            blocks,
            total_tasks: count.to_string(),
            total_addresses: addresses.to_string(),
            snapshot,
            data_versions: versions,
            task_count: count,
            task_checkpoints: checkpoints,
            ipv4_blocks,
            ipv4_tasks,
            task_prefixes: [policy.ipv4_task_prefix, policy.ipv6_task_prefix],
        })
    }

    pub(super) fn index_bytes(&self) -> usize {
        self.task_checkpoints.capacity() * std::mem::size_of::<u128>()
    }

    pub(super) fn family(&self, ipv4: bool) -> CatalogueView<'_> {
        if ipv4 {
            CatalogueView {
                catalogue: self,
                blocks: &self.blocks[..self.ipv4_blocks],
                task_count: self.ipv4_tasks,
                base: 0,
            }
        } else {
            CatalogueView {
                catalogue: self,
                blocks: &self.blocks[self.ipv4_blocks..],
                task_count: self.task_count - self.ipv4_tasks,
                base: self.ipv4_tasks,
            }
        }
    }

    pub(crate) fn target(&self, policy: &Policy, mut index: u128) -> Result<IpNet, String> {
        if self.task_prefixes != [policy.ipv4_task_prefix, policy.ipv6_task_prefix] {
            return Err("目录任务前缀与策略不一致".into());
        }
        if index >= self.task_count {
            return Err("目标游标超出范围".into());
        }
        let checkpoint = self.task_checkpoints.partition_point(|end| *end <= index);
        if checkpoint > 0 {
            index -= self.task_checkpoints[checkpoint - 1];
        }
        let start = checkpoint * CHECKPOINT_STRIDE;
        for net in &self.blocks[start..(start + CHECKPOINT_STRIDE).min(self.blocks.len())] {
            let count = subnets(*net, policy)?;
            if index >= count {
                index -= count;
                continue;
            }
            let prefix = if net.addr().is_ipv4() {
                policy.ipv4_task_prefix
            } else {
                policy.ipv6_task_prefix
            }
            .max(net.prefix_len());
            let bits = if net.addr().is_ipv4() { 32 } else { 128 };
            let offset = index << (bits - prefix);
            let address = match net.network() {
                IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) + offset as u32)),
                IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) + offset)),
            };
            return IpNet::new(address, prefix).map_err(|e| e.to_string());
        }
        Err("目标游标超出范围".into())
    }
}

impl CatalogueView<'_> {
    pub(super) fn target(&self, policy: &Policy, index: u128) -> Result<IpNet, String> {
        if index >= self.task_count {
            return Err("目标游标超出范围".into());
        }
        self.catalogue.target(policy, self.base + index)
    }
    pub(super) fn contains(&self, net: IpNet) -> bool {
        let position = self
            .blocks
            .partition_point(|b| b.network() <= net.network());
        position
            .checked_sub(1)
            .is_some_and(|i| self.blocks[i].contains(&net))
    }
}

/// Retain the previous algorithm only as a correctness/performance oracle.
#[cfg(test)]
pub(super) fn linear_target_reference(
    c: &Catalogue,
    policy: &Policy,
    mut index: u128,
) -> Result<IpNet, String> {
    if index >= c.task_count {
        return Err("目标游标超出范围".into());
    }
    for net in &c.blocks {
        let count = subnets(*net, policy)?;
        if index >= count {
            index -= count;
            continue;
        }
        let prefix = if net.addr().is_ipv4() {
            policy.ipv4_task_prefix
        } else {
            policy.ipv6_task_prefix
        }
        .max(net.prefix_len());
        let bits = if net.addr().is_ipv4() { 32 } else { 128 };
        let offset = index << (bits - prefix);
        let address = match net.network() {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) + offset as u32)),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) + offset)),
        };
        return IpNet::new(address, prefix).map_err(|e| e.to_string());
    }
    Err("目标游标超出范围".into())
}

#[cfg(test)]
mod algorithm_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn sparse_rank_index_and_family_views_preserve_every_boundary() {
        let p = Policy {
            ipv4_task_prefix: 28,
            ipv6_task_prefix: 128,
            ..Default::default()
        };
        let mut blocks = vec![];
        for n in 0..40 {
            blocks.push(
                format!("198.18.{}.0/{}", 2 * n, if n % 2 == 0 { 24 } else { 28 })
                    .parse()
                    .unwrap(),
            );
            blocks.push(
                format!(
                    "2001:db8:{:x}::/{}",
                    2 * n,
                    if n % 2 == 0 { 120 } else { 126 }
                )
                .parse()
                .unwrap(),
            );
        }
        blocks.push("2001:db9::/64".parse().unwrap());
        let c = Catalogue::build(blocks, &p, json!({})).unwrap();
        assert!(c.task_count > u128::from(u64::MAX));
        assert!(c.index_bytes() <= c.blocks.len() * 2 + 32);
        let mut cursor = 0;
        for net in &c.blocks {
            let count = subnets(*net, &p).unwrap();
            for index in [cursor, cursor + count - 1] {
                let expected = linear_target_reference(&c, &p, index).unwrap();
                assert_eq!(c.target(&p, index).unwrap(), expected);
                let view = c.family(net.addr().is_ipv4());
                let local = if net.addr().is_ipv4() {
                    index
                } else {
                    index - c.ipv4_tasks
                };
                assert_eq!(view.target(&p, local).unwrap(), expected);
                assert!(view.contains(expected));
            }
            cursor += count;
        }
        let mut seed = 17_u128;
        for _ in 0..1000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let index = seed % c.task_count;
            assert_eq!(
                c.target(&p, index).unwrap(),
                linear_target_reference(&c, &p, index).unwrap()
            );
        }
        assert!(std::ptr::eq(
            c.family(false).blocks.as_ptr(),
            c.blocks[40..].as_ptr()
        ));
        assert_eq!(
            c.family(true).task_count + c.family(false).task_count,
            c.task_count
        );
        assert!(c.target(&p, c.task_count).is_err());
        assert!(
            c.family(false)
                .target(&p, c.family(false).task_count)
                .is_err()
        );
        let mut changed = p.clone();
        changed.ipv4_task_prefix = 32;
        assert!(c.target(&changed, 0).is_err());
        let serialized = serde_json::to_value(&c).unwrap();
        assert!(serialized.get("task_checkpoints").is_none());
        assert_eq!(
            c.snapshot,
            hash(&(
                &c.blocks,
                &c.data_versions,
                p.ipv4_task_prefix,
                p.ipv6_task_prefix
            ))
        );
    }
    #[test]
    fn binary_membership_and_empty_families_match_linear_containment() {
        let p = Policy::default();
        let c = Catalogue::build(
            vec![
                "192.0.2.0/26".parse().unwrap(),
                "192.0.2.128/25".parse().unwrap(),
            ],
            &p,
            json!({}),
        )
        .unwrap();
        for n in 0..256 {
            for prefix in [24, 25, 26, 28, 32] {
                let net: IpNet = format!("192.0.2.{n}/{prefix}").parse().unwrap();
                assert_eq!(
                    c.family(true).contains(net),
                    c.blocks.iter().any(|b| b.contains(&net))
                );
            }
        }
        assert_eq!(c.family(false).task_count, 0);
        assert!(c.family(false).target(&p, 0).is_err());
        assert!(!c.family(true).contains("2001:db8::/128".parse().unwrap()));
        let empty = Catalogue::build(vec![], &p, json!({})).unwrap();
        assert!(empty.target(&p, 0).is_err());
        assert!(!empty.family(true).contains("192.0.2.1/32".parse().unwrap()));
        let overflow = Policy {
            ipv6_task_prefix: 128,
            ..p
        };
        assert!(
            Catalogue::build(
                vec!["::/1".parse().unwrap(), "8000::/1".parse().unwrap()],
                &overflow,
                json!({})
            )
            .is_err()
        );
    }
    #[test]
    fn linear_sweep_equals_cartesian_intersection_for_nested_and_mixed_scopes() {
        let mut seed = 19_u64;
        for case in 0..256 {
            let mut sets = [vec![], vec![]];
            for set in &mut sets {
                for _ in 0..24 {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let suffix = (seed >> 32) as u8;
                    let prefix = if case % 8 == 0 {
                        24 + suffix % 9
                    } else {
                        28 + suffix % 5
                    };
                    set.push(
                        format!("192.0.2.{suffix}/{prefix}")
                            .parse::<IpNet>()
                            .unwrap()
                            .trunc(),
                    );
                    set.push(
                        format!("2001:db8::{suffix:x}/{}", 120 + prefix - 24)
                            .parse::<IpNet>()
                            .unwrap()
                            .trunc(),
                    );
                }
                *set = unique_roots(std::mem::take(set));
            }
            let expected = unique_roots(
                sets[0]
                    .iter()
                    .flat_map(|a| sets[1].iter().filter_map(move |b| intersect(*a, *b)))
                    .collect(),
            );
            assert_eq!(
                intersect_sorted(&sets[0], &sets[1]),
                expected,
                "case {case}"
            );
        }
        assert!(intersect_sorted(&[], &["192.0.2.0/24".parse().unwrap()]).is_empty());
        assert!(
            intersect_sorted(
                &["192.0.2.0/24".parse().unwrap()],
                &[
                    "192.0.3.0/24".parse().unwrap(),
                    "2001:db8::/32".parse().unwrap()
                ]
            )
            .is_empty()
        );
    }
}
