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

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Catalogue {
    pub blocks: Vec<IpNet>,
    pub total_tasks: String,
    pub total_addresses: String,
    pub snapshot: String,
    pub data_versions: serde_json::Value,
    #[serde(skip)]
    pub task_count: u128,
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
    let allowed = parse(&global.authorized_cidrs)?
        .into_iter()
        .chain(parse(&global.ipv6_authorized_cidrs)?)
        .collect::<Vec<_>>();
    let requested = if policy.cidrs.is_empty() {
        allowed.clone()
    } else {
        parse(&policy.cidrs)?
    };
    let mut excluded = parse(&global.excluded_cidrs)?;
    excluded.extend(parse(&global.ipv6_excluded_cidrs)?);
    excluded.extend(parse(&policy.excluded_cidrs)?);
    for cidr in ["0.0.0.0/8", "::ffff:0:0/96"] {
        excluded.push(cidr.parse().expect("constant network"));
    }
    let roots = requested
        .into_iter()
        .flat_map(|r| allowed.iter().filter_map(move |a| intersect(r, *a)))
        .collect::<Vec<_>>();
    // Keep adjacent authorization entries separate: dispatch requires every
    // task to fit inside one configured authorization CIDR.
    let mut roots = unique_roots(roots);
    let mut filters = policy.clone();
    if let Some(networks) = asn_networks {
        roots = roots
            .into_iter()
            .flat_map(|r| networks.iter().filter_map(move |n| intersect(r, *n)))
            .collect();
        roots = unique_roots(roots);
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
    blocks.sort_by_key(|n| (n.network(), n.prefix_len()));
    let mut count = 0_u128;
    let mut addresses = 0_u128;
    for block in &blocks {
        count = count
            .checked_add(subnets(*block, policy)?)
            .ok_or("目标任务空间超出范围")?;
        addresses = addresses
            .checked_add(size(*block)?)
            .ok_or("目标地址空间超出范围")?;
    }
    let snapshot = hash(&(
        &blocks,
        &versions,
        policy.ipv4_task_prefix,
        policy.ipv6_task_prefix,
    ));
    Ok(Catalogue {
        blocks,
        total_tasks: count.to_string(),
        total_addresses: addresses.to_string(),
        snapshot,
        data_versions: versions,
        task_count: count,
    })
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
    pub(crate) fn target(&self, policy: &Policy, mut index: u128) -> Result<IpNet, String> {
        if index >= self.task_count {
            return Err("目标游标超出范围".into());
        }
        for net in &self.blocks {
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
