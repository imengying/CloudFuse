//! Lightsail 套餐合计仅作展示。未接入、已删除的实例及历史计费不在快照内。
use crate::models::{AccountRow, InstanceRow, UsageCurrentRow, human_bytes_for_unit};
use crate::provider::ProviderId;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct Pool {
    instances: HashSet<String>,
    accounts: Vec<i64>,
    used: i64,
    quota: i64,
    stale: bool,
}

pub fn monitored_pools(
    accounts: &[AccountRow],
    instances: &HashMap<i64, Vec<InstanceRow>>,
    usage: &HashMap<i64, Vec<UsageCurrentRow>>,
) -> HashMap<i64, String> {
    let mut pools = HashMap::<_, Pool>::new();
    for account in accounts {
        if !account.is_enabled() || account.provider_id() != Some(ProviderId::AwsLightsail) {
            continue;
        }
        let Some(owner) = account
            .cloud_account_id
            .as_deref()
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let (Some([instance]), Some(rows)) = (
            instances.get(&account.id).map(Vec::as_slice),
            usage.get(&account.id),
        ) else {
            continue;
        };
        let Some(row) = rows
            .iter()
            .find(|row| row.scope == "instance" && row.subject == instance.instance_key)
        else {
            continue;
        };
        let (Some(bundle), Some(quota)) = (&instance.bundle_id, instance.monthly_quota_bytes)
        else {
            continue;
        };
        if bundle.is_empty() || quota <= 0 || row.sampled_at.is_none() {
            continue;
        }
        // 同规格的 nano_ipv6_3_0 与 nano_3_0 共用额度。
        let key = (
            owner,
            &instance.region,
            bundle.replace("_ipv6_", "_"),
            &row.period,
        );
        let pool = pools.entry(key).or_default();
        if pool.instances.insert(instance.instance_key.clone()) {
            pool.used += row.used_bytes;
            pool.quota += quota;
            pool.stale |= row.sample_status != "ok";
        }
        pool.accounts.push(account.id);
    }
    let mut labels = HashMap::new();
    for pool in pools.into_values().filter(|pool| pool.instances.len() > 1) {
        let label = format!(
            "同区同套餐 · 已接入 {} 台合计 {} / {}{}",
            pool.instances.len(),
            human_bytes_for_unit(pool.used, "TB"),
            human_bytes_for_unit(pool.quota, "TB"),
            if pool.stale {
                "（含过期数据）"
            } else {
                ""
            },
        );
        for id in pool.accounts {
            labels.insert(id, label.clone());
        }
    }
    labels
}
