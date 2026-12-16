//! # 统一采集器
//!
//! 一个函数管两家云：发现实例 → 读取用量 → 幂等落库。
//!
//! 设计要点：
//!
//! 1. **配置与测量分离**。这里只写 `usage_current` / `usage_history` /
//!    `usage_ledger` 与 `instances` 快照；`quota_rules` 仅在发现新主体时
//!    用 `DO NOTHING` 补默认行，绝不覆盖用户设置。
//! 2. **失败不写 0**。任一来源失败就保留上次数值并把状态标为 `stale`
//!    —— 把「查询失败」当成「零流量」会让熔断永远不触发。
//! 3. **能力驱动**。余额只在 `balance_query` 为真时查询；电源策略只写
//!    `scheduled_power` 为真的 Provider。整个文件不出现 provider 字符串比较。

use crate::db::Db;
use crate::models::{UsageUpdate, now_ms};
use crate::provider::{
    AccountContext, Balance, BillingPeriod, Capabilities, InstanceDescriptor, ProviderClient,
    ProviderError, ProviderId, QuotaScope, UsageReading,
};

/// 余额刷新间隔：30 分钟。
///
/// 余额变化很慢，而每轮巡检（5 分钟）都查一次会白白消耗子请求配额 ——
/// 阿里云免费版单次调用只有 50 个子请求，三个来源就已经用掉 3 个。
/// 手动刷新（`force_balance`）会绕过此间隔。
pub const BALANCE_REFRESH_INTERVAL_MS: i64 = 30 * 60_000;

/// 一次采集的结果。
#[derive(Debug, Clone, Default)]
pub struct CollectOutcome {
    /// 是否成功（至少拿到部分有效用量）。
    pub success: bool,
    pub transient_error: bool,
    /// 本轮发现与用量是否**完整**（无区域失败、无单实例指标失败）。
    /// 只有 `complete == true` 时才允许清理消失主体的阈值状态。
    pub complete: bool,
    /// 实例快照是否刷新成功。
    pub instances_fresh: bool,
    /// 每个配额主体的采样结果。
    pub readings: Vec<SubjectUsage>,
    pub balance: Option<Balance>,
    /// 局部失败信息（不影响其它来源）。
    pub warnings: Vec<String>,
}

/// 单个配额主体的采样结果。
#[derive(Debug, Clone)]
pub struct SubjectUsage {
    pub scope: QuotaScope,
    pub subject: String,
    pub label: String,
    pub period: String,
    pub used_bytes: i64,
    pub quota_bytes: Option<i64>,
}

impl CollectOutcome {
    pub fn summary(&self) -> String {
        if !self.success {
            return "采集失败".to_string();
        }
        let total: i64 = self.readings.iter().map(|r| r.used_bytes).sum();
        format!(
            "{} 个配额主体，本账期合计 {}",
            self.readings.len(),
            crate::models::human_bytes(total)
        )
    }
}

/// 采集一个账号。
///
/// 调用方（Job / Cron / 手动刷新）负责加锁与幂等，这里只做「取 → 写」。
/// `force_balance` 为真时忽略余额刷新间隔（手动刷新路径）。
pub async fn collect_account(
    db: &Db,
    ctx: &AccountContext,
    client: &ProviderClient,
    caps: Capabilities,
    force_balance: bool,
) -> CollectOutcome {
    let mut outcome = CollectOutcome::default();
    let started = now_ms();
    let period = client.billing_period(started);

    // 余额刷新预判：30 分钟内已采过就复用；手动刷新（force_balance）跳过前置读库直接重查
    let (cached_balance, need_balance) = if !caps.balance_query {
        (None, false)
    } else if force_balance {
        (None, true)
    } else {
        let cached = db.get_balance(ctx.id).await.ok().flatten();
        let fresh = cached.as_ref().is_some_and(|(_, sampled_at)| {
            started.saturating_sub(*sampled_at) < BALANCE_REFRESH_INTERVAL_MS
        });
        (cached, !fresh)
    };

    // -------------------------------------------------------------------
    // 1. 实例发现（账号级配额时并发拉取实例、用量与余额，把 3 次串行 RTT 压成 1 次）
    // -------------------------------------------------------------------
    let (discover_result, prefetched_usage, prefetched_balance) =
        if caps.quota_scope == QuotaScope::Account {
            let empty_instances: [InstanceDescriptor; 0] = [];
            let empty_full = std::collections::HashSet::new();
            let (disc, (usage, balance)) = crate::runtime::join2(
                client.discover(),
                crate::runtime::join2(
                    client.read_usage(&period, &empty_instances, None, &empty_full),
                    async {
                        if need_balance {
                            Some(client.read_balance().await)
                        } else {
                            None
                        }
                    },
                ),
            )
            .await;
            (disc, Some(usage), balance)
        } else {
            (client.discover().await, None, None)
        };

    let mut discovery_error: Option<ProviderError> = None;
    let mut discovery_complete = false;
    let instances: Vec<InstanceDescriptor> = match discover_result {
        Ok(discovered) => {
            discovery_complete = discovered.complete;
            outcome.instances_fresh = !discovered.instances.is_empty() || discovered.complete;
            outcome.warnings.extend(discovered.warnings);
            discovered.instances
        }
        Err(err) => {
            outcome
                .warnings
                .push(format!("实例查询失败：{}", err.short()));
            outcome.transient_error = err.is_retryable();
            discovery_error = Some(err);
            db.list_instances(ctx.id)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(instance_row_to_descriptor)
                .collect()
        }
    };

    if outcome.instances_fresh {
        persist_instances(db, ctx, &instances, started, discovery_complete).await;
    }

    // -------------------------------------------------------------------
    // 2. 用量
    // -------------------------------------------------------------------
    // 哪些实例需要整月拉取。
    //
    // 只看「账本最早一行是否晚于账期首日」是不够的：月中新建的实例**永远**
    // 不会有月初记录，若据此判断，每轮 5 分钟巡检都会拉整月并解析 744×2
    // 个小时点 —— 免费版的 CPU 与 D1 写入配额会被白白烧掉。
    //
    // 因此只在两种真正需要补齐的情况下拉整月：
    //   1. 本账期账本**完全没有**记录（首次同步）；
    //   2. 断档超过 7 天（7 天回溯窗口已盖不住缺口）。
    // 月中新建的实例属于第 1 种：拉一次整月把已有数据补齐，之后走 7 天窗口。
    let mut coverage = std::collections::HashMap::new();
    let mut needs_full_month = std::collections::HashSet::new();
    if caps.quota_scope == QuotaScope::Instance {
        const GAP_THRESHOLD_MS: i64 = 7 * 86_400_000;
        for instance in &instances {
            let previous = db.ledger_coverage(ctx.id, &instance.key, &period.key).await;
            let last = previous
                .as_ref()
                .ok()
                .and_then(|rows| rows.iter().map(|row| row.synced_at).max());
            if last.is_none_or(|at| started.saturating_sub(at) > GAP_THRESHOLD_MS) {
                needs_full_month.insert(instance.key.clone());
            }
            coverage.insert(instance.key.clone(), previous);
        }
    }

    let usage_result = match prefetched_usage {
        Some(res) => res,
        None => {
            client
                .read_usage(
                    &period,
                    &instances,
                    discovery_error.as_ref(),
                    &needs_full_month,
                )
                .await
        }
    };

    match usage_result {
        Ok(readings) => {
            let mut usage_complete = true;
            let mut seen_subjects = std::collections::HashSet::new();
            for reading in readings {
                let label = subject_label(&reading, &instances, ctx.provider);
                let result = async {
                    let (input, output) = if let Some(entries) = &reading.ledger {
                        use crate::provider::lightsail::{backfill_days, utc_day};
                        let full = needs_full_month.contains(&reading.subject);
                        let from =
                            utc_day(started - backfill_days(full, started, &period) * 86_400_000);
                        if let Some(previous) = coverage.remove(&reading.subject) {
                            let previous = previous?;
                            for old in previous.iter().filter(|row| row.day >= from) {
                                if !entries.iter().any(|day| {
                                    day.day == old.day
                                        && day.hour_mask & old.hour_mask == old.hour_mask
                                }) {
                                    return Err(worker::Error::RustError(format!(
                                        "{} 已上报的小时指标不完整",
                                        old.day
                                    )));
                                }
                            }
                        }
                        db.write_ledger(ctx.id, &reading, entries, started).await?;
                        db.ledger_month_total(ctx.id, reading.scope, &reading.subject, &period.key)
                            .await?
                    } else {
                        (reading.in_bytes, reading.out_bytes)
                    };
                    let quota = effective_quota(db, ctx, &reading).await;
                    persist_usage(
                        db, ctx, &reading, &label, input, output, quota, &period, started,
                    )
                    .await?;
                    let total = if reading.ledger.is_some() {
                        input + output
                    } else {
                        reading.used_bytes()
                    };
                    Ok::<_, worker::Error>((total, quota))
                }
                .await;
                match result {
                    Ok((used_bytes, quota_bytes)) => {
                        seen_subjects.insert((reading.scope, reading.subject.clone()));
                        outcome.readings.push(SubjectUsage {
                            scope: reading.scope,
                            subject: reading.subject,
                            label,
                            period: period.key.clone(),
                            used_bytes,
                            quota_bytes,
                        });
                    }
                    Err(err) => {
                        usage_complete = false;
                        outcome.transient_error = true;
                        outcome
                            .warnings
                            .push(format!("{} 同步用量失败：{err}", reading.subject));
                    }
                }
            }
            outcome.success = usage_complete || !outcome.readings.is_empty();

            // 部分实例指标失败或部分区域发现失败：把缺失主体标 stale，不写 0，也不允许误清熔断。
            if caps.quota_scope == QuotaScope::Instance {
                for instance in &instances {
                    if !seen_subjects.contains(&(QuotaScope::Instance, instance.key.clone())) {
                        usage_complete = false;
                        let msg = "本轮未获取到该实例的流量指标，保留上次数据";
                        outcome.warnings.push(format!("{}：{msg}", instance.key));
                        let _ = db
                            .mark_usage_error(
                                ctx.id,
                                QuotaScope::Instance,
                                &instance.key,
                                msg,
                                now_ms(),
                            )
                            .await;
                    }
                }
                if !discovery_complete {
                    for stored in db.list_usage(ctx.id).await.unwrap_or_default() {
                        if stored.scope == QuotaScope::Instance.as_str()
                            && !seen_subjects
                                .contains(&(QuotaScope::Instance, stored.subject.clone()))
                        {
                            let _ = db
                                .mark_usage_error(
                                    ctx.id,
                                    QuotaScope::Instance,
                                    &stored.subject,
                                    "所属区域本轮查询失败，保留上次数据",
                                    now_ms(),
                                )
                                .await;
                        }
                    }
                }
            }
            outcome.complete = discovery_complete && usage_complete;
        }
        Err(err) => {
            outcome.transient_error |= err.is_retryable();
            let message = err.short();
            outcome.warnings.push(format!("用量查询失败：{message}"));
            // 标 stale，不写 0
            for rule in db.list_quota_rules(ctx.id).await.unwrap_or_default() {
                if let Some(scope) = rule.scope_enum() {
                    let _ = db
                        .mark_usage_error(ctx.id, scope, &rule.subject, &message, now_ms())
                        .await;
                }
            }
        }
    }

    // -------------------------------------------------------------------
    // 3. 余额（仅支持余额查询的厂商）
    // -------------------------------------------------------------------
    if caps.balance_query {
        if !need_balance {
            outcome.balance = cached_balance.map(|(balance, _)| balance);
        } else {
            let balance_result = match prefetched_balance {
                Some(res) => res,
                None => client.read_balance().await,
            };
            match balance_result {
                Ok(balance) => {
                    if let Err(err) = db.save_balance(ctx.id, &balance, started).await {
                        outcome.warnings.push(format!("余额写入失败：{err}"));
                    }
                    outcome.balance = Some(balance);
                }
                Err(ProviderError::Unsupported(_)) => {}
                Err(err) => {
                    // 查询失败时沿用上次的值，而不是让余额消失
                    let fallback = match cached_balance {
                        Some(pair) => Some(pair),
                        None => db.get_balance(ctx.id).await.ok().flatten(),
                    };
                    outcome.balance = fallback.map(|(balance, _)| balance);
                    outcome
                        .warnings
                        .push(format!("余额查询失败：{}", err.short()));
                }
            }
        }
    }

    outcome
}

/// 根据主体决定生效配额：`quota_override_bytes` > Provider 推导值 > NULL。
async fn effective_quota(db: &Db, ctx: &AccountContext, reading: &UsageReading) -> Option<i64> {
    if let Ok(Some(rule)) = db
        .get_quota_rule(ctx.id, reading.scope, &reading.subject)
        .await
        && let Some(override_bytes) = rule.quota_override_bytes
        && override_bytes > 0
    {
        return Some(override_bytes);
    }
    reading.quota_bytes.filter(|q| *q > 0)
}

// ===========================================================================
// 落库
// ===========================================================================

async fn persist_instances(
    db: &Db,
    ctx: &AccountContext,
    instances: &[InstanceDescriptor],
    now: i64,
    prune: bool,
) {
    let mut keys = Vec::with_capacity(instances.len());
    for instance in instances {
        keys.push(instance.key.clone());
        if let Err(err) = db.upsert_instance(ctx.id, instance, now).await {
            log_error!("实例快照写入失败：{err}");
        }
    }
    // 已释放的实例：清掉快照，但**保留**用量历史与配额规则
    //（用户可能只是想暂时不监控，删除记录会让图表断档）。
    if prune && let Err(err) = db.prune_instances(ctx.id, &keys).await {
        log_error!("实例快照清理失败：{err}");
    }
}

#[allow(clippy::too_many_arguments)]
async fn persist_usage(
    db: &Db,
    ctx: &AccountContext,
    reading: &UsageReading,
    label: &str,
    in_bytes: i64,
    out_bytes: i64,
    quota_bytes: Option<i64>,
    period: &BillingPeriod,
    now: i64,
) -> worker::Result<()> {
    let update = UsageUpdate {
        account_id: ctx.id,
        scope: reading.scope,
        subject: reading.subject.clone(),
        period: period.key.clone(),
        used_bytes: in_bytes.max(0) + out_bytes.max(0),
        in_bytes: in_bytes.max(0),
        out_bytes: out_bytes.max(0),
        quota_bytes,
        sampled_at: now,
        sample_status: "ok",
        sample_error: None,
    };
    let mut writes = db.writes()?;
    writes.upsert_usage(&update)?;
    writes.ensure_quota_rule(ctx.id, reading.scope, &reading.subject, label, 0, now)?;
    writes.history(&update, period.day_start_ms(now))?;
    writes.commit().await?;
    Ok(())
}

fn instance_label(instance: &InstanceDescriptor) -> String {
    if instance.name.is_empty() || instance.name == instance.key {
        format!("{}（{}）", instance.key, instance.region)
    } else {
        format!("{}（{}）", instance.name, instance.region)
    }
}

/// 主体的展示名。账号级主体由 Provider 命名，实例级用实例名 + 区域。
fn subject_label(
    reading: &UsageReading,
    instances: &[InstanceDescriptor],
    provider: ProviderId,
) -> String {
    match reading.scope {
        QuotaScope::Account => match (provider, reading.subject.as_str()) {
            (ProviderId::AliyunCdt, "domestic") => "中国内地流量池".to_string(),
            (ProviderId::AliyunCdt, "overseas") => "非中国内地流量池".to_string(),
            (_, "") => "账号共享配额".to_string(),
            (_, other) => other.to_string(),
        },
        QuotaScope::Instance => instances
            .iter()
            .find(|i| i.key == reading.subject)
            .map(instance_label)
            .unwrap_or_else(|| reading.subject.clone()),
    }
}

/// 数据库行 → 描述符（只在实例查询失败时兜底使用）。
fn instance_row_to_descriptor(row: crate::models::InstanceRow) -> InstanceDescriptor {
    let status = row.status_enum();
    let spot = row.is_spot();
    InstanceDescriptor {
        key: row.instance_key,
        name: row.name,
        region: row.region,
        zone: row.zone,
        bundle_id: row.bundle_id,
        monthly_quota_bytes: row.monthly_quota_bytes,
        status,
        public_ip: row.public_ip,
        public_ipv6: row.public_ipv6,
        private_ip: row.private_ip,
        spot,
        static_ip: row.static_ip != 0,
    }
}

/// 告警送达的去重键（渠道分开，失败可补发）。
pub fn alert_dedupe_key(
    channel: &str,
    account_id: i64,
    scope: QuotaScope,
    subject: &str,
    period: &str,
) -> String {
    format!(
        "alert_sent:{channel}:{account_id}:{}:{subject}:{period}",
        scope.as_str()
    )
}

/// 采集失败告警最短间隔（一小时）：避免抖动时刷屏。
pub const COLLECT_FAILURE_COOLDOWN_MS: i64 = 60 * 60 * 1000;

/// 原子占位 1 小时采集失败冷却桶。返回 `true` 表示本小时尚未告警。
pub async fn claim_collect_failure_cooldown(db: &Db, account_id: i64, now: i64) -> bool {
    let bucket = now / COLLECT_FAILURE_COOLDOWN_MS;
    let key = format!("collect_failed:{account_id}:{bucket}");
    db.claim_dedupe_key(&key, now).await.unwrap_or(false)
}

/// 写入采集失败审计日志（独立于冷却去重表）。
pub async fn record_collect_failure(db: &Db, account_id: i64, detail: &str, now: i64) {
    let _ = db
        .add_event(Some(account_id), "", "", "collect_failed", "", detail, now)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::InstanceStatus;

    fn descriptor(key: &str, region: &str) -> InstanceDescriptor {
        InstanceDescriptor {
            key: key.into(),
            name: key.into(),
            region: region.into(),
            status: InstanceStatus::Running,
            ..InstanceDescriptor::default()
        }
    }

    #[test]
    fn automatic_rules_follow_the_subject_scope() {
        assert_eq!(
            ProviderId::AliyunCdt.capabilities().quota_scope,
            QuotaScope::Account
        );
        assert_eq!(
            ProviderId::AwsLightsail.capabilities().quota_scope,
            QuotaScope::Instance
        );
    }

    #[test]
    fn dedupe_keys_are_distinct_per_period_and_channel() {
        let tg = alert_dedupe_key("telegram", 1, QuotaScope::Instance, "web-1", "2026-12");
        let next = alert_dedupe_key("telegram", 1, QuotaScope::Instance, "web-1", "2027-01");
        assert_ne!(tg, next, "换账期必须能再次告警");
        let bark = alert_dedupe_key("bark", 1, QuotaScope::Instance, "web-1", "2026-12");
        assert_ne!(tg, bark, "渠道失败时另一个渠道仍应能补发");
    }

    #[test]
    fn account_subjects_are_labelled_per_provider() {
        let reading = UsageReading {
            scope: QuotaScope::Account,
            subject: "overseas".into(),
            period: "2026-12".into(),
            in_bytes: 0,
            out_bytes: 1,
            quota_bytes: None,
            ledger: None,
        };
        assert_eq!(
            subject_label(&reading, &[], ProviderId::AliyunCdt),
            "非中国内地流量池"
        );
        let domestic = UsageReading {
            subject: "domestic".into(),
            ..reading.clone()
        };
        assert_eq!(
            subject_label(&domestic, &[], ProviderId::AliyunCdt),
            "中国内地流量池"
        );
    }

    #[test]
    fn instance_subject_uses_name_and_region() {
        let reading = UsageReading {
            scope: QuotaScope::Instance,
            subject: "web-1".into(),
            period: "2026-12".into(),
            in_bytes: 0,
            out_bytes: 1,
            quota_bytes: None,
            ledger: None,
        };
        let label = subject_label(
            &reading,
            &[descriptor("web-1", "us-east-1")],
            ProviderId::AwsLightsail,
        );
        assert_eq!(label, "web-1（us-east-1）");
    }

    #[test]
    fn outcome_summary_reads_naturally() {
        let empty = CollectOutcome::default();
        assert_eq!(empty.summary(), "采集失败");

        let ok = CollectOutcome {
            success: true,
            readings: vec![SubjectUsage {
                scope: QuotaScope::Instance,
                subject: "a".into(),
                label: "a".into(),
                period: "2026-12".into(),
                used_bytes: 1_500_000_000,
                quota_bytes: None,
            }],
            ..CollectOutcome::default()
        };
        assert!(ok.summary().contains("1 个配额主体"));
        assert!(ok.summary().contains("1.50 GB"));
    }
}
