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

use crate::db::{Db, HistoryPoint, LedgerDay};
use crate::models::{UsageUpdate, now_ms};
use crate::provider::{
    AccountContext, Balance, BillingPeriod, Capabilities, HourlyEntry, InstanceDescriptor,
    ProviderClient, ProviderError, ProviderId, QuotaScope, UsageReading,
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
/// `force_refresh` 为真时忽略余额刷新间隔并主动刷新 AWS 近 24 小时小时图（首次接入与手动刷新路径）。
pub async fn collect_account(
    db: &Db,
    ctx: &AccountContext,
    client: &ProviderClient,
    caps: Capabilities,
    force_refresh: bool,
) -> CollectOutcome {
    let mut outcome = CollectOutcome::default();
    let started = now_ms();
    let period = client.billing_period(started);

    // 余额刷新预判：30 分钟内已采过就复用；手动刷新（force_refresh）跳过前置读库直接重查
    let (cached_balance, need_balance) = if !caps.balance_query {
        (None, false)
    } else if force_refresh {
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
    // 实例级账本（AWS 光帆）：
    //   - 月度流量始终按天（period=86400）从本月 UTC 1 日拉到今天（最多 31 点），
    //     避免受小时窗口限制漏掉月初数据；
    //   - 近 24 小时小时图仅在首次接入、手动刷新或小时历史断档（> 1 小时）时并行拉取。
    let mut sync_states = std::collections::HashMap::new();
    let mut needs_hourly = std::collections::HashSet::new();
    if caps.quota_scope == QuotaScope::Instance {
        let current_hour_ms = started.div_euclid(3_600_000) * 3_600_000;
        for instance in &instances {
            let state = db
                .instance_sync_state(ctx.id, &instance.key, &period.key)
                .await;
            let gap = state.as_ref().ok().is_none_or(|s| {
                s.last_hourly_at
                    .is_none_or(|at| current_hour_ms.saturating_sub(at) > 3_600_000)
            });
            if force_refresh || gap {
                needs_hourly.insert(instance.key.clone());
            }
            sync_states.insert(instance.key.clone(), state);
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
                    &needs_hourly,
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
                    let (input, output, history_points) = if let Some(entries) = &reading.ledger {
                        if let Some(state) = sync_states.remove(&reading.subject) {
                            let state = state?;
                            for old_day in &state.ledger_days {
                                if !entries.iter().any(|entry| entry.day == *old_day) {
                                    return Err(worker::Error::RustError(format!(
                                        "{old_day} 已上报的日流量指标缺失"
                                    )));
                                }
                            }
                        }
                        db.write_ledger(ctx.id, &reading, entries, started).await?;
                        let month_days = db
                            .list_ledger_month(ctx.id, reading.scope, &reading.subject, &period.key)
                            .await?;
                        let input: i64 = month_days.iter().map(|d| d.in_bytes.max(0)).sum();
                        let output: i64 = month_days.iter().map(|d| d.out_bytes.max(0)).sum();
                        let total = input + output;
                        let mut points =
                            build_daily_history_points(&month_days, period.day_start_ms(started));
                        points.extend(build_hourly_history_points(
                            reading.hourly.as_deref(),
                            total,
                            period.start_ms,
                            started,
                        ));
                        (input, output, Some(points))
                    } else {
                        (reading.in_bytes, reading.out_bytes, None)
                    };
                    let quota = effective_quota(db, ctx, &reading).await;
                    persist_usage(
                        db,
                        ctx,
                        &reading,
                        &label,
                        input,
                        output,
                        quota,
                        &period,
                        started,
                        history_points.as_deref(),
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
    history_points: Option<&[HistoryPoint]>,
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
    if let Some(points) = history_points {
        writes.upsert_history_points(
            ctx.id,
            reading.scope,
            &reading.subject,
            &period.key,
            quota_bytes,
            points,
        )?;
    } else {
        writes.history(&update, period.day_start_ms(now))?;
    }
    writes.commit().await?;
    Ok(())
}

/// 由本月日账本生成从「本月首个有数据日」到「今天」的每日累计历史点。
///
/// 不触碰上个月的历史记录（数据库里保留的上月数据继续自然展示，没有则留空）；
/// 月中新建的实例从首个有数据的日期起绘制，不在建机之前伪造 0 值柱子。
fn build_daily_history_points(ledger_days: &[LedgerDay], today_utc_ms: i64) -> Vec<HistoryPoint> {
    const DAY_MS: i64 = 86_400_000;
    let mut by_day_ms = std::collections::BTreeMap::<i64, i64>::new();
    for row in ledger_days {
        if let Some(ts) = crate::provider::lightsail::utc_day_to_ms(&row.day) {
            *by_day_ms.entry(ts).or_default() += row.in_bytes.max(0) + row.out_bytes.max(0);
        }
    }
    let Some((&first_ms, _)) = by_day_ms.first_key_value() else {
        return vec![HistoryPoint {
            bucket: "day",
            recorded_at: today_utc_ms,
            used_bytes: 0,
        }];
    };
    let last_ms = by_day_ms
        .last_key_value()
        .map(|(&ts, _)| ts.max(today_utc_ms))
        .unwrap_or(today_utc_ms);

    let mut out = Vec::new();
    let mut running = 0i64;
    let mut ts = first_ms;
    while ts <= last_ms {
        running = running.saturating_add(by_day_ms.get(&ts).copied().unwrap_or(0));
        out.push(HistoryPoint {
            bucket: "day",
            recorded_at: ts,
            used_bytes: running,
        });
        ts += DAY_MS;
    }
    out
}

/// 由近 24 小时小时桶与当前月累计总量，倒推出每个整点的当月累计值。
///
/// 无小时回填数据（常规 5 分钟巡检）时仅更新当前整点，避免重复写入历史整点；
/// 跨月首日不回写上月整点，保留数据库里原有的上月记录。
fn build_hourly_history_points(
    hourly: Option<&[HourlyEntry]>,
    total_month_bytes: i64,
    period_start_ms: i64,
    now_ms: i64,
) -> Vec<HistoryPoint> {
    const HOUR_MS: i64 = 3_600_000;
    let current_hour_ms = now_ms.div_euclid(HOUR_MS) * HOUR_MS;
    let total = total_month_bytes.max(0);
    let Some(entries) = hourly.filter(|list| !list.is_empty()) else {
        return vec![HistoryPoint {
            bucket: "hour",
            recorded_at: current_hour_ms,
            used_bytes: total,
        }];
    };
    if current_hour_ms < period_start_ms {
        return vec![HistoryPoint {
            bucket: "hour",
            recorded_at: current_hour_ms,
            used_bytes: total,
        }];
    }

    let window_start_ms = (current_hour_ms - 24 * HOUR_MS).max(period_start_ms);
    let mut by_hour = std::collections::HashMap::<i64, i64>::with_capacity(entries.len());
    let mut earliest = current_hour_ms;
    for entry in entries {
        if entry.hour_ms >= window_start_ms && entry.hour_ms <= current_hour_ms {
            *by_hour.entry(entry.hour_ms).or_default() += entry.bytes.max(0);
            if entry.hour_ms < earliest {
                earliest = entry.hour_ms;
            }
        }
    }

    let mut out = Vec::new();
    let mut running = total;
    let mut ts = current_hour_ms;
    loop {
        out.push(HistoryPoint {
            bucket: "hour",
            recorded_at: ts,
            used_bytes: running,
        });
        if ts <= earliest {
            break;
        }
        let bucket_bytes = by_hour.get(&ts).copied().unwrap_or(0);
        running = running.saturating_sub(bucket_bytes);
        ts -= HOUR_MS;
    }
    out.reverse();
    out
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
            hourly: None,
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
            hourly: None,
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

    #[test]
    fn daily_history_points_accumulate_from_first_day_and_bridge_idle_days() {
        let d10 = 1_796_860_800_000; // 2026-12-10T00:00:00Z
        let d11 = d10 + 86_400_000;
        let d12 = d10 + 2 * 86_400_000;
        let d13 = d10 + 3 * 86_400_000;
        let points = build_daily_history_points(
            &[
                LedgerDay { day: "2026-12-10".into(), in_bytes: 20, out_bytes: 30 },
                // 2026-12-11 关机无流量，应顺延累计值
                LedgerDay { day: "2026-12-12".into(), in_bytes: 40, out_bytes: 10 },
            ],
            d13,
        );
        assert_eq!(
            points,
            vec![
                HistoryPoint { bucket: "day", recorded_at: d10, used_bytes: 50 },
                HistoryPoint { bucket: "day", recorded_at: d11, used_bytes: 50 },
                HistoryPoint { bucket: "day", recorded_at: d12, used_bytes: 100 },
                HistoryPoint { bucket: "day", recorded_at: d13, used_bytes: 100 },
            ]
        );

        // 无账本行时只写今天 0 点
        assert_eq!(
            build_daily_history_points(&[], d13),
            vec![HistoryPoint { bucket: "day", recorded_at: d13, used_bytes: 0 }]
        );
    }

    #[test]
    fn hourly_history_points_back_calculate_exact_cumulative_totals() {
        const H: i64 = 3_600_000;
        let period_start = 1_796_083_200_000; // 2026-12-01T00:00:00Z
        let h08 = period_start + 16 * 86_400_000 + 8 * H;
        let h09 = h08 + H;
        let h10 = h09 + H;
        let now = h10 + 1_800_000; // 10:30
        let points = build_hourly_history_points(
            Some(&[
                HourlyEntry { hour_ms: h08, bytes: 200 },
                HourlyEntry { hour_ms: h09, bytes: 300 },
                HourlyEntry { hour_ms: h10, bytes: 100 },
            ]),
            1_000,
            period_start,
            now,
        );
        assert_eq!(
            points,
            vec![
                HistoryPoint { bucket: "hour", recorded_at: h08, used_bytes: 600 },
                HistoryPoint { bucket: "hour", recorded_at: h09, used_bytes: 900 },
                HistoryPoint { bucket: "hour", recorded_at: h10, used_bytes: 1_000 },
            ]
        );
        // 相邻槽位差值精确等于对应小时流量
        assert_eq!(points[1].used_bytes - points[0].used_bytes, 300);
        assert_eq!(points[2].used_bytes - points[1].used_bytes, 100);

        // 无小时回填（常规 Cron）时只写当前整点
        assert_eq!(
            build_hourly_history_points(None, 1_000, period_start, now),
            vec![HistoryPoint { bucket: "hour", recorded_at: h10, used_bytes: 1_000 }]
        );
    }
}
