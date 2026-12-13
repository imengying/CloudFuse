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
    ProviderError, ProviderId, QuotaScope, Subject, UsageReading,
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
    /// 入 / 出向拆分：仅 `usage_split_in_out` 的厂商有意义。
    /// 概览 DTO 直接读表而非读它，因此这里只保留给测试与将来的日报明细。
    #[allow(dead_code)]
    pub in_bytes: i64,
    #[allow(dead_code)]
    pub out_bytes: i64,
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

    // -------------------------------------------------------------------
    // 1. 实例发现
    // -------------------------------------------------------------------
    let mut discovery_error: Option<ProviderError> = None;
    let mut discovery_complete = false;
    let instances: Vec<InstanceDescriptor> = match client.discover().await {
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
    let mut needs_full_month = std::collections::HashSet::new();
    if ctx.provider.capabilities().quota_scope == QuotaScope::Instance {
        const GAP_THRESHOLD_MS: i64 = 7 * 86_400_000;
        for instance in &instances {
            let earliest = db
                .ledger_earliest_day(ctx.id, QuotaScope::Instance, &instance.key, &period.key)
                .await
                .unwrap_or(None);
            let needs = match earliest {
                // 完全没有本账期记录：首次同步，拉整月补齐
                None => true,
                Some(_) => {
                    // 账本有记录时看最近一次同步：断档超过 7 天才需要整月回扫。
                    // 这样月中新建的实例只在首轮拉整月，之后回到 7 天窗口。
                    let last = db
                        .ledger_last_synced_at(ctx.id, QuotaScope::Instance, &instance.key)
                        .await
                        .unwrap_or(None);
                    last.is_none_or(|at| started.saturating_sub(at) > GAP_THRESHOLD_MS)
                }
            };
            if needs {
                needs_full_month.insert(instance.key.clone());
            }
        }
    }

    match client
        .read_usage(
            &period,
            &instances,
            discovery_error.as_ref(),
            &needs_full_month,
        )
        .await
    {
        Ok(readings) => {
            outcome.success = true;
            let mut usage_complete = true;
            let mut seen_subjects = std::collections::HashSet::new();
            for reading in readings {
                seen_subjects.insert((reading.scope, reading.subject.clone()));
                let label = subject_label(&reading, &instances, ctx.provider);
                // AWS 的日账本先落库，再从账本算本账期总量：
                // 这样跨月、重投、迟到回填都不需要额外特判。
                if let Some(entries) = &reading.ledger {
                    for entry in entries {
                        if let Err(err) = db
                            .upsert_ledger_day(
                                ctx.id,
                                reading.scope,
                                &reading.subject,
                                &entry.day,
                                entry.in_bytes,
                                entry.out_bytes,
                                started,
                            )
                            .await
                        {
                            outcome.warnings.push(format!("账本写入失败：{err}"));
                        }
                    }
                    // 用「账本全月求和」替代单次窗口求和，保证本账期累计正确
                    match db
                        .ledger_month_total(ctx.id, reading.scope, &reading.subject, &period.key)
                        .await
                    {
                        Ok((in_bytes, out_bytes)) => {
                            let quota = effective_quota(db, ctx, &reading).await;
                            persist_usage(
                                db,
                                ctx,
                                &reading,
                                &label,
                                in_bytes,
                                out_bytes,
                                quota,
                                &period,
                                started,
                            )
                            .await;
                            outcome.readings.push(SubjectUsage {
                                scope: reading.scope,
                                subject: reading.subject.clone(),
                                label,
                                period: period.key.clone(),
                                used_bytes: in_bytes + out_bytes,
                                in_bytes,
                                out_bytes,
                                quota_bytes: quota,
                            });
                        }
                        Err(err) => {
                            usage_complete = false;
                            outcome.warnings.push(format!("账本汇总失败：{err}"));
                        }
                    }
                    continue;
                }

                let quota = effective_quota(db, ctx, &reading).await;
                persist_usage(
                    db,
                    ctx,
                    &reading,
                    &label,
                    reading.in_bytes,
                    reading.out_bytes,
                    quota,
                    &period,
                    started,
                )
                .await;
                outcome.readings.push(SubjectUsage {
                    scope: reading.scope,
                    subject: reading.subject.clone(),
                    label,
                    period: period.key.clone(),
                    used_bytes: reading.used_bytes(),
                    in_bytes: reading.in_bytes,
                    out_bytes: reading.out_bytes,
                    quota_bytes: quota,
                });
            }

            // 部分实例指标失败或部分区域发现失败：把缺失主体标 stale，不写 0，也不允许误清熔断。
            if caps.quota_scope == QuotaScope::Instance {
                for instance in &instances {
                    if !seen_subjects.contains(&(QuotaScope::Instance, instance.key.clone())) {
                        usage_complete = false;
                        let msg = "本轮未获取到该实例的流量指标，保留上次数据";
                        outcome
                            .warnings
                            .push(format!("{}：{msg}", instance.key));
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
    // -------------------------------------------------------------------
    // 4. 余额（仅支持余额查询的厂商）
    // -------------------------------------------------------------------
    if caps.balance_query {
        // 30 分钟内已采过就复用，不重复打云接口
        let cached = db.get_balance(ctx.id).await.ok().flatten();
        let fresh = cached
            .as_ref()
            .is_some_and(|(_, sampled_at)| {
                started.saturating_sub(*sampled_at) < BALANCE_REFRESH_INTERVAL_MS
            });

        if fresh && !force_balance {
            outcome.balance = cached.map(|(balance, _)| balance);
        } else {
            match client.read_balance().await {
                Ok(balance) => {
                    if let Err(err) = db.save_balance(ctx.id, &balance, started).await {
                        outcome.warnings.push(format!("余额写入失败：{err}"));
                    }
                    outcome.balance = Some(balance);
                }
                Err(ProviderError::Unsupported(_)) => {}
                Err(err) => {
                    // 查询失败时沿用上次的值，而不是让余额消失
                    outcome.balance = cached.map(|(balance, _)| balance);
                    outcome.warnings.push(format!("余额查询失败：{}", err.short()));
                }
            }
        }
    }

    outcome
}

/// 根据主体决定生效配额：`quota_override_bytes` > Provider 推导值 > NULL。
async fn effective_quota(
    db: &Db,
    ctx: &AccountContext,
    reading: &UsageReading,
) -> Option<i64> {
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
        let raw = serde_json::to_string(instance).unwrap_or_else(|_| "{}".to_string());
        if let Err(err) = db.upsert_instance(ctx.id, instance, &raw, now).await {
            log_error!("实例快照写入失败：{err}");
        }
        // 新实例补默认规则（不覆盖已有配置）。判定见 `should_seed_instance_rule`。
        if should_seed_instance_rule(ctx.provider) {
            let scope = QuotaScope::Instance;
            let default_threshold = default_threshold_for(ctx, scope);
            let _ = db
                .ensure_quota_rule(
                    ctx.id,
                    scope,
                    &instance.key,
                    &instance_label(instance),
                    default_threshold,
                    now,
                )
                .await;
        }
    }
    // 已释放的实例：清掉快照，但**保留**用量历史与配额规则
    //（用户可能只是想暂时不监控，删除记录会让图表断档）。
    if prune
        && let Err(err) = db.prune_instances(ctx.id, &keys).await
    {
        log_error!("实例快照清理失败：{err}");
    }
}

/// 是否要为这台实例补一条 `quota_rules` 默认行。
///
/// **只有实例级配额的厂商才补**。账号级厂商（阿里云 CDT）的配额主体是
/// `(account, '')` 或 `(account, pool)`，把 `instance.key`（`i-xxxx`）当
/// subject 写进去会造出一条永远匹配不到任何读数、也永远不会被阈值逻辑
/// 评估的孤儿规则 —— 它在界面上还会显示成一个可编辑的配额行。
fn should_seed_instance_rule(provider: crate::provider::ProviderId) -> bool {
    provider.capabilities().quota_scope == QuotaScope::Instance
}

fn default_threshold_for(ctx: &AccountContext, scope: QuotaScope) -> i64 {
    match (&ctx.config, scope) {
        (crate::provider::ProviderConfig::Lightsail(config), QuotaScope::Instance) => {
            config.default_threshold_bytes()
        }
        _ => 0,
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
) {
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
    if let Err(err) = db.upsert_usage(&update).await {
        log_error!("用量写入失败：{err}");
        return;
    }

    // 规则里只补 label，不动阈值
    let _ = db
        .ensure_quota_rule(
            ctx.id,
            reading.scope,
            &reading.subject,
            label,
            0,
            now,
        )
        .await;

    // 图表：小时桶用整点，天桶用**计费日**零点（由 period 按厂商口径给出）
    let hour_bucket = now / 3_600_000 * 3_600_000;
    let day_bucket = period.day_start_ms(now);
    let used = update.used_bytes;
    let _ = db
        .upsert_history(
            ctx.id,
            reading.scope,
            &reading.subject,
            "hour",
            hour_bucket,
            &period.key,
            used,
            quota_bytes,
        )
        .await;
    let _ = db
        .upsert_history(
            ctx.id,
            reading.scope,
            &reading.subject,
            "day",
            day_bucket,
            &period.key,
            used,
            quota_bytes,
        )
        .await;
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

/// 构造配额主体列表。
///
/// 配额粒度决定主体结构：账号级只有一个共享池，实例级每个实例一个。
/// 调度器目前直接遍历表，这里保留一份纯函数实现，方便对照与测试。
#[allow(dead_code)]
pub fn subjects_for(caps: Capabilities, instances: &[InstanceDescriptor]) -> Vec<Subject> {
    match caps.quota_scope {
        QuotaScope::Account => vec![Subject::account("账号共享配额")],
        QuotaScope::Instance => instances
            .iter()
            .map(|instance| Subject::instance(instance.key.clone(), instance_label(instance)))
            .collect(),
    }
}

/// 阈值告警的去重键（每账期每主体一次）。
pub fn threshold_dedupe_key(
    account_id: i64,
    scope: QuotaScope,
    subject: &str,
    period: &str,
) -> String {
    format!(
        "threshold_fired:{account_id}:{}:{subject}:{period}",
        scope.as_str()
    )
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
        .add_event(
            Some(account_id),
            "",
            "",
            "collect_failed",
            "",
            detail,
            now,
        )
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
    fn account_scope_providers_never_seed_instance_rules() {
        // 阿里云是账号级配额：写实例级规则会造出永远不会被评估的孤儿行
        assert!(
            !should_seed_instance_rule(ProviderId::AliyunCdt),
            "账号级配额厂商不得按实例补 quota_rules"
        );
        assert!(
            should_seed_instance_rule(ProviderId::AwsLightsail),
            "实例级配额厂商应为新实例补默认规则"
        );
    }

    #[test]
    fn dedupe_keys_are_distinct_per_period_and_channel() {
        let a = threshold_dedupe_key(1, QuotaScope::Instance, "web-1", "2026-12");
        let b = threshold_dedupe_key(1, QuotaScope::Instance, "web-1", "2027-01");
        assert_ne!(a, b, "换账期必须能再次告警");
        assert!(a.starts_with("threshold_fired:1:instance:web-1:"));

        let tg = alert_dedupe_key("telegram", 1, QuotaScope::Instance, "web-1", "2026-12");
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
    fn subjects_follow_quota_scope() {
        let account_caps = ProviderId::AliyunCdt.capabilities();
        assert_eq!(subjects_for(account_caps, &[]).len(), 1);

        let instance_caps = ProviderId::AwsLightsail.capabilities();
        let subjects = subjects_for(
            instance_caps,
            &[descriptor("a", "us-east-1"), descriptor("b", "eu-west-1")],
        );
        assert_eq!(subjects.len(), 2);
        assert_eq!(subjects[0].scope, QuotaScope::Instance);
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
                in_bytes: 0,
                out_bytes: 1_500_000_000,
                quota_bytes: None,
            }],
            ..CollectOutcome::default()
        };
        assert!(ok.summary().contains("1 个配额主体"));
        assert!(ok.summary().contains("1.50 GB"));
    }
}
