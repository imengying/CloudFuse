//! # 调度与自动化
//!
//! 三条自动化链路，**全部受能力矩阵门控**：
//!
//! | 链路 | 能力要求 | 阿里云 CDT | AWS 光帆 |
//! |---|---|---|---|
//! | 配额阈值告警 | 阈值告警（所有厂商） | ✅ | ✅ |
//! | 阈值自动停机 | `threshold_stop` | ✅ | ✅ |
//! | 阈值摘除 DNS | `threshold_dns_withdraw` | ✅ | ✅ |
//! | 定时开关机 | `scheduled_power` | ✅ | ❌ 不执行 |
//!
//! 光帆**不做定时开关机**：它没有可靠的定时语义，误触发会直接打断业务。
//! 但**超量停机是支持的** —— 光帆额度用完后不会自动停，而是按 GB 继续计费，
//! 停机是唯一能真正止损的动作。
//!
//! 不支持的链路在**进入任何网络调用之前**被跳过，计入
//! [`CronReport::skipped_unsupported`]，不产生告警噪音。
//!
//! ## 为什么把「能力判断」和「执行」分开
//!
//! 判断写成纯函数（[`due_schedule`]、[`dns_wants_published`]），执行才碰网络。
//! 这样「光帆永远不会被下发定时启停指令」可以被单测钉死，而不依赖集成测试。

pub mod cron;
mod ddns;
mod threshold;

pub use ddns::*;
use threshold::evaluate_thresholds;
pub use threshold::is_threshold_stop_blocked;

use crate::collector::{
    CollectOutcome, SubjectUsage, alert_dedupe_key, claim_collect_failure_cooldown, collect_account,
    record_collect_failure,
};

use crate::db::Db;
use crate::dns::{CloudflareDns, DesiredState, DnsGroup, DnsRecordState, RecordType};
use crate::models::{
    self,
    AccountRow, StopState, DailyReportConfig, InstanceRow, QuotaRuleRow, UsageCurrentRow, now_ms,
};
use crate::notifier::{Channels, Message, NotifyOutcome};
use crate::provider::{
    AccountContext, Capabilities, InstanceStatus, OverLimitAction, PowerAction, ProviderClient,
    ProviderConfig, ProviderError, ProviderId, QuotaScope,
};

/// 定时开关机的补执行窗口（分钟）。比 Cron 间隔宽，让一次失败能在后续几轮
/// 补上；配合 `last_schedule_at` 去重，不会重复执行。
pub const SCHEDULE_WINDOW_MINUTES: u32 = 10;

/// 日报的补发窗口（分钟）。
pub const REPORT_WINDOW_MINUTES: u32 = 10;

/// 实例操作互斥锁 TTL（分钟）。
pub const INSTANCE_LOCK_TTL_MINUTES: i64 = 30;

// ===========================================================================
// 报告
// ===========================================================================

/// 一轮巡检的汇总。
#[derive(Debug, Clone, Default)]
pub struct CronReport {
    pub accounts_total: usize,
    pub accounts_refreshed: usize,
    pub accounts_failed: usize,
    pub thresholds_fired: usize,
    pub actions_taken: usize,
    /// 因能力不支持而跳过的自动化条数。
    pub skipped_unsupported: usize,
    pub retry_needed: bool,
    pub retry_collection: bool,
    pub notes: Vec<String>,
}

impl CronReport {
    pub fn summary(&self) -> String {
        let mut parts = vec![format!(
            "巡检 {} 个账号（成功 {}，失败 {}）",
            self.accounts_total, self.accounts_refreshed, self.accounts_failed
        )];
        if self.thresholds_fired > 0 {
            parts.push(format!("阈值触发 {} 次", self.thresholds_fired));
        }
        if self.actions_taken > 0 {
            parts.push(format!("执行动作 {} 次", self.actions_taken));
        }
        if self.skipped_unsupported > 0 {
            parts.push(format!("跳过不支持的能力 {} 项", self.skipped_unsupported));
        }
        parts.join("，")
    }
}

// ===========================================================================
// 通知闸门
// ===========================================================================

/// 通知闸门：把「按渠道去重」与「发送」绑在一起。
///
/// 渠道失败**不占用**该渠道的去重键，因此下一轮会自动补发；
/// 已成功的渠道因键已占用而不会重复。
#[derive(Clone, Default)]
pub struct NotifyGate {
    channels: Channels,
}

impl std::fmt::Debug for NotifyGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifyGate")
            .field("telegram", &self.channels.telegram.is_some())
            .field("bark", &self.channels.bark.is_some())
            .finish()
    }
}

impl NotifyGate {
    pub fn from_settings(app: &crate::AppCtx) -> Self {
        let mut channels = Channels::default();

        if let Some(raw) = app.settings_map.get(crate::models::setting_key::TELEGRAM)
            && let Ok(config) = serde_json::from_str::<crate::models::TelegramConfig>(raw)
            && config.enabled
            && let (Some(token_enc), Some(chat_id)) = (config.token_enc.as_deref(), config.chat_id)
            && let Some(token) =
                app.crypto.try_decrypt(token_enc, &crate::crypto::aad("telegram", "token"))
        {
            channels.telegram = Some(crate::notifier::TelegramChannel { token, chat_id });
        }

        if let Some(raw) = app.settings_map.get(crate::models::setting_key::BARK)
            && let Ok(config) = serde_json::from_str::<crate::models::BarkConfig>(raw)
            && config.enabled
            && let Some(device_key_enc) = config.device_key_enc.as_deref()
            && let Some(device_key) =
                app.crypto.try_decrypt(device_key_enc, &crate::crypto::aad("bark", "device_key"))
        {
            channels.bark = Some(crate::notifier::BarkChannel {
                server_url: config.server_url,
                device_key,
                normal_level: config.normal_level,
                alert_level: config.alert_level,
            });
        }
        Self { channels }
    }

    #[cfg(test)]
    pub fn disabled() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn has_channels(&self) -> bool {
        !self.channels.is_empty()
    }

    pub async fn send_test(&self, channel: Option<&str>) -> NotifyOutcome {
        crate::notifier::send_test(&self.channels, channel).await
    }

    /// 用于日报等一次性消息。
    pub async fn send(&self, message: Message) -> NotifyOutcome {
        if self.channels.is_empty() {
            return NotifyOutcome { results: Vec::new() };
        }
        crate::notifier::dispatch(&self.channels, &message).await
    }

    /// 按渠道去重后发送。每个渠道独立占用 `dedupe_keys` 中的 `alert_sent:<channel>:...`；
    /// 渠道发送失败时立即释放该渠道去重键，下一轮巡检可自动补发。
    #[allow(clippy::too_many_arguments)]
    pub async fn send_once(
        &self,
        db: &Db,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        period: &str,
        message: Message,
        now: i64,
    ) -> NotifyOutcome {
        if self.channels.is_empty() {
            return NotifyOutcome { results: Vec::new() };
        }

        let mut eligible = Channels::default();
        let mut claimed: Vec<(&'static str, String)> = Vec::new();
        if self.channels.telegram.is_some() {
            let key = alert_dedupe_key("telegram", account_id, scope, subject, period);
            if db.claim_dedupe_key(&key, now).await.unwrap_or(false) {
                eligible.telegram = self.channels.telegram.clone();
                claimed.push(("telegram", key));
            }
        }
        if self.channels.bark.is_some() {
            let key = alert_dedupe_key("bark", account_id, scope, subject, period);
            if db.claim_dedupe_key(&key, now).await.unwrap_or(false) {
                eligible.bark = self.channels.bark.clone();
                claimed.push(("bark", key));
            }
        }

        if eligible.is_empty() {
            return NotifyOutcome { results: Vec::new() };
        }
        let outcome = crate::notifier::dispatch(&eligible, &message).await;

        for (channel, key) in claimed {
            let delivered = outcome
                .results
                .iter()
                .any(|r| r.channel.eq_ignore_ascii_case(channel) && r.success);
            if delivered {
                let _ = db
                    .add_event(
                        Some(account_id),
                        scope.as_str(),
                        subject,
                        "alert_sent",
                        period,
                        &format!("{channel} 已送达"),
                        now,
                    )
                    .await;
            } else {
                // 发送失败必须释放去重键，允许下一轮自动补发
                let _ = db.release_dedupe_key(&key).await;
            }
        }

        outcome
    }
}

// ===========================================================================
// 账号客户端构造
// ===========================================================================

/// 已解密的账号运行上下文。
pub struct AccountRuntime {
    pub provider: ProviderId,
    pub capabilities: Capabilities,
    pub ctx: AccountContext,
    pub client: ProviderClient,
}

/// 从账号行构造运行上下文。凭据解密失败时返回 `Config` 错误。
pub fn build_runtime(
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
) -> Result<AccountRuntime, ProviderError> {
    let provider = account
        .provider_id()
        .ok_or_else(|| ProviderError::Config(format!("未知的云厂商：{}", account.provider)))?;
    let config = ProviderConfig::parse(provider, &account.provider_config)?;
    let ctx = AccountContext {
        id: account.id,
        provider,
        config,
        cloud_account_id: account.cloud_account_id.clone(),
    };
    let credentials =
        crate::provider::decrypt_credentials(crypto, provider, &account.credentials_enc)?;
    let client = ProviderClient::new(&ctx, credentials)?;
    Ok(AccountRuntime {
        provider,
        capabilities: provider.capabilities(),
        ctx,
        client,
    })
}

// ===========================================================================
// 采集 + 阈值判定
// ===========================================================================

/// 采集一个账号并执行阈值判定与 DNS 收敛（手动刷新入口）。
pub async fn refresh_account(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
    gate: &NotifyGate,
) -> CollectOutcome {
    let started = now_ms();
    let runtime = match build_runtime(crypto, account) {
        Ok(runtime) => runtime,
        Err(err) => {
            let message = err.short();
            let _ = db
                .set_account_verified(account.id, Some(&message), started)
                .await;
            if claim_collect_failure_cooldown(db, account.id, started).await {
                record_collect_failure(db, account.id, &message, started).await;
                gate
                    .send(
                        Message::alert(format!("{} 凭据不可用", account.name), message)
                            .with_group("CloudFuse"),
                    )
                    .await;
            }
            return CollectOutcome::default();
        }
    };

    // 首次采集顺带确认云侧身份（识别「换号」而非「换密钥」）
    let probed_cloud_id = if runtime.ctx.cloud_account_id.is_none() {
        runtime
            .client
            .probe()
            .await
            .ok()
            .filter(|id| !id.is_empty())
    } else {
        None
    };

    // 手动刷新路径：余额也强制重查
    let outcome =
        collect_account(db, &runtime.ctx, &runtime.client, runtime.capabilities, true).await;

    if outcome.success {
        let warning_text = (!outcome.warnings.is_empty()).then(|| outcome.warnings.join("；"));
        let _ = db
            .mark_account_verified(
                account.id,
                probed_cloud_id.as_deref(),
                warning_text.as_deref(),
                now_ms(),
            )
            .await;
    } else {
        // 记录账号级错误，让卡片上能直接看到「为什么没数据」
        let detail = outcome.warnings.join("；");
        let _ = db
            .mark_account_verified(
                account.id,
                probed_cloud_id.as_deref(),
                Some(&detail),
                now_ms(),
            )
            .await;
    }
    if !outcome.success && claim_collect_failure_cooldown(db, account.id, now_ms()).await {
        let detail = outcome.warnings.join("；");
        record_collect_failure(db, account.id, &detail, now_ms()).await;
        gate
            .send(
                Message::alert(format!("{} 采集失败", account.name), detail)
                    .with_group("CloudFuse"),
            )
            .await;
    }

    let _ = evaluate_thresholds(db, account, &runtime, &outcome, gate).await;
    if runtime.capabilities.dns_linkage {
        let mut dummy = CronReport::default();
        let _ = reconcile_account_dns(db, crypto, account, &runtime, &mut dummy).await;
    }
    outcome
}

// ===========================================================================
// 定时开关机（仅 scheduled_power）
// ===========================================================================

/// 判断定时开关机是否到期（纯函数）。
///
/// 关机优先于开机：避免「本该停机却又被拉起」多花一份钱。
pub fn due_schedule(instance: &InstanceRow, now: i64, tz: &str) -> Option<PowerAction> {
    let mode = instance.schedule_mode.as_deref().unwrap_or("");
    if mode != "simple" && mode != "advanced" {
        return None;
    }
    let last = instance.last_schedule_at.unwrap_or(0);
    let status = instance.status_enum();
    let window = SCHEDULE_WINDOW_MINUTES;

    // 关机优先于开机：避免「本该停机却又被拉起」多花一份钱。
    for action in [PowerAction::Stop, PowerAction::Start] {
        let occurrence = match (mode, action) {
            // 每日 HH:MM：把目标时刻换算成补偿窗口内最近一次发生的时间
            ("simple", PowerAction::Stop) => instance
                .schedule_stop_time
                .as_deref()
                .and_then(models::parse_hhmm)
                .and_then(|target| models::daily_occurrence_within(now, tz, target, window)),
            ("simple", PowerAction::Start) => instance
                .schedule_start_time
                .as_deref()
                .and_then(models::parse_hhmm)
                .and_then(|target| models::daily_occurrence_within(now, tz, target, window)),
            // 五字段 Cron
            (_, PowerAction::Stop) => instance
                .schedule_stop_cron
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .and_then(|expression| {
                    cron::last_occurrence_within(
                        expression,
                        tz,
                        now,
                        i64::from(window) * 60_000,
                    )
                }),
            (_, PowerAction::Start) => instance
                .schedule_start_cron
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .and_then(|expression| {
                    cron::last_occurrence_within(
                        expression,
                        tz,
                        now,
                        i64::from(window) * 60_000,
                    )
                }),
        };
        let Some(occurrence) = occurrence else {
            continue;
        };
        // 该触发时刻之后已经执行过
        if occurrence <= last {
            continue;
        }
        // 已处于目标状态就不必下发
        let already = match action {
            PowerAction::Start => status.is_running(),
            PowerAction::Stop => matches!(status, InstanceStatus::Stopped),
        };
        if already {
            continue;
        }
        return Some(action);
    }
    None
}

/// 某台实例在当前时刻是否「允许运行」（对齐 CDT-Monitor）。
///
/// * `simple` 模式：按 `[start, stop)` 全时段判断（支持跨午夜，只配关机则 `< stop`，只配开机则 `>= start`）。
/// * `advanced` 模式：全历史回看最近一次开机与最近一次关机的触发时刻，同刻关机优先 (`start > stop`)。
pub fn automation_allowed(instance: &InstanceRow, now: i64, tz: &str) -> bool {
    if !instance.has_schedule() {
        return true;
    }
    let mode = instance.schedule_mode.as_deref().unwrap_or("");
    if mode == "simple" {
        let now_minutes = models::local_minutes_of_day(now, tz);
        let start = instance.schedule_start_time.as_deref().and_then(models::parse_hhmm);
        let stop = instance.schedule_stop_time.as_deref().and_then(models::parse_hhmm);
        return match (start, stop) {
            (None, None) => true,
            (Some(s), None) => now_minutes >= s,
            (None, Some(e)) => now_minutes < e,
            (Some(s), Some(e)) => {
                if s == e {
                    true
                } else if s < e {
                    now_minutes >= s && now_minutes < e
                } else {
                    now_minutes >= s || now_minutes < e
                }
            }
        };
    }
    let last_start = instance
        .schedule_start_cron
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|expr| cron::last_occurrence_within(expr, tz, now, i64::MAX));
    let last_stop = instance
        .schedule_stop_cron
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|expr| cron::last_occurrence_within(expr, tz, now, i64::MAX));
    match (last_start, last_stop) {
        (Some(start), Some(stop)) => start > stop,
        (_, Some(_)) => false,
        (Some(_), None) => true,
        (None, None) => true,
    }
}

/// 定时关机后的保活避让期（分钟）。
///
/// 定时关机发生在快照刷新之后，如果不避让，同一轮巡检会把自己刚停的机器
/// 立刻拉起来。10 分钟足够覆盖一轮巡检 + 状态收敛。
pub const KEEP_ALIVE_STOP_GRACE_MINUTES: i64 = 10;

/// 判断某台实例此刻是否应当被保活拉起。
///
/// 纯函数，便于把「什么情况下不许拉起」钉死在单测里：
/// 非抢占式 / 未开保活 / 非停止态 / 过渡态 / 不在允许运行时段 /
/// 刚做过定时关机 / 已触发流量熔断 —— 任一成立都不拉起。
pub fn keep_alive_due(
    instance: &InstanceRow,
    now: i64,
    tz: &str,
    threshold_blocked: bool,
) -> bool {
    if !instance.is_spot() || !instance.keep_alive_enabled() {
        return false;
    }
    if !matches!(instance.status_enum(), InstanceStatus::Stopped) {
        return false;
    }
    // 熔断优先：超限时绝不能把实例拉回来
    if threshold_blocked {
        return false;
    }
    // 只在允许运行的时段内保活
    if !automation_allowed(instance, now, tz) {
        return false;
    }
    // 刚做过定时关机：避让期内不拉起
    if let Some(stop_at) = instance.last_schedule_stop_at
        && now.saturating_sub(stop_at) < KEEP_ALIVE_STOP_GRACE_MINUTES * 60_000
    {
        return false;
    }
    true
}

/// 执行定时开关机（调用方已确认 `caps.scheduled_power`）。
pub async fn run_scheduled_power(
    db: &Db,
    runtime: &AccountRuntime,
    account: &AccountRow,
    instance: &InstanceRow,
    action: PowerAction,
    tz: &str,
) -> Result<String, String> {
    if !runtime.capabilities.scheduled_power {
        // 第二道闸门：即使上游判断出错，也绝不发出启停请求
        return Err("当前云厂商不支持定时开关机".into());
    }
    let lock = format!("instance:{}:{}", account.id, instance.instance_key);
    let owner = crate::crypto::random_hex(8).map_err(|e| e.to_string())?;
    if !db
        .acquire_lock(&lock, &owner, now_ms(), INSTANCE_LOCK_TTL_MINUTES * 60_000)
        .await
        .map_err(|e| e.to_string())?
    {
        return Err("实例正在执行其它操作，稍后重试".into());
    }

    let outcome = async {
        runtime
            .client
            .set_power(
                &instance.instance_key,
                action,
                &instance.region,
                instance.stop_mode_enum(),
            )
            .await
            .map_err(|err| err.short())?;
        let _ = db
            .record_power_action(account.id, &instance.instance_key, action)
            .await;
        let _ = db
            .mark_schedule_done(
                account.id,
                &instance.instance_key,
                now_ms(),
                matches!(action, PowerAction::Stop),
            )
            .await;
        let _ = db
            .add_event(
                Some(account.id),
                QuotaScope::Instance.as_str(),
                &instance.instance_key,
                "scheduled_power",
                crate::models::local_date(now_ms(), tz).as_str(),
                match action {
                    PowerAction::Start => "按定时计划开机",
                    PowerAction::Stop => "按定时计划关机",
                },
                now_ms(),
            )
            .await;
        Ok::<String, String>(match action {
            PowerAction::Start => "已按计划启动".into(),
            PowerAction::Stop => "已按计划停止".into(),
        })
    }
    .await;

    let _ = db.release_lock(&lock, &owner).await;
    outcome
}

// ===========================================================================
// 一轮账号巡检
// ===========================================================================

/// 一个账号的一轮完整巡检（Cron 队列消息的处理体）。
pub async fn run_account_cron(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
    gate: &NotifyGate,
    tz: &str,
) -> CronReport {
    let mut report = CronReport {
        accounts_total: 1,
        ..CronReport::default()
    };
    if !account.is_enabled() {
        return report;
    }

    let runtime = match build_runtime(crypto, account) {
        Ok(runtime) => runtime,
        Err(err) => {
            report.accounts_failed = 1;
            report.notes.push(err.short());
            // 凭据问题无法做任何自动化，但仍要告警
            if claim_collect_failure_cooldown(db, account.id, now_ms()).await {
                record_collect_failure(db, account.id, &err.short(), now_ms()).await;
                gate.send(
                    Message::alert(format!("{} 凭据不可用", account.name), err.short())
                        .with_group("CloudFuse"),
                )
                .await;
            }
            return report;
        }
    };
    let caps = runtime.capabilities;

    // 定时巡检：余额在 30 分钟内复用，省子请求配额
    let outcome = collect_account(db, &runtime.ctx, &runtime.client, caps, false).await;
    if outcome.success {
        report.accounts_refreshed = 1;
        let warning_text = (!outcome.warnings.is_empty()).then(|| outcome.warnings.join("；"));
        let _ = db
            .set_account_verified(account.id, warning_text.as_deref(), now_ms())
            .await;
    } else {
        report.accounts_failed = 1;
        report.retry_needed = outcome.transient_error;
        report.retry_collection = outcome.transient_error;
        let detail = outcome.warnings.join("；");
        let _ = db
            .set_account_verified(account.id, Some(&detail), now_ms())
            .await;
        if claim_collect_failure_cooldown(db, account.id, now_ms()).await {
            record_collect_failure(db, account.id, &detail, now_ms()).await;
            gate.send(
                Message::alert(format!("{} 采集失败", account.name), detail)
                    .with_group("CloudFuse"),
            )
            .await;
        }
    }
    report.notes.extend(outcome.warnings.clone());
    if report.retry_collection {
        return report;
    }

    let (fired, acted) = evaluate_thresholds(db, account, &runtime, &outcome, gate).await;
    report.thresholds_fired += fired;
    report.actions_taken += acted;

    // 定时开关机：能力不支持时直接跳过，不产生任何调用；开机受熔断闸门约束
    let instances = db.list_instances(account.id).await.unwrap_or_default();
    if caps.scheduled_power {
        for instance in &instances {
            let Some(action) = due_schedule(instance, now_ms(), tz) else {
                continue;
            };
            if matches!(action, PowerAction::Start)
                && is_threshold_stop_blocked(
                    db,
                    runtime.provider,
                    account.id,
                    &instance.instance_key,
                    &instance.region,
                )
                .await
            {
                let _ = db
                    .mark_schedule_done(account.id, &instance.instance_key, now_ms(), false)
                    .await;
                let _ = db
                    .add_event(
                        Some(account.id),
                        QuotaScope::Instance.as_str(),
                        &instance.instance_key,
                        "schedule_start_blocked",
                        crate::models::local_date(now_ms(), tz).as_str(),
                        "本月已触发流量熔断停机，定时开机被拦截",
                        now_ms(),
                    )
                    .await;
                report
                    .notes
                    .push(format!("{}：已熔断，跳过定时开机", instance.instance_key));
                continue;
            }
            match run_scheduled_power(db, &runtime, account, instance, action, tz).await {
                Ok(message) => {
                    report.actions_taken += 1;
                    report.notes.push(format!("{}：{message}", instance.instance_key));
                }
                Err(err) => {
                    report.retry_needed = true;
                    report.notes.push(format!("{}：{err}", instance.instance_key));
                }
            }
        }
    } else {
        report.skipped_unsupported += instances
            .iter()
            .filter(|instance| {
                instance.schedule_start_cron.is_some() || instance.schedule_stop_cron.is_some()
            })
            .count();
    }

    // 抢占式保活：只在阿里云这类支持 spot_keep_alive 的厂商上跑
    if caps.spot_keep_alive {
        // **必须重新读实例**：上面的定时关机可能已写入过渡态。
        let fresh = db.list_instances(account.id).await.unwrap_or_default();
        run_keep_alive(db, &runtime, account, &fresh, &outcome, tz, &mut report).await;
    }

    // DNS 收敛（同时支持阿里云 Account 粒度与 AWS Instance 粒度，并清理已关闭的旧记录）
    let _ = reconcile_account_dns(db, crypto, account, &runtime, &mut report).await;

    report
}

/// 抢占式保活：把被回收的 spot 实例重新拉起。
///
/// 四道闸门缺一不可（顺序即优先级）：
/// 1. 能力支持（`spot_keep_alive`）；
/// 2. 实例自身开启保活且确为抢占式；
/// 3. **未触发流量熔断**（超限时绝不能把机器拉回来）；
/// 4. 处于允许运行时段、且不在定时关机后的避让期内。
async fn run_keep_alive(
    db: &Db,
    runtime: &AccountRuntime,
    account: &AccountRow,
    instances: &[InstanceRow],
    outcome: &CollectOutcome,
    tz: &str,
    report: &mut CronReport,
) {
    let now = now_ms();
    // 采集失败时状态不可信，不贸然拉起
    if !outcome.success {
        return;
    }

    for instance in instances {
        let blocked = is_threshold_stop_blocked(
            db, runtime.provider, account.id, &instance.instance_key, &instance.region,
        ).await;
        if !keep_alive_due(instance, now, tz, blocked) {
            continue;
        }
        // 与定时/手动开关机共用同一把实例锁，彻底互斥
        let lock = format!("instance:{}:{}", account.id, instance.instance_key);
        let owner = match crate::crypto::random_hex(8) {
            Ok(owner) => owner,
            Err(_) => continue,
        };
        if !db
            .acquire_lock(&lock, &owner, now, INSTANCE_LOCK_TTL_MINUTES * 60_000)
            .await
            .unwrap_or(false)
        {
            continue;
        }
        let result = async {
            runtime
                .client
                .set_power(
                    &instance.instance_key,
                    PowerAction::Start,
                    &instance.region,
                    instance.stop_mode_enum(),
                )
                .await
                .map_err(|err| err.short())?;
            if let Err(err) = db
                .record_power_action(account.id, &instance.instance_key, PowerAction::Start)
                .await
            {
                log_error!("保活状态写入失败：{err}");
            }
            if let Err(err) = db
                .add_event(
                    Some(account.id),
                    QuotaScope::Instance.as_str(),
                    &instance.instance_key,
                    "spot_keep_alive",
                    "",
                    "抢占式实例被回收，已自动拉起",
                    now_ms(),
                )
                .await
            {
                log_error!("保活事件写入失败：{err}");
            }
            Ok::<(), String>(())
        }
        .await;
        let _ = db.release_lock(&lock, &owner).await;
        match result {
            Ok(()) => {
                report.actions_taken += 1;
                report
                    .notes
                    .push(format!("{}：抢占式保活已拉起", instance.instance_key));
            }
            Err(err) => {
                report.retry_needed = true;
                report
                    .notes
                    .push(format!("{}：保活失败 {err}", instance.instance_key));
            }
        }
    }
}

/// 采集停滞告警的判定窗口。
///
/// 巡检间隔 5 分钟，15 分钟即连续 3 轮没有成功数据 —— 那已经不能算抖动。
pub const STALL_THRESHOLD_MS: i64 = 15 * 60_000;

/// 一次采集停滞告警的内容。
#[derive(Debug, Clone, PartialEq)]
pub struct StalledAccount {
    pub account_id: i64,
    pub name: String,
    /// 距上次成功采集的分钟数。
    pub minutes: i64,
}

/// 找出「长时间没有成功采集」的账号（纯函数）。
///
/// 判定依据是**最后一次成功采样时间**，而不是 `last_error` 是否为空：
/// 连续失败时 `last_error` 会被反复覆盖，看不出「已经停了多久」。
/// 从未成功过的账号以创建时间为起点计时，避免新账号立刻告警。
fn stalled_accounts(
    accounts: &[crate::db::CronTarget], minutes:i64, now:i64,
) -> Vec<StalledAccount> {
    accounts.iter().filter_map(|account| {
        let age = now.saturating_sub(account.last_sample.unwrap_or(account.created_at));
        let threshold = (account.interval(minutes) * 3 * 60_000).max(STALL_THRESHOLD_MS);
        (age >= threshold).then(|| StalledAccount {
            account_id: account.id,
            name: account.name.clone(),
            minutes: age / 60_000,
        })
    }).collect()
}

/// 检查采集是否停滞，并在需要时告警。
///
/// 为什么必须有这条：如果云接口一直失败，卡片上的用量会停在旧值，
/// 而**熔断正是靠用量触发的** —— 采集停了，熔断就静默失效了。
/// 这类失效比超限本身更危险，因为它看起来一切正常。
///
/// 调用点在 Cron 派发端（`tasks::dispatch_cron`）：即使队列积压，
/// 也能独立发现停滞。
pub async fn check_collection_health(
    db: &Db,
    accounts: &[crate::db::CronTarget],
    minutes: i64,
    gate: &NotifyGate,
    now: i64,
) -> Result<Vec<StalledAccount>, String> {
    let stalled = stalled_accounts(accounts, minutes, now);
    if stalled.is_empty() {
        return Ok(Vec::new());
    }

    let details: Vec<String> = stalled
        .iter()
        .map(|item| format!("{}：已 {} 分钟未采集到新数据", item.name, item.minutes))
        .collect();
    let message = Message::alert(
        "采集停滞",
        "用量停止更新后熔断将不再生效，请检查云接口、队列积压与 Worker 日志",
    )
    .with_details(details.clone())
    .with_group("CloudFuse");

    // 合并所有停滞账号只发一条汇总告警，每小时至多一次；失败释放去重键。
    let hour_bucket = now / 3_600_000;
    let key = format!("health_stalled:{hour_bucket}");
    if db.claim_dedupe_key(&key, now).await.unwrap_or(false) {
        let outcome = gate.send(message).await;
        if outcome.any_success() {
            let _ = db
                .add_event(
                    None,
                    "",
                    "",
                    "collection_stalled",
                    "",
                    &details.join("；"),
                    now,
                )
                .await;
        } else if !outcome.results.is_empty() {
            let _ = db.release_dedupe_key(&key).await;
        }
    }
    Ok(stalled)
}

// ===========================================================================
// 日报
// ===========================================================================

/// 日报是否到期。返回该次触发所属的本地日期串（用于去重），跨午夜窗口也不会重复推送。
pub fn report_due(config: &DailyReportConfig, now: i64, fallback_tz: &str) -> Option<String> {
    if !config.enabled {
        return None;
    }
    let tz = if config.timezone.trim().is_empty() {
        fallback_tz
    } else {
        config.timezone.as_str()
    };
    let target = crate::models::parse_hhmm(&config.time)?;
    let at = crate::models::daily_occurrence_within(now, tz, target, REPORT_WINDOW_MINUTES)?;
    let date = crate::models::local_date(at, tz);
    if config.last_sent_date.as_deref().is_some_and(|prev| prev >= date.as_str()) {
        return None;
    }
    Some(date)
}

/// 构造日报正文。
pub async fn build_daily_report(db: &Db, now: i64, tz: &str) -> Option<Message> {
    let accounts = db.list_accounts().await.ok()?;
    let enabled: Vec<&AccountRow> = accounts.iter().filter(|a| a.is_enabled()).collect();
    if enabled.is_empty() {
        return None;
    }
    let usage = db.list_all_usage().await.ok()?;
    let rules = db.list_all_quota_rules().await.ok()?;

    let mut details = Vec::new();
    let mut alerts = 0usize;
    for account in &enabled {
        let rows: Vec<&UsageCurrentRow> = usage
            .iter()
            .filter(|row| row.account_id == account.id)
            .collect();
        if rows.is_empty() {
            details.push(format!("{}：暂无采样数据", account.name));
            continue;
        }
        for row in rows {
            let rule = rules
                .iter()
                .find(|rule| rule.account_id == account.id && rule.subject == row.subject);
            let label = rule
                .map(|rule| rule.label.clone())
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| row.subject.clone());
            let percent = crate::provider::quota::usage_percent(row.used_bytes, row.quota_bytes);
            let amount = crate::models::human_bytes(row.used_bytes);
            let line = match percent {
                Some(percent) => format!("{label} {amount}（{percent:.1}%）"),
                None => format!("{label} {amount}"),
            };
            if rule.is_some_and(|rule| rule.threshold_reached(row.used_bytes)) {
                alerts += 1;
                details.push(format!("⚠️ {} · {line}", account.name));
            } else {
                details.push(format!("{} · {line}", account.name));
            }
        }
    }

    let title = if alerts > 0 {
        format!("CloudFuse 日报（{alerts} 项超限）")
    } else {
        "CloudFuse 日报".to_string()
    };
    let body = format!(
        "{} · {} 个账号",
        crate::models::local_datetime(now, tz).format("%Y-%m-%d %H:%M"),
        enabled.len()
    );
    Some(
        Message::info(title, body)
            .with_details(details)
            .with_group("CloudFuse"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instance(status: InstanceStatus, start: Option<&str>, stop: Option<&str>) -> InstanceRow {
        InstanceRow {
            account_id: 1,
            instance_key: "web-1".into(),
            name: "web-1".into(),
            region: "cn-hongkong".into(),
            zone: String::new(),
            bundle_id: None,
            monthly_quota_bytes: None,
            status: crate::db::status_key(&status).to_string(),
            public_ip: Some("47.0.0.1".into()),
            public_ipv6: None,
            private_ip: None,
            spot: 0,
            static_ip: 0,
            keep_alive: 0,
            stop_mode: None,
            schedule_mode: Some("advanced".into()),
            schedule_start_time: None,
            schedule_stop_time: None,
            schedule_start_cron: start.map(str::to_string),
            schedule_stop_cron: stop.map(str::to_string),
            last_schedule_at: None,
            last_schedule_stop_at: None,
        }
    }

    fn rule(dns_on: bool, threshold: i64) -> QuotaRuleRow {
        QuotaRuleRow {
            account_id: 1,
            scope: "instance".into(),
            subject: "web-1".into(),
            label: "web-1".into(),
            quota_override_bytes: None,
            threshold_bytes: threshold,
            over_limit_action: "stop_and_notify".into(),
            dns_enabled: if dns_on { 1 } else { 0 },
            dns_group_id: Some(1),
            dns_label: String::new(),
        }
    }

    fn usage_row(used: i64, fired: bool) -> UsageCurrentRow {
        UsageCurrentRow {
            account_id: 1,
            scope: "instance".into(),
            subject: "web-1".into(),
            period: "2026-12".into(),
            used_bytes: used,
            in_bytes: 0,
            out_bytes: used,
            quota_bytes: Some(1_000),
            sampled_at: Some(1),
            sample_status: "ok".into(),
            sample_error: None,
            threshold_fired_period: if fired { Some("2026-12".into()) } else { None },
            stop_state: StopState::Idle,
        }
    }

    #[test]
    fn report_summary_is_readable() {
        let report = CronReport {
            accounts_total: 3,
            accounts_refreshed: 2,
            accounts_failed: 1,
            thresholds_fired: 1,
            actions_taken: 1,
            skipped_unsupported: 2,
            retry_needed: true,
            retry_collection: false,
            notes: vec![],
        };
        let summary = report.summary();
        assert!(summary.contains("巡检 3 个账号"));
        assert!(summary.contains("成功 2"));
        assert!(summary.contains("阈值触发 1 次"));
        assert!(summary.contains("跳过不支持的能力 2 项"));
    }

    // -----------------------------------------------------------------------
    // 定时开关机
    // -----------------------------------------------------------------------

    #[test]
    fn due_schedule_requires_advanced_mode() {
        let now = 1_797_000_000_000;
        let mut row = instance(InstanceStatus::Stopped, Some("* * * * *"), None);
        row.schedule_mode = Some("simple".into());
        assert!(due_schedule(&row, now, "UTC+8").is_none());

        row.schedule_mode = None;
        assert!(due_schedule(&row, now, "UTC+8").is_none());
    }

    #[test]
    fn due_schedule_skips_when_already_in_target_state() {
        let now = 1_797_000_000_000;
        let running = instance(InstanceStatus::Running, Some("* * * * *"), None);
        assert!(due_schedule(&running, now, "UTC+8").is_none());
    }

    #[test]
    fn due_schedule_fires_for_stopped_instance() {
        let now = 1_797_000_000_000;
        let stopped = instance(InstanceStatus::Stopped, Some("* * * * *"), None);
        assert_eq!(due_schedule(&stopped, now, "UTC+8"), Some(PowerAction::Start));
    }

    #[test]
    fn due_schedule_deduplicates_by_last_run() {
        let now = 1_797_000_000_000;
        let mut row = instance(InstanceStatus::Stopped, Some("* * * * *"), None);
        row.last_schedule_at = Some(now);
        assert!(
            due_schedule(&row, now, "UTC+8").is_none(),
            "同一触发时刻不应重复执行"
        );
    }

    #[test]
    fn stop_takes_priority_over_start() {
        let now = 1_797_000_000_000;
        let row = instance(InstanceStatus::Running, Some("* * * * *"), Some("* * * * *"));
        assert_eq!(due_schedule(&row, now, "UTC+8"), Some(PowerAction::Stop));
    }

    // -----------------------------------------------------------------------
    // DNS 期望状态
    // -----------------------------------------------------------------------

    #[test]
    fn aliyun_dns_follows_running_state() {
        let caps = ProviderId::AliyunCdt.capabilities();
        let running = instance(InstanceStatus::Running, None, None);
        let stopped = instance(InstanceStatus::Stopped, None, None);
        let rule = rule(true, 0);

        assert!(dns_wants_published(&caps, &running, None, Some(&rule)));
        assert!(!dns_wants_published(&caps, &stopped, None, Some(&rule)));

        let no_ip = InstanceRow {
            public_ip: None,
            ..running
        };
        assert!(!dns_wants_published(&caps, &no_ip, None, Some(&rule)));
    }

    /// 采集停滞判定。
    ///
    /// 这条告警是「熔断静默失效」的唯一防线：采集停了，阈值就永远不会触发，
    /// 而界面看起来只是「数字没变」。
    #[test]
    fn stalled_accounts_respect_threshold_and_creation_time() {
        let now = 1_800_000_000_000;
        let target = |id, age, last_sample| crate::db::CronTarget {
            id, name: format!("test-{id}"), created_at: now-age, last_sample, last_cron_at: None, fast: 0,
        };
        let accounts = [
            target(1, 3_600_000, Some(now-60_000)),
            target(2, 3_600_000, Some(now-20*60_000)),
            target(3, 60_000, None),
            target(4, 3_600_000, None),
        ];
        let stalled = stalled_accounts(&accounts, 5, now);
        assert_eq!(stalled.iter().map(|item| item.account_id).collect::<Vec<_>>(), vec![2,4]);
        assert_eq!(stalled[0].minutes,20);
    }

    #[test]
    fn hourly_polling_keeps_fast_alerts_for_automation() {
        let now = 1_800_000_000_000;
        let mut account = crate::db::CronTarget {
            id:1, name:"test".into(), created_at:now-3_600_000, last_sample:None, last_cron_at:None, fast:0,
        };
        assert!(stalled_accounts(std::slice::from_ref(&account),60,now).is_empty());
        account.fast = 1;
        assert_eq!(stalled_accounts(&[account],60,now).len(),1);
    }

    #[test]
    fn lightsail_dns_follows_threshold() {
        let caps = ProviderId::AwsLightsail.capabilities();
        let running = instance(InstanceStatus::Running, None, None);
        let rule = rule(true, 900);

        assert!(dns_wants_published(
            &caps,
            &running,
            Some(&usage_row(500, false)),
            Some(&rule)
        ));
        // 即使光帆现在支持停机，DNS 摘除仍然是独立的熔断手段：
        // 用户可能只想让流量别再进来，而不想关机。
        assert!(
            !dns_wants_published(&caps, &running, Some(&usage_row(1000, true)), Some(&rule)),
            "超限后必须摘除 DNS"
        );
    }

    #[test]
    fn ipv6_only_instance_wants_dns_published() {
        let caps = ProviderId::AwsLightsail.capabilities();
        let mut inst = instance(InstanceStatus::Running, None, None);
        inst.public_ip = None;
        inst.public_ipv6 = Some("2600:1f18::9".into());
        assert!(dns_wants_published(&caps, &inst, None, Some(&rule(true, 100))));

        // IPv4 和 IPv6 都没有时不发布
        inst.public_ipv6 = None;
        assert!(!dns_wants_published(&caps, &inst, None, Some(&rule(true, 100))));
    }

    #[test]
    fn dns_requires_rule_switch() {
        let caps = ProviderId::AwsLightsail.capabilities();
        let running = instance(InstanceStatus::Running, None, None);
        assert!(!dns_wants_published(
            &caps,
            &running,
            Some(&usage_row(0, false)),
            Some(&rule(false, 900))
        ));
        assert!(!dns_wants_published(&caps, &running, None, None));
    }

    // -----------------------------------------------------------------------
    // 日报
    // -----------------------------------------------------------------------

    #[test]
    fn daily_report_due_window() {
        // 2026-12-10T01:00:00Z == 北京时间 09:00
        let now = 1_796_864_400_000;
        let config = DailyReportConfig {
            enabled: true,
            time: "09:00".into(),
            timezone: "UTC+8".into(),
            last_sent_date: None,
        };
        assert_eq!(report_due(&config, now, "UTC+8"), Some("2026-12-10".to_string()));

        let sent = DailyReportConfig {
            last_sent_date: Some("2026-12-10".into()),
            ..config.clone()
        };
        assert!(report_due(&sent, now, "UTC+8").is_none());

        let disabled = DailyReportConfig {
            enabled: false,
            ..config
        };
        assert!(report_due(&disabled, now, "UTC+8").is_none());

        // 跨午夜窗口（23:55 在次日 00:02 检查）：归属日期应为昨天，已发过则不重发
        let midnight_config = DailyReportConfig {
            enabled: true,
            time: "23:55".into(),
            timezone: "UTC+8".into(),
            last_sent_date: Some("2026-12-10".into()),
        };
        // 2026-12-10T16:02:00Z == 北京时间 2026-12-11T00:02+08
        let after_midnight = 1_796_918_520_000;
        assert!(
            report_due(&midnight_config, after_midnight, "UTC+8").is_none(),
            "跨午夜补偿窗口不得重复发送昨日日报"
        );
    }

    #[test]
    fn daily_report_outside_window_is_not_due() {
        // 北京时间 12:00，配置的 09:00 已过窗口
        let now = 1_796_875_200_000;
        let config = DailyReportConfig {
            enabled: true,
            time: "09:00".into(),
            timezone: "UTC+8".into(),
            last_sent_date: None,
        };
        assert!(report_due(&config, now, "UTC+8").is_none());
    }

    // -----------------------------------------------------------------------
    // simple 模式（每日 HH:MM）
    // -----------------------------------------------------------------------

    fn simple_instance(
        start: Option<&str>,
        stop: Option<&str>,
        status: InstanceStatus,
    ) -> InstanceRow {
        let mut row = instance(status, None, None);
        row.schedule_mode = Some("simple".into());
        row.schedule_start_time = start.map(str::to_string);
        row.schedule_stop_time = stop.map(str::to_string);
        row
    }

    /// 北京时间 2026-12-10 09:05，配置「每天 09:00 开机」→ 应触发开机
    #[test]
    fn simple_schedule_fires_within_window() {
        let now = 1_796_864_400_000 + 5 * 60_000; // 01:05Z == 09:05+08
        let row = simple_instance(Some("09:00"), None, InstanceStatus::Stopped);
        assert_eq!(due_schedule(&row, now, "UTC+8"), Some(PowerAction::Start));
    }

    #[test]
    fn simple_schedule_outside_window_does_nothing() {
        // 北京时间 09:30，已过 10 分钟补偿窗口
        let now = 1_796_864_400_000 + 30 * 60_000;
        let row = simple_instance(Some("09:00"), None, InstanceStatus::Stopped);
        assert!(due_schedule(&row, now, "UTC+8").is_none());
    }

    #[test]
    fn simple_schedule_dedupes_by_last_run() {
        let now = 1_796_864_400_000 + 5 * 60_000;
        let mut row = simple_instance(Some("09:00"), None, InstanceStatus::Stopped);
        row.last_schedule_at = Some(1_796_864_400_000);
        assert!(due_schedule(&row, now, "UTC+8").is_none());
    }

    /// 跨零点：北京 00:03 应匹配「昨天 23:59」，而不是等到今晚
    #[test]
    fn simple_schedule_handles_midnight_window() {
        // 2026-12-10T16:03:00Z == 2026-12-11T00:03+08
        let now = 1_796_918_580_000;
        let row = simple_instance(Some("23:59"), None, InstanceStatus::Stopped);
        assert_eq!(due_schedule(&row, now, "UTC+8"), Some(PowerAction::Start));
    }

    #[test]
    fn simple_stop_takes_priority() {
        let now = 1_796_864_400_000 + 2 * 60_000; // 09:02+08
        let mut row = simple_instance(Some("09:00"), Some("09:00"), InstanceStatus::Running);
        row.schedule_mode = Some("simple".into());
        assert_eq!(due_schedule(&row, now, "UTC+8"), Some(PowerAction::Stop));
    }

    // -----------------------------------------------------------------------
    // 允许运行时段（保活用的自动化闸门）
    // -----------------------------------------------------------------------

    #[test]
    fn automation_allowed_without_schedule() {
        let row = simple_instance(None, None, InstanceStatus::Stopped);
        assert!(automation_allowed(&row, 1_796_864_400_000, "UTC+8"));
    }

    /// 只配了关机时刻：过了关机点（哪怕已过 2 小时）也不允许运行，避免保活把机器拉回来。
    #[test]
    fn automation_blocked_after_stop_only() {
        let now = 1_796_864_400_000 + 3 * 60_000; // 09:03+08
        let row = simple_instance(None, Some("09:00"), InstanceStatus::Stopped);
        assert!(
            !automation_allowed(&row, now, "UTC+8"),
            "只配关机时，关机后必须禁止保活，否则定时关机形同虚设"
        );
        // 过了 2 小时依然处于停机时段，绝不能在 11 分钟后把机器拉起
        assert!(
            !automation_allowed(&row, now + 2 * 3_600_000, "UTC+8"),
            "定时关机超过 10 分钟后仍处于停机时段，保活不得拉起"
        );
    }

    /// 只配了开机时刻：开机后一直允许。
    #[test]
    fn automation_allowed_after_start_only() {
        let now = 1_796_864_400_000 + 3 * 60_000;
        let row = simple_instance(Some("09:00"), None, InstanceStatus::Stopped);
        assert!(automation_allowed(&row, now, "UTC+8"));
    }

    // -----------------------------------------------------------------------
    // 保活
    // -----------------------------------------------------------------------

    fn spot_instance(status: InstanceStatus) -> InstanceRow {
        let mut row = simple_instance(None, None, status);
        row.spot = 1;
        row.keep_alive = 1;
        row
    }

    #[test]
    fn keep_alive_requires_spot_and_switch() {
        let now = 1_796_864_400_000;
        // 非抢占式
        let mut row = spot_instance(InstanceStatus::Stopped);
        row.spot = 0;
        assert!(!keep_alive_due(&row, now, "UTC+8", false));

        // 未开保活
        let mut row = spot_instance(InstanceStatus::Stopped);
        row.keep_alive = 0;
        assert!(!keep_alive_due(&row, now, "UTC+8", false));

        // 都满足
        assert!(keep_alive_due(&spot_instance(InstanceStatus::Stopped), now, "UTC+8", false));
    }

    #[test]
    fn keep_alive_skips_running_and_transitional() {
        let now = 1_796_864_400_000;
        assert!(!keep_alive_due(&spot_instance(InstanceStatus::Running), now, "UTC+8", false));
        assert!(!keep_alive_due(&spot_instance(InstanceStatus::Starting), now, "UTC+8", false));
        assert!(!keep_alive_due(&spot_instance(InstanceStatus::Stopping), now, "UTC+8", false));
        assert!(!keep_alive_due(&spot_instance(InstanceStatus::Pending), now, "UTC+8", false));
    }

    /// 熔断优先：超限时绝不能把实例拉回来。
    #[test]
    fn keep_alive_respects_threshold_breaker() {
        let now = 1_796_864_400_000;
        assert!(
            !keep_alive_due(&spot_instance(InstanceStatus::Stopped), now, "UTC+8", true),
            "已熔断时必须跳过保活"
        );
    }

    /// 定时关机后的避让期：避免同一轮巡检把自己刚停的机器拉起来。
    #[test]
    fn keep_alive_respects_stop_grace_period() {
        let now = 1_796_864_400_000;
        let mut row = spot_instance(InstanceStatus::Stopped);
        row.last_schedule_stop_at = Some(now - 3 * 60_000); // 3 分钟前定时关机
        assert!(
            !keep_alive_due(&row, now, "UTC+8", false),
            "避让期内不得拉起"
        );

        // 超过避让期后应允许
        row.last_schedule_stop_at = Some(now - KEEP_ALIVE_STOP_GRACE_MINUTES * 60_000 - 1);
        assert!(keep_alive_due(&row, now, "UTC+8", false));
    }

    #[test]
    fn keep_alive_blocked_outside_allowed_window() {
        // 只配了开机，过了开机点 → 允许
        let row = spot_instance(InstanceStatus::Stopped);
        assert!(keep_alive_due(&row, 1_796_864_400_000, "UTC+8", false));
    }

    #[test]
    fn notify_gate_disabled_is_inert() {
        let gate = NotifyGate::disabled();
        assert!(!gate.has_channels());
    }
}
