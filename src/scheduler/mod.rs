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

use crate::collector::{
    CollectOutcome, SubjectUsage, alert_dedupe_key, claim_collect_failure_cooldown, collect_account,
    record_collect_failure, threshold_dedupe_key,
};
use std::collections::HashMap;

use crate::db::Db;
use crate::dns::{CloudflareDns, DesiredState, DnsGroup, DnsRecordMode, DnsRecordState, RecordType};
use crate::models::{
    self,
    AccountRow, DailyReportConfig, InstanceRow, QuotaRuleRow, UsageCurrentRow, now_ms,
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
    pub fn new(channels: Channels) -> Self {
        Self { channels }
    }

    /// 空闸门：测试与「明确不发通知」的路径使用。
    #[allow(dead_code)]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// 是否配置了至少一个渠道（供日报摘要与测试断言）。
    #[allow(dead_code)]
    pub fn has_channels(&self) -> bool {
        !self.channels.is_empty()
    }

    /// 无去重的发送（用于测试通知、日报等一次性消息）。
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
// 通知渠道装配
// ===========================================================================

/// 从 D1 配置装配通知渠道（解密 Token）。任一步失败都视为未配置该渠道。
pub async fn channels_from_env(env: &worker::Env) -> worker::Result<Channels> {
    let db = Db::new(env);
    let crypto = crate::crypto::Crypto::new(
        crate::crypto::MasterKey::from_env(env)
            .map_err(|e| worker::Error::RustError(e.to_string()))?,
    );
    let mut channels = Channels::default();

    if let Some(raw) = db
        .get_setting(crate::models::setting_key::TELEGRAM)
        .await?
        && let Ok(config) = serde_json::from_str::<crate::models::TelegramConfig>(&raw)
        && config.enabled
        && let (Some(token_enc), Some(chat_id)) = (config.token_enc.as_deref(), config.chat_id)
        && let Some(token) =
            crypto.try_decrypt(token_enc, &crate::crypto::aad("telegram", "token"))
    {
        channels.telegram = Some(crate::notifier::TelegramChannel { token, chat_id });
    }

    if let Some(raw) = db
        .get_setting(crate::models::setting_key::BARK)
        .await?
        && let Ok(config) = serde_json::from_str::<crate::models::BarkConfig>(&raw)
        && config.enabled
        && let Some(device_key_enc) = config.device_key_enc.as_deref()
        && let Some(device_key) =
            crypto.try_decrypt(device_key_enc, &crate::crypto::aad("bark", "device_key"))
    {
        channels.bark = Some(crate::notifier::BarkChannel {
            server_url: config.server_url,
            device_key,
            normal_level: config.normal_level,
            alert_level: config.alert_level,
        });
    }

    Ok(channels)
}

// ===========================================================================
// 账号客户端构造
// ===========================================================================

/// 已解密的账号运行上下文。
pub struct AccountRuntime {
    /// 供将来「按账号」的运行时状态（指标、追踪）使用；
    /// 目前调用方都直接持有 `account`，因此仅保留不读。
    #[allow(dead_code)]
    pub account_id: i64,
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
        account_id: account.id,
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
    if runtime.ctx.cloud_account_id.is_none()
        && let Ok(identity) = runtime.client.probe().await
        && !identity.is_empty()
    {
        let _ = db.set_cloud_account_id(account.id, &identity).await;
    }

    // 手动刷新路径：余额也强制重查
    let outcome =
        collect_account(db, &runtime.ctx, &runtime.client, runtime.capabilities, true).await;

    if outcome.success {
        let warning_text = (!outcome.warnings.is_empty()).then(|| outcome.warnings.join("；"));
        let _ = db
            .set_account_verified(account.id, warning_text.as_deref(), now_ms())
            .await;
    } else {
        // 记录账号级错误，让卡片上能直接看到「为什么没数据」
        let detail = outcome.warnings.join("；");
        let _ = db
            .set_account_verified(account.id, Some(&detail), now_ms())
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

    let _ = evaluate_thresholds(db, crypto, account, &runtime, &outcome, gate).await;
    if runtime.capabilities.dns_linkage {
        let mut dummy = CronReport::default();
        let _ = reconcile_account_dns(db, crypto, account, &runtime, &mut dummy).await;
    }
    outcome
}

/// 某账号（或实例对应配额主体）当前是否处于「流量熔断停机闸门」锁定状态。
///
/// 当本账期已触发熔断且该主体策略为 `stop_and_notify` 时，
/// 禁止手动开机、定时开机与抢占式保活。
pub async fn is_threshold_stop_blocked(
    db: &Db,
    provider: ProviderId,
    account_id: i64,
    instance_key: &str,
    region: &str,
) -> bool {
    let (scope, subject) = provider.instance_quota_subject(instance_key, region);
    let Ok(Some(rule)) = db.get_quota_rule(account_id, scope, &subject).await else {
        return false;
    };
    if rule.action() != OverLimitAction::StopAndNotify {
        return false;
    }
    db.get_usage_row(account_id, scope, &subject)
        .await
        .ok()
        .flatten()
        .is_some_and(|row| row.threshold_fired_this_period())
}

/// 阈值判定与动作执行。返回 `(thresholds_fired, actions_taken)`。
async fn evaluate_thresholds(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
    runtime: &AccountRuntime,
    outcome: &CollectOutcome,
    gate: &NotifyGate,
) -> (usize, usize) {
    if !outcome.success {
        return (0, 0);
    }
    let caps = runtime.capabilities;
    let rules = db.list_quota_rules(account.id).await.unwrap_or_default();
    let stored = db.list_usage(account.id).await.unwrap_or_default();

    // 只有**完整采集成功**时才清理消失主体的阈值状态：
    // 单区域或单实例失败时，`outcome.readings` 缺少对应行绝不代表实例已消失！
    if outcome.complete {
        for row in &stored {
            if row.threshold_fired_period.is_some()
                && !outcome
                    .readings
                    .iter()
                    .any(|r| r.subject == row.subject && r.scope.as_str() == row.scope)
                && let Some(scope) = QuotaScope::parse(&row.scope)
            {
                let _ = db
                    .clear_threshold(account.id, scope, &row.subject, now_ms())
                    .await;
            }
        }
    }

    let mut fired_count = 0usize;
    let mut actions_count = 0usize;

    for reading in &outcome.readings {
        let Some(rule) = rules.iter().find(|rule| {
            rule.subject == reading.subject && rule.scope == reading.scope.as_str()
        }) else {
            continue;
        };
        // 阈值 <= 0 表示关闭阈值控制；若先前已熔断，应解除熔断。
        if rule.threshold_bytes <= 0 || reading.used_bytes < rule.threshold_bytes {
            // 回落到阈值以下（或用户关闭/调高了阈值）：清除状态与去重键，允许再次触发
            if let Some(row) = stored
                .iter()
                .find(|row| row.subject == reading.subject && row.scope == reading.scope.as_str())
                && row.threshold_fired_this_period()
            {
                let _ = db
                    .clear_threshold(account.id, reading.scope, &reading.subject, now_ms())
                    .await;
                let _ = db
                    .add_event(
                        Some(account.id),
                        reading.scope.as_str(),
                        &reading.subject,
                        "threshold_cleared",
                        &reading.period,
                        "用量已低于阈值或阈值已关闭，熔断状态重置",
                        now_ms(),
                    )
                    .await;
            }
            continue;
        }

        let (fired, acted) =
            handle_threshold_hit(db, crypto, account, &caps, runtime, rule, reading, gate).await;
        if fired {
            fired_count += 1;
        }
        if acted {
            actions_count += 1;
        }
    }

    (fired_count, actions_count)
}

/// 处理一次「达到阈值」。返回 `(newly_fired, action_executed)`。
#[allow(clippy::too_many_arguments)]
async fn handle_threshold_hit(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
    caps: &Capabilities,
    runtime: &AccountRuntime,
    rule: &QuotaRuleRow,
    reading: &SubjectUsage,
    gate: &NotifyGate,
) -> (bool, bool) {
    let now = now_ms();
    // 原子占位（独立于 event_logs，清空日志不会导致重复触发）
    let key = threshold_dedupe_key(account.id, reading.scope, &reading.subject, &reading.period);
    let first = db.claim_dedupe_key(&key, now).await.unwrap_or(false);

    if first {
        let _ = db
            .add_event(
                Some(account.id),
                reading.scope.as_str(),
                &reading.subject,
                "threshold_fired",
                &reading.period,
                &format!(
                    "{} 已用 {}，阈值 {}",
                    reading.label,
                    crate::models::human_bytes(reading.used_bytes),
                    crate::models::human_bytes(rule.threshold_bytes)
                ),
                now,
            )
            .await;
        let _ = db
            .mark_threshold_fired(
                account.id,
                reading.scope,
                &reading.subject,
                &reading.period,
                now,
            )
            .await;
    }

    let needs_action = first
        || db
            .get_usage_row(account.id, reading.scope, &reading.subject)
            .await
            .ok()
            .flatten()
            .is_some_and(|row| row.threshold_fired_this_period() && row.threshold_action_done == 0);

    let mut action_detail = None;
    let mut action_executed = false;
    if needs_action {
        action_detail =
            execute_threshold_action(db, crypto, account, caps, runtime, rule, reading, now).await;
        let action_failed = action_detail
            .as_deref()
            .is_some_and(|detail| detail.contains("失败"));
        if !action_failed {
            let _ = db
                .mark_threshold_action_done(account.id, reading.scope, &reading.subject, now)
                .await;
            if action_detail.is_some() {
                action_executed = true;
            }
        }
    }

    // 通知独立于停机/摘 DNS：alert_enabled 只控制是否推送通知，不影响熔断动作；
    // 每次超限都尝试通过幂等的 NotifyGate::send_once，失败的渠道会在下轮自动补发。
    if rule.alert_on() {
        send_threshold_alert(db, account, rule, reading, action_detail.as_deref(), gate, now).await;
    }
    (first, action_executed)
}

/// 执行超限动作。**能力不匹配时降级为仅通知**，绝不硬执行。
///
/// 返回 `Some(说明)` 表示执行过动作（或明确跳过），`None` 表示无需动作。
#[allow(clippy::too_many_arguments)]
async fn execute_threshold_action(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
    caps: &Capabilities,
    runtime: &AccountRuntime,
    rule: &QuotaRuleRow,
    reading: &SubjectUsage,
    now: i64,
) -> Option<String> {
    let action = rule.action();
    let detail = match action {
        OverLimitAction::StopAndNotify => {
            if !caps.threshold_stop {
                // 保存时已校验，但历史数据/手改 SQL 仍可能出现 —— 必须拦住
                "当前云厂商不支持阈值自动停机，已降级为仅通知。".to_string()
            } else {
                match stop_for_rule(db, runtime, account, reading).await {
                    Ok(message) => message,
                    Err(err) => format!("停机失败：{err}"),
                }
            }
        }
        OverLimitAction::WithdrawDns => {
            if !caps.threshold_dns_withdraw {
                "当前云厂商不支持 DNS 熔断，已降级为仅通知。".to_string()
            } else {
                match withdraw_dns(
                    db,
                    crypto,
                    runtime.provider,
                    account.id,
                    reading.scope,
                    &reading.subject,
                )
                .await
                {
                    Ok(message) => message,
                    Err(err) => format!("摘除 DNS 失败：{err}"),
                }
            }
        }
        OverLimitAction::NotifyOnly => return None,
    };

    if !detail.is_empty() {
        let _ = db
            .add_event(
                Some(account.id),
                reading.scope.as_str(),
                &reading.subject,
                "threshold_action",
                &reading.period,
                &detail,
                now,
            )
            .await;
    }
    Some(detail)
}

/// 阈值触发的停机（调用前已确认 `threshold_stop`）。
///
/// **账号级配额（阿里云）的 subject 是流量池名，不是实例 ID**：
/// 这时停机对象是账号绑定的那台 ECS。实例级配额才用 subject 当实例键。
async fn stop_for_rule(
    db: &Db,
    runtime: &AccountRuntime,
    account: &AccountRow,
    reading: &SubjectUsage,
) -> Result<String, String> {
    let instance_key = match reading.scope {
        // 实例级：subject 就是实例键
        QuotaScope::Instance => reading.subject.clone(),
        // 账号级：取账号绑定的实例（阿里云一账号一实例）
        QuotaScope::Account => {
            let instances = db.list_instances(account.id).await.unwrap_or_default();
            match instances.first() {
                Some(instance) => instance.instance_key.clone(),
                None => return Err("账号未绑定任何实例，无法停机".into()),
            }
        }
    };
    if instance_key.is_empty() {
        return Err("无法确定要停机的实例".into());
    }
    let lock = format!("instance:{}:{instance_key}", account.id);
    let owner = crate::crypto::random_hex(8).map_err(|e| e.to_string())?;
    if !db
        .acquire_lock(&lock, &owner, now_ms(), INSTANCE_LOCK_TTL_MINUTES * 60_000)
        .await
        .map_err(|e| e.to_string())?
    {
        return Err("实例正在执行其它操作，稍后重试".into());
    }
    let result = async {
        // 熔断停机用实例配置的停机模式（节省停机最省钱，也是默认值）
        let row = db.get_instance(account.id, &instance_key).await.ok().flatten();
        if row
            .as_ref()
            .is_some_and(|r| matches!(r.status_enum(), InstanceStatus::Stopped))
        {
            return Ok(format!("实例已处于停止状态（{instance_key}）"));
        }
        let stop_mode = row
            .as_ref()
            .map(|row| row.stop_mode_enum())
            .unwrap_or(crate::provider::aliyun::StopMode::StopCharging);
        let region = row.map(|row| row.region).unwrap_or_default();
        runtime
            .client
            .set_power(&instance_key, PowerAction::Stop, &region, stop_mode)
            .await
            .map_err(|err| err.short())?;
        let _ = db
            .set_instance_status(
                account.id,
                &instance_key,
                crate::db::status_key(&InstanceStatus::Stopping),
                Some(now_ms() + 180_000),
                now_ms(),
            )
            .await;
        Ok::<String, String>(format!("已下发停机指令（{instance_key}）"))
    }
    .await;
    let _ = db.release_lock(&lock, &owner).await;
    result
}

/// 阈值触发的 DNS 摘除（同时摘除该主体的 A 与 AAAA 记录）。
async fn withdraw_dns(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    provider: ProviderId,
    account_id: i64,
    scope: QuotaScope,
    subject: &str,
) -> Result<String, String> {
    let Some((group, label)) = load_dns_binding(db, provider, account_id, scope, subject).await
    else {
        return Err("该主体未绑定 DDNS 分组".into());
    };
    let token = decrypt_dns_token(crypto, &group)?;
    let name = group.record_name(&label);
    let existing = db
        .list_dns_records_for_subject(account_id, scope, subject)
        .await
        .map_err(|e| e.to_string())?;

    let mut removed_types: Vec<&'static str> = Vec::new();
    let now = now_ms();
    for (record_type, mut state) in existing {
        if let Some(record_id) = state.record_id.clone() {
            let zone = if state.zone_id.is_empty() {
                group.zone_id.as_str()
            } else {
                state.zone_id.as_str()
            };
            let client = CloudflareDns {
                zone_id: zone,
                token: &token,
            };
            client.delete(&record_id).await?;
            state.record_id = None;
            state.published_ip = None;
            removed_types.push(record_type.as_str());
        }
        state.desired_state = DesiredState::Withdrawn;
        state.pending_ip = None;
        state.last_error = None;
        state.updated_at = now;
        db.save_dns_record(account_id, scope, subject, record_type, &state)
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(if removed_types.is_empty() {
        "DNS 记录本就不存在".to_string()
    } else {
        format!("已摘除 DNS 记录 {name}（{}）", removed_types.join(" / "))
    })
}

/// 删除账号前清理该账号下所有已发布的 Cloudflare A / AAAA 记录。
pub async fn withdraw_all_account_dns_before_delete(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account_id: i64,
) -> Result<usize, String> {
    let records = db
        .list_dns_records_full(account_id)
        .await
        .map_err(|e| e.to_string())?;
    let mut removed = 0usize;
    for (scope, subject, record_type, mut state) in records {
        let Some(record_id) = state.record_id.clone() else {
            continue;
        };
        let Some(group_id) = state.group_id else {
            continue;
        };
        let Some(group) = db
            .get_dns_group(group_id)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        let token = decrypt_dns_token(crypto, &group)?;
        let zone = if state.zone_id.is_empty() {
            group.zone_id.as_str()
        } else {
            state.zone_id.as_str()
        };
        let client = CloudflareDns {
            zone_id: zone,
            token: &token,
        };
        client.delete(&record_id).await?;
        state.record_id = None;
        state.published_ip = None;
        state.pending_ip = None;
        state.desired_state = DesiredState::Withdrawn;
        state.last_error = None;
        state.updated_at = now_ms();
        let _ = db
            .save_dns_record(account_id, scope, &subject, record_type, &state)
            .await;
        removed += 1;
    }
    Ok(removed)
}

/// 发送阈值告警（每渠道每账期一次；失败渠道下一轮补发）。
async fn send_threshold_alert(
    db: &Db,
    account: &AccountRow,
    rule: &QuotaRuleRow,
    reading: &SubjectUsage,
    action_detail: Option<&str>,
    gate: &NotifyGate,
    now: i64,
) {
    let percent = crate::provider::quota::usage_percent(reading.used_bytes, reading.quota_bytes);
    let mut message = Message::alert(
        format!("{} 流量超限", account.name),
        format!(
            "{} 本账期已用 {}，超过阈值 {}",
            reading.label,
            crate::models::human_bytes(reading.used_bytes),
            crate::models::human_bytes(rule.threshold_bytes)
        ),
    )
    .with_detail(format!("账期：{}", reading.period))
    .with_group("CloudFuse");

    if let Some(percent) = percent {
        message = message.with_detail(format!("配额占用：{percent:.1}%"));
    }
    if let Some(detail) = action_detail.filter(|d| !d.is_empty()) {
        message = message.with_detail(detail);
    }

    let outcome = gate
        .send_once(
            db,
            account.id,
            reading.scope,
            &reading.subject,
            &reading.period,
            message,
            now,
        )
        .await;
    if !outcome.results.is_empty() && !outcome.any_success() {
        log_warn!(
            "{}",
            serde_json::json!({
                "event": "alert_failed",
                "account_id": account.id,
                "failures": outcome.failures(),
            })
        );
    }
}

// ===========================================================================
// DNS 配置
// ===========================================================================

/// 解密某个分组的 API Token。
///
/// 每个分组各自持有 Token（AAD 里带上分组 ID，密文不能跨组复用）。
pub fn decrypt_dns_token(
    crypto: &crate::crypto::Crypto,
    group: &DnsGroup,
) -> Result<String, String> {
    if group.token_enc.is_empty() {
        return Err("该分组未配置 API Token".into());
    }
    crypto
        .try_decrypt(
            &group.token_enc,
            &crate::crypto::aad("dns_group", &group.id.to_string()),
        )
        .ok_or_else(|| "API Token 解密失败（MASTER_KEY 可能已更换）".to_string())
}


// ===========================================================================
// DNS 收敛
// ===========================================================================

/// DNS 期望状态（纯函数，可单测）。
///
/// * `instance_power` 为真（阿里云）：跟随实例运行状态 —— 停机的实例不该留在 DNS。
/// * `instance_power` 为假（光帆）：跟随阈值 —— 超限即摘除，这是「熔断」。
pub fn dns_wants_published(
    caps: &Capabilities,
    instance: &InstanceRow,
    usage: Option<&UsageCurrentRow>,
    rule: Option<&QuotaRuleRow>,
) -> bool {
    if !caps.dns_linkage {
        return false;
    }
    let Some(rule) = rule else {
        return false;
    };
    let mode = rule.dns_mode();
    let has_v4 = mode.includes(RecordType::A)
        && instance.public_ip.as_deref().is_some_and(|ip| !ip.is_empty());
    let has_v6 = mode.includes(RecordType::Aaaa)
        && instance.public_ipv6.as_deref().is_some_and(|ip| !ip.is_empty());
    if !rule.dns_on() || (!has_v4 && !has_v6) {
        return false;
    }

    // 超限判定对所有厂商都生效：「不关机、只摘除 DNS（A + AAAA）」是完整熔断手段。
    let over_limit = usage.is_some_and(|usage| {
        usage.threshold_fired_this_period()
            && rule.threshold_bytes > 0
            && usage.used_bytes >= rule.threshold_bytes
    });
    if over_limit {
        return false;
    }

    // 未超限时，只有「实例确实在跑」才发布记录
    if caps.instance_power {
        instance.status_enum().is_running()
    } else {
        true
    }
}

/// 把单条记录类型（`A` 或 `AAAA`）在 Cloudflare 侧收敛到期望状态。
///
/// 返回 `Ok(Some(说明))` 表示产生了实际变更，`Ok(None)` 表示已收敛无需调用。
#[allow(clippy::too_many_arguments)]
async fn reconcile_dns_record(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account_id: i64,
    scope: QuotaScope,
    subject: &str,
    record_type: RecordType,
    target_ip: Option<&str>,
    group: &DnsGroup,
    label: &str,
    token: &str,
) -> Result<Option<String>, String> {
    let expected_name = group.record_name(label);
    let rtype = record_type.as_str();
    let now = now_ms();

    let existing = db
        .get_dns_record(account_id, scope, subject, record_type)
        .await
        .map_err(|e| e.to_string())?;

    // 从未发布且当前也不需要该记录类型（例如纯 IPv4 实例的 AAAA 或纯 IPv6 实例的 A）：零调用零写入
    if target_ip.is_none() && existing.as_ref().is_none_or(|s| s.record_id.is_none()) {
        return Ok(None);
    }

    // 换了分组、改了分组 Zone/后缀或改了记录名：必须先在**旧 Zone**里把旧记录删掉。
    let mut state = match existing {
        Some(state) if state.matches(group.id, &group.zone_id, &expected_name) => state,
        Some(mut stale) => {
            if let Some(record_id) = stale.record_id.clone()
                && let Some(old_group) = db
                    .get_dns_group(stale.group_id.unwrap_or_default())
                    .await
                    .ok()
                    .flatten()
                && let Ok(old_token) = decrypt_dns_token(crypto, &old_group)
            {
                let old_zone = if stale.zone_id.is_empty() {
                    old_group.zone_id.as_str()
                } else {
                    stale.zone_id.as_str()
                };
                let old_client = CloudflareDns {
                    zone_id: old_zone,
                    token: &old_token,
                };
                let _ = old_client.delete(&record_id).await;
            }
            stale.group_id = Some(group.id);
            stale.zone_id = group.zone_id.clone();
            stale.name = expected_name.clone();
            stale.record_id = None;
            stale.published_ip = None;
            stale.pending_ip = None;
            stale.last_error = None;
            stale
        }
        None => DnsRecordState::new(group.id, &group.zone_id, &expected_name),
    };

    let client = CloudflareDns {
        zone_id: &group.zone_id,
        token,
    };

    let Some(ip) = target_ip else {
        if let Some(record_id) = state.record_id.clone() {
            match client.delete(&record_id).await {
                Ok(()) => {
                    state.record_id = None;
                    state.published_ip = None;
                    state.pending_ip = None;
                    state.desired_state = DesiredState::Withdrawn;
                    state.last_error = None;
                    state.updated_at = now;
                    db.save_dns_record(account_id, scope, subject, record_type, &state)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(Some(format!("DNS {rtype} 已摘除")));
                }
                Err(err) => {
                    // 保留 record_id，否则下次会漏删
                    state.last_error = Some(err.clone());
                    state.updated_at = now;
                    let _ = db
                        .save_dns_record(account_id, scope, subject, record_type, &state)
                        .await;
                    return Err(err);
                }
            }
        }
        state.published_ip = None;
        state.desired_state = DesiredState::Withdrawn;
        state.last_error = None;
        state.updated_at = now;
        let _ = db
            .save_dns_record(account_id, scope, subject, record_type, &state)
            .await;
        return Ok(None);
    };

    // 已发布且 IP 一致 → 无需调用
    if state.record_id.is_some() && state.published_ip.as_deref() == Some(ip) {
        state.desired_state = DesiredState::Published;
        state.last_error = None;
        state.updated_at = now;
        let _ = db
            .save_dns_record(account_id, scope, subject, record_type, &state)
            .await;
        return Ok(None);
    }

    match client.find_by_name(record_type, &state.name).await {
        Ok(records) => {
            // 优先认领 IP 完全一致的既有记录（IPv6 做大小写无关比较）
            let exact: Vec<_> = records
                .iter()
                .filter(|r| r.content.eq_ignore_ascii_case(ip))
                .collect();
            if exact.len() > 1 {
                let err = format!(
                    "同一域名和 IP 存在多条 {rtype} 记录，请先在 Cloudflare 清理重复记录"
                );
                state.last_error = Some(err.clone());
                state.updated_at = now;
                let _ = db
                    .save_dns_record(account_id, scope, subject, record_type, &state)
                    .await;
                return Err(err);
            }
            if let Some(record) = exact.first() {
                state.record_id = Some(record.id.clone());
                state.published_ip = Some(ip.to_string());
                state.pending_ip = None;
                state.last_error = None;
                state.desired_state = DesiredState::Published;
                state.updated_at = now;
                if record.needs_update {
                    client
                        .normalize(record_type, &record.id, &state.name, ip)
                        .await?;
                }
                let _ = db
                    .save_dns_record(account_id, scope, subject, record_type, &state)
                    .await;
                return Ok(Some(format!("DNS {rtype} 已发布 {ip}")));
            }

            // 已有旧 IP 记录时直接原位 PATCH，避免重复 POST 出多条记录
            let update_id = state.record_id.clone().or_else(|| {
                (records.len() == 1).then(|| records[0].id.clone())
            });
            if update_id.is_none() && records.len() > 1 {
                let err = format!(
                    "该域名已存在多条不同 IP 的 {rtype} 记录，请先在 Cloudflare 清理或改用独立记录名"
                );
                state.last_error = Some(err.clone());
                state.updated_at = now;
                let _ = db
                    .save_dns_record(account_id, scope, subject, record_type, &state)
                    .await;
                return Err(err);
            }

            state.pending_ip = Some(ip.to_string());
            state.updated_at = now;
            let _ = db
                .save_dns_record(account_id, scope, subject, record_type, &state)
                .await;
            match client
                .publish(record_type, update_id.as_deref(), &state.name, ip)
                .await
            {
                Ok(id) => {
                    state.record_id = Some(id);
                    state.published_ip = Some(ip.to_string());
                    state.pending_ip = None;
                    state.desired_state = DesiredState::Published;
                    state.last_error = None;
                    state.updated_at = now_ms();
                    let _ = db
                        .save_dns_record(account_id, scope, subject, record_type, &state)
                        .await;
                    Ok(Some(format!("DNS {rtype} 已发布 {ip}")))
                }
                Err(err) => {
                    state.last_error = Some(err.clone());
                    state.updated_at = now_ms();
                    let _ = db
                        .save_dns_record(account_id, scope, subject, record_type, &state)
                        .await;
                    Err(err)
                }
            }
        }
        Err(err) => {
            state.last_error = Some(err.clone());
            state.updated_at = now;
            let _ = db
                .save_dns_record(account_id, scope, subject, record_type, &state)
                .await;
            Err(err)
        }
    }
}

/// 若主体已关闭 DDNS 或解绑分组，但 `dns_records` 里仍有已发布 A / AAAA 记录，则全部自动摘除。
async fn withdraw_disabled_dns_if_any(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account_id: i64,
    scope: QuotaScope,
    subject: &str,
) -> Result<Option<String>, String> {
    let records = db
        .list_dns_records_for_subject(account_id, scope, subject)
        .await
        .map_err(|e| e.to_string())?;
    let mut removed: Vec<String> = Vec::new();
    for (record_type, mut state) in records {
        let Some(record_id) = state.record_id.clone() else {
            continue;
        };
        let Some(group_id) = state.group_id else {
            continue;
        };
        let Some(group) = db
            .get_dns_group(group_id)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        let token = decrypt_dns_token(crypto, &group)?;
        let zone = if state.zone_id.is_empty() {
            group.zone_id.as_str()
        } else {
            state.zone_id.as_str()
        };
        let client = CloudflareDns {
            zone_id: zone,
            token: &token,
        };
        client.delete(&record_id).await?;
        let label = format!("{}({})", state.name, record_type.as_str());
        state.record_id = None;
        state.published_ip = None;
        state.pending_ip = None;
        state.desired_state = DesiredState::Withdrawn;
        state.last_error = None;
        state.updated_at = now_ms();
        db.save_dns_record(account_id, scope, subject, record_type, &state)
            .await
            .map_err(|e| e.to_string())?;
        removed.push(label);
    }
    if removed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(format!("已摘除旧记录 {}", removed.join("、"))))
    }
}

/// 统一收敛一个账号下全部实例的 DDNS（A 与 AAAA 双栈；Cron / 手动刷新 / DnsSync / 换 IP 共用）。
pub async fn reconcile_account_dns(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account: &AccountRow,
    runtime: &AccountRuntime,
    report: &mut CronReport,
) -> Result<usize, String> {
    if !runtime.capabilities.dns_linkage {
        return Ok(0);
    }
    let rules = db.list_quota_rules(account.id).await.map_err(|e| e.to_string())?;
    let usage = db.list_usage(account.id).await.map_err(|e| e.to_string())?;
    let instances = db.list_instances(account.id).await.map_err(|e| e.to_string())?;
    let mut changed = 0usize;

    for instance in &instances {
        let (scope, subject) = runtime
            .provider
            .instance_quota_subject(&instance.instance_key, &instance.region);
        let rule = rules
            .iter()
            .find(|rule| rule.scope == scope.as_str() && rule.subject == subject);

        let Some((group, label)) =
            load_dns_binding(db, runtime.provider, account.id, scope, &subject).await
        else {
            match withdraw_disabled_dns_if_any(db, crypto, account.id, scope, &subject).await {
                Ok(Some(msg)) => {
                    changed += 1;
                    report.notes.push(format!("{}：{msg}", instance.instance_key));
                }
                Ok(None) => {}
                Err(err) => {
                    report.retry_needed = true;
                    report
                        .notes
                        .push(format!("{}：DNS 清理失败 {err}", instance.instance_key));
                }
            }
            continue;
        };
        let Ok(token) = decrypt_dns_token(crypto, &group) else {
            report.retry_needed = true;
            report.notes.push(format!(
                "{}：分组「{}」的 Token 无法解密",
                instance.instance_key, group.name
            ));
            continue;
        };
        let row = usage
            .iter()
            .find(|row| row.scope == scope.as_str() && row.subject == subject);
        let want = dns_wants_published(&runtime.capabilities, instance, row, rule);
        let mode = rule.map(QuotaRuleRow::dns_mode).unwrap_or(DnsRecordMode::Auto);

        for record_type in RecordType::ALL {
            let target_ip = if want && mode.includes(record_type) {
                match record_type {
                    RecordType::A => instance.public_ip.as_deref().filter(|s| !s.is_empty()),
                    RecordType::Aaaa => instance.public_ipv6.as_deref().filter(|s| !s.is_empty()),
                }
            } else {
                None
            };
            match reconcile_dns_record(
                db,
                crypto,
                account.id,
                scope,
                &subject,
                record_type,
                target_ip,
                &group,
                &label,
                &token,
            )
            .await
            {
                Ok(Some(message)) => {
                    changed += 1;
                    report
                        .notes
                        .push(format!("{}：{message}", instance.instance_key));
                }
                Ok(None) => {}
                Err(err) => {
                    report.retry_needed = true;
                    report.notes.push(format!(
                        "{}：DNS {} {err}",
                        instance.instance_key,
                        record_type.as_str()
                    ));
                }
            }
        }
    }

    // 若实例在云控制台被删除（或被移出监控范围）并已被 prune_instances 清理，
    // 自动摘除它在 Cloudflare 残留的 A / AAAA 记录，避免孤儿解析指向失效 IP。
    if runtime.capabilities.quota_scope == QuotaScope::Instance
        && let Ok(existing_records) = db.list_dns_records_full(account.id).await
    {
        let active_keys: std::collections::HashSet<&str> =
            instances.iter().map(|i| i.instance_key.as_str()).collect();
        let mut stale_subjects: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (scope, subject, _, state) in existing_records {
            if scope == QuotaScope::Instance
                && state.record_id.is_some()
                && !active_keys.contains(subject.as_str())
            {
                stale_subjects.insert(subject);
            }
        }
        for subject in stale_subjects {
            match withdraw_disabled_dns_if_any(
                db,
                crypto,
                account.id,
                QuotaScope::Instance,
                &subject,
            )
            .await
            {
                Ok(Some(msg)) => {
                    changed += 1;
                    report.notes.push(format!("{subject}：实例已不存在，{msg}"));
                }
                Ok(None) => {}
                Err(err) => {
                    report.retry_needed = true;
                    report
                        .notes
                        .push(format!("{subject}：失效实例 DNS 清理失败 {err}"));
                }
            }
        }
    }
    Ok(changed)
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
    // 过渡态（启动中/停止中）不重复下发
    if instance.status_enum().is_transitional() {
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
        let next = match action {
            PowerAction::Start => InstanceStatus::Starting,
            PowerAction::Stop => InstanceStatus::Stopping,
        };
        let _ = db
            .set_instance_status(
                account.id,
                &instance.instance_key,
                crate::db::status_key(&next),
                Some(now_ms() + 180_000),
                now_ms(),
            )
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
        report.retry_needed = true;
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

    let (fired, acted) = evaluate_thresholds(db, crypto, account, &runtime, &outcome, gate).await;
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
    // 熔断状态：任一配额主体本账期已触发即视为已熔断
    let blocked: Vec<String> = db
        .list_usage(account.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|row| row.threshold_fired_this_period())
        .map(|row| row.subject)
        .collect();
    let threshold_blocked = !blocked.is_empty();
    // 采集失败时状态不可信，不贸然拉起
    if !outcome.success {
        return;
    }

    for instance in instances {
        if !keep_alive_due(instance, now, tz, threshold_blocked) {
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
                .set_instance_status(
                    account.id,
                    &instance.instance_key,
                    crate::db::status_key(&InstanceStatus::Starting),
                    Some(now_ms() + 180_000),
                    now_ms(),
                )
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
pub fn stalled_accounts(
    accounts: &[(i64, String, i64)], // (id, name, 起点)
    last_success: &HashMap<i64, i64>,
    now: i64,
) -> Vec<StalledAccount> {
    accounts
        .iter()
        .filter_map(|(id, name, since)| {
            let last = last_success.get(id).copied().unwrap_or(*since);
            let age = now.saturating_sub(last);
            (age >= STALL_THRESHOLD_MS).then(|| StalledAccount {
                account_id: *id,
                name: name.clone(),
                minutes: age / 60_000,
            })
        })
        .collect()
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
    gate: &NotifyGate,
    now: i64,
) -> Result<Vec<StalledAccount>, String> {
    let accounts = db.list_enabled_accounts().await.map_err(|e| e.to_string())?;
    let last = db.last_success_samples().await.map_err(|e| e.to_string())?;
    let rows: Vec<(i64, String, i64)> = accounts
        .iter()
        .map(|account| (account.id, account.name.clone(), account.created_at))
        .collect();
    let stalled = stalled_accounts(&rows, &last, now);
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

/// 读取某个主体的 DNS 绑定（分组 + 记录名）。
///
/// 未开启、未选分组、或分组不完整时返回 `None` —— 调用方据此跳过联动或清理旧记录。
pub async fn load_dns_binding(
    db: &Db,
    provider: ProviderId,
    account_id: i64,
    scope: QuotaScope,
    subject: &str,
) -> Option<(DnsGroup, String)> {
    let rule = db.get_quota_rule(account_id, scope, subject).await.ok()??;
    if !rule.dns_on() {
        return None;
    }
    let group_id = rule.dns_group_id?;
    let group = db.get_dns_group(group_id).await.ok()??;
    if !group.configured() {
        return None;
    }
    let label = if rule.dns_label.trim().is_empty() {
        crate::dns::instance_label_to_record(provider.dns_subject_base(subject))
    } else {
        rule.dns_label.clone()
    };
    Some((group, label))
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
            transition_until: None,
            raw_json: "{}".into(),
            updated_at: 0,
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
            over_limit_action: "withdraw_dns".into(),
            alert_enabled: 1,
            dns_enabled: if dns_on { 1 } else { 0 },
            dns_group_id: Some(1),
            dns_label: String::new(),
            dns_record_type: "auto".into(),
            created_at: 0,
            updated_at: 0,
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
            threshold_action_done: 0,
            updated_at: 1,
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
        let accounts = vec![
            (1_i64, "刚采集过".to_string(), now - 3_600_000),
            (2, "停了 20 分钟".to_string(), now - 3_600_000),
            // 新账号从未成功过：以创建时间起算，刚建的不该告警
            (3, "刚建好".to_string(), now - 60_000),
            // 建好很久仍未成功：要告警
            (4, "一直没成功".to_string(), now - 3_600_000),
        ];
        let mut last = HashMap::new();
        last.insert(1, now - 60_000); // 1 分钟前成功
        last.insert(2, now - 20 * 60_000); // 20 分钟前成功
        // 3、4 没有记录

        let stalled = stalled_accounts(&accounts, &last, now);
        let ids: Vec<i64> = stalled.iter().map(|item| item.account_id).collect();
        assert_eq!(ids, vec![2, 4], "只应报「超阈值且确实没数据」的账号");

        let two = stalled.iter().find(|item| item.account_id == 2).unwrap();
        assert_eq!(two.minutes, 20);
    }

    #[test]
    fn stalled_accounts_is_empty_when_healthy() {
        let now = 1_800_000_000_000;
        let accounts = vec![(1_i64, "ok".to_string(), now - 3_600_000)];
        let mut last = HashMap::new();
        last.insert(1, now - 60_000);
        assert!(stalled_accounts(&accounts, &last, now).is_empty());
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

        // 若策略强制仅 A，纯 IPv6 实例不发布
        let mut v4_only = rule(true, 100);
        v4_only.dns_record_type = "a".into();
        assert!(!dns_wants_published(&caps, &inst, None, Some(&v4_only)));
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
