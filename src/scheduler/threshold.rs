//! 阈值触发、停机确认与通知。
use super::*;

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
    db.threshold_blocks_start(account_id, scope, &subject)
        .await
        .unwrap_or_else(|err| {
            log_error!("无法确认熔断状态，暂停开机：{err}");
            true
        })
}

/// 阈值判定与动作执行。返回 `(thresholds_fired, actions_taken)`。
pub(super) async fn evaluate_thresholds(
    db: &Db,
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
        let Some(rule) = rules
            .iter()
            .find(|rule| rule.subject == reading.subject && rule.scope == reading.scope.as_str())
        else {
            continue;
        };
        let Some(row) = stored.iter().find(|row| {
            row.subject == reading.subject
                && row.scope == reading.scope.as_str()
                && row.period == reading.period
        }) else {
            continue;
        };
        // 阈值 <= 0 表示关闭阈值控制；若先前已熔断，应解除熔断。
        if rule.threshold_bytes <= 0 || reading.used_bytes < rule.threshold_bytes {
            // 回落到阈值以下（或用户关闭/调高了阈值）：清除状态与去重键，允许再次触发
            if row.threshold_fired_this_period() {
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
            handle_threshold_hit(db, account, &caps, runtime, rule, reading, row, gate).await;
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
    account: &AccountRow,
    caps: &Capabilities,
    runtime: &AccountRuntime,
    rule: &QuotaRuleRow,
    reading: &SubjectUsage,
    row: &UsageCurrentRow,
    gate: &NotifyGate,
) -> (bool, bool) {
    let now = now_ms();
    // 本期用量行既是触发记录也是并发去重依据，日志清理不影响它。
    let first = if row.threshold_fired_this_period() {
        false
    } else {
        match db
            .mark_threshold_fired(
                account.id,
                reading.scope,
                &reading.subject,
                &reading.period,
                now,
            )
            .await
        {
            Ok(true) => true,
            Ok(false) => return (false, false),
            Err(err) => {
                log_error!("记录阈值状态失败：{err}");
                return (false, false);
            }
        }
    };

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
    }

    let previous = row.stop_state;
    let (state, detail) = if !caps.threshold_stop || rule.action() != OverLimitAction::StopAndNotify
    {
        (StopState::Idle, None)
    } else {
        match stop_for_rule(db, runtime, account, reading).await {
            Ok((state, message)) => (state, Some(message)),
            Err(err) => (StopState::Failed, Some(format!("停机失败：{err}"))),
        }
    };
    if state != previous {
        if let Err(err) = db.set_stop_state(account.id, reading, state, now).await {
            log_error!("写入停机状态失败：{err}");
        }
        if let Some(message) = &detail {
            let _ = db
                .add_event(
                    Some(account.id),
                    reading.scope.as_str(),
                    &reading.subject,
                    "threshold_action",
                    &reading.period,
                    message,
                    now,
                )
                .await;
        }
    }
    send_threshold_alert(db, account, rule, reading, detail.as_deref(), gate, now).await;
    (first, state == StopState::Requested && previous != state)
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
) -> Result<(StopState, String), String> {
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
        let instance = db
            .get_instance(account.id, &instance_key)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "实例不存在".to_string())?;
        match instance.status_enum() {
            InstanceStatus::Stopped => {
                return Ok((
                    StopState::Confirmed,
                    format!("已确认停机（{instance_key}）"),
                ));
            }
            InstanceStatus::Stopping => {
                return Ok((StopState::Requested, format!("停机中（{instance_key}）")));
            }
            InstanceStatus::Running => {}
            _ => return Err("实例状态尚未稳定，下次巡检重试".into()),
        }
        let region = &instance.region;
        let stop_mode = instance.stop_mode_enum();
        runtime
            .client
            .set_power(&instance_key, PowerAction::Stop, region, stop_mode)
            .await
            .map_err(|err| err.short())?;
        let _ = db
            .record_power_action(account.id, &instance_key, PowerAction::Stop)
            .await;
        Ok((
            StopState::Requested,
            format!("已下发停机指令（{instance_key}）"),
        ))
    }
    .await;
    let _ = db.release_lock(&lock, &owner).await;
    result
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
