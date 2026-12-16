//! # 任务执行器
//!
//! 所有写操作都走「建 job 行 → 入队 → 202 + job_id」：
//! 请求线程只写一行 D1，真正的云调用交给 Queues 消费者，客户端轮询
//! `/api/v1/jobs/{id}` 拿终态。
//!
//! ## 为什么参数要落库
//!
//! `payload_json` 保存任务参数，队列消息里只带 `job_id`。这样：
//! * 消息体不含凭据，也不受队列单条消息大小限制；
//! * 进程崩溃后可以由 `recover_jobs` 明确置失败，**绝不重放启停指令**。

use serde::{Deserialize, Serialize};

use crate::db::Db;
use crate::models::{JobType, NotifyChannel, now_ms};
use crate::provider::PowerAction;
use crate::scheduler::NotifyGate;

/// 任务参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum JobTask {
    RefreshAccount {
        account_id: i64,
    },
    /// 校验凭据（保存账号后立即调用）。
    VerifyAccount {
        account_id: i64,
    },
    /// 电源操作。`config_version` 用于拒绝「配置已变更」的过期指令。
    Power {
        account_id: i64,
        instance_key: String,
        action: PowerAction,
        config_version: i64,
    },
    /// 更换实例公网 IP。
    RotateIp {
        account_id: i64,
        instance_key: String,
        config_version: i64,
    },
    DnsSync {
        account_id: i64,
    },
    NotifyTest {
        channel: Option<NotifyChannel>,
    },
    DailyReport,
}

impl JobTask {
    pub fn job_type(&self) -> JobType {
        match self {
            JobTask::RefreshAccount { .. } => JobType::RefreshAccount,
            JobTask::VerifyAccount { .. } => JobType::VerifyAccount,
            JobTask::Power { action, .. } => match action {
                PowerAction::Start => JobType::StartInstance,
                PowerAction::Stop => JobType::StopInstance,
            },
            JobTask::RotateIp { .. } => JobType::RotateIp,
            JobTask::DnsSync { .. } => JobType::DnsSync,
            JobTask::NotifyTest { .. } => JobType::NotifyTest,
            JobTask::DailyReport => JobType::DailyReport,
        }
    }
}

/// 实例级操作互斥锁（与定时/熔断/保活共用同一把锁 `instance:<acct>:<key>`）。
async fn acquire_instance_lock(
    db: &Db,
    account_id: i64,
    instance_key: &str,
) -> Result<(String, String), String> {
    let lock = format!("instance:{account_id}:{instance_key}");
    let owner = crate::crypto::random_hex(8).map_err(|e| e.to_string())?;
    let ttl = crate::scheduler::INSTANCE_LOCK_TTL_MINUTES * 60_000;
    if !db
        .acquire_lock(&lock, &owner, now_ms(), ttl)
        .await
        .map_err(|e| e.to_string())?
    {
        return Err("该实例正在执行其它操作，请稍后重试".into());
    }
    Ok((lock, owner))
}

/// 执行一个任务。返回用户可读的结果摘要。
pub async fn execute(
    app: &crate::AppCtx,
    task: &JobTask,
    gate: &NotifyGate,
) -> Result<String, String> {
    let db = &app.db;
    let crypto = &app.crypto;
    match task {
        JobTask::RefreshAccount { account_id } => {
            let account = db
                .get_account(*account_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "账号不存在".to_string())?;
            let outcome = crate::scheduler::refresh_account(db, crypto, &account, gate).await;
            if outcome.success && outcome.complete {
                Ok(outcome.summary())
            } else {
                Err(if outcome.warnings.is_empty() {
                    "采集失败".into()
                } else {
                    outcome.warnings.join("；")
                })
            }
        }
        JobTask::VerifyAccount { account_id } => {
            let account = db
                .get_account(*account_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "账号不存在".to_string())?;
            let runtime =
                crate::scheduler::build_runtime(crypto, &account).map_err(|e| e.short())?;
            let identity = match runtime.client.probe().await {
                Ok(identity) => identity,
                Err(err) => {
                    // 凭据无效必须落到账号上：否则卡片只显示「未验证」，
                    // 用户不知道是密钥过期、权限不足还是区域写错。
                    let message = err.short();
                    let _ = db
                        .set_account_verified(*account_id, Some(&message), now_ms())
                        .await;
                    return Err(message);
                }
            };
            if !identity.is_empty() {
                // 同一云账号允许分别接入不同实例；仅拒绝「同一云账号 + 同一实例」重复添加。
                let my_target = runtime.ctx.config.primary_target().2;
                let others = db
                    .list_accounts_by_cloud_id(runtime.provider, &identity, *account_id)
                    .await
                    .map_err(|e| e.to_string())?;
                for (other_id, other_raw_cfg) in others {
                    let other_target =
                        crate::provider::ProviderConfig::parse(runtime.provider, &other_raw_cfg)
                            .ok()
                            .map(|cfg| cfg.primary_target().2)
                            .unwrap_or_default();
                    if !my_target.is_empty() && other_target == my_target {
                        let message = format!(
                            "该实例（{identity} / {my_target}）已被账号 #{other_id} 接入，请勿重复添加"
                        );
                        let _ = db
                            .set_account_verified(*account_id, Some(&message), now_ms())
                            .await;
                        let _ = db.set_account_enabled(*account_id, false).await;
                        return Err(message);
                    }
                }
            }
            let cloud_id = (!identity.is_empty()).then_some(identity.as_str());
            let _ = db
                .mark_account_verified(*account_id, cloud_id, None, now_ms())
                .await;

            // 顺带做一次完整采集：让用户保存账号后立刻看到实例与用量，
            // 而不是等到下一轮 Cron。失败不影响「凭据有效」这个结论。
            let outcome = crate::collector::collect_account(
                db,
                &runtime.ctx,
                &runtime.client,
                runtime.capabilities,
                true,
            )
            .await;
            if !outcome.warnings.is_empty() {
                let warning = outcome.warnings.join("；");
                let _ = db
                    .set_account_last_error(*account_id, Some(&warning), now_ms())
                    .await;
            }
            let suffix = if outcome.success {
                if outcome.warnings.is_empty() {
                    format!("；已采集 {} 个配额主体", outcome.readings.len())
                } else {
                    format!(
                        "；已采集 {} 个配额主体（部分警告：{}）",
                        outcome.readings.len(),
                        outcome.warnings.join("；")
                    )
                }
            } else {
                format!("；首次采集失败（{}）", outcome.warnings.join("；"))
            };
            Ok(format!(
                "凭据有效（{}）{suffix}",
                runtime.provider.display_name()
            ))
        }
        JobTask::Power {
            account_id,
            instance_key,
            action,
            config_version,
        } => {
            let account = db
                .account_at_version(*account_id, *config_version)
                .await
                .map_err(|e| e.to_string())?;
            let runtime =
                crate::scheduler::build_runtime(crypto, &account).map_err(|e| e.short())?;

            // 能力闸门：不支持的厂商在这里就停下，不会发出任何请求
            if !runtime.capabilities.instance_power {
                return Err(format!(
                    "{}不支持实例开机 / 停机",
                    runtime.provider.display_name()
                ));
            }
            let (lock, owner) = acquire_instance_lock(db, *account_id, instance_key).await?;
            let result = async {
                let instance = db
                    .get_instance(*account_id, instance_key)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "实例不存在".to_string())?;

                let power = *action;
                // 抢占式保活启用时禁止手动关机；本账期熔断停机后禁止手动开机。
                if matches!(power, PowerAction::Stop)
                    && runtime.capabilities.spot_keep_alive
                    && instance.keep_alive_enabled()
                {
                    return Err("抢占式保活已启用，请先关闭保活后再手动关机".into());
                }
                if matches!(power, PowerAction::Start)
                    && crate::scheduler::is_threshold_stop_blocked(
                        db,
                        runtime.provider,
                        *account_id,
                        instance_key,
                        &instance.region,
                    )
                    .await
                {
                    return Err(
                        "本账期已触发流量熔断停机，禁止开机；请调高或关闭阈值并刷新，或等待下个账期"
                            .into(),
                    );
                }

                runtime
                    .client
                    .set_power(
                        instance_key,
                        power,
                        &instance.region,
                        instance.stop_mode_enum(),
                    )
                    .await
                    .map_err(|e| e.short())?;

                let _ = db.record_power_action(*account_id, instance_key, power).await;
                // 手动停机后立即收敛 DDNS，自动摘除已发布的 A / AAAA 解析
                if power == PowerAction::Stop && runtime.capabilities.dns_linkage {
                    let mut dns_report = crate::scheduler::CronReport::default();
                    let _ = crate::scheduler::reconcile_account_dns(
                        db,
                        crypto,
                        &account,
                        &runtime,
                        &mut dns_report,
                    )
                    .await;
                }
                let _ = db
                    .add_event(
                        Some(*account_id),
                        crate::provider::QuotaScope::Instance.as_str(),
                        instance_key,
                        "manual_power",
                        "",
                        match power {
                            PowerAction::Start => "手动开机",
                            PowerAction::Stop => "手动停机",
                        },
                        now_ms(),
                    )
                    .await;
                Ok(match power {
                    PowerAction::Start => "已下发开机指令".into(),
                    PowerAction::Stop => "已下发停机指令".into(),
                })
            }
            .await;
            let _ = db.release_lock(&lock, &owner).await;
            result
        }
        JobTask::RotateIp {
            account_id,
            instance_key,
            config_version,
        } => {
            let account = db
                .account_at_version(*account_id, *config_version)
                .await
                .map_err(|e| e.to_string())?;
            let runtime =
                crate::scheduler::build_runtime(crypto, &account).map_err(|e| e.short())?;
            if !runtime.capabilities.ip_rotate {
                return Err(format!(
                    "{}不支持更换公网 IP",
                    runtime.provider.display_name()
                ));
            }
            let (lock, owner) = acquire_instance_lock(db, *account_id, instance_key).await?;
            let result = async {
                let instance = db
                    .get_instance(*account_id, instance_key)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "实例不存在".to_string())?;

                if instance.static_ip != 0 {
                    return Err("实例已绑定静态 IP，不支持通过停机重启更换公网 IP".into());
                }
                if crate::scheduler::is_threshold_stop_blocked(
                    db,
                    runtime.provider,
                    *account_id,
                    instance_key,
                    &instance.region,
                )
                .await
                {
                    return Err(
                        "本账期已触发流量熔断停机，禁止通过换 IP 重启实例；请调高或关闭阈值并刷新"
                            .into(),
                    );
                }

                let rotated = runtime
                    .client
                    .rotate_ip(instance_key, &instance.region)
                    .await
                    .map_err(|e| e.short())?;

                db.record_rotated_ip(*account_id, instance_key, &rotated.new_ip, now_ms())
                    .await.map_err(|_| "云端已换 IP，但本地状态保存失败，请刷新实例".to_string())?;

                // 换完动态 IPv4 立即同步 DDNS（A 记录切到新 IPv4，固定 IPv6 的 AAAA 保持不动零请求）
                let mut dns_note = None;
                if runtime.capabilities.dns_linkage {
                    let mut dns_report = crate::scheduler::CronReport::default();
                    match crate::scheduler::reconcile_account_dns(
                        db,
                        crypto,
                        &account,
                        &runtime,
                        &mut dns_report,
                    )
                    .await
                    {
                        Ok(changed) if changed > 0 => dns_note = Some("已同步 DDNS".to_string()),
                        Ok(_) => {}
                        Err(err) => {
                            dns_note = Some(format!("DDNS 同步失败（后续巡检重试）：{err}"))
                        }
                    }
                }

                let mut summary = format!(
                    "已更换公网 IP：{} → {}",
                    rotated.old_ip, rotated.new_ip,
                );
                if let Some(note) = dns_note {
                    summary.push_str(&format!("；{note}"));
                }

                let _ = db
                    .add_event(
                        Some(*account_id),
                        crate::provider::QuotaScope::Instance.as_str(),
                        instance_key,
                        "manual_rotate_ip",
                        "",
                        &summary,
                        now_ms(),
                    )
                    .await;
                Ok(summary)
            }
            .await;
            let _ = db.release_lock(&lock, &owner).await;
            result
        }
        JobTask::DnsSync { account_id } => {
            let account = db
                .get_account(*account_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "账号不存在".to_string())?;
            let runtime =
                crate::scheduler::build_runtime(crypto, &account).map_err(|e| e.short())?;
            if !runtime.capabilities.dns_linkage {
                return Err("当前云厂商不支持 DNS 联动".into());
            }
            let mut report = crate::scheduler::CronReport::default();
            let changed = crate::scheduler::reconcile_account_dns(
                db,
                crypto,
                &account,
                &runtime,
                &mut report,
            )
            .await?;
            if report.retry_needed {
                return Err(report.notes.join("；"));
            }
            Ok(format!("DNS 同步完成，{changed} 条记录有变更"))
        }
        JobTask::NotifyTest { channel } => {
            let outcome = gate.send_test(channel.map(|c| c.as_str())).await;
            if outcome.any_success() {
                Ok(outcome.summary())
            } else {
                Err(outcome.summary())
            }
        }
        JobTask::DailyReport => {
            let message = crate::scheduler::build_daily_report(db, now_ms(), &app.timezone)
                .await
                .ok_or_else(|| "没有可汇报的账号".to_string())?;
            let outcome = gate.send(message).await;
            if !outcome.results.is_empty() && !outcome.any_success() {
                return Err(outcome.summary());
            }
            Ok(outcome.summary())
        }
    }
}
