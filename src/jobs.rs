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
use worker::Env;

use crate::db::Db;
use crate::models::{JobType, NotifyChannel, now_ms};
use crate::scheduler::NotifyGate;

/// 任务参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum JobTask {
    /// 刷新全部启用账号（分批执行）。
    RefreshAll { remaining: Vec<i64> },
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
        action: PowerActionDto,
        #[serde(default)]
        config_version: i64,
    },
    /// 更换实例公网 IP。
    RotateIp {
        account_id: i64,
        instance_key: String,
        #[serde(default)]
        config_version: i64,
    },
    /// 删除实例并释放关联的静态 IP。
    DeleteInstance {
        account_id: i64,
        instance_key: String,
        #[serde(default)]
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

/// 电源动作（消息体里的编码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerActionDto {
    Start,
    Stop,
}

impl From<PowerActionDto> for crate::provider::PowerAction {
    fn from(value: PowerActionDto) -> Self {
        match value {
            PowerActionDto::Start => crate::provider::PowerAction::Start,
            PowerActionDto::Stop => crate::provider::PowerAction::Stop,
        }
    }
}

impl JobTask {
    pub fn job_type(&self) -> JobType {
        match self {
            JobTask::RefreshAll { .. } => JobType::RefreshAll,
            JobTask::RefreshAccount { .. } => JobType::RefreshAccount,
            JobTask::VerifyAccount { .. } => JobType::VerifyAccount,
            JobTask::Power { action, .. } => match action {
                PowerActionDto::Start => JobType::StartInstance,
                PowerActionDto::Stop => JobType::StopInstance,
            },
            JobTask::RotateIp { .. } => JobType::RotateIp,
            JobTask::DeleteInstance { .. } => JobType::DeleteInstance,
            JobTask::DnsSync { .. } => JobType::DnsSync,
            JobTask::NotifyTest { .. } => JobType::NotifyTest,
            JobTask::DailyReport => JobType::DailyReport,
        }
    }

    pub fn account_id(&self) -> Option<i64> {
        match self {
            JobTask::RefreshAll { .. } | JobTask::NotifyTest { .. } | JobTask::DailyReport => None,
            JobTask::RefreshAccount { account_id }
            | JobTask::VerifyAccount { account_id }
            | JobTask::Power { account_id, .. }
            | JobTask::RotateIp { account_id, .. }
            | JobTask::DeleteInstance { account_id, .. }
            | JobTask::DnsSync { account_id } => Some(*account_id),
        }
    }
}

/// 实例级操作互斥锁（与定时/熔断/保活共用同一把锁 `instance:<acct>:<key>`）。
async fn acquire_instance_lock(db: &Db, account_id: i64, instance_key: &str) -> Result<(String, String), String> {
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
    env: &Env,
    task: &JobTask,
    gate: &NotifyGate,
    tz: &str,
) -> Result<String, String> {
    let db = Db::new(env);
    let crypto = crate::crypto::Crypto::new(
        crate::crypto::MasterKey::from_env(env).map_err(|e| e.to_string())?,
    );

    match task {
        JobTask::RefreshAll { remaining } => {
            // 分批：每次只处理一个账号，把剩余 ID 交回队列。
            let Some((&account_id, rest)) = remaining.split_first() else {
                return Ok("刷新完成".into());
            };
            let account = db
                .get_account(account_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "账号不存在".to_string())?;
            let outcome = crate::scheduler::refresh_account(&db, &crypto, &account, gate).await;
            if !rest.is_empty() {
                // 剩下的交给下一条消息，避免单次调用超时
                enqueue_followup(env, JobTask::RefreshAll { remaining: rest.to_vec() }).await?;
            }
            Ok(outcome.summary())
        }
        JobTask::RefreshAccount { account_id } => {
            let account = db
                .get_account(*account_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "账号不存在".to_string())?;
            let outcome = crate::scheduler::refresh_account(&db, &crypto, &account, gate).await;
            if outcome.success {
                Ok(outcome.summary())
            } else {
                Err(outcome.warnings.join("；"))
            }
        }
        JobTask::VerifyAccount { account_id } => {
            let account = db
                .get_account(*account_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "账号不存在".to_string())?;
            let runtime = crate::scheduler::build_runtime(&crypto, &account)
                .map_err(|e| e.short())?;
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
                // 云端账号 ID 要等 probe 之后才知道，唯一性只能在这里判。
                // 同一云账号接入两次会让流量被重复采集、超限告警重复发，
                // 所以直接停用新加的这一个（而不是悄悄共存）。
                if let Some(other) = db
                    .find_account_by_cloud_id(runtime.provider, &identity, *account_id)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    let message =
                        format!("该云账号（{identity}）已被账号 #{other} 接入，请勿重复添加");
                    let _ = db.set_account_verified(*account_id, Some(&message), now_ms()).await;
                    let _ = db.set_account_enabled(*account_id, false).await;
                    return Err(message);
                }
                let _ = db.set_cloud_account_id(*account_id, &identity).await;
            }
            let _ = db.set_account_verified(*account_id, None, now_ms()).await;

            // 顺带做一次完整采集：让用户保存账号后立刻看到实例与用量，
            // 而不是等到下一轮 Cron。失败不影响「凭据有效」这个结论。
            let outcome = crate::collector::collect_account(
                &db,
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
            let runtime = crate::scheduler::build_runtime(&crypto, &account)
                .map_err(|e| e.short())?;

            // 能力闸门：不支持的厂商在这里就停下，不会发出任何请求
            if !runtime.capabilities.instance_power {
                return Err(format!(
                    "{}不支持实例开机 / 停机",
                    runtime.provider.display_name()
                ));
            }
            let (lock, owner) = acquire_instance_lock(&db, *account_id, instance_key).await?;
            let result = async {
                let instance = db
                    .get_instance(*account_id, instance_key)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "实例不存在".to_string())?;

                let power: crate::provider::PowerAction = (*action).into();
                // 对齐 CDT-Monitor：抢占式保活启用时禁止手动关机；本账期熔断停机后禁止手动开机。
                if matches!(power, crate::provider::PowerAction::Stop)
                    && runtime.capabilities.spot_keep_alive
                    && instance.keep_alive_enabled()
                {
                    return Err("抢占式保活已启用，请先关闭保活后再手动关机".into());
                }
                if matches!(power, crate::provider::PowerAction::Start)
                    && crate::scheduler::is_threshold_stop_blocked(
                        &db,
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

                let next = match power {
                    crate::provider::PowerAction::Start => {
                        crate::provider::InstanceStatus::Starting
                    }
                    crate::provider::PowerAction::Stop => crate::provider::InstanceStatus::Stopping,
                };
                let _ = db
                    .set_instance_status(
                        *account_id,
                        instance_key,
                        crate::db::status_key(&next),
                        Some(now_ms() + 180_000),
                        now_ms(),
                    )
                    .await;
                let _ = db
                    .add_event(
                        Some(*account_id),
                        crate::provider::QuotaScope::Instance.as_str(),
                        instance_key,
                        "manual_power",
                        "",
                        match power {
                            crate::provider::PowerAction::Start => "手动开机",
                            crate::provider::PowerAction::Stop => "手动停机",
                        },
                        now_ms(),
                    )
                    .await;
                Ok(match power {
                    crate::provider::PowerAction::Start => "已下发开机指令".into(),
                    crate::provider::PowerAction::Stop => "已下发停机指令".into(),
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
            let runtime = crate::scheduler::build_runtime(&crypto, &account)
                .map_err(|e| e.short())?;
            if !runtime.capabilities.ip_rotate {
                return Err(format!(
                    "{}不支持更换公网 IP",
                    runtime.provider.display_name()
                ));
            }
            let (lock, owner) = acquire_instance_lock(&db, *account_id, instance_key).await?;
            let result = async {
                let instance = db
                    .get_instance(*account_id, instance_key)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "实例不存在".to_string())?;

                let rotated = runtime
                    .client
                    .rotate_ip(instance_key, &instance.region)
                    .await
                    .map_err(|e| e.short())?;

                let _ = db
                    .update_instance_ip(
                        *account_id,
                        instance_key,
                        rotated.new_ip.as_deref(),
                        true,
                        now_ms(),
                    )
                    .await;

                // 换完 IP 立即同步 DDNS（如果拿到了新 IP），避免等待 5 分钟 Cron
                let mut dns_note = None;
                if rotated.new_ip.is_some() && runtime.capabilities.dns_linkage {
                    let mut dns_report = crate::scheduler::CronReport::default();
                    match crate::scheduler::reconcile_account_dns(
                        &db,
                        &crypto,
                        &account,
                        &runtime,
                        &mut dns_report,
                    )
                    .await
                    {
                        Ok(changed) if changed > 0 => dns_note = Some("已同步 DDNS".to_string()),
                        Ok(_) => {}
                        Err(err) => dns_note = Some(format!("DDNS 同步失败（后续巡检重试）：{err}")),
                    }
                }

                let mut summary = format!(
                    "已更换公网 IP：{} → {}",
                    rotated.old_ip.as_deref().unwrap_or("无"),
                    rotated.new_ip.as_deref().unwrap_or("（实例刷新后可见）"),
                );
                if let Some(note) = dns_note {
                    summary.push_str(&format!("；{note}"));
                }
                if let Some(warn) = &rotated.release_warning {
                    summary.push_str(&format!("；⚠️ {warn}"));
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
        JobTask::DeleteInstance {
            account_id,
            instance_key,
            config_version,
        } => {
            let account = db
                .account_at_version(*account_id, *config_version)
                .await
                .map_err(|e| e.to_string())?;
            let runtime = crate::scheduler::build_runtime(&crypto, &account)
                .map_err(|e| e.short())?;
            if !runtime.capabilities.instance_delete {
                return Err(format!(
                    "{}不支持删除实例",
                    runtime.provider.display_name()
                ));
            }
            let (lock, owner) = acquire_instance_lock(&db, *account_id, instance_key).await?;
            let result = async {
                let instance = db
                    .get_instance(*account_id, instance_key)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "实例不存在".to_string())?;

                // 1) 先摘 DNS：实例删掉后就没人认领那条 A 记录了
                let dns_note = match crate::scheduler::withdraw_dns_before_delete(
                    &db, &crypto, *account_id, instance_key,
                )
                .await
                {
                    Ok(Some(name)) => Some(format!("已摘除 DNS 记录 {name}")),
                    Ok(None) => None,
                    Err(err) => return Err(format!("摘除 DNS 记录失败，已中止删除：{err}")),
                };

                // 2) 删除实例并释放静态 IP
                let outcome = runtime
                    .client
                    .delete_instance(instance_key, &instance.region)
                    .await
                    .map_err(|e| e.short())?;

                // 3) 清理本地数据（配置 / 用量 / 历史 / DNS 状态 / 去重键）
                db.delete_instance_data(*account_id, instance_key)
                    .await
                    .map_err(|e| e.to_string())?;

                let mut notes = vec!["实例已删除".to_string()];
                if let Some(note) = dns_note {
                    notes.push(note);
                }
                if !outcome.released_static_ips.is_empty() {
                    notes.push(format!(
                        "已释放静态 IP：{}",
                        outcome.released_static_ips.join("、")
                    ));
                }
                if !outcome.failed_static_ips.is_empty() {
                    notes.push(format!(
                        "⚠️ 以下静态 IP 释放失败，仍在计费，请手动处理：{}",
                        outcome.failed_static_ips.join("、")
                    ));
                }
                let _ = db
                    .add_event(
                        Some(*account_id),
                        crate::provider::QuotaScope::Instance.as_str(),
                        instance_key,
                        "manual_delete_instance",
                        "",
                        &notes.join("；"),
                        now_ms(),
                    )
                    .await;
                Ok(notes.join("；"))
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
            let runtime = crate::scheduler::build_runtime(&crypto, &account)
                .map_err(|e| e.short())?;
            if !runtime.capabilities.dns_linkage {
                return Err("当前云厂商不支持 DNS 联动".into());
            }
            let mut report = crate::scheduler::CronReport::default();
            let changed = crate::scheduler::reconcile_account_dns(
                &db,
                &crypto,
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
            let channels = crate::scheduler::channels_from_env(env)
                .await
                .map_err(|e| e.to_string())?;
            let outcome =
                crate::notifier::send_test(&channels, channel.map(|c| c.as_str())).await;
            if outcome.any_success() {
                Ok(outcome.summary())
            } else {
                Err(outcome.summary())
            }
        }
        JobTask::DailyReport => {
            let message = crate::scheduler::build_daily_report(&db, now_ms(), tz)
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

/// 追加一条同类型任务（分批刷新用）。
async fn enqueue_followup(env: &Env, task: JobTask) -> Result<(), String> {
    let db = Db::new(env);
    let id = crate::crypto::random_id().map_err(|e| e.to_string())?;
    let job_type = task.job_type();
    let payload = serde_json::to_string(&task).map_err(|e| e.to_string())?;
    db.create_job(&id, task.account_id(), job_type.as_str(), Some(&payload), now_ms())
        .await
        .map_err(|e| e.to_string())?;
    crate::tasks::enqueue_job(env, &id)
        .await
        .map_err(|e| e.to_string())
}
