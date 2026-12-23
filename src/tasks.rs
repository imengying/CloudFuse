//! # Queues 消息：唤醒 + D1 进度
//!
//! 队列只负责「叫醒」与「限速」。任务参数与进度都在 D1，
//! 单条消息 = 一个账号（或一个 job），因此单次 invocation 的 D1 调用数与
//! 子请求数都与账号总数无关。

use serde::{Deserialize, Serialize};
use worker::{Env, Result};

use crate::db::Db;
use crate::models::{now_ms, setting_key};
use crate::scheduler::NotifyGate;

/// 数据保留清理节流周期（6 小时一次，而不是每 5 分钟跑 288 次/天，大幅节省队列与 D1 配额）。
const CLEANUP_INTERVAL_MS: i64 = 6 * 3_600_000;
/// 采集互斥锁租约（2 分钟）：覆盖单账号完整采集与超时重试，实例中断或 D1 释放抖动时无需卡满多轮巡检。
const COLLECTION_LOCK_TTL_MS: i64 = 2 * 60_000;

/// 队列消息体。**不含任何凭据**。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TaskMessage {
    /// 执行一个 job（参数在 D1 的 `jobs.payload_json`）。
    Job { id: String },
    /// 一个账号的一轮巡检。
    Cron { account_id: i64, scheduled_at: i64 },
    /// 维护任务（清理 / 日报）。
    Maintenance { report_due: bool, cleanup_due: bool },
}

impl TaskMessage {
    /// 用于结构化错误日志的任务类型与目标标识（不含任何敏感信息）。
    pub fn log_target(&self) -> (&'static str, String) {
        match self {
            Self::Job { id } => ("job", id.clone()),
            Self::Cron { account_id, .. } => ("cron", format!("account:{account_id}")),
            Self::Maintenance { .. } => ("maintenance", "system".into()),
        }
    }
}

/// 命令提交失败后取消。只对可以按当前配置重新收敛的任务保留补发资格。
pub async fn submit(
    env: &Env,
    db: &Db,
    task: &crate::jobs::JobTask,
    account_id: Option<i64>,
) -> Result<Option<String>> {
    use crate::jobs::JobTask;
    let id = crate::crypto::random_id()?;
    let payload =
        serde_json::to_string(task).map_err(|e| worker::Error::RustError(e.to_string()))?;
    if !db
        .create_job(
            &id,
            account_id,
            task.job_type().as_str(),
            &payload,
            now_ms(),
        )
        .await?
    {
        return Ok(None);
    }
    let result = async {
        env.queue("TASKS")?
            .send(TaskMessage::Job { id: id.clone() })
            .await
    }
    .await;
    if let Err(err) = result {
        log_error!("提交任务 {id} 失败：{err}");
        if !matches!(
            task,
            JobTask::RefreshAccount { .. }
                | JobTask::VerifyAccount { .. }
                | JobTask::DnsSync { .. }
        ) && db.cancel_pending(&id, now_ms()).await?
        {
            return Err(worker::Error::RustError("队列提交失败，任务已取消".into()));
        }
    }
    Ok(Some(id))
}

pub async fn dispatch_jobs(env: &Env, jobs: &[(String, i64, String)]) {
    for chunk in jobs.chunks(100) {
        let batch: Vec<_> = chunk
            .iter()
            .map(|(id, _, _)| TaskMessage::Job { id: id.clone() })
            .collect();
        let result = async { env.queue("TASKS")?.send_batch(batch).await }.await;
        if let Err(err) = result {
            log_error!("队列批量提交失败，等待巡检补发：{err}");
        }
    }
}

/// Cron 入口：派发每账号一条消息 + 按需派发维护任务（复用单次 `settings` 查询）。
pub async fn dispatch_cron(env: &Env, scheduled_at: i64) -> Result<()> {
    let app = crate::AppCtx::load(env).await?;
    let db = &app.db;
    let settings = &app.settings_map;
    let now = now_ms();
    // 超时的 running 任务先明确置失败，避免永久卡住
    db.recover_jobs(now).await?;
    db.update_refresh_progress(None, now).await?;

    let accounts = db.cron_targets().await?;
    let minutes = app.advanced.poll_interval_minutes;
    let mut batch: Vec<TaskMessage> = accounts
        .iter()
        .filter(|account| {
            let period = account.interval(minutes) * 60_000;
            account.last_cron_at.is_none_or(|prev| {
                scheduled_at > prev && (period == 300_000 || scheduled_at / period > prev / period)
            })
        })
        .map(|account| TaskMessage::Cron {
            account_id: account.id,
            scheduled_at,
        })
        .collect();

    // 待执行的 job 也通过队列补偿（例如入队时失败）
    for job in db.pending_jobs(now).await? {
        batch.push(TaskMessage::Job { id: job.id });
    }

    // 采集停滞检查：仅在存在启用账号时执行，且不经过队列避免队列积压自堵。
    if !accounts.is_empty() {
        let gate = NotifyGate::from_settings(&app);
        crate::scheduler::check_collection_health(db, &accounts, &gate, now).await;
    }

    // 维护任务：仅在日报到期或距离上次清理已满 6 小时时派发（从 288 次/天降到约 4–5 次/天）。
    let report_due = {
        let config: crate::models::DailyReportConfig =
            Db::json_from_map(settings, setting_key::DAILY_REPORT);
        crate::scheduler::report_due(&config, now, &app.timezone).is_some()
    };
    let last_cleanup = settings
        .get(setting_key::LAST_CLEANUP_AT)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let cleanup_due = last_cleanup <= 0 || now.saturating_sub(last_cleanup) >= CLEANUP_INTERVAL_MS;

    if report_due || cleanup_due {
        batch.push(TaskMessage::Maintenance {
            report_due,
            cleanup_due,
        });
    }

    if !batch.is_empty() {
        let queue = env.queue("TASKS")?;
        for chunk in batch.chunks(100) {
            queue.send_batch(chunk.to_vec()).await?;
        }
    }
    Ok(())
}

/// 消费失败的错误文本是否值得让队列重试。
///
/// 确定性失败重试多少次都一样，还会白烧免费版的队列操作额度：
/// MASTER_KEY 未配置、凭据校验失败、云厂商不支持、参数非法。
pub fn is_retryable(error: &str) -> bool {
    const DETERMINISTIC: &[&str] = &[
        "MASTER_KEY",
        "未绑定",
        "凭据校验失败",
        "不支持",
        "参数无效",
        "账号不存在",
        "实例不存在",
        "已中止",
    ];
    !DETERMINISTIC.iter().any(|marker| error.contains(marker))
}

/// 消费一条消息。
///
/// 返回 `Err` 会让队列**重试**（`max_retries` 次后进死信队列），因此这里只应
/// 对「重试可能成功」的错误返回 `Err`：网络抖动、D1 暂时不可用。
///
/// 确定性失败（配置缺失、凭据无效、参数非法）重试多少次都一样，只会白烧
/// 免费版每天 10,000 次的队列操作额度，并额外写一条死信。调用方应在
/// `consume` 外层用 [`is_retryable`] 区分。
pub async fn consume(
    app: &crate::AppCtx,
    gate: &NotifyGate,
    message: &TaskMessage,
) -> Result<()> {
    let db = &app.db;
    match message {
        TaskMessage::Job { id } => {
            let now = now_ms();
            let Some(row) = db.get_job(id).await? else {
                return Ok(());
            };
            if row.status != "pending" {
                return Ok(());
            }
            let task: Option<crate::jobs::JobTask> = row
                .payload_json
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok());
            let ttl = app.advanced.job_lock_ttl_ms;
            let lock = match &task {
                Some(
                    crate::jobs::JobTask::RefreshAccount { account_id }
                    | crate::jobs::JobTask::VerifyAccount { account_id },
                ) => Some(collection_lock(db, *account_id).await?),
                _ => None,
            };
            let claimed = db.claim_job(id, now, ttl).await;
            if !matches!(claimed, Ok(true)) {
                if let Some((name, owner)) = lock {
                    release_collection_lock(db, &name, &owner).await;
                }
                claimed?;
                return Ok(());
            }
            let result = match task {
                Some(task) => crate::jobs::execute(app, &task, gate).await,
                None => Err("任务参数无效，请重新提交".to_string()),
            };
            if let Some((name, owner)) = lock {
                release_collection_lock(db, &name, &owner).await;
            }
            match result {
                Ok(message) => db.finish_job_success(id, &message, now_ms()).await?,
                Err(err) => db.finish_job_failed(id, &err, now_ms()).await?,
            }
            if let Some(parent) = row.parent_id.as_deref() {
                db.update_refresh_progress(Some(parent), now_ms()).await?;
            }
            Ok(())
        }
        TaskMessage::Cron {
            account_id,
            scheduled_at,
        } => {
            if now_ms().saturating_sub(*scheduled_at) >= 300_000 {
                log_warn!("忽略积压的巡检消息，账号 {account_id}");
                return Ok(());
            }
            let (name, owner) = collection_lock(db, *account_id).await?;
            let result = async {
                let Some(account) = db.cron_account(*account_id, *scheduled_at).await? else {
                    return Ok(());
                };
                let report = crate::scheduler::run_account_cron(
                    db, &app.crypto, &account, gate, &app.timezone,
                ).await;
                log_info!("{}", serde_json::json!({
                    "event": "account_cron", "account_id": account_id, "scheduled_at": scheduled_at,
                    "retry": report.retry_collection, "summary": report.summary(),
                }));
                if report.retry_collection {
                    return Err(worker::Error::RustError("采集遇到临时错误，等待队列重试".into()));
                }
                db.complete_cron(*account_id, *scheduled_at).await
            }.await;
            release_collection_lock(db, &name, &owner).await;
            result
        }
        TaskMessage::Maintenance {
            report_due,
            cleanup_due,
        } => {
            if *cleanup_due {
                let now = now_ms();
                let report = db.housekeeping(now).await?;
                let _ = db
                    .set_setting(setting_key::LAST_CLEANUP_AT, &now.to_string(), now)
                    .await;
                log_info!(
                    "{}",
                    serde_json::json!({
                        "event": "housekeeping",
                        "history": report.history,
                        "jobs": report.jobs,
                        "events": report.events,
                    })
                );
            }
            if *report_due {
                let now = now_ms();
                let mut config: crate::models::DailyReportConfig =
                    Db::json_from_map(&app.settings_map, setting_key::DAILY_REPORT);
                if let Some(date) = crate::scheduler::report_due(&config, now, &app.timezone) {
                    let report_tz = if config.timezone.trim().is_empty() {
                        app.timezone.as_str()
                    } else {
                        config.timezone.as_str()
                    };
                    if let Some(message) =
                        crate::scheduler::build_daily_report(db, now, report_tz).await
                    {
                        let key = format!("daily_report:{date}");
                        if !db.claim_dedupe_key(&key, now).await? {
                            return Ok(());
                        }
                        let outcome = gate.send(message).await;
                        if !outcome.any_success() {
                            db.release_dedupe_key(&key).await?;
                            if !outcome.results.is_empty() {
                                return Err(worker::Error::RustError("日报发送失败".into()));
                            }
                        } else {
                            config.last_sent_date = Some(date.clone());
                            if let Ok(json) = serde_json::to_string(&config) {
                                let _ = db
                                    .set_setting(
                                        crate::models::setting_key::DAILY_REPORT,
                                        &json,
                                        now_ms(),
                                    )
                                    .await;
                            }
                            let _ = db
                                .add_event(
                                    None,
                                    "",
                                    "",
                                    "daily_report",
                                    &date,
                                    &format!("日报已推送（{date}）"),
                                    now_ms(),
                                )
                                .await;
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

/// 覆盖单账号一次采集周期，实例异常中断后 2 分钟内自动失效。
async fn collection_lock(db: &Db, account_id: i64) -> Result<(String, String)> {
    let owner = crate::crypto::random_id()?;
    let name = format!("collect:{account_id}");
    if !db
        .acquire_lock(&name, &owner, now_ms(), COLLECTION_LOCK_TTL_MS)
        .await?
    {
        return Err(worker::Error::RustError(
            "该账号正在采集，等待队列重试".into(),
        ));
    }
    Ok((name, owner))
}

async fn release_collection_lock(db: &Db, name: &str, owner: &str) {
    if let Err(err) = db.release_lock(name, owner).await {
        log_warn!("释放采集锁 {name} 失败，等待租约自动过期：{err}");
    }
}

#[cfg(test)]
mod tests {
    use super::{COLLECTION_LOCK_TTL_MS, TaskMessage, is_retryable};

    #[test]
    fn collection_lock_ttl_recovers_before_next_cron() {
        const {
            assert!(COLLECTION_LOCK_TTL_MS == 120_000);
            assert!(COLLECTION_LOCK_TTL_MS < 5 * 60_000);
        }
    }

    #[test]
    fn task_message_log_target_identifies_variant_without_secrets() {
        assert_eq!(
            TaskMessage::Cron {
                account_id: 7,
                scheduled_at: 1_700_000_000_000,
            }
            .log_target(),
            ("cron", "account:7".into())
        );
        assert_eq!(
            TaskMessage::Job {
                id: "job-1".into(),
            }
            .log_target(),
            ("job", "job-1".into())
        );
        assert_eq!(
            TaskMessage::Maintenance {
                report_due: true,
                cleanup_due: false,
            }
            .log_target(),
            ("maintenance", "system".into())
        );
    }

    #[test]
    fn deterministic_failures_are_not_retried() {
        // 重试多少次都一样，只会白烧免费版队列额度
        for error in [
            "MASTER_KEY 配置错误：环境变量 MASTER_KEY 为空",
            "未绑定 MASTER_KEY；请执行 `wrangler secret put MASTER_KEY`",
            "凭据校验失败：InvalidClientTokenId",
            "阿里云 CDT不支持删除实例",
            "任务参数无效，请重新提交",
            "账号不存在",
            "实例不存在",
        ] {
            assert!(!is_retryable(error), "确定性失败不应重试：{error}");
        }
    }

    #[test]
    fn transient_failures_are_retried() {
        // 网络抖动、D1 暂时不可用：重试可能成功
        for error in [
            "网络错误：连接超时",
            "D1_ERROR: database is locked",
            "云接口错误 [ServiceUnavailable] 服务繁忙（HTTP 503）",
        ] {
            assert!(is_retryable(error), "瞬时错误应重试：{error}");
        }
    }
}
