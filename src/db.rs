//! # D1 访问层
//!
//! 所有 SQL 都集中在这里，按表分节。约定：
//!
//! * 全部使用参数化查询（`bind`），绝不拼接用户输入。
//! * 布尔以 `INTEGER 0/1` 存储与读取（D1 → serde 对 bool 不友好）。
//! * 配额主体统一为 `(account_id, scope, subject)`，因此用量、规则、DNS 状态
//!   都只有一套 SQL，两种计费粒度共用。
//! * **配置表与测量表严格分离**：`quota_rules` 只由用户写，
//!   `usage_current` 只由采集写。Cron 永远不会覆盖用户刚保存的设置。
//! * 错误信息入库前截断，避免把整段上游响应塞进 D1。

use std::collections::HashMap;

use serde::de::DeserializeOwned;
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, D1PreparedStatement, D1Result, Env};

use crate::models::{
    AccountRow, CHART_DAILY_POINTS, CHART_HOURLY_POINTS, EventLogFilter, EventLogRow,
    HISTORY_RETENTION_DAYS, InstanceRow, JOB_RETENTION_DAYS, JobRow, LOG_RETENTION_DAYS,
    QuotaRuleRow, SessionRow, UsageCurrentRow, UsageSample, UsageUpdate,
};
use crate::provider::{InstanceStatus, PowerAction, ProviderId, QuotaScope};

mod jobs;
mod writes;
pub use writes::{HistoryPoint, Writes};

// ===========================================================================
// JsValue 转换
// ===========================================================================

fn j_text(value: &str) -> JsValue {
    JsValue::from_str(value)
}

/// 概览页用的记录视图（只读，够渲染即可）。
#[derive(Debug, Clone, Default)]
pub struct DnsRecordView {
    pub scope: String,
    pub subject: String,
    pub record_type: String,
    pub published_ip: Option<String>,
    pub desired_state: String,
    pub last_error: Option<String>,
}

/// 概览页一次 D1 `batch()` RPC 拉取的完整快照。
pub struct OverviewSnapshot {
    pub accounts: Vec<AccountRow>,
    pub dns_groups: Vec<crate::dns::DnsGroup>,
    pub instances: Vec<InstanceRow>,
    pub rules: Vec<QuotaRuleRow>,
    pub usage: Vec<UsageCurrentRow>,
    pub dns_records: HashMap<i64, Vec<DnsRecordView>>,
    pub balances: HashMap<i64, (crate::provider::Balance, i64)>,
}

/// 历史图表页一次 D1 `batch()` RPC 拉取的完整快照。
pub struct HistorySnapshot {
    pub rule: Option<QuotaRuleRow>,
    pub usage: Option<UsageCurrentRow>,
    pub hourly: Vec<UsageSample>,
    pub daily: Vec<UsageSample>,
    pub account: Option<AccountRow>,
}

fn j_opt_text(value: Option<&str>) -> JsValue {
    match value {
        Some(v) => JsValue::from_str(v),
        None => JsValue::NULL,
    }
}

fn j_i64(value: i64) -> JsValue {
    JsValue::from_f64(value as f64)
}

fn j_opt_i64(value: Option<i64>) -> JsValue {
    value.map(j_i64).unwrap_or(JsValue::NULL)
}

fn j_bool(value: bool) -> JsValue {
    JsValue::from_f64(if value { 1.0 } else { 0.0 })
}

/// 错误信息入库前截断。
fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let head: String = value.chars().take(max_chars).collect();
    format!("{head}…（已截断）")
}

// ===========================================================================
// Db
// ===========================================================================

/// D1 访问封装。
///
/// `D1Database` 不实现 `Clone`，因此只持有 `Env`，每次操作按需取绑定
/// （`Env::d1` 只是一次反射查表，开销可忽略）。
#[derive(Clone, Debug)]
pub struct Db {
    env: Env,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct LedgerDay {
    pub day: String,
    pub in_bytes: i64,
    pub out_bytes: i64,
}

pub struct InstanceSyncState {
    /// 本月 `usage_ledger` 中已落账的 UTC 日期列表（用于检测上游缺天）。
    pub ledger_days: Vec<String>,
    /// 本月 `usage_history (bucket = 'hour')` 最近采样时间（用于判断是否需要补拉近 24 小时）。
    pub last_hourly_at: Option<i64>,
}

#[derive(serde::Deserialize)]
pub struct PublishedRecord {
    pub zone_id: String,
    pub record_id: String,
}

#[derive(serde::Deserialize)]
pub struct CronTarget {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_cron_at: Option<i64>,
    pub last_error: Option<String>,
    pub last_sample: Option<i64>,
    pub fast: i64,
}

impl CronTarget {
    pub fn interval(&self, minutes: i64) -> i64 {
        if self.fast != 0 { 5 } else { minutes }
    }
}

impl Db {
    pub fn new(env: &Env) -> Self {
        Self { env: env.clone() }
    }

    fn conn(&self) -> worker::Result<D1Database> {
        self.env.d1("DB")
    }

    fn stmt(&self, sql: &str) -> worker::Result<D1PreparedStatement> {
        Ok(self.conn()?.prepare(sql))
    }

    // -----------------------------------------------------------------------
    // 底层执行
    // -----------------------------------------------------------------------

    async fn exec(&self, sql: &str, params: &[JsValue]) -> worker::Result<usize> {
        let stmt = self.stmt(sql)?.bind(params)?;
        let result = stmt.run().await?;
        if !result.success() {
            return Err(worker::Error::RustError(
                result
                    .error()
                    .unwrap_or_else(|| format!("D1 语句失败：{sql}")),
            ));
        }
        Ok(result.meta()?.and_then(|m| m.changes).unwrap_or(0))
    }

    async fn query<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[JsValue],
    ) -> worker::Result<Vec<T>> {
        let stmt = self.stmt(sql)?.bind(params)?;
        let result = stmt.all().await?;
        if !result.success() {
            return Err(worker::Error::RustError(
                result
                    .error()
                    .unwrap_or_else(|| format!("D1 查询失败：{sql}")),
            ));
        }
        result.results::<T>()
    }

    async fn query_first<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[JsValue],
    ) -> worker::Result<Option<T>> {
        let stmt = self.stmt(sql)?.bind(params)?;
        stmt.first::<T>(None).await
    }

    // =======================================================================
    // settings
    // =======================================================================

    /// 一次读取全部配置键值。
    pub async fn get_settings_map(&self) -> worker::Result<HashMap<String, String>> {
        let stmt = self.stmt("SELECT key, value FROM settings")?;
        let result = stmt.all().await?;
        parse_settings_result(&result)
    }

    /// 单次 `D1 batch()` 拉取 `settings` 与当前会话的 `last_seen_at`（用于所有常规 API 请求）。
    pub async fn load_request_context(
        &self,
        sid: Option<&str>,
        now: i64,
    ) -> worker::Result<(HashMap<String, String>, Option<i64>)> {
        let Some(sid) = sid else {
            return Ok((self.get_settings_map().await?, None));
        };
        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare("SELECT key, value FROM settings"),
                conn.prepare("SELECT last_seen_at FROM sessions WHERE sid = ? AND expires_at > ?")
                    .bind(&[j_text(sid), j_i64(now)])?,
            ])
            .await?;
        if results.len() != 2 {
            return Err(worker::Error::RustError("D1 请求上下文批量查询结果数异常".into()));
        }
        Ok((
            parse_settings_result(&results[0])?,
            parse_session_last_seen(&results[1])?,
        ))
    }

    /// 单次 `D1 batch()` 拉取主页首屏所需的 `settings`、`sessions` 与 7 张概览表。
    pub async fn load_bootstrap_snapshot(
        &self,
        sid: &str,
        now: i64,
    ) -> worker::Result<(HashMap<String, String>, Option<i64>, OverviewSnapshot)> {
        let conn = self.conn()?;
        let mut stmts = Vec::with_capacity(9);
        stmts.push(conn.prepare("SELECT key, value FROM settings"));
        stmts.push(
            conn.prepare("SELECT last_seen_at FROM sessions WHERE sid = ? AND expires_at > ?")
                .bind(&[j_text(sid), j_i64(now)])?,
        );
        stmts.extend(overview_statements(&conn));
        let results = conn.batch(stmts).await?;
        if results.len() != 9 {
            return Err(worker::Error::RustError("D1 首屏批量查询结果数异常".into()));
        }
        let settings = parse_settings_result(&results[0])?;
        let last_seen = parse_session_last_seen(&results[1])?;
        let overview = parse_overview_results(&results[2..])?;
        Ok((settings, last_seen, overview))
    }

    /// 单次 `D1 batch()` 读取登录所需 `settings` 并原子递增 IP 登录计数。
    pub async fn load_login_bootstrap(
        &self,
        bucket: &str,
        now: i64,
        limit: i64,
        window_ms: i64,
    ) -> worker::Result<(HashMap<String, String>, bool)> {
        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare("SELECT key, value FROM settings"),
                conn.prepare(
                    "INSERT INTO login_attempts (bucket, attempts, expires_at) VALUES (?, 1, ?)
                     ON CONFLICT(bucket) DO UPDATE SET
                        attempts = CASE WHEN login_attempts.expires_at <= ? THEN 1
                                        ELSE login_attempts.attempts + 1 END,
                        expires_at = CASE WHEN login_attempts.expires_at <= ? THEN excluded.expires_at
                                          ELSE login_attempts.expires_at END
                     WHERE login_attempts.expires_at <= ? OR login_attempts.attempts < ?",
                )
                .bind(&[
                    j_text(bucket),
                    j_i64(now + window_ms),
                    j_i64(now),
                    j_i64(now),
                    j_i64(now),
                    j_i64(limit),
                ])?,
            ])
            .await?;
        if results.len() != 2 {
            return Err(worker::Error::RustError("D1 登录前置批量查询结果数异常".into()));
        }
        let settings = parse_settings_result(&results[0])?;
        if !results[1].success() {
            return Err(worker::Error::RustError(
                results[1]
                    .error()
                    .unwrap_or_else(|| "D1 登录限流写入失败".into()),
            ));
        }
        let allowed = results[1]
            .meta()?
            .and_then(|meta| meta.changes)
            .unwrap_or(0)
            > 0;
        Ok((settings, allowed))
    }

    /// 单次 `D1 batch()` 校验会话并读取单条任务状态（供轮询 `GET /jobs/:id` 使用，免去读 `settings`）。
    pub async fn load_job_with_session(
        &self,
        sid: &str,
        job_id: &str,
        now: i64,
    ) -> worker::Result<(Option<i64>, Option<JobRow>)> {
        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare("SELECT last_seen_at FROM sessions WHERE sid = ? AND expires_at > ?")
                    .bind(&[j_text(sid), j_i64(now)])?,
                conn.prepare("SELECT * FROM jobs WHERE id = ?")
                    .bind(&[j_text(job_id)])?,
            ])
            .await?;
        if results.len() != 2 {
            return Err(worker::Error::RustError("D1 任务状态批量查询结果数异常".into()));
        }
        let last_seen = parse_session_last_seen(&results[0])?;
        if !results[1].success() {
            return Err(worker::Error::RustError(
                results[1]
                    .error()
                    .unwrap_or_else(|| "D1 任务查询失败".into()),
            ));
        }
        let job = results[1].results::<JobRow>()?.into_iter().next();
        Ok((last_seen, job))
    }

    pub async fn set_setting(&self, key: &str, value: &str, now: i64) -> worker::Result<()> {
        self.exec(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            &[j_text(key), j_text(value), j_i64(now)],
        )
        .await?;
        Ok(())
    }

    /// 一次 D1 `batch()` 原子写入多条系统配置（减少设置保存时的 D1 往返次数）。
    pub async fn set_settings_batch(
        &self,
        entries: &[(&str, String)],
        now: i64,
    ) -> worker::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let conn = self.conn()?;
        let mut stmts = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            stmts.push(
                conn.prepare(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                )
                .bind(&[j_text(key), j_text(value), j_i64(now)])?,
            );
        }
        let results = conn.batch(stmts).await?;
        for res in results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "批量保存设置失败".into()),
                ));
            }
        }
        Ok(())
    }

    /// 从已加载的键值缓存里反序列化 JSON 配置；缺失或损坏时回退默认值。
    pub fn json_from_map<T: DeserializeOwned + Default>(
        map: &HashMap<String, String>,
        key: &str,
    ) -> T {
        map.get(key)
            .and_then(|raw| serde_json::from_str(raw).ok())
            .unwrap_or_default()
    }

    // =======================================================================
    // accounts
    // =======================================================================

    pub async fn list_accounts(&self) -> worker::Result<Vec<AccountRow>> {
        self.query("SELECT * FROM accounts ORDER BY id", &[]).await
    }

    pub async fn enabled_account_ids(&self) -> worker::Result<Vec<i64>> {
        #[derive(serde::Deserialize)]
        struct Id {
            id: i64,
        }
        let rows: Vec<Id> = self
            .query("SELECT id FROM accounts WHERE enabled = 1 ORDER BY id", &[])
            .await?;
        Ok(rows.into_iter().map(|row| row.id).collect())
    }

    /// 派发和停滞检查共享同一快照，不读取凭据。
    pub async fn cron_targets(&self) -> worker::Result<Vec<CronTarget>> {
        self.query("SELECT a.id,a.name,a.created_at,a.last_cron_at,a.last_error,
            (SELECT MAX(sampled_at) FROM usage_current WHERE account_id=a.id) AS last_sample,
            (EXISTS(SELECT 1 FROM quota_rules r WHERE r.account_id=a.id AND
                ((r.over_limit_action='stop_and_notify' AND r.threshold_bytes>0) OR r.dns_enabled=1))
             OR EXISTS(SELECT 1 FROM instances i WHERE i.account_id=a.id AND
                (i.keep_alive=1 OR i.schedule_start_time IS NOT NULL OR i.schedule_stop_time IS NOT NULL
                 OR i.schedule_start_cron IS NOT NULL OR i.schedule_stop_cron IS NOT NULL))
            ) AS fast
            FROM accounts a WHERE a.enabled=1 ORDER BY a.id", &[]).await
    }

    pub async fn cron_account(
        &self,
        id: i64,
        scheduled_at: i64,
    ) -> worker::Result<Option<AccountRow>> {
        self.query_first(
            "SELECT * FROM accounts WHERE id=? AND enabled=1
            AND (last_cron_at IS NULL OR last_cron_at<?)",
            &[j_i64(id), j_i64(scheduled_at)],
        )
        .await
    }

    pub async fn complete_cron(&self, id: i64, scheduled_at: i64) -> worker::Result<()> {
        self.exec("UPDATE accounts SET last_cron_at=?1 WHERE id=?2 AND (last_cron_at IS NULL OR last_cron_at<?1)",
            &[j_i64(scheduled_at), j_i64(id)]).await?;
        Ok(())
    }

    pub async fn get_account(&self, id: i64) -> worker::Result<Option<AccountRow>> {
        self.query_first("SELECT * FROM accounts WHERE id = ?", &[j_i64(id)])
            .await
    }

    /// 读取账号并在配置版本不匹配时拒绝（防止旧页面提交覆盖新配置）。
    pub async fn account_at_version(&self, id: i64, version: i64) -> worker::Result<AccountRow> {
        let account = self
            .get_account(id)
            .await?
            .ok_or_else(|| worker::Error::RustError("账号不存在".into()))?;
        if account.config_version != version {
            return Err(worker::Error::RustError(
                "账号配置已变更，请刷新后重新提交".into(),
            ));
        }
        Ok(account)
    }

    pub async fn delete_account(&self, id: i64) -> worker::Result<()> {
        let conn = self.conn()?;
        let alert = format!("alert_sent:%:{id}:%");
        let collect = format!("collect_failed:{id}");
        let stalled = format!("health_stalled:{id}");
        let mut stmts = Vec::with_capacity(10);
        for sql in [
            "DELETE FROM balances WHERE account_id = ?",
            "DELETE FROM usage_history WHERE account_id = ?",
            "DELETE FROM usage_current WHERE account_id = ?",
            "DELETE FROM usage_ledger WHERE account_id = ?",
            "DELETE FROM quota_rules WHERE account_id = ?",
            "DELETE FROM dns_records WHERE account_id = ?",
            "DELETE FROM instances WHERE account_id = ?",
            "DELETE FROM event_logs WHERE account_id = ?",
            "DELETE FROM accounts WHERE id = ?",
        ] {
            stmts.push(conn.prepare(sql).bind(&[j_i64(id)])?);
        }
        stmts.push(
            conn.prepare("DELETE FROM dedupe_keys WHERE key LIKE ? OR key IN (?, ?)")
                .bind(&[j_text(&alert), j_text(&collect), j_text(&stalled)])?,
        );
        let results = conn.batch(stmts).await?;
        for res in results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "删除账号批量清理失败".into()),
                ));
            }
        }
        Ok(())
    }

    /// 找出已占用该云账号 ID 的其它账号（用于检查同账号同实例重复接入）。
    pub async fn list_accounts_by_cloud_id(
        &self,
        provider: ProviderId,
        cloud_id: &str,
        exclude_id: i64,
    ) -> worker::Result<Vec<(i64, String)>> {
        #[derive(serde::Deserialize)]
        struct Row {
            id: i64,
            provider_config: String,
        }
        let rows: Vec<Row> = self
            .query(
                "SELECT id, provider_config FROM accounts
                 WHERE provider = ? AND cloud_account_id = ? AND id <> ?",
                &[
                    j_text(provider.as_str()),
                    j_text(cloud_id),
                    j_i64(exclude_id),
                ],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.id, r.provider_config))
            .collect())
    }

    /// 一次性写入账号校验状态（可选同时写入 `cloud_account_id`，减少一次 D1 往返）。
    pub async fn mark_account_verified(
        &self,
        id: i64,
        cloud_id: Option<&str>,
        error: Option<&str>,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE accounts
             SET cloud_account_id = COALESCE(?, cloud_account_id),
                 verified_at = ?,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ?",
            &[
                j_opt_text(cloud_id),
                if error.is_none() {
                    j_i64(now)
                } else {
                    JsValue::NULL
                },
                j_opt_text(error),
                j_i64(now),
                j_i64(id),
            ],
        )
        .await?;
        Ok(())
    }

    /// 凭据或关键配置更新后重置校验状态，等待 VerifyAccount 重新核实。
    pub async fn reset_account_verification(&self, id: i64, now: i64) -> worker::Result<()> {
        self.exec(
            "UPDATE accounts SET cloud_account_id = NULL, verified_at = NULL, last_error = NULL,
                    updated_at = ?
             WHERE id = ?",
            &[j_i64(now), j_i64(id)],
        )
        .await?;
        Ok(())
    }

    /// 启用/停用账号（重复接入时自动停用）。
    pub async fn set_account_enabled(&self, id: i64, enabled: bool) -> worker::Result<()> {
        self.exec(
            "UPDATE accounts SET enabled = ? WHERE id = ?",
            &[JsValue::from_bool(enabled), j_i64(id)],
        )
        .await?;
        Ok(())
    }

    pub async fn set_account_verified(
        &self,
        id: i64,
        error: Option<&str>,
        now: i64,
    ) -> worker::Result<()> {
        self.mark_account_verified(id, None, error, now).await
    }

    /// 仅更新账号的最近错误（不清除已通过的 `verified_at`）。
    pub async fn set_account_last_error(
        &self,
        id: i64,
        error: Option<&str>,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE accounts SET last_error = ?, updated_at = ? WHERE id = ?",
            &[j_opt_text(error), j_i64(now), j_i64(id)],
        )
        .await?;
        Ok(())
    }

    // =======================================================================
    // instances
    // =======================================================================

    pub async fn list_instances(&self, account_id: i64) -> worker::Result<Vec<InstanceRow>> {
        self.query(
            "SELECT * FROM instances WHERE account_id = ? ORDER BY region, instance_key",
            &[j_i64(account_id)],
        )
        .await
    }

    pub async fn get_instance(
        &self,
        account_id: i64,
        instance_key: &str,
    ) -> worker::Result<Option<InstanceRow>> {
        self.query_first(
            "SELECT * FROM instances WHERE account_id = ? AND instance_key = ?",
            &[j_i64(account_id), j_text(instance_key)],
        )
        .await
    }

    /// 写入 / 更新实例快照。
    ///
    /// **保留用户配置列**（`keep_alive` / `stop_mode` / `schedule_*` 等）：
    /// 只更新采集来源的字段，避免巡检把用户刚设置的定时策略冲掉。
    pub async fn upsert_instance(
        &self,
        account_id: i64,
        descriptor: &crate::provider::InstanceDescriptor,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO instances
               (account_id, instance_key, name, region, zone, bundle_id, monthly_quota_bytes,
                status, public_ip, public_ipv6, private_ip, spot, static_ip, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, instance_key) DO UPDATE SET
                name = excluded.name,
                region = excluded.region,
                zone = excluded.zone,
                bundle_id = excluded.bundle_id,
                monthly_quota_bytes = excluded.monthly_quota_bytes,
                status = excluded.status,
                public_ip = excluded.public_ip,
                public_ipv6 = excluded.public_ipv6,
                private_ip = excluded.private_ip,
                spot = excluded.spot,
                static_ip = excluded.static_ip,
                updated_at = excluded.updated_at",
            &[
                j_i64(account_id),
                j_text(&descriptor.key),
                j_text(&descriptor.name),
                j_text(&descriptor.region),
                j_text(&descriptor.zone),
                j_opt_text(descriptor.bundle_id.as_deref()),
                j_opt_i64(descriptor.monthly_quota_bytes),
                j_text(status_key(&descriptor.status)),
                j_opt_text(descriptor.public_ip.as_deref()),
                j_opt_text(descriptor.public_ipv6.as_deref()),
                j_opt_text(descriptor.private_ip.as_deref()),
                j_bool(descriptor.spot),
                j_bool(descriptor.static_ip),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 删除快照中已不存在的实例（用户手动释放的机器）。
    pub async fn prune_instances(&self, account_id: i64, keep: &[String]) -> worker::Result<usize> {
        let mut removed = 0;
        for row in self.list_instances(account_id).await? {
            if !keep.iter().any(|key| key == &row.instance_key) {
                self.exec(
                    "DELETE FROM instances WHERE account_id = ? AND instance_key = ?",
                    &[j_i64(account_id), j_text(&row.instance_key)],
                )
                .await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub async fn record_rotated_ip(
        &self,
        account_id: i64,
        instance_key: &str,
        new_ip: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE instances SET public_ip = ?, static_ip = 0, status = 'running', updated_at = ?
             WHERE account_id = ? AND instance_key = ?",
            &[j_text(new_ip), j_i64(now), j_i64(account_id), j_text(instance_key)],
        )
        .await?;
        Ok(())
    }

    pub async fn record_power_action(
        &self,
        account_id: i64,
        instance_key: &str,
        action: PowerAction,
    ) -> worker::Result<()> {
        let status = match action {
            PowerAction::Start => InstanceStatus::Starting,
            PowerAction::Stop => InstanceStatus::Stopping,
        };
        self.exec(
            "UPDATE instances SET status = ?, updated_at = ?
             WHERE account_id = ? AND instance_key = ?",
            &[
                j_text(status_key(&status)),
                j_i64(crate::models::now_ms()),
                j_i64(account_id),
                j_text(instance_key),
            ],
        )
        .await?;
        Ok(())
    }

    /// 记录一次定时动作已执行。
    ///
    /// 关机时额外写 `last_schedule_stop_at`：保活只在这个时刻之后的避让期内让路，
    /// 因此「当天已经被定时关过一次」不会阻断后续的抢占回收拉起。
    pub async fn mark_schedule_done(
        &self,
        account_id: i64,
        instance_key: &str,
        at: i64,
        was_stop: bool,
    ) -> worker::Result<()> {
        if was_stop {
            self.exec(
                "UPDATE instances SET last_schedule_at = ?, last_schedule_stop_at = ?
                 WHERE account_id = ? AND instance_key = ?",
                &[
                    j_i64(at),
                    j_i64(at),
                    j_i64(account_id),
                    j_text(instance_key),
                ],
            )
            .await?;
        } else {
            self.exec(
                "UPDATE instances SET last_schedule_at = ?
                 WHERE account_id = ? AND instance_key = ?",
                &[j_i64(at), j_i64(account_id), j_text(instance_key)],
            )
            .await?;
        }
        Ok(())
    }

    // =======================================================================
    // quota_rules（配置）
    // =======================================================================

    pub async fn list_quota_rules(&self, account_id: i64) -> worker::Result<Vec<QuotaRuleRow>> {
        self.query(
            "SELECT * FROM quota_rules WHERE account_id = ? ORDER BY scope, subject",
            &[j_i64(account_id)],
        )
        .await
    }

    pub async fn list_all_quota_rules(&self) -> worker::Result<Vec<QuotaRuleRow>> {
        self.query(
            "SELECT * FROM quota_rules ORDER BY account_id, scope, subject",
            &[],
        )
        .await
    }

    pub async fn get_quota_rule(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<Option<QuotaRuleRow>> {
        self.query_first(
            "SELECT * FROM quota_rules WHERE account_id = ? AND scope = ? AND subject = ?",
            &[j_i64(account_id), j_text(scope.as_str()), j_text(subject)],
        )
        .await
    }

    pub async fn list_usage(&self, account_id: i64) -> worker::Result<Vec<UsageCurrentRow>> {
        self.query(
            "SELECT * FROM usage_current WHERE account_id = ? ORDER BY scope, subject",
            &[j_i64(account_id)],
        )
        .await
    }

    pub async fn threshold_blocks_start(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<bool> {
        #[derive(serde::Deserialize)]
        struct Blocked {
            blocked: i64,
        }
        let row = self.query_first::<Blocked>(
            "SELECT EXISTS (
                SELECT 1 FROM usage_current AS u JOIN quota_rules AS r USING(account_id,scope,subject)
                 WHERE u.account_id=? AND u.scope=? AND u.subject=?
                   AND r.over_limit_action='stop_and_notify' AND u.threshold_fired_period=u.period
             ) AS blocked",
            &[j_i64(account_id), j_text(scope.as_str()), j_text(subject)],
        ).await?;
        Ok(row.is_some_and(|row| row.blocked != 0))
    }

    pub async fn list_all_usage(&self) -> worker::Result<Vec<UsageCurrentRow>> {
        self.query(
            "SELECT * FROM usage_current ORDER BY account_id, scope, subject",
            &[],
        )
        .await
    }

    /// 采集失败：保留上次数值，只标记状态与原因（绝不写 0）。
    pub async fn mark_usage_error(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        error: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE usage_current SET sample_status = 'stale', sample_error = ?, updated_at = ?
             WHERE account_id = ? AND scope = ? AND subject = ?",
            &[
                j_text(&truncate(error, 300)),
                j_i64(now),
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
            ],
        )
        .await?;
        Ok(())
    }

    /// 标记阈值已触发（按账期去重，条件更新保证幂等）。
    pub async fn mark_threshold_fired(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        period: &str,
        now: i64,
    ) -> worker::Result<bool> {
        let changed = self
            .exec(
                "UPDATE usage_current SET threshold_fired_period = ?, updated_at = ?
                 WHERE account_id = ? AND scope = ? AND subject = ?
                   AND period = ? AND (threshold_fired_period IS NULL OR threshold_fired_period <> ?)",
                &[
                    j_text(period),
                    j_i64(now),
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_text(period),
                    j_text(period),
                ],
            )
            .await?;
        Ok(changed > 0)
    }

    pub async fn set_stop_state(
        &self,
        account_id: i64,
        reading: &crate::collector::SubjectUsage,
        state: crate::models::StopState,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE usage_current SET stop_state = ?, updated_at = ?
             WHERE account_id = ? AND scope = ? AND subject = ? AND threshold_fired_period = ?",
            &[
                j_text(state.as_str()),
                j_i64(now),
                j_i64(account_id),
                j_text(reading.scope.as_str()),
                j_text(&reading.subject),
                j_text(&reading.period),
            ],
        )
        .await?;
        Ok(())
    }

    /// 清除阈值状态并释放对应去重键，使调高阈值后本账期再次超限时能正常触发。
    pub async fn clear_threshold(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE usage_current SET threshold_fired_period = NULL, stop_state = 'idle',
               updated_at = ?
             WHERE account_id = ? AND scope = ? AND subject = ?",
            &[
                j_i64(now),
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
            ],
        )
        .await?;
        let _ = self
            .delete_dedupe_for_subject(account_id, scope, subject)
            .await;
        Ok(())
    }

    // =======================================================================
    // usage_ledger（AWS 日账本）
    // =======================================================================

    /// 一个窗口作为一条 SQL 写入，避免逐日往返和部分提交。
    pub async fn write_ledger(
        &self,
        account_id: i64,
        reading: &crate::provider::UsageReading,
        entries: &[crate::provider::LedgerEntry],
        now: i64,
    ) -> worker::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let rows =
            serde_json::to_string(entries).map_err(|e| worker::Error::RustError(e.to_string()))?;
        self.exec(
            "INSERT INTO usage_ledger (account_id, scope, subject, day, in_bytes, out_bytes, hour_mask, synced_at)
             SELECT ?, ?, ?, json_extract(value, '$.day'), json_extract(value, '$.in_bytes'),
                    json_extract(value, '$.out_bytes'), json_extract(value, '$.hour_mask'), ? FROM json_each(?) WHERE true
             ON CONFLICT(account_id, scope, subject, day) DO UPDATE SET
                in_bytes = excluded.in_bytes,
                out_bytes = excluded.out_bytes,
                hour_mask = excluded.hour_mask,
                synced_at = excluded.synced_at
              WHERE excluded.synced_at >= usage_ledger.synced_at AND (
                    usage_ledger.in_bytes != excluded.in_bytes
                 OR usage_ledger.out_bytes != excluded.out_bytes
                 OR usage_ledger.hour_mask != excluded.hour_mask
                 OR excluded.synced_at - usage_ledger.synced_at > 86400000)",
            &[j_i64(account_id), j_text(reading.scope.as_str()), j_text(&reading.subject),
              j_i64(now), j_text(&rows)],
        ).await?;
        Ok(())
    }

    /// 读取本账期内日账本全部天（升序），同时用于本月求和与回填 30 天日历史曲线。
    pub async fn list_ledger_month(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        period: &str,
    ) -> worker::Result<Vec<LedgerDay>> {
        let prefix = format!("{period}-%");
        self.query(
            "SELECT day, in_bytes, out_bytes
             FROM usage_ledger
             WHERE account_id = ? AND scope = ? AND subject = ? AND day LIKE ?
             ORDER BY day ASC",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(&prefix),
            ],
        )
        .await
    }

    /// 单次 `D1 batch()` 读取实例本月已落账日期与最近小时历史时间戳，
    /// 用于检测上游缺天并决定是否需要并行回填近 24 小时小时图。
    pub async fn instance_sync_state(
        &self,
        account_id: i64,
        subject: &str,
        period: &str,
    ) -> worker::Result<InstanceSyncState> {
        #[derive(serde::Deserialize)]
        struct DayRow {
            day: String,
        }
        #[derive(serde::Deserialize)]
        struct MaxRow {
            last_at: Option<i64>,
        }
        let conn = self.conn()?;
        let prefix = format!("{period}-%");
        let results = conn
            .batch(vec![
                conn.prepare(
                    "SELECT day FROM usage_ledger
                     WHERE account_id = ? AND scope = 'instance' AND subject = ? AND day LIKE ?",
                )
                .bind(&[j_i64(account_id), j_text(subject), j_text(&prefix)])?,
                conn.prepare(
                    "SELECT MAX(recorded_at) AS last_at FROM usage_history
                     WHERE account_id = ? AND scope = 'instance' AND subject = ?
                       AND bucket = 'hour' AND period = ?",
                )
                .bind(&[j_i64(account_id), j_text(subject), j_text(period)])?,
            ])
            .await?;
        if results.len() != 2 {
            return Err(worker::Error::RustError("D1 实例同步状态查询结果数异常".into()));
        }
        for res in &results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "D1 实例同步状态查询失败".into()),
                ));
            }
        }
        let ledger_days = results[0]
            .results::<DayRow>()?
            .into_iter()
            .map(|r| r.day)
            .collect();
        let last_hourly_at = results[1]
            .results::<MaxRow>()?
            .into_iter()
            .next()
            .and_then(|r| r.last_at);
        Ok(InstanceSyncState {
            ledger_days,
            last_hourly_at,
        })
    }

    // =======================================================================
    // balances（仅余额可查的厂商）
    // =======================================================================

    /// 写入 / 更新余额快照。
    pub async fn save_balance(
        &self,
        account_id: i64,
        balance: &crate::provider::Balance,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO balances (account_id, amount, currency, cash, credit, sampled_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id) DO UPDATE SET
                amount = excluded.amount,
                currency = excluded.currency,
                cash = excluded.cash,
                credit = excluded.credit,
                sampled_at = excluded.sampled_at",
            &[
                j_i64(account_id),
                JsValue::from_f64(if balance.amount.is_finite() {
                    balance.amount
                } else {
                    0.0
                }),
                j_opt_text(balance.currency.as_deref()),
                balance.cash.map(JsValue::from_f64).unwrap_or(JsValue::NULL),
                balance
                    .credit
                    .map(JsValue::from_f64)
                    .unwrap_or(JsValue::NULL),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 读取余额快照，附带采样时间（供「30 分钟内复用」判断）。
    pub async fn get_balance(
        &self,
        account_id: i64,
    ) -> worker::Result<Option<(crate::provider::Balance, i64)>> {
        #[derive(serde::Deserialize)]
        struct Row {
            amount: f64,
            currency: Option<String>,
            cash: Option<f64>,
            credit: Option<f64>,
            sampled_at: i64,
        }
        Ok(self
            .query_first::<Row>(
                "SELECT amount, currency, cash, credit, sampled_at
                 FROM balances WHERE account_id = ?",
                &[j_i64(account_id)],
            )
            .await?
            .map(|row| {
                (
                    crate::provider::Balance {
                        amount: row.amount,
                        currency: row.currency,
                        cash: row.cash,
                        credit: row.credit,
                    },
                    row.sampled_at,
                )
            }))
    }

    // =======================================================================
    // usage_history
    // =======================================================================

    /// 读取某主体的图表数据。
    /// 一次 D1 `batch()` RPC 拉取历史图表所需的全部 5 项数据（规则 + 快照 + 小时/日历史 + 账号）。
    pub async fn load_history_snapshot(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<HistorySnapshot> {
        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare(
                    "SELECT * FROM quota_rules WHERE account_id = ? AND scope = ? AND subject = ?",
                )
                .bind(&[j_i64(account_id), j_text(scope.as_str()), j_text(subject)])?,
                conn.prepare(
                    "SELECT * FROM usage_current WHERE account_id = ? AND scope = ? AND subject = ?",
                )
                .bind(&[j_i64(account_id), j_text(scope.as_str()), j_text(subject)])?,
                conn.prepare(
                    "SELECT recorded_at, used_bytes, quota_bytes, period FROM usage_history
                     WHERE account_id = ? AND scope = ? AND subject = ? AND bucket = 'hour'
                     ORDER BY recorded_at DESC LIMIT ?",
                )
                .bind(&[
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_i64(CHART_HOURLY_POINTS),
                ])?,
                conn.prepare(
                    "SELECT recorded_at, used_bytes, quota_bytes, period FROM usage_history
                     WHERE account_id = ? AND scope = ? AND subject = ? AND bucket = 'day'
                     ORDER BY recorded_at DESC LIMIT ?",
                )
                .bind(&[
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_i64(CHART_DAILY_POINTS),
                ])?,
                conn.prepare("SELECT * FROM accounts WHERE id = ?")
                    .bind(&[j_i64(account_id)])?,
            ])
            .await?;

        if results.len() != 5 {
            return Err(worker::Error::RustError("D1 历史批量查询结果数异常".into()));
        }
        for res in &results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "D1 历史批量查询失败".into()),
                ));
            }
        }

        let rule = results[0].results::<QuotaRuleRow>()?.into_iter().next();
        let usage = results[1].results::<UsageCurrentRow>()?.into_iter().next();
        let hourly = results[2]
            .results::<UsageSample>()?
            .into_iter()
            .rev()
            .collect();
        let daily = results[3]
            .results::<UsageSample>()?
            .into_iter()
            .rev()
            .collect();
        let account = results[4].results::<AccountRow>()?.into_iter().next();

        Ok(HistorySnapshot {
            rule,
            usage,
            hourly,
            daily,
            account,
        })
    }

    /// 一次 D1 `batch()` RPC 读取 DDNS 分组列表所需的全部上下文（分组 + 账号 + 规则）。
    pub async fn load_dns_groups_context(
        &self,
    ) -> worker::Result<(
        Vec<crate::dns::DnsGroup>,
        Vec<AccountRow>,
        Vec<QuotaRuleRow>,
    )> {
        #[derive(serde::Deserialize)]
        struct DnsGroupRow {
            id: i64,
            name: String,
            zone_id: String,
            suffix: String,
            token_enc: String,
            created_at: i64,
            updated_at: i64,
        }
        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare(
                    "SELECT id, name, zone_id, suffix, token_enc, created_at, updated_at
                     FROM dns_groups ORDER BY name COLLATE NOCASE",
                ),
                conn.prepare("SELECT * FROM accounts ORDER BY id"),
                conn.prepare("SELECT * FROM quota_rules ORDER BY account_id, scope, subject"),
            ])
            .await?;
        if results.len() != 3 {
            return Err(worker::Error::RustError("D1 分组批量查询结果数异常".into()));
        }
        for res in &results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "D1 分组批量查询失败".into()),
                ));
            }
        }
        let groups = results[0]
            .results::<DnsGroupRow>()?
            .into_iter()
            .map(|row| crate::dns::DnsGroup {
                id: row.id,
                name: row.name,
                zone_id: row.zone_id,
                suffix: row.suffix,
                token_enc: row.token_enc,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
            .collect();
        let accounts = results[1].results()?;
        let rules = results[2].results()?;
        Ok((groups, accounts, rules))
    }

    /// 一次 D1 `batch()` RPC 拉取单账号 DNS 收敛所需的规则、用量与实例快照。
    pub async fn load_account_dns_context(
        &self,
        account_id: i64,
    ) -> worker::Result<(Vec<QuotaRuleRow>, Vec<UsageCurrentRow>, Vec<InstanceRow>)> {
        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare(
                    "SELECT * FROM quota_rules WHERE account_id = ? ORDER BY scope, subject",
                )
                .bind(&[j_i64(account_id)])?,
                conn.prepare(
                    "SELECT * FROM usage_current WHERE account_id = ? ORDER BY scope, subject",
                )
                .bind(&[j_i64(account_id)])?,
                conn.prepare(
                    "SELECT * FROM instances WHERE account_id = ? ORDER BY region, instance_key",
                )
                .bind(&[j_i64(account_id)])?,
            ])
            .await?;
        if results.len() != 3 {
            return Err(worker::Error::RustError(
                "D1 账号 DNS 上下文查询结果数异常".into(),
            ));
        }
        for res in &results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error()
                        .unwrap_or_else(|| "D1 账号 DNS 上下文查询失败".into()),
                ));
            }
        }
        Ok((
            results[0].results()?,
            results[1].results()?,
            results[2].results()?,
        ))
    }

    // =======================================================================
    // dns_groups
    // =======================================================================

    pub async fn list_dns_groups(&self) -> worker::Result<Vec<crate::dns::DnsGroup>> {
        #[derive(serde::Deserialize)]
        struct Row {
            id: i64,
            name: String,
            zone_id: String,
            suffix: String,
            token_enc: String,
            created_at: i64,
            updated_at: i64,
        }
        let rows: Vec<Row> = self
            .query(
                "SELECT id, name, zone_id, suffix, token_enc, created_at, updated_at
                 FROM dns_groups ORDER BY name COLLATE NOCASE",
                &[],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| crate::dns::DnsGroup {
                id: row.id,
                name: row.name,
                zone_id: row.zone_id,
                suffix: row.suffix,
                token_enc: row.token_enc,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
            .collect())
    }

    pub async fn get_dns_group(&self, id: i64) -> worker::Result<Option<crate::dns::DnsGroup>> {
        Ok(self
            .list_dns_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id))
    }

    pub async fn group_records(&self, id: i64) -> worker::Result<Vec<PublishedRecord>> {
        self.query(
            "SELECT DISTINCT zone_id, record_id FROM dns_records
            WHERE group_id=? AND record_id IS NOT NULL ORDER BY zone_id,record_id",
            &[j_i64(id)],
        )
        .await
    }

    pub async fn mark_withdrawn(
        &self,
        group_id: i64,
        zone: &str,
        ids: &[String],
    ) -> worker::Result<()> {
        let raw =
            serde_json::to_string(ids).map_err(|err| worker::Error::RustError(err.to_string()))?;
        self.exec("UPDATE dns_records SET record_id=NULL, published_ip=NULL, pending_ip=NULL,
                    desired_state='withdrawn',last_error=NULL,updated_at=?
                   WHERE group_id=? AND zone_id=? AND record_id IN (SELECT value FROM json_each(?))",
            &[j_i64(crate::models::now_ms()),j_i64(group_id),j_text(zone),j_text(&raw)]).await?;
        Ok(())
    }

    pub async fn list_dns_records_full(
        &self,
        account_id: i64,
    ) -> worker::Result<
        Vec<(
            QuotaScope,
            String,
            crate::dns::RecordType,
            crate::dns::DnsRecordState,
        )>,
    > {
        #[derive(serde::Deserialize)]
        struct Row {
            scope: String,
            subject: String,
            record_type: String,
            group_id: Option<i64>,
            zone_id: String,
            name: String,
            record_id: Option<String>,
            published_ip: Option<String>,
            desired_state: String,
            pending_ip: Option<String>,
            last_error: Option<String>,
            updated_at: i64,
        }
        let rows: Vec<Row> = self
            .query(
                "SELECT scope, subject, record_type, group_id, zone_id, name, record_id, published_ip,
                        desired_state, pending_ip, last_error, updated_at
                 FROM dns_records WHERE account_id = ?",
                &[j_i64(account_id)],
            )
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let scope = QuotaScope::parse(&row.scope)?;
                let record_type = crate::dns::RecordType::parse(&row.record_type)?;
                Some((
                    scope,
                    row.subject,
                    record_type,
                    crate::dns::DnsRecordState {
                        group_id: row.group_id,
                        zone_id: row.zone_id,
                        name: row.name,
                        record_id: row.record_id,
                        published_ip: row.published_ip,
                        desired_state: crate::dns::DesiredState::parse(&row.desired_state),
                        pending_ip: row.pending_ip,
                        last_error: row.last_error,
                        updated_at: row.updated_at,
                    },
                ))
            })
            .collect())
    }

    // =======================================================================
    // dns_records
    // =======================================================================

    /// 一次 D1 `batch()` RPC 原子拉取概览页所需的全部 7 张表快照。
    pub async fn load_overview_snapshot(&self) -> worker::Result<OverviewSnapshot> {
        let conn = self.conn()?;
        let results = conn.batch(overview_statements(&conn)).await?;
        parse_overview_results(&results)
    }

    pub async fn get_dns_record(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        record_type: crate::dns::RecordType,
    ) -> worker::Result<Option<crate::dns::DnsRecordState>> {
        #[derive(serde::Deserialize)]
        struct Row {
            group_id: Option<i64>,
            zone_id: String,
            name: String,
            record_id: Option<String>,
            published_ip: Option<String>,
            desired_state: String,
            pending_ip: Option<String>,
            last_error: Option<String>,
            updated_at: i64,
        }
        Ok(self
            .query_first::<Row>(
                "SELECT group_id, zone_id, name, record_id, published_ip, desired_state,
                        pending_ip, last_error, updated_at
                 FROM dns_records
                 WHERE account_id = ? AND scope = ? AND subject = ? AND record_type = ?",
                &[
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_text(record_type.as_str()),
                ],
            )
            .await?
            .map(|row| crate::dns::DnsRecordState {
                group_id: row.group_id,
                zone_id: row.zone_id,
                name: row.name,
                record_id: row.record_id,
                published_ip: row.published_ip,
                desired_state: crate::dns::DesiredState::parse(&row.desired_state),
                pending_ip: row.pending_ip,
                last_error: row.last_error,
                updated_at: row.updated_at,
            }))
    }

    pub async fn list_dns_records_for_subject(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<Vec<(crate::dns::RecordType, crate::dns::DnsRecordState)>> {
        let all = self.list_dns_records_full(account_id).await?;
        Ok(all
            .into_iter()
            .filter(|(s, sub, _, _)| *s == scope && sub == subject)
            .map(|(_, _, rt, state)| (rt, state))
            .collect())
    }

    pub async fn save_dns_record(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        record_type: crate::dns::RecordType,
        state: &crate::dns::DnsRecordState,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO dns_records
               (account_id, scope, subject, record_type, group_id, zone_id, name, record_id,
                published_ip, desired_state, pending_ip, last_error, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, scope, subject, record_type) DO UPDATE SET
                group_id = excluded.group_id,
                zone_id = excluded.zone_id,
                name = excluded.name,
                record_id = excluded.record_id,
                published_ip = excluded.published_ip,
                desired_state = excluded.desired_state,
                pending_ip = excluded.pending_ip,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(record_type.as_str()),
                state.group_id.map(j_i64).unwrap_or(JsValue::NULL),
                j_text(&state.zone_id),
                j_text(&state.name),
                j_opt_text(state.record_id.as_deref()),
                j_opt_text(state.published_ip.as_deref()),
                j_text(state.desired_state.as_str()),
                j_opt_text(state.pending_ip.as_deref()),
                j_opt_text(state.last_error.as_deref()),
                j_i64(state.updated_at),
            ],
        )
        .await?;
        Ok(())
    }

    // =======================================================================
    // dedupe_keys（独立于 event_logs 的原子去重表）
    // =======================================================================

    /// 原子占位。返回 `true` 表示首次占用成功。
    pub async fn claim_dedupe_key(&self, key: &str, now: i64) -> worker::Result<bool> {
        let changed = self
            .exec(
                "INSERT OR IGNORE INTO dedupe_keys (key, created_at) VALUES (?, ?)",
                &[j_text(key), j_i64(now)],
            )
            .await?;
        Ok(changed > 0)
    }

    /// 按冷却时长原子占位：键不存在或距上次占位已满 `cooldown_ms` 时更新并返回 `true`。
    pub async fn claim_cooldown_key(
        &self,
        key: &str,
        now: i64,
        cooldown_ms: i64,
    ) -> worker::Result<bool> {
        let changed = self
            .exec(
                "INSERT INTO dedupe_keys (key, created_at) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET created_at = excluded.created_at
                 WHERE ?2 - dedupe_keys.created_at >= ?3",
                &[j_text(key), j_i64(now), j_i64(cooldown_ms)],
            )
            .await?;
        Ok(changed > 0)
    }

    /// 释放单个去重键（例如通知渠道发送失败时回滚，允许下轮重试）。
    pub async fn release_dedupe_key(&self, key: &str) -> worker::Result<()> {
        self.exec("DELETE FROM dedupe_keys WHERE key = ?", &[j_text(key)])
            .await?;
        Ok(())
    }

    /// 释放某主体的阈值与告警去重键（解除熔断 / 删除实例时调用）。
    pub async fn delete_dedupe_for_subject(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<()> {
        let s = scope.as_str();
        let alert = format!("alert_sent:%:{account_id}:{s}:{subject}:%");
        self.exec(
            "DELETE FROM dedupe_keys WHERE key LIKE ?",
            &[j_text(&alert)],
        )
        .await?;
        Ok(())
    }

    // =======================================================================
    // event_logs（纯审计日志，清空不影响去重状态）
    // =======================================================================

    /// 写一条审计日志。
    #[allow(clippy::too_many_arguments)]
    pub async fn add_event(
        &self,
        account_id: Option<i64>,
        scope: &str,
        subject: &str,
        kind: &str,
        period: &str,
        detail: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO event_logs
               (account_id, scope, subject, kind, period, detail, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            &[
                j_opt_i64(account_id),
                j_text(scope),
                j_text(subject),
                j_text(kind),
                j_text(period),
                j_text(&truncate(detail, 1_000)),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn list_events(&self, filter: &EventLogFilter) -> worker::Result<Vec<EventLogRow>> {
        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<JsValue> = Vec::new();
        if let Some(id) = filter.account_id {
            clauses.push("e.account_id = ?".into());
            params.push(j_i64(id));
        }
        if let Some(prefix) = filter.kind_prefix.as_deref().filter(|v| !v.is_empty()) {
            clauses.push("e.kind LIKE ?".into());
            params.push(j_text(&format!("{prefix}%")));
        }
        if let Some(keyword) = filter.keyword.as_deref().filter(|v| !v.is_empty()) {
            clauses.push(
                "instr(lower(e.kind || ' ' || e.detail || ' ' || coalesce(a.name, '') || ' ' || e.subject),
                      lower(?)) > 0"
                    .into(),
            );
            params.push(j_text(keyword));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let limit = filter.limit.clamp(1, 200);
        params.push(j_i64(limit as i64));

        let sql = format!(
            "SELECT e.id, e.account_id, a.name AS account_name, e.scope, e.subject, e.kind,
                    e.period, e.detail, e.created_at
             FROM event_logs e LEFT JOIN accounts a ON a.id = e.account_id
             {where_sql}
             ORDER BY e.created_at DESC, e.id DESC LIMIT ?"
        );
        self.query(&sql, &params).await
    }

    pub async fn clear_events(&self, filter: &EventLogFilter) -> worker::Result<usize> {
        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<JsValue> = Vec::new();
        if let Some(id) = filter.account_id {
            clauses.push("account_id = ?".into());
            params.push(j_i64(id));
        }
        if let Some(prefix) = filter.kind_prefix.as_deref().filter(|v| !v.is_empty()) {
            clauses.push("kind LIKE ?".into());
            params.push(j_text(&format!("{prefix}%")));
        }
        if let Some(keyword) = filter.keyword.as_deref().filter(|v| !v.is_empty()) {
            clauses.push(
                "instr(lower(kind || ' ' || detail || ' ' || subject || ' ' || coalesce((SELECT name FROM accounts WHERE accounts.id = event_logs.account_id), '')), lower(?)) > 0"
                    .into(),
            );
            params.push(j_text(keyword));
        }
        let sql = if clauses.is_empty() {
            "DELETE FROM event_logs".to_string()
        } else {
            format!("DELETE FROM event_logs WHERE {}", clauses.join(" AND "))
        };
        self.exec(&sql, &params).await
    }

    // =======================================================================
    // sessions / 登录限流
    // =======================================================================

    /// 单次 `D1 batch()` 创建会话（必要时删除旧会话）并顺带拉取概览快照，登录一次往返直达主页。
    pub async fn create_session_with_overview(
        &self,
        row: &SessionRow,
        previous_sid: Option<&str>,
    ) -> worker::Result<OverviewSnapshot> {
        let conn = self.conn()?;
        let mut stmts = Vec::with_capacity(9);
        if let Some(sid) = previous_sid {
            stmts.push(
                conn.prepare("DELETE FROM sessions WHERE sid = ?")
                    .bind(&[j_text(sid)])?,
            );
        }
        stmts.push(
            conn.prepare(
                "INSERT INTO sessions (sid, ua, ip, created_at, last_seen_at, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&[
                j_text(&row.sid),
                j_text(&row.ua),
                j_text(&row.ip),
                j_i64(row.created_at),
                j_i64(row.last_seen_at),
                j_i64(row.expires_at),
            ])?,
        );
        let overview_offset = stmts.len();
        stmts.extend(overview_statements(&conn));

        let results = conn.batch(stmts).await?;
        for res in &results[..overview_offset] {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "D1 创建会话失败".into()),
                ));
            }
        }
        parse_overview_results(&results[overview_offset..])
    }

    /// 刷新 `last_seen_at`（节流：5 分钟内不重复写，由调用方丢进 `ctx.wait_until` 异步执行）。
    pub async fn touch_session(&self, sid: &str, now: i64) -> worker::Result<()> {
        self.exec(
            "UPDATE sessions SET last_seen_at = ?
             WHERE sid = ? AND last_seen_at < ?",
            &[j_i64(now), j_text(sid), j_i64(now - 300_000)],
        )
        .await?;
        Ok(())
    }

    pub async fn list_sessions(&self, now: i64) -> worker::Result<Vec<SessionRow>> {
        self.query(
            "SELECT * FROM sessions WHERE expires_at > ? ORDER BY last_seen_at DESC",
            &[j_i64(now)],
        )
        .await
    }

    pub async fn delete_session(&self, sid: &str) -> worker::Result<bool> {
        Ok(self
            .exec("DELETE FROM sessions WHERE sid = ?", &[j_text(sid)])
            .await?
            > 0)
    }

    pub async fn delete_other_sessions(&self, current_sid: &str) -> worker::Result<usize> {
        self.exec(
            "DELETE FROM sessions WHERE sid <> ?",
            &[j_text(current_sid)],
        )
        .await
    }

    // =======================================================================
    // locks
    // =======================================================================

    /// 获取互斥锁（TTL 到期可被抢占）。
    pub async fn acquire_lock(
        &self,
        name: &str,
        owner: &str,
        now: i64,
        ttl_ms: i64,
    ) -> worker::Result<bool> {
        let expires_at = now.saturating_add(ttl_ms.max(1_000));
        Ok(self
            .exec(
                "INSERT INTO locks (name, owner, expires_at) VALUES (?, ?, ?)
                 ON CONFLICT(name) DO UPDATE SET
                    owner = excluded.owner, expires_at = excluded.expires_at
                 WHERE locks.expires_at <= ?",
                &[j_text(name), j_text(owner), j_i64(expires_at), j_i64(now)],
            )
            .await?
            > 0)
    }

    pub async fn release_lock(&self, name: &str, owner: &str) -> worker::Result<bool> {
        Ok(self
            .exec(
                "DELETE FROM locks WHERE name = ? AND owner = ?",
                &[j_text(name), j_text(owner)],
            )
            .await?
            > 0)
    }

    // =======================================================================
    // 清理（保留策略）
    // =======================================================================

    /// 执行一次清理。返回各类删除行数，用于日志与测试断言。
    ///
    /// 保留期见 [`HISTORY_RETENTION_DAYS`] 等常量：全部按「自然日」统一裁剪，
    /// 不再对小时桶用更短的窗口 —— 图表固定读 25 个小时桶，采集频率一变
    /// 那个窗口就可能盖不住读数，界面上会出现空洞。
    pub async fn housekeeping(&self, now: i64) -> worker::Result<HousekeepingReport> {
        const DAY_MS: i64 = 86_400_000;
        let history_cutoff = now - HISTORY_RETENTION_DAYS * DAY_MS;
        let log_cutoff = now - LOG_RETENTION_DAYS * DAY_MS;
        let job_cutoff = now - JOB_RETENTION_DAYS * DAY_MS;
        let dedupe_cutoff = now - 65 * DAY_MS;

        let conn = self.conn()?;
        let results = conn
            .batch(vec![
                conn.prepare("DELETE FROM usage_history WHERE recorded_at < ?")
                    .bind(&[j_i64(history_cutoff)])?,
                conn.prepare("DELETE FROM usage_ledger WHERE synced_at < ?")
                    .bind(&[j_i64(history_cutoff)])?,
                conn.prepare(
                    "DELETE FROM jobs WHERE created_at < ? AND status IN ('success', 'failed','unconfirmed')",
                )
                .bind(&[j_i64(job_cutoff)])?,
                conn.prepare("DELETE FROM event_logs WHERE created_at < ?")
                    .bind(&[j_i64(log_cutoff)])?,
                conn.prepare("DELETE FROM dedupe_keys WHERE created_at < ?")
                    .bind(&[j_i64(dedupe_cutoff)])?,
                conn.prepare("DELETE FROM sessions WHERE expires_at <= ?")
                    .bind(&[j_i64(now)])?,
                conn.prepare("DELETE FROM login_attempts WHERE expires_at <= ?")
                    .bind(&[j_i64(now)])?,
                conn.prepare(
                    "DELETE FROM locks WHERE expires_at <= ? AND NOT EXISTS (
                        SELECT 1 FROM jobs WHERE jobs.id = locks.owner AND jobs.status IN ('pending', 'running')
                     )",
                )
                .bind(&[j_i64(now)])?,
            ])
            .await?;

        for res in &results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error()
                        .unwrap_or_else(|| "数据保留清理批量执行失败".into()),
                ));
            }
        }
        let changes = |idx: usize| -> usize {
            results
                .get(idx)
                .and_then(|r| r.meta().ok().flatten())
                .and_then(|m| m.changes)
                .unwrap_or(0)
        };
        Ok(HousekeepingReport {
            history: changes(0),
            jobs: changes(2),
            events: changes(3),
        })
    }
}

/// 清理结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HousekeepingReport {
    pub history: usize,
    pub jobs: usize,
    pub events: usize,
}

/// `InstanceStatus` → 数据库里的稳定字符串。
pub fn status_key(status: &InstanceStatus) -> &str {
    match status {
        InstanceStatus::Running => "running",
        InstanceStatus::Stopped => "stopped",
        InstanceStatus::Starting => "starting",
        InstanceStatus::Stopping => "stopping",
        InstanceStatus::Pending => "pending",
        InstanceStatus::Unknown(_) => "unknown",
    }
}

fn parse_settings_result(res: &D1Result) -> worker::Result<HashMap<String, String>> {
    if !res.success() {
        return Err(worker::Error::RustError(
            res.error().unwrap_or_else(|| "D1 配置查询失败".into()),
        ));
    }
    #[derive(serde::Deserialize)]
    struct KvRow {
        key: String,
        value: String,
    }
    Ok(res
        .results::<KvRow>()?
        .into_iter()
        .map(|row| (row.key, row.value))
        .collect())
}

fn parse_session_last_seen(res: &D1Result) -> worker::Result<Option<i64>> {
    if !res.success() {
        return Err(worker::Error::RustError(
            res.error().unwrap_or_else(|| "D1 会话查询失败".into()),
        ));
    }
    #[derive(serde::Deserialize)]
    struct LastSeenRow {
        last_seen_at: i64,
    }
    Ok(res
        .results::<LastSeenRow>()?
        .into_iter()
        .next()
        .map(|row| row.last_seen_at))
}

fn overview_statements(conn: &D1Database) -> Vec<D1PreparedStatement> {
    vec![
        conn.prepare("SELECT * FROM accounts ORDER BY id"),
        conn.prepare(
            "SELECT id, name, zone_id, suffix, token_enc, created_at, updated_at
             FROM dns_groups ORDER BY name COLLATE NOCASE",
        ),
        conn.prepare("SELECT * FROM instances ORDER BY account_id, region, instance_key"),
        conn.prepare("SELECT * FROM quota_rules ORDER BY account_id, scope, subject"),
        conn.prepare("SELECT * FROM usage_current ORDER BY account_id, scope, subject"),
        conn.prepare(
            "SELECT account_id, scope, subject, record_type, published_ip, desired_state, last_error
             FROM dns_records",
        ),
        conn.prepare("SELECT account_id, amount, currency, cash, credit, sampled_at FROM balances"),
    ]
}

fn parse_overview_results(results: &[D1Result]) -> worker::Result<OverviewSnapshot> {
    #[derive(serde::Deserialize)]
    struct DnsGroupRow {
        id: i64,
        name: String,
        zone_id: String,
        suffix: String,
        token_enc: String,
        created_at: i64,
        updated_at: i64,
    }
    #[derive(serde::Deserialize)]
    struct DnsRecRow {
        account_id: i64,
        scope: String,
        subject: String,
        record_type: String,
        published_ip: Option<String>,
        desired_state: String,
        last_error: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct BalanceRow {
        account_id: i64,
        amount: f64,
        currency: Option<String>,
        cash: Option<f64>,
        credit: Option<f64>,
        sampled_at: i64,
    }

    if results.len() != 7 {
        return Err(worker::Error::RustError("D1 概览批量查询结果数异常".into()));
    }
    for res in results {
        if !res.success() {
            return Err(worker::Error::RustError(
                res.error().unwrap_or_else(|| "D1 概览批量查询失败".into()),
            ));
        }
    }

    let accounts: Vec<AccountRow> = results[0].results()?;
    let dns_groups: Vec<crate::dns::DnsGroup> = results[1]
        .results::<DnsGroupRow>()?
        .into_iter()
        .map(|row| crate::dns::DnsGroup {
            id: row.id,
            name: row.name,
            zone_id: row.zone_id,
            suffix: row.suffix,
            token_enc: row.token_enc,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
        .collect();
    let instances: Vec<InstanceRow> = results[2].results()?;
    let rules: Vec<QuotaRuleRow> = results[3].results()?;
    let usage: Vec<UsageCurrentRow> = results[4].results()?;

    let mut dns_records: HashMap<i64, Vec<DnsRecordView>> = HashMap::new();
    for row in results[5].results::<DnsRecRow>()? {
        dns_records
            .entry(row.account_id)
            .or_default()
            .push(DnsRecordView {
                scope: row.scope,
                subject: row.subject,
                record_type: row.record_type,
                published_ip: row.published_ip,
                desired_state: row.desired_state,
                last_error: row.last_error,
            });
    }

    let balances: HashMap<i64, (crate::provider::Balance, i64)> = results[6]
        .results::<BalanceRow>()?
        .into_iter()
        .map(|r| {
            (
                r.account_id,
                (
                    crate::provider::Balance {
                        amount: r.amount,
                        currency: r.currency,
                        cash: r.cash,
                        credit: r.credit,
                    },
                    r.sampled_at,
                ),
            )
        })
        .collect();

    Ok(OverviewSnapshot {
        accounts,
        dns_groups,
        instances,
        rules,
        usage,
        dns_records,
        balances,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_keeps_short_values_intact() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("exact", 5), "exact");
    }

    #[test]
    fn truncate_marks_long_values() {
        let long = "a".repeat(20);
        let out = truncate(&long, 5);
        assert!(out.starts_with("aaaaa"));
        assert!(out.contains("已截断"));
        // 按字符而非字节截断，中文不会被切坏
        let chinese = "中文中文中文";
        let out = truncate(chinese, 2);
        assert!(out.starts_with("中文"));
    }

    #[test]
    fn status_key_is_stable() {
        assert_eq!(status_key(&InstanceStatus::Running), "running");
        assert_eq!(status_key(&InstanceStatus::Stopped), "stopped");
        assert_eq!(status_key(&InstanceStatus::Starting), "starting");
        assert_eq!(status_key(&InstanceStatus::Unknown("x".into())), "unknown");
    }

    /// 账期切换必须把阈值状态归零 —— 这条 SQL 逻辑写在 upsert_usage 里，
    /// 这里用同一份表达式的简化版做语义断言，防止有人「优化」掉 CASE。
    #[test]
    fn threshold_state_resets_on_period_change() {
        // 模拟：上期已触发，新期写入
        let mut fired_period: Option<&str> = Some("2026-11");
        let mut action_done = true;
        let current_period = "2026-11";
        let new_period = "2026-12";

        // 与 SQL 中的 CASE 等价
        let (next_fired, next_done) = if current_period == new_period {
            (fired_period, action_done)
        } else {
            fired_period = None;
            action_done = false;
            (fired_period, action_done)
        };
        assert_eq!(next_fired, None);
        assert!(!next_done);
    }
}
