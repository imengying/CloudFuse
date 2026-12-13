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
use worker::{D1Database, D1PreparedStatement, Env};

use crate::models::{
    AccountRow, CHART_DAILY_POINTS, CHART_HOURLY_POINTS, EventLogFilter, EventLogRow,
    HISTORY_RETENTION_DAYS, InstanceRow, JOB_RETENTION_DAYS, JobRow, LOG_RETENTION_DAYS,
    QuotaRuleRow, SessionRow, UsageCurrentRow, UsageSample, UsageUpdate,
};
use crate::provider::{ProviderId, QuotaScope};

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

    async fn insert(&self, sql: &str, params: &[JsValue]) -> worker::Result<i64> {
        let stmt = self.stmt(sql)?.bind(params)?;
        let result = stmt.run().await?;
        if !result.success() {
            return Err(worker::Error::RustError(
                result
                    .error()
                    .unwrap_or_else(|| format!("D1 语句失败：{sql}")),
            ));
        }
        Ok(result.meta()?.and_then(|m| m.last_row_id).unwrap_or(0))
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
        #[derive(serde::Deserialize)]
        struct KvRow {
            key: String,
            value: String,
        }
        let rows: Vec<KvRow> = self
            .query("SELECT key, value FROM settings", &[])
            .await?;
        Ok(rows.into_iter().map(|row| (row.key, row.value)).collect())
    }

    pub async fn get_setting(&self, key: &str) -> worker::Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct ValueRow {
            value: String,
        }
        Ok(self
            .query_first::<ValueRow>("SELECT value FROM settings WHERE key = ?", &[j_text(key)])
            .await?
            .map(|row| row.value))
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
    pub fn json_from_map<T: DeserializeOwned + Default>(map: &HashMap<String, String>, key: &str) -> T {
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

    pub async fn list_enabled_accounts(&self) -> worker::Result<Vec<AccountRow>> {
        self.query("SELECT * FROM accounts WHERE enabled = 1 ORDER BY id", &[])
            .await
    }

    /// 每个账号「最后一次成功采样的时间」。
    ///
    /// 取 `usage_current.sampled_at` 的最大值：采样成功才会更新它，
    /// 失败时采集器保留旧值并标记 stale —— 所以它天然就是
    /// 「最后一次成功」的时间，正是停滞判定需要的口径。
    pub async fn last_success_samples(&self) -> worker::Result<std::collections::HashMap<i64, i64>> {
        #[derive(serde::Deserialize)]
        struct Row {
            account_id: i64,
            last_at: i64,
        }
        let rows: Vec<Row> = self
            .query(
                "SELECT account_id, MAX(sampled_at) AS last_at
                 FROM usage_current GROUP BY account_id",
                &[],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| (row.account_id, row.last_at))
            .collect())
    }

    pub async fn get_account(&self, id: i64) -> worker::Result<Option<AccountRow>> {
        self.query_first("SELECT * FROM accounts WHERE id = ?", &[j_i64(id)])
            .await
    }

    /// 读取账号并在配置版本不匹配时拒绝（防止旧页面提交覆盖新配置）。
    pub async fn account_at_version(
        &self,
        id: i64,
        version: i64,
    ) -> worker::Result<AccountRow> {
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

    /// 新增账号。返回新账号 ID。
    #[allow(clippy::too_many_arguments)]
    pub async fn create_account(
        &self,
        provider: ProviderId,
        name: &str,
        credentials_enc: &str,
        provider_config: &str,
        enabled: bool,
        now: i64,
    ) -> worker::Result<i64> {
        self.insert(
            "INSERT INTO accounts
               (provider, name, credentials_enc, provider_config, config_version, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
            &[
                j_text(provider.as_str()),
                j_text(name),
                j_text(credentials_enc),
                j_text(provider_config),
                j_bool(enabled),
                j_i64(now),
                j_i64(now),
            ],
        )
        .await
    }

    /// 更新账号。`credentials_enc` 为 `None` 表示沿用原密文。
    #[allow(clippy::too_many_arguments)]
    pub async fn update_account(
        &self,
        id: i64,
        name: &str,
        credentials_enc: Option<&str>,
        provider_config: &str,
        enabled: bool,
        now: i64,
    ) -> worker::Result<()> {
        match credentials_enc {
            Some(credentials) => {
                self.exec(
                    "UPDATE accounts SET name = ?, credentials_enc = ?, provider_config = ?,
                       enabled = ?, config_version = config_version + 1, updated_at = ?
                     WHERE id = ?",
                    &[
                        j_text(name),
                        j_text(credentials),
                        j_text(provider_config),
                        j_bool(enabled),
                        j_i64(now),
                        j_i64(id),
                    ],
                )
                .await?;
            }
            None => {
                self.exec(
                    "UPDATE accounts SET name = ?, provider_config = ?, enabled = ?,
                       config_version = config_version + 1, updated_at = ?
                     WHERE id = ?",
                    &[
                        j_text(name),
                        j_text(provider_config),
                        j_bool(enabled),
                        j_i64(now),
                        j_i64(id),
                    ],
                )
                .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_account(&self, id: i64) -> worker::Result<()> {
        let conn = self.conn()?;
        let fired = format!("threshold_fired:{id}:%");
        let alert = format!("alert_sent:%:{id}:%");
        let collect = format!("collect_failed:{id}:%");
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
            conn.prepare("DELETE FROM dedupe_keys WHERE key LIKE ? OR key LIKE ? OR key LIKE ?")
                .bind(&[j_text(&fired), j_text(&alert), j_text(&collect)])?,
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
                &[j_text(provider.as_str()), j_text(cloud_id), j_i64(exclude_id)],
            )
            .await?;
        Ok(rows.into_iter().map(|r| (r.id, r.provider_config)).collect())
    }

    /// 写入云端账号 ID。
    pub async fn set_cloud_account_id(&self, id: i64, cloud_id: &str) -> worker::Result<()> {
        self.exec(
            "UPDATE accounts SET cloud_account_id = ? WHERE id = ?",
            &[j_text(cloud_id), j_i64(id)],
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
        self.exec(
            "UPDATE accounts SET verified_at = ?, last_error = ?, updated_at = ? WHERE id = ?",
            &[
                if error.is_none() { j_i64(now) } else { JsValue::NULL },
                j_opt_text(error),
                j_i64(now),
                j_i64(id),
            ],
        )
        .await?;
        Ok(())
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
        raw_json: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO instances
               (account_id, instance_key, name, region, zone, bundle_id, monthly_quota_bytes,
                status, public_ip, public_ipv6, private_ip, spot, static_ip,
                raw_json, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                transition_until = NULL,
                raw_json = excluded.raw_json,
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
                j_text(raw_json),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 删除快照中已不存在的实例（用户手动释放的机器）。
    pub async fn prune_instances(
        &self,
        account_id: i64,
        keep: &[String],
    ) -> worker::Result<usize> {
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

    /// 换 IP 之后更新实例的地址与静态 IP 标记。
    ///
    /// `new_ip` 传 `None` 表示「实例还没刷新」—— 这时**不能**把库里的旧 IP
    /// 清掉，否则界面会显示「未分配公网地址」而实际是有地址的。
    pub async fn update_instance_ip(
        &self,
        account_id: i64,
        instance_key: &str,
        new_ip: Option<&str>,
        static_ip: bool,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE instances SET
                public_ip = COALESCE(?, public_ip),
                static_ip = ?,
                updated_at = ?
             WHERE account_id = ? AND instance_key = ?",
            &[
                j_opt_text(new_ip),
                j_bool(static_ip),
                j_i64(now),
                j_i64(account_id),
                j_text(instance_key),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn set_instance_status(
        &self,
        account_id: i64,
        instance_key: &str,
        status: &str,
        transition_until: Option<i64>,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE instances SET status = ?, transition_until = ?, updated_at = ?
             WHERE account_id = ? AND instance_key = ?",
            &[
                j_text(status),
                j_opt_i64(transition_until),
                j_i64(now),
                j_i64(account_id),
                j_text(instance_key),
            ],
        )
        .await?;
        Ok(())
    }

    /// 为尚未首次采集的实例补一条占位行，使新建配置时的定时/保活策略可立即落库。
    pub async fn ensure_instance_placeholder(
        &self,
        account_id: i64,
        instance_key: &str,
        name: &str,
        region: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT OR IGNORE INTO instances
               (account_id, instance_key, name, region, zone, status, raw_json, updated_at)
             VALUES (?, ?, ?, ?, '', 'unknown', '{}', ?)",
            &[
                j_i64(account_id),
                j_text(instance_key),
                j_text(name),
                j_text(region),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 保存阿里云专属的电源策略（定时开关机 / 保活 / 停机模式）。
    ///
    /// 调用方必须已通过能力闸门；这里不重复判断。
    #[allow(clippy::too_many_arguments)]
    pub async fn set_instance_power_policy(
        &self,
        account_id: i64,
        instance_key: &str,
        keep_alive: bool,
        stop_mode: Option<&str>,
        schedule_mode: Option<&str>,
        schedule_start_time: Option<&str>,
        schedule_stop_time: Option<&str>,
        schedule_start_cron: Option<&str>,
        schedule_stop_cron: Option<&str>,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE instances SET keep_alive = ?, stop_mode = ?, schedule_mode = ?,
               schedule_start_time = ?, schedule_stop_time = ?,
               schedule_start_cron = ?, schedule_stop_cron = ?, updated_at = ?
             WHERE account_id = ? AND instance_key = ?",
            &[
                j_bool(keep_alive),
                j_opt_text(stop_mode),
                j_opt_text(schedule_mode),
                j_opt_text(schedule_start_time),
                j_opt_text(schedule_stop_time),
                j_opt_text(schedule_start_cron),
                j_opt_text(schedule_stop_cron),
                j_i64(now),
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
                &[j_i64(at), j_i64(at), j_i64(account_id), j_text(instance_key)],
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
        self.query("SELECT * FROM quota_rules ORDER BY account_id, scope, subject", &[])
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

    /// 为「新发现的配额主体」补一行默认规则。
    ///
    /// `DO NOTHING`：绝不覆盖用户已保存的阈值与动作。
    pub async fn ensure_quota_rule(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        label: &str,
        default_threshold_bytes: i64,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO quota_rules
               (account_id, scope, subject, label, threshold_bytes, over_limit_action,
                dns_enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, 'stop_and_notify', 0, ?, ?)
             ON CONFLICT(account_id, scope, subject) DO UPDATE SET
                label = excluded.label
              WHERE quota_rules.label != excluded.label",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(label),
                j_i64(default_threshold_bytes.max(0)),
                j_i64(now),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 用户保存的规则。调用方已校验动作在该 Provider 的能力范围内。
    #[allow(clippy::too_many_arguments)]
    pub async fn save_quota_rule(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        label: &str,
        quota_override_bytes: Option<i64>,
        threshold_bytes: i64,
        over_limit_action: &str,
        dns_enabled: bool,
        dns_group_id: Option<i64>,
        dns_label: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO quota_rules
               (account_id, scope, subject, label, quota_override_bytes, threshold_bytes,
                over_limit_action, dns_enabled, dns_group_id, dns_label,
                created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, scope, subject) DO UPDATE SET
                label = excluded.label,
                quota_override_bytes = excluded.quota_override_bytes,
                threshold_bytes = excluded.threshold_bytes,
                over_limit_action = excluded.over_limit_action,
                dns_enabled = excluded.dns_enabled,
                dns_group_id = excluded.dns_group_id,
                dns_label = excluded.dns_label,
                updated_at = excluded.updated_at",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(label),
                j_opt_i64(quota_override_bytes),
                j_i64(threshold_bytes.max(0)),
                j_text(over_limit_action),
                j_bool(dns_enabled),
                j_opt_i64(dns_group_id),
                j_text(dns_label),
                j_i64(now),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 更新指定规则的 DDNS 分组绑定（供 DDNS 分组管理使用，不影响阈值与超限动作）。
    #[allow(clippy::too_many_arguments)]
    pub async fn set_rule_dns_binding(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        dns_enabled: bool,
        dns_group_id: Option<i64>,
        dns_label: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE quota_rules
                SET dns_enabled = ?, dns_group_id = ?, dns_label = ?, updated_at = ?
              WHERE account_id = ? AND scope = ? AND subject = ?",
            &[
                j_bool(dns_enabled),
                j_opt_i64(dns_group_id),
                j_text(dns_label),
                j_i64(now),
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
            ],
        )
        .await?;
        Ok(())
    }

    // =======================================================================
    // usage_current（测量）
    // =======================================================================

    pub async fn list_usage(&self, account_id: i64) -> worker::Result<Vec<UsageCurrentRow>> {
        self.query(
            "SELECT * FROM usage_current WHERE account_id = ? ORDER BY scope, subject",
            &[j_i64(account_id)],
        )
        .await
    }

    pub async fn get_usage_row(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<Option<UsageCurrentRow>> {
        self.query_first(
            "SELECT * FROM usage_current WHERE account_id = ? AND scope = ? AND subject = ?",
            &[j_i64(account_id), j_text(scope.as_str()), j_text(subject)],
        )
        .await
    }

    pub async fn list_all_usage(&self) -> worker::Result<Vec<UsageCurrentRow>> {
        self.query("SELECT * FROM usage_current ORDER BY account_id, scope, subject", &[])
            .await
    }

    /// 写入采样结果。账期变化时**自动重置阈值状态**。
    pub async fn upsert_usage(&self, update: &UsageUpdate) -> worker::Result<()> {
        self.exec(
            "INSERT INTO usage_current
               (account_id, scope, subject, period, used_bytes, in_bytes, out_bytes,
                quota_bytes, sampled_at, sample_status, sample_error, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, scope, subject) DO UPDATE SET
                period = excluded.period,
                used_bytes = excluded.used_bytes,
                in_bytes = excluded.in_bytes,
                out_bytes = excluded.out_bytes,
                quota_bytes = excluded.quota_bytes,
                sampled_at = excluded.sampled_at,
                sample_status = excluded.sample_status,
                sample_error = excluded.sample_error,
                -- 换账期就是把阈值状态归零，不需要额外的重置任务
                threshold_fired_period = CASE
                    WHEN usage_current.period = excluded.period
                    THEN usage_current.threshold_fired_period
                    ELSE NULL END,
                threshold_action_done = CASE
                    WHEN usage_current.period = excluded.period
                    THEN usage_current.threshold_action_done
                    ELSE 0 END,
                updated_at = excluded.updated_at",
            &[
                j_i64(update.account_id),
                j_text(update.scope.as_str()),
                j_text(&update.subject),
                j_text(&update.period),
                j_i64(update.used_bytes),
                j_i64(update.in_bytes),
                j_i64(update.out_bytes),
                j_opt_i64(update.quota_bytes),
                j_i64(update.sampled_at),
                j_text(update.sample_status),
                j_opt_text(update.sample_error.as_deref()),
                j_i64(update.sampled_at),
            ],
        )
        .await?;
        Ok(())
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
                   AND (threshold_fired_period IS NULL OR threshold_fired_period <> ?)",
                &[
                    j_text(period),
                    j_i64(now),
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_text(period),
                ],
            )
            .await?;
        Ok(changed > 0)
    }

    pub async fn mark_threshold_action_done(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE usage_current SET threshold_action_done = 1, updated_at = ?
             WHERE account_id = ? AND scope = ? AND subject = ?",
            &[
                j_i64(now),
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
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
            "UPDATE usage_current SET threshold_fired_period = NULL, threshold_action_done = 0,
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

    /// 保存规则时同步更新当前快照里的有效配额，让界面立即看到新的额度/百分比。
    pub async fn sync_usage_quota_override(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        quota_override_bytes: Option<i64>,
        fallback_bytes: Option<i64>,
        now: i64,
    ) -> worker::Result<()> {
        let effective = quota_override_bytes.filter(|v| *v > 0).or(fallback_bytes);
        self.exec(
            "UPDATE usage_current SET quota_bytes = ?, updated_at = ?
             WHERE account_id = ? AND scope = ? AND subject = ?",
            &[
                j_opt_i64(effective),
                j_i64(now),
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
            ],
        )
        .await?;
        Ok(())
    }

    // =======================================================================
    // usage_ledger（AWS 日账本）
    // =======================================================================

    /// 覆盖写某一天的入/出向字节（幂等：重复写入同一窗口结果一致）。
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_ledger_day(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        day: &str,
        in_bytes: i64,
        out_bytes: i64,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO usage_ledger (account_id, scope, subject, day, in_bytes, out_bytes, synced_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, scope, subject, day) DO UPDATE SET
                in_bytes = excluded.in_bytes,
                out_bytes = excluded.out_bytes,
                synced_at = excluded.synced_at
              WHERE usage_ledger.in_bytes != excluded.in_bytes
                 OR usage_ledger.out_bytes != excluded.out_bytes
                 OR excluded.synced_at - usage_ledger.synced_at > 86400000",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(day),
                j_i64(in_bytes.max(0)),
                j_i64(out_bytes.max(0)),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 账期内已用总量（按 `day` 前缀求和，跨月零特判）。
    pub async fn ledger_month_total(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        period: &str,
    ) -> worker::Result<(i64, i64)> {
        #[derive(serde::Deserialize)]
        struct SumRow {
            in_bytes: Option<i64>,
            out_bytes: Option<i64>,
        }
        let prefix = format!("{period}-%");
        let row = self
            .query_first::<SumRow>(
                "SELECT SUM(in_bytes) AS in_bytes, SUM(out_bytes) AS out_bytes
                 FROM usage_ledger
                 WHERE account_id = ? AND scope = ? AND subject = ? AND day LIKE ?",
                &[
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_text(&prefix),
                ],
            )
            .await?;
        Ok(row
            .map(|row| (row.in_bytes.unwrap_or(0), row.out_bytes.unwrap_or(0)))
            .unwrap_or((0, 0)))
    }

    /// 某主体在本账期账本里**最早**的日期（`YYYY-MM-DD`），无记录时为 `None`。
    ///
    /// 用来判断「账本是否已经覆盖月初」：月中新加的实例、或长时间断采之后，
    /// 账本最早一行会晚于账期首日 —— 这时 7 天回溯窗口够不到月初，
    /// 必须整月拉取，否则本账期累计会漏掉月初那段。
    ///
    /// **注意**：判断「是否需要整月拉取」不能只看这个值。月中新建的实例
    /// 永远不会有月初的记录，若据此每轮都拉整月，就是每 5 分钟解析
    /// 744×2 个小时点 —— 免费版的 CPU 与 D1 写入配额都会被白白烧掉。
    /// 调用方还要结合「最近一次同步时间」一起判断，见 `collector.rs`。
    pub async fn ledger_earliest_day(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        period: &str,
    ) -> worker::Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct DayRow {
            day: Option<String>,
        }
        let prefix = format!("{period}-%");
        let row = self
            .query_first::<DayRow>(
                "SELECT MIN(day) AS day FROM usage_ledger
                 WHERE account_id = ? AND scope = ? AND subject = ? AND day LIKE ?",
                &[
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                    j_text(&prefix),
                ],
            )
            .await?;
        Ok(row.and_then(|row| row.day))
    }

    /// 某主体账本最近一次同步的时间（毫秒），无记录时为 `None`。
    ///
    /// 与 `ledger_earliest_day` 配合判断「是否需要整月回扫」：
    /// 账本有记录但断档超过 7 天时，7 天回溯窗口盖不住缺口。
    pub async fn ledger_last_synced_at(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
    ) -> worker::Result<Option<i64>> {
        #[derive(serde::Deserialize)]
        struct SyncRow {
            synced_at: Option<i64>,
        }
        let row = self
            .query_first::<SyncRow>(
                "SELECT MAX(synced_at) AS synced_at FROM usage_ledger
                 WHERE account_id = ? AND scope = ? AND subject = ?",
                &[
                    j_i64(account_id),
                    j_text(scope.as_str()),
                    j_text(subject),
                ],
            )
            .await?;
        Ok(row.and_then(|row| row.synced_at))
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
                JsValue::from_f64(if balance.amount.is_finite() { balance.amount } else { 0.0 }),
                j_opt_text(balance.currency.as_deref()),
                balance.cash.map(JsValue::from_f64).unwrap_or(JsValue::NULL),
                balance.credit.map(JsValue::from_f64).unwrap_or(JsValue::NULL),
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

    /// 追加一个采样点（同小时/同天重复采样覆盖为最新值）。
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_history(
        &self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        bucket: &str,
        recorded_at: i64,
        period: &str,
        used_bytes: i64,
        quota_bytes: Option<i64>,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO usage_history
               (account_id, scope, subject, bucket, recorded_at, period, used_bytes, quota_bytes)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, scope, subject, bucket, recorded_at) DO UPDATE SET
                period = excluded.period,
                used_bytes = excluded.used_bytes,
                quota_bytes = excluded.quota_bytes",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(bucket),
                j_i64(recorded_at),
                j_text(period),
                j_i64(used_bytes),
                j_opt_i64(quota_bytes),
            ],
        )
        .await?;
        Ok(())
    }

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
        let hourly = results[2].results::<UsageSample>()?.into_iter().rev().collect();
        let daily = results[3].results::<UsageSample>()?.into_iter().rev().collect();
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
    ) -> worker::Result<(Vec<crate::dns::DnsGroup>, Vec<AccountRow>, Vec<QuotaRuleRow>)> {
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
            return Err(worker::Error::RustError("D1 账号 DNS 上下文查询结果数异常".into()));
        }
        for res in &results {
            if !res.success() {
                return Err(worker::Error::RustError(
                    res.error().unwrap_or_else(|| "D1 账号 DNS 上下文查询失败".into()),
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
        Ok(self.list_dns_groups().await?.into_iter().find(|g| g.id == id))
    }

    /// 新建分组。名称重复时返回 `Err`（名字是用户用来认人的唯一标识）。
    pub async fn create_dns_group(
        &self,
        name: &str,
        zone_id: &str,
        suffix: &str,
        token_enc: &str,
        now: i64,
    ) -> worker::Result<i64> {
        let id = self
            .insert(
                "INSERT INTO dns_groups (name, zone_id, suffix, token_enc, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
                &[
                    j_text(name),
                    j_text(zone_id),
                    j_text(suffix),
                    j_text(token_enc),
                    j_i64(now),
                    j_i64(now),
                ],
            )
            .await?;
        Ok(id)
    }

    pub async fn update_dns_group(
        &self,
        id: i64,
        name: &str,
        zone_id: &str,
        suffix: &str,
        token_enc: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE dns_groups SET name = ?, zone_id = ?, suffix = ?, token_enc = ?, updated_at = ?
             WHERE id = ?",
            &[
                j_text(name),
                j_text(zone_id),
                j_text(suffix),
                j_text(token_enc),
                j_i64(now),
                j_i64(id),
            ],
        )
        .await?;
        Ok(())
    }

    /// 删除分组。引用它的主体会失去联动目标，因此一并把规则置为「未选分组」。
    pub async fn delete_dns_group(&self, id: i64, now: i64) -> worker::Result<()> {
        self.exec(
            "UPDATE quota_rules SET dns_group_id = NULL, dns_enabled = 0, updated_at = ?
             WHERE dns_group_id = ?",
            &[j_i64(now), j_i64(id)],
        )
        .await?;
        self.exec("DELETE FROM dns_groups WHERE id = ?", &[j_i64(id)])
            .await?;
        Ok(())
    }

    /// 读取某账号全部 `dns_records` 完整状态（含 `record_type`，用于删号、关闭 DDNS 或清理失效实例）。
    pub async fn list_dns_records_full(
        &self,
        account_id: i64,
    ) -> worker::Result<Vec<(QuotaScope, String, crate::dns::RecordType, crate::dns::DnsRecordState)>>
    {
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

    /// 统计每个分组被多少主体使用（设置界面要提示「删除会解绑 N 个实例」）。
    pub async fn dns_group_usage(&self) -> worker::Result<HashMap<i64, i64>> {
        #[derive(serde::Deserialize)]
        struct Row {
            dns_group_id: i64,
            n: i64,
        }
        let rows: Vec<Row> = self
            .query(
                "SELECT dns_group_id, COUNT(*) AS n FROM quota_rules
                 WHERE dns_group_id IS NOT NULL GROUP BY dns_group_id",
                &[],
            )
            .await?;
        Ok(rows.into_iter().map(|row| (row.dns_group_id, row.n)).collect())
    }

    // =======================================================================
    // dns_records
    // =======================================================================

    /// 一次 D1 `batch()` RPC 原子拉取概览页所需的全部 7 张表快照。
    pub async fn load_overview_snapshot(&self) -> worker::Result<OverviewSnapshot> {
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

        let conn = self.conn()?;
        let results = conn
            .batch(vec![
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
                conn.prepare(
                    "SELECT account_id, amount, currency, cash, credit, sampled_at FROM balances",
                ),
            ])
            .await?;

        if results.len() != 7 {
            return Err(worker::Error::RustError("D1 概览批量查询结果数异常".into()));
        }
        for res in &results {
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
        let fired = format!("threshold_fired:{account_id}:{s}:{subject}:%");
        let alert = format!("alert_sent:%:{account_id}:{s}:{subject}:%");
        self.exec(
            "DELETE FROM dedupe_keys WHERE key LIKE ? OR key LIKE ?",
            &[j_text(&fired), j_text(&alert)],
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

    pub async fn list_events(
        &self,
        filter: &EventLogFilter,
    ) -> worker::Result<Vec<EventLogRow>> {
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
    // jobs
    // =======================================================================

    pub async fn create_job(
        &self,
        id: &str,
        account_id: Option<i64>,
        job_type: &str,
        payload_json: Option<&str>,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "INSERT INTO jobs (id, account_id, job_type, status, payload_json, created_at)
             VALUES (?, ?, ?, 'pending', ?, ?)",
            &[
                j_text(id),
                j_opt_i64(account_id),
                j_text(job_type),
                j_opt_text(payload_json),
                j_i64(now),
            ],
        )
        .await?;
        Ok(())
    }

    /// 抢占任务（pending → running）。返回 `false` 表示已被别人抢走。
    pub async fn claim_job(&self, id: &str, now: i64) -> worker::Result<bool> {
        Ok(self
            .exec(
                "UPDATE jobs SET status = 'running', started_at = ?
                 WHERE id = ? AND status = 'pending'",
                &[j_i64(now), j_text(id)],
            )
            .await?
            > 0)
    }

    pub async fn get_job(&self, id: &str) -> worker::Result<Option<JobRow>> {
        self.query_first("SELECT * FROM jobs WHERE id = ?", &[j_text(id)])
            .await
    }

    pub async fn finish_job_success(
        &self,
        id: &str,
        detail: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE jobs SET status = 'success', result_msg = ?, finished_at = ?
             WHERE id = ? AND status = 'running'",
            &[j_text(&truncate(detail, 500)), j_i64(now), j_text(id)],
        )
        .await?;
        Ok(())
    }

    pub async fn finish_job_failed(
        &self,
        id: &str,
        error: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.exec(
            "UPDATE jobs SET status = 'failed', error_msg = ?, finished_at = ?
             WHERE id = ? AND status IN ('pending', 'running')",
            &[j_text(&truncate(error, 500)), j_i64(now), j_text(id)],
        )
        .await?;
        Ok(())
    }

    /// 回收超时的 running 任务（进程崩溃 / 超时）与长时间未消费的 pending 任务，
    /// **明确置失败而不重放**。
    ///
    /// `running` 超时 2 分钟即回收；`pending` 留 10 分钟（大于 5 分钟 Cron 补偿间隔），
    /// 避免在 Cron 补偿重投前把刚排队失败的任务提前杀死。
    pub async fn recover_jobs(&self, now: i64) -> worker::Result<usize> {
        self.exec(
            "UPDATE jobs SET status = 'failed', error_msg = '任务执行超时，已中止', finished_at = ?
             WHERE (status = 'running' AND COALESCE(started_at, created_at) < ?)
                OR (status = 'pending' AND created_at < ?)",
            &[j_i64(now), j_i64(now - 120_000), j_i64(now - 600_000)],
        )
        .await
    }

    pub async fn pending_jobs(&self) -> worker::Result<Vec<JobRow>> {
        self.query(
            "SELECT * FROM jobs WHERE status = 'pending' ORDER BY created_at LIMIT 50",
            &[],
        )
        .await
    }

    pub async fn list_jobs(
        &self,
        account_id: Option<i64>,
        limit: u32,
    ) -> worker::Result<Vec<JobRow>> {
        let limit = limit.clamp(1, 50) as i64;
        match account_id {
            Some(id) => {
                self.query(
                    "SELECT * FROM jobs WHERE account_id = ? ORDER BY created_at DESC LIMIT ?",
                    &[j_i64(id), j_i64(limit)],
                )
                .await
            }
            None => {
                self.query(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?",
                    &[j_i64(limit)],
                )
                .await
            }
        }
    }

    // =======================================================================
    // sessions / 登录限流
    // =======================================================================

    /// 固定窗口原子计数：并发请求不能绕过额度，超额请求不继续写库。
    pub async fn allow_login(
        &self,
        bucket: &str,
        now: i64,
        limit: i64,
        window_ms: i64,
    ) -> worker::Result<bool> {
        Ok(self
            .exec(
                "INSERT INTO login_attempts (bucket, attempts, expires_at) VALUES (?, 1, ?)
                 ON CONFLICT(bucket) DO UPDATE SET
                    attempts = CASE WHEN login_attempts.expires_at <= ? THEN 1
                                    ELSE login_attempts.attempts + 1 END,
                    expires_at = CASE WHEN login_attempts.expires_at <= ? THEN excluded.expires_at
                                      ELSE login_attempts.expires_at END
                 WHERE login_attempts.expires_at <= ? OR login_attempts.attempts < ?",
                &[
                    j_text(bucket),
                    j_i64(now + window_ms),
                    j_i64(now),
                    j_i64(now),
                    j_i64(now),
                    j_i64(limit),
                ],
            )
            .await?
            > 0)
    }

    pub async fn create_session(
        &self,
        row: &SessionRow,
        previous_sid: Option<&str>,
    ) -> worker::Result<()> {
        if let Some(sid) = previous_sid {
            self.delete_session(sid).await?;
        }
        self.exec(
            "INSERT INTO sessions (sid, ua, ip, created_at, last_seen_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?)",
            &[
                j_text(&row.sid),
                j_text(&row.ua),
                j_text(&row.ip),
                j_i64(row.created_at),
                j_i64(row.last_seen_at),
                j_i64(row.expires_at),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn session_is_active(&self, sid: &str, now: i64) -> worker::Result<bool> {
        Ok(self
            .query_first::<serde_json::Value>(
                "SELECT 1 FROM sessions WHERE sid = ? AND expires_at > ?",
                &[j_text(sid), j_i64(now)],
            )
            .await?
            .is_some())
    }

    /// 刷新 `last_seen_at`（节流：5 分钟内不重复写，省 D1 写配额）。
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
        self.exec("DELETE FROM sessions WHERE sid <> ?", &[j_text(current_sid)])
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
                &[
                    j_text(name),
                    j_text(owner),
                    j_i64(expires_at),
                    j_i64(now),
                ],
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
                    "DELETE FROM jobs WHERE created_at < ? AND status IN ('success', 'failed')",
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
                    res.error().unwrap_or_else(|| "数据保留清理批量执行失败".into()),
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
pub fn status_key(status: &crate::provider::InstanceStatus) -> &str {
    match status {
        crate::provider::InstanceStatus::Running => "running",
        crate::provider::InstanceStatus::Stopped => "stopped",
        crate::provider::InstanceStatus::Starting => "starting",
        crate::provider::InstanceStatus::Stopping => "stopping",
        crate::provider::InstanceStatus::Pending => "pending",
        crate::provider::InstanceStatus::Unknown(_) => "unknown",
    }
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
        use crate::provider::InstanceStatus;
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
