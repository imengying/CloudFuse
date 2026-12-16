//! 配置写入先准备语句，校验完成后交由 D1 一次提交。
use super::*;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HistoryPoint {
    pub bucket: &'static str,
    pub recorded_at: i64,
    pub used_bytes: i64,
}

pub struct Writes {
    conn: D1Database,
    statements: Vec<D1PreparedStatement>,
}

impl Db {
    pub fn writes(&self) -> worker::Result<Writes> {
        Ok(Writes {
            conn: self.conn()?,
            statements: vec![],
        })
    }
}

impl Writes {
    fn push(&mut self, sql: &str, params: &[JsValue]) -> worker::Result<()> {
        self.statements.push(self.conn.prepare(sql).bind(params)?);
        Ok(())
    }

    /// 写入采样结果。账期变化时**自动重置阈值状态**。
    pub fn upsert_usage(&mut self, update: &UsageUpdate) -> worker::Result<()> {
        self.push(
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
                stop_state = CASE
                    WHEN usage_current.period = excluded.period
                    THEN usage_current.stop_state
                    ELSE 'idle' END,
                updated_at = excluded.updated_at
              WHERE excluded.sampled_at >= COALESCE(usage_current.sampled_at,0)",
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
    }

    /// 为「新发现的配额主体」补一行默认规则。
    ///
    /// `DO NOTHING`：绝不覆盖用户已保存的阈值与动作。
    pub fn ensure_quota_rule(
        &mut self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        label: &str,
        default_threshold_bytes: i64,
        now: i64,
    ) -> worker::Result<()> {
        self.push(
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
    }

    pub fn history(&mut self, u: &UsageUpdate, day: i64) -> worker::Result<()> {
        self.push(
            "INSERT INTO usage_history (account_id,scope,subject,bucket,recorded_at,period,used_bytes,quota_bytes)
             SELECT account_id,scope,subject,bucket,recorded_at,period,used_bytes,quota_bytes
             FROM usage_current CROSS JOIN (
                SELECT 'hour' AS bucket, ?1 AS recorded_at UNION ALL SELECT 'day', ?2
             ) WHERE account_id=?3 AND scope=?4 AND subject=?5 AND sampled_at=?6
             ON CONFLICT(account_id,scope,subject,bucket,recorded_at) DO UPDATE SET
                period=excluded.period, used_bytes=excluded.used_bytes, quota_bytes=excluded.quota_bytes
             WHERE usage_history.used_bytes<>excluded.used_bytes
                OR usage_history.quota_bytes IS NOT excluded.quota_bytes
                OR usage_history.period<>excluded.period",
            &[j_i64(u.sampled_at / 3_600_000 * 3_600_000),j_i64(day),j_i64(u.account_id),
              j_text(u.scope.as_str()),j_text(&u.subject),j_i64(u.sampled_at)]
        )
    }

    /// 批量写入本账期回填的历史槽位（天粒度 1 号至今 + 近 24 小时整点），不触碰上月历史记录。
    pub fn upsert_history_points(
        &mut self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        period: &str,
        quota_bytes: Option<i64>,
        points: &[HistoryPoint],
    ) -> worker::Result<()> {
        if points.is_empty() {
            return Ok(());
        }
        let rows = serde_json::to_string(points)
            .map_err(|e| worker::Error::RustError(e.to_string()))?;
        self.push(
            "INSERT INTO usage_history
               (account_id, scope, subject, bucket, recorded_at, period, used_bytes, quota_bytes)
             SELECT ?, ?, ?, json_extract(value, '$.bucket'), json_extract(value, '$.recorded_at'),
                    ?, json_extract(value, '$.used_bytes'), ?
             FROM json_each(?) WHERE true
             ON CONFLICT(account_id, scope, subject, bucket, recorded_at) DO UPDATE SET
                period = excluded.period,
                used_bytes = excluded.used_bytes,
                quota_bytes = excluded.quota_bytes
             WHERE usage_history.used_bytes <> excluded.used_bytes
                OR usage_history.quota_bytes IS NOT excluded.quota_bytes
                OR usage_history.period <> excluded.period",
            &[
                j_i64(account_id),
                j_text(scope.as_str()),
                j_text(subject),
                j_text(period),
                j_opt_i64(quota_bytes),
                j_text(&rows),
            ],
        )
    }

    pub async fn commit(self) -> worker::Result<i64> {
        let results = self.conn.batch(self.statements).await?;
        for result in &results {
            if !result.success() {
                return Err(worker::Error::RustError(
                    result.error().unwrap_or_else(|| "D1 批量写入失败".into()),
                ));
            }
        }
        Ok(results[0]
            .meta()?
            .and_then(|meta| meta.last_row_id)
            .unwrap_or_default())
    }

    /// 第一个语句插入账号。后续同一事务内用 MAX(id) 取得刚分配的自增主键。
    #[allow(clippy::too_many_arguments)]
    pub fn create_account(
        &mut self,
        provider: ProviderId,
        name: &str,
        credentials_enc: &str,
        provider_config: &str,
        enabled: bool,
        now: i64,
    ) -> worker::Result<()> {
        self.push(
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
    }

    /// 更新账号。`credentials_enc` 为 `None` 表示沿用原密文。
    #[allow(clippy::too_many_arguments)]
    pub fn update_account(
        &mut self,
        id: i64,
        name: &str,
        credentials_enc: Option<&str>,
        provider_config: &str,
        enabled: bool,
        now: i64,
    ) -> worker::Result<()> {
        match credentials_enc {
            Some(credentials) => {
                self.push(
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
                )?;
            }
            None => {
                self.push(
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
                )?;
            }
        }
        Ok(())
    }

    /// 切换账号地域导致所属流量池变化时，清理原流量池的当前用量与规则行。
    pub fn prune_account_pool(&mut self, account_id: i64, keep_subject: &str) -> worker::Result<()> {
        let params = [j_i64(account_id), j_text(QuotaScope::Account.as_str()), j_text(keep_subject)];
        self.push("DELETE FROM usage_current WHERE account_id = ? AND scope = ? AND subject != ?", &params)?;
        self.push("DELETE FROM quota_rules WHERE account_id = ? AND scope = ? AND subject != ?", &params)?;
        Ok(())
    }

    /// 为尚未首次采集的实例补一条占位行，使新建配置时的定时/保活策略可立即落库。
    pub fn ensure_instance_placeholder(
        &mut self,
        account_id: i64,
        instance_key: &str,
        name: &str,
        region: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.push(
            "INSERT OR IGNORE INTO instances
               (account_id, instance_key, name, region, zone, status, updated_at)
             VALUES (coalesce(nullif(?,0),(SELECT MAX(id) FROM accounts)), ?, ?, ?, '', 'unknown', ?)",
            &[
                j_i64(account_id),
                j_text(instance_key),
                j_text(name),
                j_text(region),
                j_i64(now),
            ],
        )?;
        Ok(())
    }

    /// 保存阿里云专属的电源策略（定时开关机 / 保活 / 停机模式）。
    ///
    /// 调用方必须已通过能力闸门；这里不重复判断。
    #[allow(clippy::too_many_arguments)]
    pub fn set_instance_power_policy(
        &mut self,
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
        self.push(
            "UPDATE instances SET keep_alive = ?, stop_mode = ?, schedule_mode = ?,
               schedule_start_time = ?, schedule_stop_time = ?,
               schedule_start_cron = ?, schedule_stop_cron = ?, updated_at = ?
             WHERE account_id = coalesce(nullif(?,0),(SELECT MAX(id) FROM accounts)) AND instance_key = ?",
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
        )?;
        Ok(())
    }

    /// 用户保存的规则。调用方已校验动作在该 Provider 的能力范围内。
    #[allow(clippy::too_many_arguments)]
    pub fn save_quota_rule(
        &mut self,
        account_id: i64,
        scope: QuotaScope,
        subject: &str,
        label: &str,
        quota_override_bytes: Option<i64>,
        threshold_bytes: i64,
        over_limit_action: &str,
        dns: Option<(bool, Option<i64>, &str)>,
        now: i64,
    ) -> worker::Result<()> {
        let (dns_enabled, dns_group_id, dns_label) = dns.unwrap_or((false, None, ""));
        self.push(
            "INSERT INTO quota_rules
               (account_id, scope, subject, label, quota_override_bytes, threshold_bytes,
                over_limit_action, dns_enabled, dns_group_id, dns_label,
                created_at, updated_at)
             VALUES (coalesce(nullif(?,0),(SELECT MAX(id) FROM accounts)), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id, scope, subject) DO UPDATE SET
                label = excluded.label,
                quota_override_bytes = excluded.quota_override_bytes,
                threshold_bytes = excluded.threshold_bytes,
                over_limit_action = excluded.over_limit_action,
                dns_enabled = CASE WHEN ?13 THEN excluded.dns_enabled ELSE quota_rules.dns_enabled END,
                dns_group_id = CASE WHEN ?13 THEN excluded.dns_group_id ELSE quota_rules.dns_group_id END,
                dns_label = CASE WHEN ?13 THEN excluded.dns_label ELSE quota_rules.dns_label END,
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
                j_bool(dns.is_some()),
            ],
        )?;
        if account_id > 0 {
            let scope = scope.as_str();
            let alert = format!("alert_sent:%:{account_id}:{scope}:{subject}:%");
            self.push(
                "DELETE FROM dedupe_keys WHERE key LIKE ? AND EXISTS (
                   SELECT 1 FROM usage_current WHERE account_id=? AND scope=? AND subject=?
                   AND threshold_fired_period IS NOT NULL AND (?=0 OR used_bytes < ?))",
                &[
                    j_text(&alert),
                    j_i64(account_id),
                    j_text(scope),
                    j_text(subject),
                    j_i64(threshold_bytes),
                    j_i64(threshold_bytes),
                ],
            )?;
            self.push(
                "UPDATE usage_current SET
                   quota_bytes = coalesce(?1, CASE WHEN scope='instance' THEN
                     (SELECT monthly_quota_bytes FROM instances WHERE account_id=?2 AND instance_key=?4)
                     WHEN subject='domestic' THEN 20000000000 ELSE 200000000000 END),
                   threshold_fired_period = CASE WHEN ?5=0 OR used_bytes < ?5 THEN NULL ELSE threshold_fired_period END,
                   stop_state = CASE WHEN ?5=0 OR used_bytes < ?5 OR ?6='notify_only' THEN 'idle' ELSE stop_state END,
                   updated_at=?7 WHERE account_id=?2 AND scope=?3 AND subject=?4",
                &[j_opt_i64(quota_override_bytes), j_i64(account_id), j_text(scope), j_text(subject),
                  j_i64(threshold_bytes), j_text(over_limit_action), j_i64(now)],
            )?;
        }
        Ok(())
    }

    pub fn create_dns_group(
        &mut self,
        id: i64,
        name: &str,
        zone_id: &str,
        suffix: &str,
        token_enc: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.push(
            "INSERT INTO dns_groups (id, name, zone_id, suffix, token_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            &[
                j_i64(id),
                j_text(name),
                j_text(zone_id),
                j_text(suffix),
                j_text(token_enc),
                j_i64(now),
                j_i64(now),
            ],
        )
    }

    pub fn update_dns_group(
        &mut self,
        id: i64,
        name: &str,
        zone_id: &str,
        suffix: &str,
        token_enc: &str,
        now: i64,
    ) -> worker::Result<()> {
        self.push(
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
        )?;
        Ok(())
    }

    /// 删除分组。引用它的主体会失去联动目标，因此一并把规则置为「未选分组」。
    pub fn delete_dns_group(&mut self, id: i64, now: i64) -> worker::Result<()> {
        self.push(
            "UPDATE quota_rules SET dns_group_id = NULL, dns_enabled = 0, updated_at = ?
             WHERE dns_group_id = ?",
            &[j_i64(now), j_i64(id)],
        )?;
        self.push("DELETE FROM dns_groups WHERE id = ?", &[j_i64(id)])?;
        Ok(())
    }

    pub fn dns_jobs(&mut self, jobs: &[(String, i64, String)], now: i64) -> worker::Result<()> {
        if jobs.is_empty() {
            return Ok(());
        }
        let payload =
            serde_json::to_string(jobs).map_err(|e| worker::Error::RustError(e.to_string()))?;
        self.push(
            "INSERT INTO jobs (id,account_id,job_type,status,payload_json,created_at)
            SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]'),'dns_sync','pending',
                json_extract(value,'$[2]'),? FROM json_each(?)",
            &[j_i64(now), j_text(&payload)],
        )
    }

    pub fn bind_members(
        &mut self,
        group: i64,
        members: &[(i64, QuotaScope, String, String, String)],
        now: i64,
    ) -> worker::Result<()> {
        let rows =
            serde_json::to_string(members).map_err(|e| worker::Error::RustError(e.to_string()))?;
        self.push(
            "UPDATE quota_rules SET dns_enabled=0,dns_group_id=NULL,dns_label='',updated_at=?
                   WHERE dns_group_id=?",
            &[j_i64(now), j_i64(group)],
        )?;
        self.push(
            "INSERT INTO quota_rules(account_id,scope,subject,label,dns_label,dns_enabled,dns_group_id,created_at,updated_at)
             SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]'),json_extract(value,'$[2]'),
                    json_extract(value,'$[3]'),json_extract(value,'$[4]'),1,?,?,?
             FROM json_each(?) WHERE true
             ON CONFLICT(account_id,scope,subject) DO UPDATE SET
               dns_label=excluded.dns_label,dns_group_id=excluded.dns_group_id,dns_enabled=1,updated_at=excluded.updated_at",
            &[j_i64(group),j_i64(now),j_i64(now),j_text(&rows)],
        )
    }
}
