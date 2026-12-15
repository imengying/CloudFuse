//! 同步或撤回由分组管理的 A 和 AAAA 记录。
use super::*;

pub async fn withdraw_group_dns(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    group: &DnsGroup,
) -> Result<(), String> {
    let records = db
        .group_records(group.id)
        .await
        .map_err(|e| e.to_string())?;
    if records.is_empty() {
        return Ok(());
    }
    let token = decrypt_dns_token(crypto, group)?;
    let mut zones = std::collections::BTreeMap::<String, Vec<String>>::new();
    for row in records {
        zones.entry(row.zone_id).or_default().push(row.record_id);
    }
    for (zone, records) in zones {
        let client = CloudflareDns {
            zone_id: if zone.is_empty() {
                &group.zone_id
            } else {
                &zone
            },
            token: &token,
        };
        for ids in records.chunks(200) {
            client.delete_batch(ids).await?;
            db.mark_withdrawn(group.id, &zone, ids)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// 删除账号前清理该账号下所有已发布的 Cloudflare A / AAAA 记录。
pub async fn withdraw_account_dns(
    db: &Db,
    crypto: &crate::crypto::Crypto,
    account_id: i64,
) -> Result<(), String> {
    let records = db
        .list_dns_records_full(account_id)
        .await
        .map_err(|e| e.to_string())?;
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
        db.save_dns_record(account_id, scope, &subject, record_type, &state)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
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
    let has_v4 = instance
        .public_ip
        .as_deref()
        .is_some_and(|ip| !ip.is_empty());
    let has_v6 = instance
        .public_ipv6
        .as_deref()
        .is_some_and(|ip| !ip.is_empty());
    if !rule.dns_on() || (!has_v4 && !has_v6) {
        return false;
    }

    // 超限停机熔断期内一律摘除 DNS（即使停机接口短暂失败也不让流量继续进来）。
    let over_limit_stopped = rule.action() == OverLimitAction::StopAndNotify
        && usage.is_some_and(|usage| {
            usage.threshold_fired_this_period()
                && rule.threshold_bytes > 0
                && usage.used_bytes >= rule.threshold_bytes
        });
    if over_limit_stopped {
        return false;
    }

    // 实例未运行时（手动关机、定时关机、抢占回收、超限停机）自动摘除 DNS。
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
            if let Some(record_id) = stale.record_id.clone() {
                let old_group = db
                    .get_dns_group(stale.group_id.unwrap_or_default())
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("缺少旧 DNS 分组，无法清理")?;
                let old_token = decrypt_dns_token(crypto, &old_group)?;
                let old_zone = if stale.zone_id.is_empty() {
                    old_group.zone_id.as_str()
                } else {
                    stale.zone_id.as_str()
                };
                let old_client = CloudflareDns {
                    zone_id: old_zone,
                    token: &old_token,
                };
                old_client.delete(&record_id).await?;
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
        if state.desired_state == DesiredState::Withdrawn
            && state.published_ip.is_none()
            && state.last_error.is_none()
        {
            return Ok(None);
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

    // 已发布且 IP 一致（IPv6 大小写无关，Lightsail 停机重启后 IPv6 固定不变）→ 零 Cloudflare 请求、零无效 D1 写
    if state.record_id.is_some()
        && state
            .published_ip
            .as_deref()
            .is_some_and(|published| published.eq_ignore_ascii_case(ip))
    {
        if state.desired_state == DesiredState::Published && state.last_error.is_none() {
            return Ok(None);
        }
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
                let err =
                    format!("同一域名和 IP 存在多条 {rtype} 记录，请先在 Cloudflare 清理重复记录");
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
            let update_id = state
                .record_id
                .clone()
                .or_else(|| (records.len() == 1).then(|| records[0].id.clone()));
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
    let (rules, usage, instances) = db
        .load_account_dns_context(account.id)
        .await
        .map_err(|e| e.to_string())?;
    let mut changed = 0usize;

    for instance in &instances {
        let (scope, subject) = runtime
            .provider
            .instance_quota_subject(&instance.instance_key, &instance.region);
        let rule = rules
            .iter()
            .find(|rule| rule.scope == scope.as_str() && rule.subject == subject);

        let Some((group, label)) = resolve_dns_binding(db, runtime.provider, rule, &subject).await
        else {
            match withdraw_disabled_dns_if_any(db, crypto, account.id, scope, &subject).await {
                Ok(Some(msg)) => {
                    changed += 1;
                    report
                        .notes
                        .push(format!("{}：{msg}", instance.instance_key));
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

        // 自动双栈：有公网 IPv4 发布 A，有公网 IPv6 发布 AAAA，没有则不解析（既有则摘除）。
        for record_type in RecordType::ALL {
            let target_ip = if want {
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
        let mut stale_subjects: std::collections::HashSet<String> =
            std::collections::HashSet::new();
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

/// 读取某个主体的 DNS 绑定（分组 + 记录名）。
///
/// 未开启、未选分组、或分组不完整时返回 `None` —— 调用方据此跳过联动或清理旧记录。
/// 根据已加载的配额规则解析 DDNS 分组与记录名（避免重复查询 `quota_rules`）。
async fn resolve_dns_binding(
    db: &Db,
    provider: ProviderId,
    rule: Option<&QuotaRuleRow>,
    subject: &str,
) -> Option<(DnsGroup, String)> {
    let rule = rule?;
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
