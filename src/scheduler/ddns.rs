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
        let zone = if state.zone_id.is_empty() {
            group.zone_id.as_str()
        } else {
            state.zone_id.as_str()
        };
        if !other_active_dns_owner_wants_record(
            db,
            zone,
            &state.name,
            record_type,
            account_id,
            scope,
            &subject,
        )
        .await?
        {
            let token = decrypt_dns_token(crypto, &group)?;
            let client = CloudflareDns {
                zone_id: zone,
                token: &token,
            };
            client.delete(&record_id).await?;
        }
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

    // 换了分组、改了分组 Zone/后缀或改了记录名：
    // 若旧域名已不再被其他活跃主体占用，先在旧 Zone 删除旧记录；
    // 若已被其他活跃主体接管（例如 aws1 ↔ aws2 互换名字），保留远端记录交给新主体原位 PATCH，避免误删与断服。
    let mut state = match existing {
        Some(state) if state.matches(group.id, &group.zone_id, &expected_name) => state,
        Some(mut stale) => {
            if let Some(record_id) = stale.record_id.clone() {
                let old_group = db
                    .get_dns_group(stale.group_id.unwrap_or_default())
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("缺少旧 DNS 分组，无法清理")?;
                let old_zone = if stale.zone_id.is_empty() {
                    old_group.zone_id.as_str()
                } else {
                    stale.zone_id.as_str()
                };
                if !other_active_dns_owner_wants_record(
                    db,
                    old_zone,
                    &stale.name,
                    record_type,
                    account_id,
                    scope,
                    subject,
                )
                .await?
                {
                    let old_token = decrypt_dns_token(crypto, &old_group)?;
                    let old_client = CloudflareDns {
                        zone_id: old_zone,
                        token: &old_token,
                    };
                    old_client.delete(&record_id).await?;
                }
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

    // 始终向 Cloudflare 校验该 A / AAAA 记录是否真实存在且内容/TTL/代理状态一致：
    // 若远端已吻合则零写入返回；若远端缺失或漂移则自动补建或原位修正。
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
                if record.needs_update
                    && let Err(err) = client
                        .normalize(record_type, &record.id, &state.name, ip)
                        .await
                {
                    state.last_error = Some(err.clone());
                    state.updated_at = now;
                    let _ = db
                        .save_dns_record(account_id, scope, subject, record_type, &state)
                        .await;
                    return Err(err);
                }
                let already_synced = !record.needs_update
                    && state.record_id.as_deref() == Some(record.id.as_str())
                    && state
                        .published_ip
                        .as_deref()
                        .is_some_and(|published| published.eq_ignore_ascii_case(ip))
                    && state.desired_state == DesiredState::Published
                    && state.last_error.is_none();
                if already_synced {
                    return Ok(None);
                }
                state.record_id = Some(record.id.clone());
                state.published_ip = Some(ip.to_string());
                state.pending_ip = None;
                state.last_error = None;
                state.desired_state = DesiredState::Published;
                state.updated_at = now;
                let _ = db
                    .save_dns_record(account_id, scope, subject, record_type, &state)
                    .await;
                return Ok(Some(format!("DNS {rtype} 已发布 {ip}")));
            }

            // 仅当 state.record_id 仍真实存在于远端列表时才原位 PATCH；远端已被删时直接 POST 重建
            let update_id = state
                .record_id
                .as_deref()
                .filter(|id| records.iter().any(|r| r.id == *id))
                .map(str::to_owned)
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
        let zone = if state.zone_id.is_empty() {
            group.zone_id.as_str()
        } else {
            state.zone_id.as_str()
        };
        let claimed_by_other = other_active_dns_owner_wants_record(
            db,
            zone,
            &state.name,
            record_type,
            account_id,
            scope,
            subject,
        )
        .await?;
        if !claimed_by_other {
            let token = decrypt_dns_token(crypto, &group)?;
            let client = CloudflareDns {
                zone_id: zone,
                token: &token,
            };
            client.delete(&record_id).await?;
        }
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
        if !claimed_by_other {
            removed.push(label);
        }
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

        // 自动双栈并发校验与收敛：A 与 AAAA 互不冲突，并行把双栈 RTT 减半。
        let target_v4 = if want {
            instance.public_ip.as_deref().filter(|s| !s.is_empty())
        } else {
            None
        };
        let target_v6 = if want {
            instance.public_ipv6.as_deref().filter(|s| !s.is_empty())
        } else {
            None
        };
        let (res_a, res_aaaa) = crate::runtime::join2(
            reconcile_dns_record(
                db,
                crypto,
                account.id,
                scope,
                &subject,
                RecordType::A,
                target_v4,
                &group,
                &label,
                &token,
            ),
            reconcile_dns_record(
                db,
                crypto,
                account.id,
                scope,
                &subject,
                RecordType::Aaaa,
                target_v6,
                &group,
                &label,
                &token,
            ),
        )
        .await;
        for (record_type, res) in [(RecordType::A, res_a), (RecordType::Aaaa, res_aaaa)] {
            match res {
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

/// 检查同一 Zone 下的某个域名+记录类型是否已被其他活跃主体接管且需要发布。
///
/// 典型场景：在分组里把 `aws1` 改成 `aws2`、把 `aws2` 改成 `aws1`，或把解绑后的记录名分配给另一台实例。
/// 若对方确实需要发布该类型的解析，则当前主体只释放本地归属，不删远端记录，交由新主体原位 PATCH。
async fn other_active_dns_owner_wants_record(
    db: &Db,
    zone_id: &str,
    name: &str,
    record_type: RecordType,
    exclude_account_id: i64,
    exclude_scope: QuotaScope,
    exclude_subject: &str,
) -> Result<bool, String> {
    if zone_id.is_empty() || name.is_empty() {
        return Ok(false);
    }
    let snapshot = db
        .load_overview_snapshot()
        .await
        .map_err(|e| e.to_string())?;
    Ok(other_active_dns_owner_wants_record_in_snapshot(
        &snapshot.dns_groups,
        &snapshot.accounts,
        &snapshot.rules,
        &snapshot.instances,
        &snapshot.usage,
        zone_id,
        name,
        record_type,
        exclude_account_id,
        exclude_scope,
        exclude_subject,
    ))
}

#[allow(clippy::too_many_arguments)]
fn other_active_dns_owner_wants_record_in_snapshot(
    groups: &[DnsGroup],
    accounts: &[AccountRow],
    rules: &[QuotaRuleRow],
    instances: &[InstanceRow],
    usage_rows: &[UsageCurrentRow],
    zone_id: &str,
    name: &str,
    record_type: RecordType,
    exclude_account_id: i64,
    exclude_scope: QuotaScope,
    exclude_subject: &str,
) -> bool {
    for rule in rules {
        if !rule.dns_on() {
            continue;
        }
        if rule.account_id == exclude_account_id
            && rule.scope == exclude_scope.as_str()
            && rule.subject == exclude_subject
        {
            continue;
        }
        let Some(group_id) = rule.dns_group_id else {
            continue;
        };
        let Some(group) = groups
            .iter()
            .find(|g| g.id == group_id && g.zone_id == zone_id && g.configured())
        else {
            continue;
        };
        let Some(account) = accounts.iter().find(|a| a.id == rule.account_id) else {
            continue;
        };
        let Some(provider) = account.provider_id() else {
            continue;
        };
        let caps = provider.capabilities();
        let label = if rule.dns_label.trim().is_empty() {
            crate::dns::instance_label_to_record(provider.dns_subject_base(&rule.subject))
        } else {
            rule.dns_label.trim().to_ascii_lowercase()
        };
        if !group.record_name(&label).eq_ignore_ascii_case(name) {
            continue;
        }
        let usage = usage_rows.iter().find(|u| {
            u.account_id == rule.account_id && u.scope == rule.scope && u.subject == rule.subject
        });
        for instance in instances.iter().filter(|i| i.account_id == rule.account_id) {
            let (inst_scope, inst_subject) =
                provider.instance_quota_subject(&instance.instance_key, &instance.region);
            if inst_scope.as_str() != rule.scope || inst_subject != rule.subject {
                continue;
            }
            if !dns_wants_published(&caps, instance, usage, Some(rule)) {
                continue;
            }
            let has_ip = match record_type {
                RecordType::A => instance.public_ip.as_deref().is_some_and(|ip| !ip.is_empty()),
                RecordType::Aaaa => instance
                    .public_ipv6
                    .as_deref()
                    .is_some_and(|ip| !ip.is_empty()),
            };
            if has_ip {
                return true;
            }
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSnap {
        groups: Vec<DnsGroup>,
        accounts: Vec<AccountRow>,
        rules: Vec<QuotaRuleRow>,
        instances: Vec<InstanceRow>,
        usage: Vec<UsageCurrentRow>,
    }

    fn test_snapshot(
        acc2_status: &str,
        acc2_v4: Option<&str>,
        acc2_v6: Option<&str>,
    ) -> TestSnap {
        let group = DnsGroup {
            id: 1,
            name: "主站".into(),
            zone_id: "a".repeat(32),
            suffix: "example.com".into(),
            token_enc: "enc".into(),
            created_at: 0,
            updated_at: 0,
        };
        let account = |id: i64| AccountRow {
            id,
            provider: "aws_lightsail".into(),
            name: format!("aws{id}"),
            credentials_enc: "enc".into(),
            provider_config: "{}".into(),
            cloud_account_id: None,
            enabled: 1,
            verified_at: Some(1),
            last_error: None,
            config_version: 1,
        };
        let rule = |account_id: i64, subject: &str, dns_label: &str| QuotaRuleRow {
            account_id,
            scope: "instance".into(),
            subject: subject.into(),
            label: subject.into(),
            quota_override_bytes: None,
            threshold_bytes: 0,
            over_limit_action: "notify_only".into(),
            dns_enabled: 1,
            dns_group_id: Some(1),
            dns_label: dns_label.into(),
        };
        let inst = |account_id: i64, key: &str, status: &str, v4: Option<&str>, v6: Option<&str>| {
            InstanceRow {
                account_id,
                instance_key: key.into(),
                name: key.into(),
                region: "us-east-1".into(),
                zone: "us-east-1a".into(),
                status: status.into(),
                public_ip: v4.map(str::to_string),
                public_ipv6: v6.map(str::to_string),
                private_ip: None,
                spot: 0,
                static_ip: 0,
                bundle_id: None,
                monthly_quota_bytes: None,
                keep_alive: 0,
                stop_mode: None,
                schedule_mode: None,
                schedule_start_time: None,
                schedule_stop_time: None,
                schedule_start_cron: None,
                schedule_stop_cron: None,
                last_schedule_at: None,
                last_schedule_stop_at: None,
            }
        };
        TestSnap {
            groups: vec![group],
            accounts: vec![account(1), account(2)],
            // 互换后：account 1 绑定 aws2，account 2 绑定 aws1
            rules: vec![
                rule(1, "us-east-1:n1", "aws2"),
                rule(2, "us-east-1:n2", "aws1"),
            ],
            instances: vec![
                inst(1, "us-east-1:n1", "running", Some("1.1.1.1"), Some("2600::1")),
                inst(2, "us-east-1:n2", acc2_status, acc2_v4, acc2_v6),
            ],
            usage: vec![],
        }
    }

    #[test]
    fn swapped_dual_stack_owner_protects_remote_a_and_aaaa() {
        let snap = test_snapshot("running", Some("2.2.2.2"), Some("2600::2"));
        let zone = "a".repeat(32);
        assert!(other_active_dns_owner_wants_record_in_snapshot(
            &snap.groups,
            &snap.accounts,
            &snap.rules,
            &snap.instances,
            &snap.usage,
            &zone,
            "aws1.example.com",
            RecordType::A,
            1,
            QuotaScope::Instance,
            "us-east-1:n1",
        ));
        assert!(other_active_dns_owner_wants_record_in_snapshot(
            &snap.groups,
            &snap.accounts,
            &snap.rules,
            &snap.instances,
            &snap.usage,
            &zone,
            "aws1.example.com",
            RecordType::Aaaa,
            1,
            QuotaScope::Instance,
            "us-east-1:n1",
        ));
        // 未被其他主体占用的域名允许正常清理
        assert!(!other_active_dns_owner_wants_record_in_snapshot(
            &snap.groups,
            &snap.accounts,
            &snap.rules,
            &snap.instances,
            &snap.usage,
            &zone,
            "aws9.example.com",
            RecordType::A,
            1,
            QuotaScope::Instance,
            "us-east-1:n1",
        ));
    }

    #[test]
    fn ipv4_only_or_stopped_new_owner_allows_deleting_unneeded_records() {
        let zone = "a".repeat(32);
        let v4_only = test_snapshot("running", Some("2.2.2.2"), None);
        assert!(other_active_dns_owner_wants_record_in_snapshot(
            &v4_only.groups,
            &v4_only.accounts,
            &v4_only.rules,
            &v4_only.instances,
            &v4_only.usage,
            &zone,
            "aws1.example.com",
            RecordType::A,
            1,
            QuotaScope::Instance,
            "us-east-1:n1",
        ));
        assert!(!other_active_dns_owner_wants_record_in_snapshot(
            &v4_only.groups,
            &v4_only.accounts,
            &v4_only.rules,
            &v4_only.instances,
            &v4_only.usage,
            &zone,
            "aws1.example.com",
            RecordType::Aaaa,
            1,
            QuotaScope::Instance,
            "us-east-1:n1",
        ));

        let stopped = test_snapshot("stopped", Some("2.2.2.2"), Some("2600::2"));
        assert!(!other_active_dns_owner_wants_record_in_snapshot(
            &stopped.groups,
            &stopped.accounts,
            &stopped.rules,
            &stopped.instances,
            &stopped.usage,
            &zone,
            "aws1.example.com",
            RecordType::A,
            1,
            QuotaScope::Instance,
            "us-east-1:n1",
        ));
    }
}
