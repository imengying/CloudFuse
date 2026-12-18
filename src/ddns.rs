use super::*;

// ===========================================================================
// DDNS 分组
// ===========================================================================

/// 从已加载的数据在内存中组装 DDNS 分组 DTO（零额外 D1 查询）。
pub(super) fn assemble_dns_group_dtos(
    groups: &[dns::DnsGroup],
    accounts: &[models::AccountRow],
    rules: &[QuotaRuleRow],
) -> Vec<dns::DnsGroupDto> {
    let mut out = Vec::with_capacity(groups.len());
    for group in groups {
        let mut dto = group.dto();
        for rule in rules {
            if !rule.dns_on() || rule.dns_group_id != Some(group.id) {
                continue;
            }
            let Some(account) = accounts.iter().find(|a| a.id == rule.account_id) else {
                continue;
            };
            let Some(provider) = account.provider_id() else {
                continue;
            };
            let effective_label = if rule.dns_label.trim().is_empty() {
                dns::instance_label_to_record(provider.dns_subject_base(&rule.subject))
            } else {
                rule.dns_label.trim().to_ascii_lowercase()
            };
            dto.members.push(dns::DnsGroupMemberDto {
                account_id: account.id,
                account_name: account.name.clone(),
                scope: rule.scope.clone(),
                subject: rule.subject.clone(),
                dns_label: rule.dns_label.clone(),
                record_name: group.record_name(&effective_label),
            });
        }
        out.push(dto);
    }
    out
}

/// 原子更新一个 DDNS 分组的关联实例列表，并为受影响账号自动下发一次 DNS 收敛。
async fn prepare_dns_group_members(
    app: &AppCtx,
    writes: &mut db::Writes,
    group_id: i64,
    members: &[dns::DnsGroupMemberInput],
    now: i64,
) -> worker::Result<Result<(), Response>> {
    let accounts = app.db.list_accounts().await?;

    // 1. 校验每个成员与分组内记录名是否冲突
    let mut resolved: Vec<(i64, QuotaScope, String, String, String)> = Vec::new();
    let mut seen_accounts = std::collections::HashSet::new();
    let mut seen_labels = std::collections::HashSet::new();
    for item in members {
        if !seen_accounts.insert(item.account_id) {
            continue;
        }
        let Some(account) = accounts.iter().find(|a| a.id == item.account_id) else {
            return Ok(Err(error_response(400, "所选实例不存在")?));
        };
        let Some(provider) = account.provider_id() else {
            return Ok(Err(error_response(400, "实例对应的云厂商无效")?));
        };
        if !provider.capabilities().dns_linkage {
            return Ok(Err(error_with_code(
                403,
                format!("{} 不支持 DNS 联动", provider.display_name()),
                "capability_unsupported",
            )?));
        }
        let parsed = provider::ProviderConfig::parse(provider, &account.provider_config)
            .map_err(|e| worker::Error::RustError(e.short()))?;
        let (scope, subject, _key, region) = parsed.primary_target();
        let dns_label = item.dns_label.trim().to_ascii_lowercase();
        if !dns_label.is_empty()
            && (!dns::valid_domain(&format!("{dns_label}.example.com"))
                || dns_label.contains('.')
                || dns_label.chars().count() > 63)
        {
            return Ok(Err(error_response(
                400,
                "记录名只能包含字母、数字与连字符，且不超过 63 字符",
            )?));
        }
        let effective = if dns_label.is_empty() {
            dns::instance_label_to_record(provider.dns_subject_base(&subject))
        } else {
            dns_label.clone()
        };
        if !seen_labels.insert(effective.clone()) {
            return Ok(Err(error_with_code(
                400,
                format!("分组内存在重复记录名「{effective}」，请填写不同的自定义记录名"),
                "dns_label_conflict",
            )?));
        }
        let display_label = if scope == QuotaScope::Account {
            match (provider, subject.as_str()) {
                (ProviderId::AliyunCdt, "domestic") => "中国内地流量池".to_string(),
                (ProviderId::AliyunCdt, "overseas") => "非中国内地流量池".to_string(),
                _ => account.name.clone(),
            }
        } else {
            format!("{}（{region}）", provider.dns_subject_base(&subject))
        };
        resolved.push((account.id, scope, subject, display_label, dns_label));
    }

    writes.bind_members(group_id, &resolved, now)?;
    Ok(Ok(()))
}

fn dns_jobs(
    affected: std::collections::HashSet<i64>,
) -> worker::Result<Vec<(String, i64, String)>> {
    affected
        .into_iter()
        .map(|account_id| {
            let task = jobs::JobTask::DnsSync { account_id };
            let payload = serde_json::to_string(&task)
                .map_err(|err| worker::Error::RustError(err.to_string()))?;
            Ok((random_id()?, account_id, payload))
        })
        .collect()
}

pub(super) async fn handle_list_dns_groups(app: &AppCtx) -> worker::Result<Response> {
    let (groups, accounts, rules) = app.db.load_dns_groups_context().await?;
    let items = assemble_dns_group_dtos(&groups, &accounts, &rules);
    ok(&serde_json::json!({ "groups": items }))
}

pub(super) async fn save_dns_group(
    app: &AppCtx,
    mut req: Request,
    id: Option<i64>,
) -> worker::Result<Response> {
    let input: dns::DnsGroupInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let normalized = match input.normalize() {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let (groups, _, rules) = app.db.load_dns_groups_context().await?;
    let existing = groups.iter().find(|group| Some(group.id) == id);
    if id.is_some() && existing.is_none() {
        return error_response(404, "分组不存在");
    }
    if groups
        .iter()
        .any(|group| Some(group.id) != id && group.name == normalized.name)
    {
        return error_with_code(400, "分组名称已存在", "duplicate_group_name");
    }
    // 在加密前分配 48 位 ID，整个批次只写一次绑定到该分组的密文。
    let id = match id {
        Some(id) => id,
        None => i64::from_str_radix(&random_hex(6)?, 16)
            .unwrap_or_default()
            .max(1),
    };
    let token = match (normalized.token.as_deref(), existing) {
        (Some(value), _) => encrypt_dns_token(&app.crypto, id, value)?,
        (None, Some(group)) => group.token_enc.clone(),
        (None, None) => return error_response(400, "请填写 Cloudflare API Token"),
    };
    let now = now_ms();
    let mut writes = app.db.writes()?;
    if existing.is_some() {
        writes.update_dns_group(
            id,
            &normalized.name,
            &normalized.zone_id,
            &normalized.suffix,
            &token,
            now,
        )?;
    } else {
        writes.create_dns_group(
            id,
            &normalized.name,
            &normalized.zone_id,
            &normalized.suffix,
            &token,
            now,
        )?;
    }
    let mut affected: std::collections::HashSet<_> = rules
        .iter()
        .filter(|r| r.dns_group_id == Some(id))
        .map(|r| r.account_id)
        .collect();
    if let Some(members) = input.members.as_deref() {
        if let Err(resp) = prepare_dns_group_members(app, &mut writes, id, members, now).await? {
            return Ok(resp);
        }
        affected.extend(members.iter().map(|m| m.account_id));
    }
    if let Some(group) = existing
        && group.zone_id != normalized.zone_id
        && let Err(err) = scheduler::withdraw_group_dns(&app.db, &app.crypto, group).await
    {
        return error_with_code(
            502,
            format!("旧 Zone 清理失败，分组已保留：{err}"),
            "dns_cleanup_failed",
        );
    }
    writes.commit().await?;

    // 保存后立即向 Cloudflare 校验并收敛受影响账号的 A / AAAA 记录；
    // 超过 8 个账号或单次调用失败时回退至队列重试，确保配置已落库且最终收敛。
    let mut affected_ids: Vec<i64> = affected.into_iter().collect();
    affected_ids.sort_unstable();
    let mut sync_errors: Vec<String> = Vec::new();
    let mut retry_ids = std::collections::HashSet::new();
    if affected_ids.len() <= 8 {
        for account_id in affected_ids {
            let Some(account) = app.db.get_account(account_id).await? else {
                continue;
            };
            let runtime = match scheduler::build_runtime(&app.crypto, &account) {
                Ok(rt) => rt,
                Err(err) => {
                    sync_errors.push(format!("{}：{}", account.name, err.short()));
                    continue;
                }
            };
            let mut report = scheduler::CronReport::default();
            match scheduler::reconcile_account_dns(
                &app.db,
                &app.crypto,
                &account,
                &runtime,
                &mut report,
            )
            .await
            {
                Ok(_) if !report.retry_needed => {}
                Ok(_) => {
                    let detail = report.notes.join("；");
                    sync_errors.push(format!("{}：{detail}", account.name));
                    retry_ids.insert(account_id);
                }
                Err(err) => {
                    sync_errors.push(format!("{}：{err}", account.name));
                    retry_ids.insert(account_id);
                }
            }
        }
    } else {
        retry_ids.extend(affected_ids);
    }
    if !retry_ids.is_empty() {
        let jobs = dns_jobs(retry_ids)?;
        let mut retry_writes = app.db.writes()?;
        retry_writes.dns_jobs(&jobs, now)?;
        retry_writes.commit().await?;
        tasks::dispatch_jobs(&app.env, &jobs).await;
    }

    if existing.is_some() {
        ok(&serde_json::json!({ "updated": true, "sync_errors": sync_errors }))
    } else {
        json_response(
            &serde_json::json!({ "id": id, "sync_errors": sync_errors }),
            201,
            None,
        )
    }
}

pub(super) async fn handle_delete_dns_group(app: &AppCtx, id: i64) -> worker::Result<Response> {
    let Some(group) = app.db.get_dns_group(id).await? else {
        return error_response(404, "分组不存在");
    };
    if let Err(err) = scheduler::withdraw_group_dns(&app.db, &app.crypto, &group).await {
        return error_with_code(
            502,
            format!("清理 DNS 失败，已保留分组：{err}"),
            "dns_cleanup_failed",
        );
    }
    let mut writes = app.db.writes()?;
    writes.delete_dns_group(id, now_ms())?;
    writes.commit().await?;
    ok(&serde_json::json!({ "deleted": true }))
}

/// 用提交的凭据验证「Zone 可访问」—— 不落库。
///
/// 只做一次 `GET /zones/{id}`：它能同时验证 Token 权限与 Zone ID 正确性，
/// 比让用户等下一轮 Cron 才发现配错要好。
pub(super) async fn handle_test_dns_group(
    app: &AppCtx,
    mut req: Request,
) -> worker::Result<Response> {
    let input: dns::DnsGroupInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let normalized = match input.normalize() {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    // 修改分支：没填新 Token 时用已存的
    let token = match normalized.token {
        Some(token) => token,
        None => {
            let Some(id) = input.id else {
                return error_response(400, "请填写 API Token");
            };
            let Some(group) = app.db.get_dns_group(id).await? else {
                return error_response(404, "分组不存在");
            };
            match crate::scheduler::decrypt_dns_token(&app.crypto, &group) {
                Ok(token) => token,
                Err(err) => return error_response(400, err),
            }
        }
    };
    let client = dns::CloudflareDns {
        zone_id: &normalized.zone_id,
        token: &token,
    };
    match client.check_zone().await {
        Ok(zone_name) => ok(&serde_json::json!({
            "ok": true,
            "zone_name": zone_name,
            "suffix": normalized.suffix,
        })),
        Err(err) => error_with_code(400, err, "dns_check_failed"),
    }
}

fn encrypt_dns_token(
    crypto: &crate::crypto::Crypto,
    group_id: i64,
    token: &str,
) -> worker::Result<String> {
    crypto
        .encrypt(token, &crypto::aad("dns_group", &group_id.to_string()))
        .map_err(|err| worker::Error::RustError(format!("Token 加密失败：{err}")))
}
