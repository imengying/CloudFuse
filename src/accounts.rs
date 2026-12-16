use super::*;

// ===========================================================================
// 账号写操作
// ===========================================================================

#[derive(serde::Deserialize)]
struct InlineQuotaRuleInput {
    #[serde(default)]
    quota_override_gb: Option<f64>,
    #[serde(default)]
    threshold_gb: f64,
    #[serde(default)]
    over_limit_action: String,
}

#[derive(serde::Deserialize)]
struct ScheduleInput {
    #[serde(default)]
    keep_alive: bool,
    #[serde(default)]
    stop_mode: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    start_time: Option<String>,
    #[serde(default)]
    stop_time: Option<String>,
    #[serde(default)]
    start_cron: Option<String>,
    #[serde(default)]
    stop_cron: Option<String>,
}

#[derive(serde::Deserialize)]
struct AccountInput {
    provider: String,
    name: String,
    #[serde(default)]
    credentials: HashMap<String, String>,
    #[serde(default)]
    config: serde_json::Value,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    quota_rule: Option<InlineQuotaRuleInput>,
    #[serde(default)]
    schedule: Option<ScheduleInput>,
}

fn default_true() -> bool {
    true
}

/// 校验并加密凭据。返回 `(ciphertext, changed)`。
///
/// 修改账号时支持局部更新：若只改了 AccessKey ID 或只改了 Secret，
/// 会解密旧凭据合并未修改的字段后重新加密，不再静默丢弃用户的修改。
pub(super) fn build_credentials(
    provider: ProviderId,
    input: &HashMap<String, String>,
    crypto: &Crypto,
    previous: Option<&str>,
) -> Result<(String, bool), String> {
    let get = |key: &str| {
        input
            .get(key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let has_any_update = input.values().any(|v| !v.trim().is_empty());

    // 修改账号且所有凭据字段留空：直接沿用旧密文
    if !has_any_update && let Some(prev) = previous {
        return Ok((prev.to_string(), false));
    }

    let plaintext = match provider {
        ProviderId::AliyunCdt => {
            let prev = previous
                .and_then(|enc| provider::decrypt_credentials(crypto, provider, enc).ok())
                .and_then(|c| match c {
                    provider::Credentials::Aliyun(a) => Some(a),
                    _ => None,
                });
            let access_key_id = get("access_key_id")
                .or_else(|| prev.as_ref().map(|p| p.access_key_id.clone()))
                .ok_or_else(|| "请填写 AccessKey ID".to_string())?;
            let access_key_secret = get("access_key_secret")
                .or_else(|| prev.as_ref().map(|p| p.access_key_secret.clone()))
                .ok_or_else(|| "请填写 AccessKey Secret".to_string())?;
            serde_json::json!({
                "access_key_id": access_key_id,
                "access_key_secret": access_key_secret,
            })
        }
        ProviderId::AwsLightsail => {
            let prev = previous
                .and_then(|enc| provider::decrypt_credentials(crypto, provider, enc).ok())
                .and_then(|c| match c {
                    provider::Credentials::Lightsail(l) => Some(l),
                    _ => None,
                });
            let access_key_id = get("access_key_id")
                .or_else(|| prev.as_ref().map(|p| p.access_key_id.clone()))
                .ok_or_else(|| "请填写 Access Key ID".to_string())?;
            let secret_access_key = get("secret_access_key")
                .or_else(|| prev.as_ref().map(|p| p.secret_access_key.clone()))
                .ok_or_else(|| "请填写 Secret Access Key".to_string())?;
            serde_json::json!({
                "access_key_id": access_key_id,
                "secret_access_key": secret_access_key,
            })
        }
    };
    let enc = provider::encrypt_credentials(crypto, provider, &plaintext.to_string())
        .map_err(|e| e.short())?;
    Ok((enc, true))
}

/// 校验并归一化 provider 配置。
fn build_config(provider: ProviderId, raw: &serde_json::Value) -> Result<String, String> {
    match provider {
        ProviderId::AliyunCdt => {
            let config: provider::aliyun::AliyunConfig = serde_json::from_value(raw.clone())
                .map_err(|e| format!("阿里云配置格式错误：{e}"))?;
            config.validate()?;
            Ok(serde_json::to_string(&config.normalized()).unwrap_or_else(|_| "{}".into()))
        }
        ProviderId::AwsLightsail => {
            let config: provider::lightsail::LightsailConfig = serde_json::from_value(raw.clone())
                .map_err(|e| format!("AWS 配置格式错误：{e}"))?;
            config.validate()?;
            Ok(serde_json::to_string(&config.normalized()).unwrap_or_else(|_| "{}".into()))
        }
    }
}

pub(super) async fn handle_create_account(
    app: &AppCtx,
    mut req: Request,
) -> worker::Result<Response> {
    let input: AccountInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let Some(provider) = ProviderId::parse(&input.provider) else {
        return error_with_code(400, "未知的云厂商", "unknown_provider");
    };
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return error_response(400, "账号名称不能为空且不超过 64 字");
    }
    let (credentials, _) = match build_credentials(provider, &input.credentials, &app.crypto, None)
    {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let config = match build_config(provider, &input.config) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };

    let now = now_ms();
    let mut writes = app.db.writes()?;
    writes.create_account(provider, name, &credentials, &config, input.enabled, now)?;
    if let Err(resp) = apply_inline_account_extras(
        &mut writes,
        0,
        provider,
        name,
        &config,
        input.quota_rule.as_ref(),
        input.schedule.as_ref(),
        now,
    )? {
        return Ok(resp);
    }
    let id = writes.commit().await?;

    // 立即校验凭据（异步）：让用户尽快看到「凭据无效」
    let task = jobs::JobTask::VerifyAccount { account_id: id };
    let job_id = tasks::submit(&app.env, &app.db, &task, Some(id)).await?;

    json_response(
        &serde_json::json!({ "account_id": id, "job_id": job_id }),
        201,
        None,
    )
}

pub(super) async fn handle_update_account(
    app: &AppCtx,
    id: i64,
    mut req: Request,
) -> worker::Result<Response> {
    let previous = match app.db.get_account(id).await? {
        Some(account) => account,
        None => return error_response(404, "账号不存在"),
    };
    let Some(provider) = previous.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    let input: AccountInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    // 不允许改厂商（换厂商等于换账号，应删除重建）
    if input.provider != provider.as_str() {
        return error_response(400, "不支持修改云厂商，请删除后重新添加");
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return error_response(400, "账号名称不能为空且不超过 64 字");
    }
    let (credentials, creds_changed) = match build_credentials(
        provider,
        &input.credentials,
        &app.crypto,
        Some(&previous.credentials_enc),
    ) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let config = match build_config(provider, &input.config) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let config_changed = config != previous.provider_config;
    let now = now_ms();

    let mut writes = app.db.writes()?;
    if config_changed
        && let Ok(parsed) = provider::ProviderConfig::parse(provider, &config)
    {
        let (scope, subject, _, _) = parsed.primary_target();
        if scope == QuotaScope::Account {
            writes.prune_account_pool(id, &subject)?;
        }
    }
    if let Err(resp) = apply_inline_account_extras(
        &mut writes,
        id,
        provider,
        name,
        &config,
        input.quota_rule.as_ref(),
        input.schedule.as_ref(),
        now,
    )? {
        return Ok(resp);
    }

    writes.update_account(
        id,
        name,
        creds_changed.then_some(credentials.as_str()),
        &config,
        input.enabled,
        now,
    )?;
    writes.commit().await?;

    // 凭据或云配置变动时自动重新校验与采集，避免旧错误/旧身份残留
    let job_id = if creds_changed || config_changed {
        if creds_changed {
            let _ = app.db.reset_account_verification(id, now).await;
        }
        let task = jobs::JobTask::VerifyAccount { account_id: id };
        tasks::submit(&app.env, &app.db, &task, Some(id)).await?
    } else {
        None
    };

    json_response(
        &serde_json::json!({ "updated": true, "job_id": job_id }),
        200,
        None,
    )
}

pub(super) async fn handle_delete_account(app: &AppCtx, id: i64) -> worker::Result<Response> {
    if app.db.get_account(id).await?.is_none() {
        return error_response(404, "账号不存在");
    }
    if let Err(err) = scheduler::withdraw_account_dns(&app.db, &app.crypto, id).await {
        return error_with_code(
            502,
            format!("清理该账号的 Cloudflare DNS 记录失败，已中止删除：{err}"),
            "dns_cleanup_failed",
        );
    }
    app.db.delete_account(id).await?;
    json_response(&serde_json::json!({ "deleted": true }), 200, None)
}

// ===========================================================================
// 配额规则
// ===========================================================================

#[derive(serde::Deserialize)]
struct QuotaRuleInput {
    scope: String,
    subject: String,
    #[serde(default)]
    label: String,
    /// 额度覆盖（GB）。`null` / 0 = 不覆盖，用 Provider 推导值。
    #[serde(default)]
    quota_override_gb: Option<f64>,
    /// 阈值（GB）。0 = 不告警、不动作。
    #[serde(default)]
    threshold_gb: f64,
    #[serde(default)]
    over_limit_action: String,
    #[serde(default)]
    dns_enabled: bool,
    /// 选中的 DDNS 分组；`null` = 不发布。
    #[serde(default)]
    dns_group_id: Option<i64>,
    /// 记录名（不含后缀）。留空 = 用实例名派生。
    #[serde(default)]
    dns_label: String,
}

pub(super) async fn handle_save_quota_rule(
    app: &AppCtx,
    account_id: i64,
    mut req: Request,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    let caps = provider.capabilities();
    let input: QuotaRuleInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let Some(scope) = QuotaScope::parse(&input.scope) else {
        return error_response(400, "配额粒度不合法");
    };
    // 粒度必须匹配 Provider 的能力
    if scope != caps.quota_scope {
        return error_with_code(
            400,
            format!(
                "{} 的配额粒度是 {}",
                provider.display_name(),
                caps.quota_scope.as_str()
            ),
            "quota_scope_mismatch",
        );
    }
    let subject = input.subject.trim();
    if subject.is_empty() && scope == QuotaScope::Instance {
        return error_response(400, "实例级配额必须指定实例");
    }

    let action = if input.over_limit_action.trim().is_empty() {
        OverLimitAction::StopAndNotify
    } else {
        let Some(action) = OverLimitAction::parse(&input.over_limit_action) else {
            return error_response(400, "超限动作不合法");
        };
        action
    };
    // **能力闸门**：不允许的动作直接拒绝，而不是静默改写
    if !caps.allowed_over_limit_actions().contains(&action) {
        return error_with_code(
            403,
            format!("{} 不支持「{}」", provider.display_name(), action.label()),
            "capability_unsupported",
        );
    }
    // 单位换算统一在服务端做：接口只接受 GB，「1 GB = 10^9 字节」全项目一处定义。
    let Some(threshold_bytes) = view::gb_to_bytes(input.threshold_gb) else {
        return error_response(400, "阈值必须是大于等于 0 的数字");
    };
    // 0 / 留空都表示「不覆盖」，用 Provider 推导值
    let quota_override_bytes = match input.quota_override_gb {
        None => None,
        Some(gb) => match view::gb_to_bytes(gb) {
            Some(0) => None,
            Some(bytes) => Some(bytes),
            None => return error_response(400, "额度覆盖必须是大于等于 0 的数字"),
        },
    };

    // DDNS 校验：能力闸门 + 分组存在性 + 记录名合法性。
    // 开启联动却没选分组是常见误操作 —— 与其静默不发布，不如直接拒绝。
    let mut dns_enabled = input.dns_enabled;
    if dns_enabled && !caps.dns_linkage {
        return error_with_code(
            403,
            format!("{} 不支持 DNS 联动", provider.display_name()),
            "capability_unsupported",
        );
    }
    if let Some(group_id) = input.dns_group_id {
        let Some(group) = app.db.get_dns_group(group_id).await? else {
            return error_with_code(400, "DDNS 分组不存在", "unknown_dns_group");
        };
        if dns_enabled && !group.configured() {
            return error_response(400, "该分组配置不完整，请先在设置里补全 Zone / Token");
        }
    } else if dns_enabled {
        return error_with_code(400, "开启 DDNS 需要先选择一个分组", "dns_group_required");
    }
    let dns_label = input.dns_label.trim().to_ascii_lowercase();
    if !dns_label.is_empty() {
        // 记录名会拼成 `<label>.<suffix>`，不能自带点或非法字符
        if !dns::valid_domain(&format!("{dns_label}.example.com"))
            || dns_label.contains('.')
            || dns_label.chars().count() > 63
        {
            return error_response(400, "记录名只能包含字母、数字与连字符，且不超过 63 字符");
        }
    }
    if input.dns_group_id.is_none() {
        dns_enabled = false;
    }

    // 记录名冲突校验（覆盖同账号与跨账号、派生名与自定义名）：
    // 同一 DDNS 分组下两个主体若指向同一个记录名，巡检时会互相覆盖 IP。
    if dns_enabled && let Some(group_id) = input.dns_group_id {
        let my_label = if dns_label.is_empty() {
            dns::instance_label_to_record(provider.dns_subject_base(subject))
        } else {
            dns_label.clone()
        };
        let all_accounts = app.db.list_accounts().await.unwrap_or_default();
        let all_rules = app.db.list_all_quota_rules().await.unwrap_or_default();
        for other in all_rules {
            if other.account_id == account_id
                && other.scope == scope.as_str()
                && other.subject == subject
            {
                continue;
            }
            if !other.dns_on() || other.dns_group_id != Some(group_id) {
                continue;
            }
            let other_provider = all_accounts
                .iter()
                .find(|a| a.id == other.account_id)
                .and_then(|a| a.provider_id())
                .unwrap_or(provider);
            let other_label = if other.dns_label.trim().is_empty() {
                dns::instance_label_to_record(other_provider.dns_subject_base(&other.subject))
            } else {
                other.dns_label.trim().to_ascii_lowercase()
            };
            if other_label == my_label {
                return error_with_code(
                    400,
                    format!(
                        "该分组下已有主体使用记录名「{my_label}」（{}）。\
                         请为本主体填写一个不同的自定义记录名，或换一个分组。",
                        other.subject
                    ),
                    "dns_label_conflict",
                );
            }
        }
    }

    let now = now_ms();
    let mut writes = app.db.writes()?;
    writes.save_quota_rule(
        account_id,
        scope,
        subject,
        input.label.trim(),
        quota_override_bytes,
        threshold_bytes,
        action.as_str(),
        Some((dns_enabled, input.dns_group_id, &dns_label)),
        now,
    )?;
    writes.commit().await?;

    json_response(&serde_json::json!({ "updated": true }), 200, None)
}

// ===========================================================================
// 实例操作（能力闸门）
// ===========================================================================

pub(super) async fn handle_power(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
    mut req: Request,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    let caps = provider.capabilities();

    // 闸门：解析参数前就拒绝，避免任何后续调用
    if !caps.instance_power {
        return error_with_code(
            403,
            format!("{} 不支持实例开机 / 停机", provider.display_name()),
            "capability_unsupported",
        );
    }

    #[derive(serde::Deserialize)]
    struct PowerInput {
        action: String,
    }
    let input: PowerInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let action = match input.action.trim() {
        "start" => provider::PowerAction::Start,
        "stop" => provider::PowerAction::Stop,
        _ => return error_response(400, "动作必须是 start 或 stop"),
    };

    submit_job(
        app,
        jobs::JobTask::Power {
            account_id,
            instance_key: instance_key.to_string(),
            action,
            config_version: account.config_version,
        },
        Some(account_id),
    )
    .await
}

/// 更换实例动态公网 IPv4（通过停机再启动触发 AWS Lightsail 分配新动态 IPv4，IPv6 不变）。
///
/// 走任务队列而不是同步执行：停机 + 启动耗时约几十秒，不能阻塞 HTTP 请求。
pub(super) async fn handle_rotate_ip(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };

    // 闸门：能力不满足时一个请求都不发
    if !provider.capabilities().ip_rotate {
        return error_with_code(
            403,
            format!("{} 不支持更换公网 IP", provider.display_name()),
            "capability_unsupported",
        );
    }

    let Some(inst) = app.db.get_instance(account_id, instance_key).await? else {
        return error_response(404, "实例不存在");
    };
    if inst.static_ip != 0 {
        return error_response(400, "实例已绑定静态 IP，不支持通过停机重启更换公网 IP");
    }
    if !inst.status_enum().is_running() || inst.public_ip.as_deref().is_none_or(str::is_empty) {
        return error_response(400, "仅运行中且有动态公网 IPv4 的实例可换 IP");
    }

    submit_job(
        app,
        jobs::JobTask::RotateIp {
            account_id,
            instance_key: instance_key.to_string(),
            config_version: account.config_version,
        },
        Some(account_id),
    )
    .await
}

pub(super) async fn handle_schedule(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
    mut req: Request,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    if !provider.capabilities().scheduled_power {
        return error_with_code(
            403,
            format!("{} 不支持定时开关机", provider.display_name()),
            "capability_unsupported",
        );
    }
    if app
        .db
        .get_instance(account_id, instance_key)
        .await?
        .is_none()
    {
        return error_response(404, "实例不存在");
    }

    let input: ScheduleInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let mut writes = app.db.writes()?;
    if let Err(resp) =
        apply_schedule_input(&mut writes, account_id, instance_key, &input, now_ms())?
    {
        return Ok(resp);
    }
    writes.commit().await?;
    json_response(&serde_json::json!({ "updated": true }), 200, None)
}

fn apply_schedule_input(
    writes: &mut db::Writes,
    account_id: i64,
    instance_key: &str,
    input: &ScheduleInput,
    now: i64,
) -> worker::Result<Result<(), Response>> {
    let mode = input.mode.as_deref().unwrap_or("simple");
    if mode != "simple" && mode != "advanced" {
        return Ok(Err(error_response(
            400,
            "定时模式必须是 simple 或 advanced",
        )?));
    }

    if mode == "advanced" {
        for expression in [input.start_cron.as_deref(), input.stop_cron.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Err(err) = scheduler::cron::validate(expression) {
                return Ok(Err(error_response(400, err)?));
            }
        }
    } else {
        for value in [input.start_time.as_deref(), input.stop_time.as_deref()]
            .into_iter()
            .flatten()
        {
            if models::parse_hhmm(value).is_none() {
                return Ok(Err(error_response(
                    400,
                    format!("时间格式应为 HH:MM，收到「{value}」"),
                )?));
            }
        }
    }

    let (start_time, stop_time, start_cron, stop_cron) = if mode == "advanced" {
        (
            None,
            None,
            input.start_cron.as_deref(),
            input.stop_cron.as_deref(),
        )
    } else {
        (
            input.start_time.as_deref(),
            input.stop_time.as_deref(),
            None,
            None,
        )
    };

    let stop_mode = input.stop_mode.as_deref().map(|value| {
        provider::aliyun::StopMode::parse(value)
            .as_str()
            .to_string()
    });

    writes.set_instance_power_policy(
        account_id,
        instance_key,
        input.keep_alive,
        stop_mode.as_deref(),
        Some(mode),
        start_time,
        stop_time,
        start_cron,
        stop_cron,
        now,
    )?;
    Ok(Ok(()))
}

#[allow(clippy::too_many_arguments)]
fn apply_inline_account_extras(
    writes: &mut db::Writes,
    account_id: i64,
    provider: ProviderId,
    account_name: &str,
    config_json: &str,
    quota_rule: Option<&InlineQuotaRuleInput>,
    schedule: Option<&ScheduleInput>,
    now: i64,
) -> worker::Result<Result<(), Response>> {
    let caps = provider.capabilities();
    let parsed = provider::ProviderConfig::parse(provider, config_json)
        .map_err(|e| worker::Error::RustError(e.short()))?;
    let (scope, subject, instance_key, region) = parsed.primary_target();

    if let Some(rule) = quota_rule {
        let action = if rule.over_limit_action.trim().is_empty() {
            OverLimitAction::StopAndNotify
        } else {
            let Some(action) = OverLimitAction::parse(&rule.over_limit_action) else {
                return Ok(Err(error_response(400, "超限动作不合法")?));
            };
            action
        };
        if !caps.allowed_over_limit_actions().contains(&action) {
            return Ok(Err(error_with_code(
                403,
                format!("{} 不支持「{}」", provider.display_name(), action.label()),
                "capability_unsupported",
            )?));
        }
        let Some(threshold_bytes) = view::gb_to_bytes(rule.threshold_gb) else {
            return Ok(Err(error_response(400, "阈值必须是大于等于 0 的数字")?));
        };
        let quota_override_bytes = match rule.quota_override_gb {
            None => None,
            Some(gb) => match view::gb_to_bytes(gb) {
                Some(0) => None,
                Some(bytes) => Some(bytes),
                None => return Ok(Err(error_response(400, "额度覆盖必须是大于等于 0 的数字")?)),
            },
        };
        let label = if scope == QuotaScope::Account {
            match (provider, subject.as_str()) {
                (ProviderId::AliyunCdt, "domestic") => "中国内地流量池".to_string(),
                (ProviderId::AliyunCdt, "overseas") => "非中国内地流量池".to_string(),
                _ => account_name.to_string(),
            }
        } else {
            format!("{}（{region}）", provider.dns_subject_base(&subject))
        };
        writes.save_quota_rule(
            account_id,
            scope,
            &subject,
            &label,
            quota_override_bytes,
            threshold_bytes,
            action.as_str(),
            None,
            now,
        )?;
    }
    if !instance_key.is_empty() {
        writes.ensure_instance_placeholder(
            account_id,
            &instance_key,
            account_name,
            &region,
            now,
        )?;
    }

    if let Some(sched) = schedule
        && caps.scheduled_power
        && !instance_key.is_empty()
        && let Err(resp) = apply_schedule_input(writes, account_id, &instance_key, sched, now)?
    {
        return Ok(Err(resp));
    }

    Ok(Ok(()))
}
