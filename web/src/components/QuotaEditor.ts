/**
 * 配额与阈值编辑器
 * ============================================================================
 * **超限动作的候选项完全来自 `provider.allowed_over_limit_actions`**。
 *
 * 支持启停的厂商会多出「停机并通知」；不支持的厂商下这一项
 * 根本不会被创建成 `<option>`。
 * 后端还会再校验一次（403 capability_unsupported），
 * 所以即使有人手工构造请求也无法越权。
 */

import { api, type AccountOverview, type ProviderMeta, type QuotaInfo, type SettingsResponse } from '@/api/client'
import { OVER_LIMIT_ACTION_LABELS, can } from '@/lib/capabilities'
import { el } from '@/lib/dom'
import { reportError, runJob } from '@/lib/actions'
import { toast } from '@/lib/store'
import {
  field,
  ghostButton,
  openModal,
  primaryButton,
  selectInput,
  textInput,
  toggle,
} from '@/components/Modal'

/** 打开配额规则编辑器。 */
export function openQuotaEditor(
  account: AccountOverview,
  quota: QuotaInfo | undefined,
  settings: SettingsResponse,
  onSaved: () => void,
): void {
  const found = settings.providers.find((item) => item.id === account.provider)
  if (!found) {
    toast('未知的云厂商', 'danger')
    return
  }
  const provider: ProviderMeta = found
  if (!quota) {
    toast('该账号还没有配额主体，请先刷新一次', 'warn')
    return
  }
  const target = quota

  const thresholdGb = textInput(String(target.threshold_bytes > 0 ? (target.threshold_bytes / 1e9).toFixed(2) : '0'), {
    type: 'number',
    placeholder: '0 表示不告警',
  })
  const quotaGb = textInput(
    target.quota_bytes !== null ? (target.quota_bytes / 1e9).toFixed(2) : '',
    { type: 'number', placeholder: '留空使用套餐默认值' },
  )

  // 候选项来自能力矩阵 —— 这是本文件最关键的一行
  const actionOptions = provider.allowed_over_limit_actions.map((value) => ({
    value,
    label: OVER_LIMIT_ACTION_LABELS[value] ?? value,
  }))
  const actionSelect = selectInput(actionOptions, target.over_limit_action)

  const alertToggle = toggle('达到阈值时发送通知', target.alert_enabled)

  // ---- DDNS ----
  // 分组只来自设置里已建好的列表：实例侧不新建 Zone，
  // 避免在「给一台机器开联动」时被迫填一堆凭据。
  const dnsToggle = can(provider.capabilities, 'dns_linkage')
    ? toggle('开启 DDNS（Cloudflare A 记录）', target.dns_enabled)
    : null
  const groupOptions = settings.dns_groups
    .filter((group) => group.configured)
    .map((group) => ({ value: String(group.id), label: `${group.name}（*.${group.suffix}）` }))
  const groupSelect = selectInput(
    [{ value: '', label: groupOptions.length ? '请选择分组' : '尚无可用分组' }, ...groupOptions],
    target.dns_group_id !== null ? String(target.dns_group_id) : '',
  )
  // 记录名留空 = 用实例名，这是「点了开关就能用」的关键
  const labelInput = textInput(target.dns_label, {
    placeholder: target.subject,
  })
  const dnsHint = el('p', { class: 'field-hint' })

  function syncDnsUI(): void {
    const wanted = dnsToggle?.querySelector('input')?.checked ?? false
    const group = settings.dns_groups.find((item) => String(item.id) === groupSelect.value)
    groupSelect.disabled = !wanted
    labelInput.disabled = !wanted
    if (!wanted) {
      dnsHint.textContent = '关闭时不会发布任何记录；已有记录会在下次巡检时摘除。'
      return
    }
    if (!group) {
      dnsHint.textContent = groupOptions.length
        ? '请选择一个分组，否则不会发布。'
        : '请先在「设置 → DDNS 分组」里新建一个分组。'
      return
    }
    const label = labelInput.value.trim() || target.subject
    dnsHint.textContent = `将发布为 ${label}.${group.suffix}（仅 DNS，TTL 300）`
  }
  dnsToggle?.querySelector('input')?.addEventListener('change', syncDnsUI)
  groupSelect.addEventListener('change', syncDnsUI)
  labelInput.addEventListener('input', syncDnsUI)

  const body = el(
    'div',
    {},
    el('h3', { class: 'form-title', text: target.label }),
    el('p', { class: 'field-hint', text: `账期口径：${provider.period_label} · 当前已用 ${target.used_human}` }),
    field('告警阈值（GB）', thresholdGb, '填 0 关闭告警与自动化动作'),
    // 配额覆盖：仅实例级（套餐）才有意义
    provider.capabilities.quota_scope === 'instance'
      ? field(
          '套餐月度额度（GB）',
          quotaGb,
          target.quota_bytes === null
            ? '未能识别套餐，请手动填写；不同区域额度可能不同'
            : '留空则使用按套餐与区域推导的值',
        )
      : null,
    field('超限动作', actionSelect, capabilityHint(provider)),
    alertToggle,
    dnsToggle,
    dnsToggle ? field('DDNS 分组', groupSelect, '只能选设置里已建好的分组') : null,
    dnsToggle ? field('记录名', labelInput, '留空则使用实例名；会成为 <记录名>.<分组后缀>') : null,
    dnsToggle ? dnsHint : null,
  )
  syncDnsUI()

  // 「立即同步」让用户改完不用等下一轮 Cron（5 分钟）就能看到生效
  const syncButton = dnsToggle
    ? ghostButton('立即同步 DDNS', () => void syncDns())
    : null

  const footer = el(
    'div',
    { class: 'modal-actions' },
    syncButton ?? el('span', {}),
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    primaryButton('保存', () => void save()),
  )

  const modal = openModal('配额与阈值', body, footer)

  async function syncDns(): Promise<void> {
    if (!(dnsToggle?.querySelector('input')?.checked ?? false)) {
      toast('请先开启 DDNS', 'warn')
      return
    }
    if (groupSelect.value === '') {
      toast('请先选择分组并保存', 'warn')
      return
    }
    try {
      const job = await api.dnsSync(account.id)
      await runJob(job, 'DDNS 已同步')
      onSaved()
    } catch (error) {
      reportError(error, '同步失败')
    }
  }

  async function save(): Promise<void> {
    const thresholdBytes = Math.round(Number(thresholdGb.value || 0) * 1e9)
    if (!Number.isFinite(thresholdBytes) || thresholdBytes < 0) {
      toast('阈值不合法', 'warn')
      return
    }
    const overrideRaw = quotaGb.value.trim()
    const overrideBytes =
      provider.capabilities.quota_scope === 'instance' && overrideRaw !== ''
        ? Math.round(Number(overrideRaw) * 1e9)
        : null
    if (overrideBytes !== null && (!Number.isFinite(overrideBytes) || overrideBytes < 0)) {
      toast('套餐额度不合法', 'warn')
      return
    }

    const dnsEnabled = dnsToggle?.querySelector('input')?.checked ?? false
    const groupId = groupSelect.value === '' ? null : Number(groupSelect.value)
    // 开了却没好选分组：与其静默不发布，不如当场拦住
    if (dnsEnabled && groupId === null) {
      toast('开启 DDNS 需要先选择一个分组', 'warn')
      return
    }

    try {
      await api.saveQuotaRule(account.id, {
        scope: target.scope,
        subject: target.subject,
        label: target.label,
        quota_override_bytes: overrideBytes,
        threshold_bytes: thresholdBytes,
        over_limit_action: actionSelect.value,
        alert_enabled: alertToggle.querySelector('input')?.checked ?? true,
        dns_enabled: dnsEnabled,
        dns_group_id: dnsEnabled ? groupId : null,
        dns_label: labelInput.value.trim(),
      })
      toast('已保存', 'ok')
      modal.close()
      onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    }
  }
}

/** 把「这个厂商为什么没有停机选项」讲清楚。 */
function capabilityHint(provider: ProviderMeta): string {
  const caps = provider.capabilities
  const parts: string[] = ['仅通知：只推送，不改变任何资源']
  if (can(caps, 'threshold_stop')) parts.push('停机并通知：自动 stop 实例')
  if (can(caps, 'threshold_dns_withdraw')) {
    parts.push(
      can(caps, 'instance_power')
        ? '摘除 DNS：把记录从 Cloudflare 移除，让流量切走'
        : '摘除 DNS：本厂商不能停机，摘除记录是唯一的熔断手段',
    )
  }
  return parts.join('；')
}
