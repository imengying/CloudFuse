/**
 * 配额与阈值编辑器
 * ============================================================================
 * **超限动作的候选项完全来自 `provider.allowed_over_limit_actions`**。
 */

import {
  api,
  type AccountOverview,
  type ProviderMeta,
  type QuotaInfo,
  type SettingsResponse,
} from '@/api/client'
import { can } from '@/lib/capabilities'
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

/** 从 subject 派生默认 DNS 标签：去掉 `region:` 前缀。 */
export function defaultDnsLabel(subject: string): string {
  const sep = subject.indexOf(':')
  return sep === -1 ? subject : subject.slice(sep + 1)
}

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

  const thresholdGb = textInput(target.threshold_bytes > 0 ? String(target.threshold_gb) : '0', {
    type: 'number',
    min: '0',
    step: 'any',
    placeholder: '0 表示不告警',
  })
  // 只回填显式覆盖值（quota_override_gb），避免误把自动识别的套餐额度锁死
  const quotaGb = textInput(
    target.quota_override_gb !== null ? String(target.quota_override_gb) : '',
    {
      type: 'number',
      min: '0',
      step: 'any',
      placeholder:
        target.quota_gb !== null ? `默认 ${target.quota_gb} GB，留空自动识别` : '留空使用套餐默认值',
    },
  )

  const actionOptions = provider.allowed_over_limit_actions.map(({ value, label }) => ({
    value,
    label,
  }))
  const actionSelect = selectInput(actionOptions, target.over_limit_action)

  const alertToggle = toggle('达到阈值时发送通知', target.alert_enabled)

  // ---- DDNS ----
  const dnsToggle = can(provider.capabilities, 'dns_linkage')
    ? toggle('开启 DDNS（Cloudflare A / AAAA 记录）', target.dns_enabled)
    : null
  const groupOptions = settings.dns_groups
    .filter((group) => group.configured)
    .map((group) => ({ value: String(group.id), label: `${group.name}（*.${group.suffix}）` }))
  const groupSelect = selectInput(
    [{ value: '', label: groupOptions.length ? '请选择分组' : '尚无可用分组' }, ...groupOptions],
    target.dns_group_id !== null ? String(target.dns_group_id) : '',
  )
  const recordTypeSelect = selectInput(
    [
      { value: 'auto', label: '自动双栈（有 IPv4 发 A，有 IPv6 发 AAAA）' },
      { value: 'a', label: '仅 IPv4（A 记录）' },
      { value: 'aaaa', label: '仅 IPv6（AAAA 记录）' },
    ],
    target.dns_record_type || 'auto',
  )
  const fallbackLabel = defaultDnsLabel(target.subject)
  const labelInput = textInput(target.dns_label, {
    placeholder: fallbackLabel,
  })
  const dnsHint = el('p', { class: 'field-hint' })

  function syncDnsUI(): void {
    const wanted = dnsToggle?.querySelector('input')?.checked ?? false
    const group = settings.dns_groups.find((item) => String(item.id) === groupSelect.value)
    groupSelect.disabled = !wanted
    recordTypeSelect.disabled = !wanted
    labelInput.disabled = !wanted
    if (!wanted) {
      dnsHint.textContent = '关闭时不会发布任何记录；已有记录会在保存并巡检后自动摘除。'
      return
    }
    if (!group) {
      dnsHint.textContent = groupOptions.length
        ? '请选择一个分组，否则不会发布。'
        : '请先在「设置 → DDNS 分组」里新建一个分组。'
      return
    }
    const label = labelInput.value.trim() || fallbackLabel
    const typeText =
      recordTypeSelect.value === 'a'
        ? '仅 A'
        : recordTypeSelect.value === 'aaaa'
          ? '仅 AAAA'
          : 'A / AAAA'
    dnsHint.textContent = `将发布为 ${label}.${group.suffix}（${typeText}，仅 DNS，TTL 300）`
  }
  dnsToggle?.querySelector('input')?.addEventListener('change', syncDnsUI)
  groupSelect.addEventListener('change', syncDnsUI)
  recordTypeSelect.addEventListener('change', syncDnsUI)
  labelInput.addEventListener('input', syncDnsUI)

  const body = el(
    'div',
    {},
    el('h3', { class: 'form-title', text: target.label }),
    el('p', {
      class: 'field-hint',
      text: `账期口径：${provider.period_label} · 当前已用 ${target.used_human}`,
    }),
    field('告警阈值（GB）', thresholdGb, '填 0 关闭告警与自动化动作'),
    provider.capabilities.quota_scope === 'instance'
      ? field(
          '套餐月度额度覆盖（GB）',
          quotaGb,
          target.quota_bytes === null
            ? '未能识别套餐，请手动填写；不同区域额度可能不同'
            : '留空则按套餐与区域自动识别；填写非空值将覆盖默认额度',
        )
      : null,
    field('超限动作', actionSelect, capabilityHint(provider)),
    alertToggle,
    dnsToggle,
    dnsToggle ? field('DDNS 分组', groupSelect, '只能选设置里已建好的分组') : null,
    dnsToggle ? field('记录类型', recordTypeSelect) : null,
    dnsToggle ? field('记录名', labelInput, `留空则使用「${fallbackLabel}」；完整域名为 <记录名>.<分组后缀>`) : null,
    dnsToggle ? dnsHint : null,
  )
  syncDnsUI()

  const syncButton = dnsToggle
    ? ghostButton('保存并同步 DDNS', () => void syncDns())
    : null
  const saveButton = primaryButton('保存', () => void save(true))

  const footer = el(
    'div',
    { class: 'modal-actions' },
    syncButton ?? el('span', {}),
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    saveButton,
  )

  const modal = openModal('配额与阈值', body, footer)

  let busy = false

  function buildPayload() {
    const thresholdValue = Number(thresholdGb.value || 0)
    if (!Number.isFinite(thresholdValue) || thresholdValue < 0) {
      toast('阈值不合法', 'warn')
      return null
    }
    const overrideRaw = quotaGb.value.trim()
    const isInstanceScope = provider.capabilities.quota_scope === 'instance'
    const overrideValue = isInstanceScope && overrideRaw !== '' ? Number(overrideRaw) : null
    if (overrideValue !== null && (!Number.isFinite(overrideValue) || overrideValue < 0)) {
      toast('套餐额度不合法', 'warn')
      return null
    }
    const dnsEnabled = dnsToggle?.querySelector('input')?.checked ?? false
    const groupId = groupSelect.value === '' ? null : Number(groupSelect.value)
    if (dnsEnabled && groupId === null) {
      toast('开启 DDNS 需要先选择一个分组', 'warn')
      return null
    }
    return {
      scope: target.scope,
      subject: target.subject,
      label: target.label,
      quota_override_gb: overrideValue,
      threshold_gb: thresholdValue,
      over_limit_action: actionSelect.value,
      alert_enabled: alertToggle.querySelector('input')?.checked ?? true,
      dns_enabled: dnsEnabled,
      dns_group_id: dnsEnabled ? groupId : null,
      dns_label: labelInput.value.trim(),
      dns_record_type: recordTypeSelect.value as 'auto' | 'a' | 'aaaa',
    }
  }

  async function save(closeAfter: boolean): Promise<boolean> {
    if (busy) return false
    const payload = buildPayload()
    if (!payload) return false
    busy = true
    saveButton.disabled = true
    if (syncButton) syncButton.disabled = true
    try {
      await api.saveQuotaRule(account.id, payload)
      if (closeAfter) {
        toast('已保存', 'ok')
        modal.close()
        onSaved()
      }
      return true
    } catch (error) {
      reportError(error, '保存失败')
      return false
    } finally {
      busy = false
      saveButton.disabled = false
      if (syncButton) syncButton.disabled = false
    }
  }

  async function syncDns(): Promise<void> {
    // 先落库当前编辑的开关 / 分组 / 记录名，再立刻触发 Cloudflare 同步（支持发布也支持关闭后的摘除）
    const ok = await save(false)
    if (!ok) return
    busy = true
    saveButton.disabled = true
    if (syncButton) syncButton.disabled = true
    try {
      const job = await api.dnsSync(account.id)
      const okSync = await runJob(job, 'DDNS 已同步')
      modal.close()
      if (!okSync) onSaved()
    } catch (error) {
      reportError(error, '同步失败')
    } finally {
      busy = false
      saveButton.disabled = false
      if (syncButton) syncButton.disabled = false
    }
  }
}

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
