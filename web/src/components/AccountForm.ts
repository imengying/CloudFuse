/**
 * 账号表单
 * ============================================================================
 * **表单字段完全由后端下发的 `ProviderMeta` 驱动**：
 *
 * * `credential_fields` 决定渲染哪些凭据输入框（AWS 多一个可选的 session_token）；
 * * `config_fields` 决定渲染哪些配置项（AWS 是区域多选，阿里云是站点/地域/实例）；
 * * 保存时只提交本厂商的字段，不会把阿里云的 `stop_mode` 之类塞给 AWS。
 *
 * 这里**没有**任何厂商分支：新增厂商后端加一条元数据即可。
 */

import { api, type AccountOverview, type ProviderMeta, type SettingsResponse } from '@/api/client'
import { can } from '@/lib/capabilities'
import { el } from '@/lib/dom'
import { reportError, runJob } from '@/lib/actions'
import { toast } from '@/lib/store'
import {
  dangerButton,
  field,
  ghostButton,
  openModal,
  primaryButton,
  selectInput,
  textInput,
  toggle,
} from '@/components/Modal'

export interface AccountFormHandlers {
  onSaved: () => void
  onDeleted: (account: AccountOverview) => void
}

/** 打开「新建账号」表单。 */
export function openCreateAccount(
  settings: SettingsResponse,
  handlers: AccountFormHandlers,
): void {
  const providers = settings.providers
  if (providers.length === 0) {
    toast('后端未下发任何云厂商', 'danger')
    return
  }
  renderForm(null, providers, settings, handlers)
}

/** 打开「编辑账号」表单。 */
export function openEditAccount(
  account: AccountOverview,
  settings: SettingsResponse,
  handlers: AccountFormHandlers,
): void {
  const provider = settings.providers.find((item) => item.id === account.provider)
  if (!provider) {
    toast('未知的云厂商', 'danger')
    return
  }
  renderForm(account, settings.providers, settings, handlers)
}

function renderForm(
  account: AccountOverview | null,
  providers: ProviderMeta[],
  _settings: SettingsResponse,
  handlers: AccountFormHandlers,
): void {
  const isEdit = account !== null
  // 编辑时不允许改厂商（换厂商应删除重建）
  let provider: ProviderMeta =
    providers.find((item) => item.id === account?.provider) ?? providers[0]

  const nameInput = textInput(account?.name ?? '', { placeholder: '例如：生产账号' })
  const enabledToggle = toggle('启用该账号', account?.enabled ?? true)

  // 厂商选择（仅新建时可选）
  const providerSelect = isEdit
    ? null
    : selectInput(
        providers.map((item) => ({ value: item.id, label: `${item.name}（${item.quota_scope === 'account' ? '账号级配额' : '实例级配额'}）` })),
        provider.id,
      )

  const credentialBox = el('div', { class: 'form-section' })
  const configBox = el('div', { class: 'form-section' })
  const capabilityBox = el('div', { class: 'form-section' })

  /** 当前输入的凭据（编辑时留空 = 沿用旧密文）。 */
  const credentialValues: Record<string, string> = {}
  /** 当前配置值。 */
  const configValues: Record<string, unknown> = {}

  function renderDynamic(): void {
    credentialBox.replaceChildren(
      el('h3', { class: 'form-title', text: '凭据' }),
      ...provider.credential_fields.map((item) => {
        const input = textInput('', {
          type: item.secret ? 'password' : 'text',
          placeholder: isEdit && !item.required ? '留空表示不修改' : item.label,
          autocomplete: 'off',
        })
        input.addEventListener('input', () => {
          credentialValues[item.key] = input.value
        })
        return field(
          item.required ? item.label : `${item.label}`,
          input,
          item.secret && isEdit ? '留空则沿用已保存的值' : undefined,
        )
      }),
    )

    configBox.replaceChildren(
      el('h3', { class: 'form-title', text: '配置' }),
      ...provider.config_fields.map((item) => renderConfigField(item, account)),
    )

    capabilityBox.replaceChildren(...capabilityNotes(provider))
  }

  function renderConfigField(
    item: ProviderMeta['config_fields'][number],
    existing: AccountOverview | null,
  ): HTMLElement {
    const previous = (existing?.config ?? {}) as Record<string, unknown>

    if (item.kind === 'multi_select') {
      // 区域多选：逗号分隔的 chips 输入
      const initial = Array.isArray(previous[item.key])
        ? (previous[item.key] as string[]).join(', ')
        : ''
      const input = textInput(initial, {
        placeholder: 'us-east-1, eu-west-1',
      })
      configValues[item.key] = initial
        ? initial.split(',').map((value) => value.trim()).filter(Boolean)
        : []
      input.addEventListener('input', () => {
        configValues[item.key] = input.value
          .split(',')
          .map((value) => value.trim())
          .filter(Boolean)
      })
      return field(item.label, input, item.hint ?? `最多 ${item.max ?? 8} 个，逗号分隔`)
    }

    if (item.kind === 'number') {
      const input = textInput(String(previous[item.key] ?? 0), { type: 'number' })
      configValues[item.key] = Number(previous[item.key] ?? 0)
      input.addEventListener('input', () => {
        configValues[item.key] = Number(input.value || 0)
      })
      return field(item.label, input, item.hint)
    }

    // 每行一个实例名：比逗号更易读，也允许用户直接从别处粘贴一列
    if (item.kind === 'list') {
      const existingList = Array.isArray(previous[item.key]) ? (previous[item.key] as string[]) : []
      const textarea = el('textarea', {
        class: 'input textarea',
        rows: '3',
        placeholder: item.hint ?? '',
      })
      textarea.value = existingList.join('\n')
      configValues[item.key] = existingList
      textarea.addEventListener('input', () => {
        configValues[item.key] = textarea.value
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean)
      })
      return field(item.label, textarea, item.hint)
    }

    // 每行「名称=GB」：额度在界面上按 GB 填，后端要的是字节
    if (item.kind === 'map_bytes') {
      const existingMap =
        previous[item.key] && typeof previous[item.key] === 'object'
          ? (previous[item.key] as Record<string, number>)
          : {}
      const textarea = el('textarea', {
        class: 'input textarea',
        rows: '3',
        placeholder: 'web-1=1000',
      })
      // 输入按 GB 处理，直接提交给 `instance_quota_overrides_gb`：
      // 字节换算由后端完成，前端不乘 10^9。
      const textareaKey =
        item.key === 'instance_quota_overrides' ? 'instance_quota_overrides_gb' : item.key
      // 回填优先取后端算好的 GB 版本（后端会补这个字段），不再自己除
      const gbSource =
        item.key === 'instance_quota_overrides' && previous.instance_quota_overrides_gb
          ? (previous.instance_quota_overrides_gb as Record<string, number>)
          : existingMap
      textarea.value = Object.entries(gbSource)
        .map(([key, value]) => `${key}=${Math.round(Number(value))}`)
        .join('\n')
      configValues[textareaKey] = gbSource
      textarea.addEventListener('input', () => {
        const map: Record<string, number> = {}
        for (const line of textarea.value.split('\n')) {
          const [rawKey, rawGb] = line.split('=').map((part) => part.trim())
          if (!rawKey) continue
          const gb = Number(rawGb)
          // 非法数值直接忽略：宁可少覆盖一个，也不要把额度算成 0
          if (!Number.isFinite(gb) || gb <= 0) continue
          map[rawKey] = gb
        }
        configValues[textareaKey] = map
      })
      return field(item.label, textarea, item.hint)
    }

    if (item.kind === 'select') {
      // 候选项完全由后端下发，前端不硬编码任何厂商选项
      const select = selectInput(
        item.options ?? [],
        String(previous[item.key] ?? item.options?.[0]?.value ?? ''),
      )
      configValues[item.key] = select.value
      select.addEventListener('change', () => {
        configValues[item.key] = select.value
      })
      return field(item.label, select, item.hint)
    }

    const input = textInput(String(previous[item.key] ?? ''), { placeholder: item.hint ?? '' })
    configValues[item.key] = input.value
    input.addEventListener('input', () => {
      configValues[item.key] = input.value
    })
    return field(item.label, input, item.hint)
  }

  if (providerSelect) {
    providerSelect.addEventListener('change', () => {
      provider = providers.find((item) => item.id === providerSelect.value) ?? providers[0]
      renderDynamic()
    })
  }
  renderDynamic()

  const footer = el(
    'div',
    { class: 'modal-actions' },
    account
      ? dangerButton('删除账号', () => handlers.onDeleted(account))
      : null,
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    primaryButton(isEdit ? '保存' : '添加', () => void save(account)),
  )

  const formBody = el('div')
  if (providerSelect) formBody.append(field('云厂商', providerSelect))
  formBody.append(field('账号名称', nameInput), credentialBox, configBox, capabilityBox)
  formBody.append(el('div', { class: 'form-section' }, enabledToggle))
  const modal = openModal(isEdit ? `编辑「${account.name}」` : '添加云账号', formBody, footer)

  async function save(existing: AccountOverview | null): Promise<void> {
    const name = nameInput.value.trim()
    if (!name) {
      toast('请填写账号名称', 'warn')
      return
    }
    const enabled = enabledToggle.querySelector('input')?.checked ?? true
    const body = {
      provider: provider.id,
      name,
      credentials: { ...credentialValues },
      config: { ...configValues },
      enabled,
    }
    try {
      if (existing) {
        await api.updateAccount(existing.id, body)
        toast('已保存', 'ok')
      } else {
        const created = await api.createAccount(body)
        toast('账号已添加，正在校验凭据', 'ok')
        // 自动校验凭据：失败会写进账号的 last_error
        await runJob({ job_id: created.job_id, status: 'pending', job_type: 'verify_account' }, '凭据校验完成')
      }
      modal.close()
      handlers.onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    }
  }
}

/** 能力说明：把「这家云不支持什么」明确写出来，而不是静默隐藏。 */
function capabilityNotes(provider: ProviderMeta): HTMLElement[] {
  const caps = provider.capabilities
  const notes: string[] = []

  if (!can(caps, 'instance_power')) notes.push('不支持开机 / 停机 / 重启')
  if (!can(caps, 'scheduled_power')) notes.push('不支持定时开关机')
  if (!can(caps, 'threshold_stop')) notes.push('不支持阈值自动停机')
  if (!can(caps, 'balance_query')) notes.push('不提供账户余额查询')
  if (!can(caps, 'spot_keep_alive')) notes.push('不支持抢占式实例保活')

  if (notes.length === 0) {
    return [el('h3', { class: 'form-title', text: '能力' }), el('p', { class: 'capability-ok', text: '支持全部自动化能力。' })]
  }
  return [
    el('h3', { class: 'form-title', text: '本厂商不支持' }),
    el(
      'ul',
      { class: 'capability-list' },
      ...notes.map((note) => el('li', { text: note })),
    ),
    el('p', {
      class: 'field-hint',
      text: `配额口径：${caps.quota_scope === 'account' ? '账号级共享' : '实例级套餐'} · ${caps.period_label}`,
    }),
  ]
}
