/**
 * 账号表单
 * ============================================================================
 * **表单字段完全由后端下发的 `ProviderMeta` 驱动**：
 *
 * * `credential_fields` 决定渲染哪些凭据输入框；
 * * `config_fields` 决定渲染哪些配置项（`multi_select` 带候选项时渲染可视多选芯片）；
 * * 保存时只提交本厂商的字段，不做任何厂商 ID 字符串分支。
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
  renderForm(null, providers, handlers)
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
  renderForm(account, settings.providers, handlers)
}

function renderForm(
  account: AccountOverview | null,
  providers: ProviderMeta[],
  handlers: AccountFormHandlers,
): void {
  const isEdit = account !== null
  let provider: ProviderMeta =
    providers.find((item) => item.id === account?.provider) ?? providers[0]!

  const nameInput = textInput(account?.name ?? '', { placeholder: '例如：生产账号' })
  const enabledToggle = toggle('启用该账号', account?.enabled ?? true)

  const providerSelect = isEdit
    ? null
    : selectInput(
        providers.map((item) => ({
          value: item.id,
          label: `${item.name}（${item.quota_scope === 'account' ? '账号级配额' : '实例级配额'}）`,
        })),
        provider.id,
      )

  const credentialBox = el('div', { class: 'form-section' })
  const configBox = el('div', { class: 'form-section' })
  const capabilityBox = el('div', { class: 'form-section' })

  let credentialValues: Record<string, string> = {}
  let configValues: Record<string, unknown> = {}

  function renderDynamic(): void {
    credentialValues = {}
    configValues = {}

    credentialBox.replaceChildren(
      el('h3', { class: 'form-title', text: '凭据' }),
      ...provider.credential_fields.map((item) => {
        const input = textInput('', {
          type: item.secret ? 'password' : 'text',
          placeholder: isEdit ? '留空表示不修改' : item.label,
          autocomplete: 'off',
        })
        input.addEventListener('input', () => {
          credentialValues[item.key] = input.value
        })
        const labelText = !isEdit && item.required ? `${item.label} *` : item.label
        return field(
          labelText,
          input,
          isEdit ? '留空则沿用已保存的值；填写后会自动重新校验凭据' : undefined,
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
      const max = item.max ?? 8
      const initial = Array.isArray(previous[item.key])
        ? (previous[item.key] as string[]).map((v) => String(v).trim()).filter(Boolean)
        : []

      if (item.options && item.options.length > 0) {
        const selected = new Set<string>(initial)
        configValues[item.key] = Array.from(selected)

        const counter = el('span', { class: 'field-hint' })
        const grid = el('div', { class: 'region-grid' })

        const sync = (): void => {
          configValues[item.key] = Array.from(selected)
          counter.textContent = `已选 ${selected.size} / ${max}${item.hint ? ` · ${item.hint}` : ''}`
        }

        // 把后端下发的候选项和历史已选但不在列表里的项一并展示
        const knownValues = new Set(item.options.map((opt) => opt.value))
        const allOptions = [
          ...item.options,
          ...initial
            .filter((value) => !knownValues.has(value))
            .map((value) => ({ value, label: value })),
        ]

        for (const opt of allOptions) {
          const chip = el('button', {
            class: `region-chip${selected.has(opt.value) ? ' is-selected' : ''}`,
            type: 'button',
            'aria-pressed': String(selected.has(opt.value)),
            text: opt.label,
            on: {
              click: () => {
                if (selected.has(opt.value)) {
                  selected.delete(opt.value)
                  chip.classList.remove('is-selected')
                  chip.setAttribute('aria-pressed', 'false')
                } else {
                  if (selected.size >= max) {
                    toast(`最多选择 ${max} 个`, 'warn')
                    return
                  }
                  selected.add(opt.value)
                  chip.classList.add('is-selected')
                  chip.setAttribute('aria-pressed', 'true')
                }
                sync()
              },
            },
          })
          grid.append(chip)
        }
        sync()
        return el(
          'div',
          { class: 'field' },
          el('span', { class: 'field-label', text: item.label }),
          grid,
          counter,
        )
      }

      const input = textInput(initial.join(', '), {
        placeholder: 'us-east-1, eu-west-1',
      })
      configValues[item.key] = initial
      input.addEventListener('input', () => {
        configValues[item.key] = input.value
          .split(',')
          .map((value) => value.trim())
          .filter(Boolean)
      })
      return field(item.label, input, item.hint ?? `最多 ${max} 个，逗号分隔`)
    }

    if (item.kind === 'number') {
      const input = textInput(String(previous[item.key] ?? 0), {
        type: 'number',
        min: '0',
        step: 'any',
      })
      configValues[item.key] = Number(previous[item.key] ?? 0)
      input.addEventListener('input', () => {
        configValues[item.key] = Number(input.value || 0)
      })
      return field(item.label, input, item.hint)
    }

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

    if (item.kind === 'select') {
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
      provider = providers.find((item) => item.id === providerSelect.value) ?? providers[0]!
      renderDynamic()
    })
  }
  renderDynamic()

  const saveButton = primaryButton(isEdit ? '保存' : '添加', () => void save(account))
  const footer = el(
    'div',
    { class: 'modal-actions' },
    account
      ? dangerButton('删除账号', () => {
          modal.close()
          handlers.onDeleted(account)
        })
      : null,
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    saveButton,
  )

  const formBody = el('div')
  if (providerSelect) formBody.append(field('云厂商', providerSelect))
  formBody.append(field('账号名称 *', nameInput), credentialBox, configBox, capabilityBox)
  formBody.append(el('div', { class: 'form-section' }, enabledToggle))
  const modal = openModal(isEdit ? `编辑「${account.name}」` : '添加云账号', formBody, footer)

  let saving = false
  async function save(existing: AccountOverview | null): Promise<void> {
    if (saving) return
    const name = nameInput.value.trim()
    if (!name) {
      toast('请填写账号名称', 'warn')
      return
    }
    if (!existing) {
      for (const item of provider.credential_fields) {
        if (item.required && !(credentialValues[item.key] ?? '').trim()) {
          toast(`请填写${item.label}`, 'warn')
          return
        }
      }
    }
    for (const item of provider.config_fields) {
      if (item.kind === 'multi_select') {
        const list = (configValues[item.key] as string[] | undefined) ?? []
        if (list.length === 0) {
          toast(`请至少选择一个${item.label}`, 'warn')
          return
        }
        if (item.max && list.length > item.max) {
          toast(`${item.label}最多选择 ${item.max} 个`, 'warn')
          return
        }
      }
    }

    const enabled = enabledToggle.querySelector('input')?.checked ?? true
    const body = {
      provider: provider.id,
      name,
      credentials: { ...credentialValues },
      config: { ...configValues },
      enabled,
    }
    saving = true
    saveButton.disabled = true
    try {
      let ranJob = false
      if (existing) {
        const updated = await api.updateAccount(existing.id, body)
        if (updated.job_id) {
          toast('配置已保存，正在重新校验凭据', 'ok')
          ranJob = true
          await runJob(
            { job_id: updated.job_id, status: 'pending', job_type: 'verify_account' },
            '凭据校验完成',
          )
        } else {
          toast('已保存', 'ok')
        }
      } else {
        const created = await api.createAccount(body)
        toast('账号已添加，正在校验凭据', 'ok')
        ranJob = true
        await runJob(
          { job_id: created.job_id, status: 'pending', job_type: 'verify_account' },
          '凭据校验完成',
        )
      }
      modal.close()
      // runJob 成功时已自动刷新概览，避免重复拉取
      if (!ranJob) handlers.onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    } finally {
      saving = false
      saveButton.disabled = false
    }
  }
}

/** 能力说明：把这家云支持 / 不支持什么明确写出来。 */
function capabilityNotes(provider: ProviderMeta): HTMLElement[] {
  const caps = provider.capabilities
  const unsupported: string[] = []

  if (!can(caps, 'instance_power')) unsupported.push('不支持开机 / 停机')
  if (!can(caps, 'scheduled_power')) unsupported.push('不支持定时开关机')
  if (!can(caps, 'threshold_stop')) unsupported.push('不支持阈值自动停机')
  if (!can(caps, 'balance_query')) unsupported.push('不提供账户余额查询')
  if (!can(caps, 'spot_keep_alive')) unsupported.push('不支持抢占式实例保活')
  if (!can(caps, 'ip_rotate')) unsupported.push('不支持一键换 IP')
  if (!can(caps, 'instance_delete')) unsupported.push('不支持在控制台删除实例')

  const nodes: HTMLElement[] = []
  if (unsupported.length === 0) {
    nodes.push(
      el('h3', { class: 'form-title', text: '能力' }),
      el('p', { class: 'capability-ok', text: '支持全部自动化能力。' }),
    )
  } else {
    nodes.push(
      el('h3', { class: 'form-title', text: '本厂商不支持' }),
      el(
        'ul',
        { class: 'capability-list' },
        ...unsupported.map((note) => el('li', { text: note })),
      ),
    )
  }
  nodes.push(
    el('p', {
      class: 'field-hint',
      text: `配额口径：${caps.quota_scope === 'account' ? '账号级共享' : '实例级套餐'} · ${caps.period_label}`,
    }),
  )
  return nodes
}
