/**
 * 区域配额面板。
 * ============================================================================
 * 展示 Lightsail 各区域的 vCPU 上限与静态 IP 上限，以及当前实际占用。
 *
 * 配额值可能查不到（新账号或受限账号没有可调整配额），这时显示「未知」
 * 而不是 0 —— 0 会被误读成「额度用完了」，从而引发不必要的清理操作。
 */

import { el } from '@/lib/dom'
import { api, type AccountOverview, type RegionQuota } from '@/api/client'
import { openModal, ghostButton } from '@/components/Modal'
import { toast } from '@/lib/store'

/** 占用条：用完时变危险色，提醒用户该清理了。 */
function usageBar(used: number, quota: number | null): HTMLElement {
  if (quota === null || quota <= 0) {
    return el('div', { class: 'quota-meter' }, el('div', { class: 'quota-meter-fill tone-neutral' }))
  }
  const percent = Math.min(100, (used / quota) * 100)
  const tone = percent >= 100 ? 'danger' : percent >= 80 ? 'warn' : 'ok'
  return el(
    'div',
    { class: 'quota-meter' },
    el('div', {
      class: `quota-meter-fill tone-${tone}`,
      style: `width: ${percent.toFixed(1)}%`,
    }),
  )
}

function regionBlock(item: RegionQuota): HTMLElement {
  if (item.error) {
    return el(
      'section',
      { class: 'quota-region' },
      el('h3', { class: 'quota-region-name', text: item.region }),
      el('p', { class: 'quota-error', text: `查询失败：${item.error}` }),
    )
  }

  const ipQuota = item.static_ip_quota
  const ipFull = ipQuota !== null && ipQuota > 0 && item.static_ip_used >= ipQuota

  return el(
    'section',
    { class: 'quota-region' },
    el('h3', { class: 'quota-region-name', text: item.region }),
    el(
      'div',
      { class: 'quota-metric' },
      el('span', { class: 'quota-metric-label', text: 'vCPU 档位' }),
      el('strong', {
        class: 'quota-metric-value',
        text: item.vcpu_tier ?? '未知',
        ...(item.vcpu_quota === null
          ? { 'data-tip': '该账号查不到可调整的 vCPU 配额' }
          : {}),
      }),
      el('span', {
        class: 'quota-metric-note',
        text: `实例 ${item.instance_count} 台`,
      }),
    ),
    el(
      'div',
      { class: 'quota-metric' },
      el('span', { class: 'quota-metric-label', text: '静态 IP' }),
      el('strong', {
        class: 'quota-metric-value',
        text: ipQuota === null ? `${item.static_ip_used} / 未知` : `${item.static_ip_used} / ${ipQuota}`,
      }),
      usageBar(item.static_ip_used, ipQuota),
      el('span', {
        class: `quota-metric-note ${ipFull ? 'text-danger' : ''}`,
        text: ipFull
          ? '已用满，分配新 IP 会失败'
          : item.static_ip_unattached > 0
            ? `其中 ${item.static_ip_unattached} 个未绑定（仍在计费）`
            : `已绑定 ${item.static_ip_attached} 个`,
      }),
    ),
  )
}

/** 打开配额面板。数据按需拉取，不进概览接口。 */
export function openQuotas(account: AccountOverview): void {
  const body = el('div', { class: 'quota-panel' }, el('p', { class: 'text-muted', text: '正在查询…' }))
  // footer 的关闭按钮要回调 openModal 的返回值，而它此刻还没构造完。
  // 用一个可空的 holder 转一圈，比把 close 声明成 let 更清楚谁先谁后。
  const holder: { close: () => void } = { close: () => {} }
  holder.close = openModal(
    `区域配额 · ${account.name}`,
    body,
    ghostButton('关闭', () => holder.close()),
  ).close

  void api
    .quotas(account.id)
    .then((items) => {
      body.replaceChildren()
      if (items.length === 0) {
        body.append(el('p', { class: 'text-muted', text: '该账号没有配置任何区域。' }))
        return
      }
      for (const item of items) body.append(regionBlock(item))
    })
    .catch((error: unknown) => {
      body.replaceChildren(
        el('p', {
          class: 'quota-error',
          text: `查询失败：${error instanceof Error ? error.message : String(error)}`,
        }),
      )
      toast('配额查询失败', 'danger')
    })
}
