#!/usr/bin/env bun
/**
 * 包体积闸门
 * ============================================================================
 * 平台上限是「未压缩 Worker 包体 64 MiB」，但那只是硬性红线；真正会失控的是
 * Wasm 本身。这里额外锁住三项，让每次依赖变更都被量出来：
 *
 *   1. build/index_bg.wasm 原始大小   ≤ WASM_MAX_BYTES
 *   2. 同上 gzip 后                    ≤ WASM_GZIP_MAX_BYTES
 *   3. web/dist 首屏 JS（不含 echarts / icons 分包）gzip 后 ≤ WEB_FIRST_SCREEN_MAX_BYTES
 *
 * 超限直接失败。上限按首次构建实测值下调 10~15% 锁定，避免无感膨胀。
 */

import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { gzipSync } from 'node:zlib'

/**
 * Wasm 原始体积上限（含多云 Provider、croner、AES-GCM）。
 *
 * 2026-12 实测 1374.6 KiB（移除 blake3、Service Quotas 之后），
 * 按上浮约 12% 锁定为 1540 KiB。
 */
const WASM_MAX_BYTES = 1540 * 1024
/**
 * Wasm gzip 后上限（Workers 按未压缩计入配额，但传输与冷启动看这个）。
 *
 * 2026-12 实测 481.3 KiB，按上浮约 12% 锁定为 540 KiB。
 */
const WASM_GZIP_MAX_BYTES = 540 * 1024
/**
 * 首屏 JS 上限（ECharts 与图标是动态分包，不计入）。
 *
 * 2026-12 实测 20.5 KiB，按上浮约 15% 锁定为 24 KiB。
 */
const WEB_FIRST_SCREEN_MAX_BYTES = 24 * 1024
/** 平台硬上限：未压缩 Worker 包体。 */
const WORKER_BUNDLE_MAX_BYTES = 64 * 1024 * 1024

const kib = (bytes: number): string => `${(bytes / 1024).toFixed(1)} KiB`
const mib = (bytes: number): string => `${(bytes / 1024 / 1024).toFixed(2)} MiB`

const failures: string[] = []
const report = (label: string, bytes: number, max: number): void => {
  const pass = bytes <= max
  console.log(`${pass ? '✔' : '✘'} ${label}：${mib(bytes)} / 上限 ${mib(max)}`)
  if (!pass) failures.push(label)
}

// ---------------------------------------------------------------------------
// 1. Wasm 本体
// ---------------------------------------------------------------------------
const wasmPaths = ['build/index_bg.wasm', 'build/worker/index_bg.wasm']
const wasmPath = wasmPaths.find((path) => existsSync(path))
if (!wasmPath) {
  console.error('✘ 找不到构建产物 Wasm，请先运行 bun run build:worker')
  process.exit(1)
}
const wasm = readFileSync(wasmPath)
report(`Wasm 原始体积（${wasmPath}）`, wasm.byteLength, WASM_MAX_BYTES)
report('Wasm gzip 体积', gzipSync(wasm, { level: 9 }).byteLength, WASM_GZIP_MAX_BYTES)

// ---------------------------------------------------------------------------
// 2. 前端首屏
// ---------------------------------------------------------------------------
const assets = 'web/dist/assets'
if (existsSync(assets)) {
  const firstScreen = readdirSync(assets)
    .filter((name) => name.endsWith('.js'))
    // 动态分包不参与首屏预算
    .filter((name) => !/^(echarts|icons)[-.A-Za-z0-9]*\.js$/.test(name))
    .map((name) => gzipSync(readFileSync(join(assets, name)), { level: 9 }).byteLength)
    .reduce((total, bytes) => total + bytes, 0)
  if (firstScreen > 0) report('前端首屏 JS gzip', firstScreen, WEB_FIRST_SCREEN_MAX_BYTES)
} else {
  console.log('· 跳过前端首屏检查（web/dist/assets 不存在）')
}

// ---------------------------------------------------------------------------
// 3. Worker 打包目录（平台硬上限）
// ---------------------------------------------------------------------------
function directorySize(path: string): number {
  return readdirSync(path, { withFileTypes: true }).reduce((total, entry) => {
    const file = join(path, entry.name)
    // source map 与 Wrangler 生成的说明不属于执行包体
    if (entry.name.endsWith('.map') || entry.name === 'README.md') return total
    return total + (entry.isDirectory() ? directorySize(file) : statSync(file).size)
  }, 0)
}

const outdir = mkdtempSync(join(tmpdir(), 'cloudfuse-bundle-'))
try {
  const result = spawnSync('bun', ['x', 'wrangler', 'deploy', '--dry-run', '--outdir', outdir], {
    stdio: 'inherit',
  })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('Worker 打包校验失败')
  report(`Worker 包体（${relative(process.cwd(), outdir) || outdir}）`, directorySize(outdir), WORKER_BUNDLE_MAX_BYTES)
} finally {
  rmSync(outdir, { recursive: true, force: true })
}

if (failures.length > 0) {
  console.error(`\n包体积超限：${failures.join('、')}`)
  process.exit(1)
}
console.log(`\n包体积校验通过（Wasm ${kib(wasm.byteLength)}）`)
