// Bun 和项目依赖安装前由 Node 执行，标准输出仅供构建脚本读取版本号。
import { readFileSync } from 'node:fs'
import pkg from '../package.json' with { type: 'json' }

const expected = readFileSync(new URL('../.node-version', import.meta.url), 'utf8').trim()
if (process.versions.node !== expected) {
  console.error('需要 Node %s，当前 %s。请检查构建变量 NODE_VERSION', expected, process.versions.node)
  process.exit(1)
}

const match = /^bun@(\d+\.\d+\.\d+)$/.exec(pkg.packageManager)
if (!match) throw new Error('packageManager 需要指定精确的 Bun 版本')
console.log(match[1])
