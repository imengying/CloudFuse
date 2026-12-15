import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

const file = process.argv[2]
if (!file) throw new Error('缺少待校验的文件路径')
console.log(createHash('sha256').update(readFileSync(file)).digest('hex'))
