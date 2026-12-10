import { Miniflare } from 'miniflare'
import { resolve } from 'node:path'
import { readFile } from 'node:fs/promises'
const seen: string[] = []
const mf = new Miniflare({
  modules: [
    { type: 'ESModule', path: resolve('build/index.js') },
    { type: 'CompiledWasm', path: resolve('build/index_bg.wasm') },
  ],
  compatibilityDate: '2026-10-01',
  d1Databases: ['DB'],
  queueProducers: { TASKS: 'cloudfuse-tasks' },
  queueConsumers: { 'cloudfuse-tasks': { maxBatchSize: 1, maxBatchTimeout: 0, retryDelay: 1 } },
  bindings: { MASTER_KEY: 'ab'.repeat(32), ADMIN_USERNAME: 'r', ADMIN_PASSWORD: 'p' },
  outboundService: async (req) => {
    const url = new URL(req.url)
    const action = url.searchParams.get('Action') ?? ''
    seen.push(`${url.hostname} ${action}`)
    if (url.hostname.startsWith('cdt.')) return Response.json({ RequestId:'r', TrafficDetails:[{BusinessRegionId:'cn-hangzhou', Traffic: 19_500_000_000}] })
    if (action === 'DescribeInstances') return Response.json({ RequestId:'r', Instances:{Instance:[{InstanceId:'i-fixture',InstanceName:'e',RegionId:'cn-hongkong',Status:'Running',EipAddress:{IpAddress:'1.2.3.4'}}]}})
    if (action === 'StartInstance' || action === 'StopInstance') return Response.json({ RequestId:'r' })
    if (action === 'GetCallerIdentity') return Response.json({ AccountId:'1234' })
    if (url.hostname.startsWith('business.')) return Response.json({ Data:{AvailableAmount:'10',Currency:'CNY'} })
    return new Response('x', { status: 599 })
  },
})
const db = await mf.getD1Database('DB')
for (const s of (await readFile('migrations/0001_init.sql','utf8')).split(';').map(x=>x.trim()).filter(Boolean)) await db.prepare(s).run()
const r = await mf.dispatchFetch('https://x/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'r',password:'p',turnstile_token:''})})
const cookie = (r.headers.get('set-cookie')??'').split(';')[0]
const H = {Cookie:cookie,Origin:'https://x','Content-Type':'application/json'}
const c = await mf.dispatchFetch('https://x/api/v1/accounts',{method:'POST',headers:H,body:JSON.stringify({provider:'aliyun_cdt',name:'a',credentials:{access_key_id:'a',access_key_secret:'b'},config:{site:'china',region_id:'cn-hongkong',instance_id:'i-fixture'},enabled:true})})
const created = await c.json() as any
await new Promise(r=>setTimeout(r,1500))
const rule = await mf.dispatchFetch(`https://x/api/v1/accounts/${created.account_id}/quota-rules`,{method:'PUT',headers:H,body:JSON.stringify({scope:'account',subject:'domestic',label:'domestic',threshold_bytes:19_000_000_000,over_limit_action:'stop_and_notify',alert_enabled:true,dns_enabled:false})})
console.log('rule', rule.status, await rule.text())
const q = await mf.dispatchFetch(`https://x/api/v1/accounts/${created.account_id}/refresh`,{method:'POST',headers:H})
const qj = await q.json() as any
await new Promise(r=>setTimeout(r,2500))
const job = await db.prepare('select status,error_msg from jobs where id=?').bind(qj.job_id).all()
console.log('job', JSON.stringify(job.results))
const usage = await db.prepare('select scope,subject,used_bytes,threshold_fired_period from usage_current').all()
console.log('usage', JSON.stringify(usage.results))
const rules = await db.prepare('select scope,subject,threshold_bytes,over_limit_action,alert_enabled from quota_rules').all()
console.log('rules', JSON.stringify(rules.results))
const ev = await db.prepare('select kind,detail from event_logs').all()
console.log('events', JSON.stringify(ev.results))
console.log('outbound', [...new Set(seen)])
await mf.dispose()
