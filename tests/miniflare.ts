import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { Miniflare, Response as WorkerResponse, type Request } from 'miniflare'

export function testWorker(
  credentials: { MASTER_KEY: string; ADMIN_USERNAME: string; ADMIN_PASSWORD: string },
  handler: (request: Request) => Promise<Response>,
): Miniflare {
  const root = resolve(import.meta.dirname, '../build')
  const name = 'cloudfuse-tasks'
  return new Miniflare({
    workers: [{
      config: {
        name: 'cloudfuse',
        compatibilityDate: '2026-10-01',
        compatibilityFlags: ['no_nodejs_global_timers', 'global_fetch_strictly_public'],
        manifest: {
          mainModule: 'index.js',
          modulesRoot: root,
          modules: {
            'index.js': { type: 'esm', contents: readFileSync(resolve(root, 'index.js'), 'utf8') },
            'index_bg.wasm': { type: 'wasm', contents: new Uint8Array(readFileSync(resolve(root, 'index_bg.wasm'))) },
          },
        },
        env: {
          DB: { type: 'd1', id: 'cloudfuse-test' },
          TASKS: { type: 'queue', name },
          MASTER_KEY: { type: 'text', value: credentials.MASTER_KEY },
          ADMIN_USERNAME: { type: 'text', value: credentials.ADMIN_USERNAME },
          ADMIN_PASSWORD: { type: 'text', value: credentials.ADMIN_PASSWORD },
        },
        triggers: [{ type: 'queue', name, maxBatchSize: 1, maxBatchTimeout: 0, retryDelay: 1, maxRetries: 2 }],
      },
      dev: {
        outboundService: {
          type: 'fetcher',
          async handler(request) {
            const response = await handler(request)
            return new WorkerResponse(await response.arrayBuffer(), {
              status: response.status, headers: Object.fromEntries(response.headers),
            })
          },
        },
      },
    }],
  })
}
