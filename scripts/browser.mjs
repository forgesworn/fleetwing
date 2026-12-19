// Playwright fixture with a synthetic origin. No live server or outside requests.
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync } from 'node:fs'
const { chromium } = createRequire(import.meta.url)('playwright')
const browser = await chromium.launch()
try {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  const headers = {
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Opener-Policy': 'same-origin'
  }
  const files = new Map([
    ['/webcrypto.mjs', ['text/javascript', readFileSync('scripts/webcrypto.mjs')]],
    ['/forgesworn_sframe.js', ['text/javascript', readFileSync('target/web/forgesworn_sframe.js')]],
    ['/subtle.js', ['text/javascript', readFileSync('target/web/subtle.js')]],
    ['/forgesworn_sframe_bg.wasm', ['application/wasm', readFileSync('target/web/forgesworn_sframe_bg.wasm')]],
    ['/receiver.js', ['text/javascript', readFileSync('scripts/receiver.js')]],
    ['/', ['text/html', '<!doctype html><title>SFrame smoke test</title>']]
  ])
  await context.route('**/*', route => {
    const url = new URL(route.request().url())
    if (url.origin !== 'https://sframe.invalid' || !files.has(url.pathname)) return route.abort()
    const [contentType, body] = files.get(url.pathname)
    return route.fulfill({ status: 200, contentType, headers, body })
  })
  const page = await context.newPage()
  await page.goto('https://sframe.invalid/')
  const report = await page.evaluate(async () => {
    const { default: init, FrameSender } = await import('/forgesworn_sframe.js')
    const { SubtleSender } = await import('/subtle.js')
    await init()
    const results = []
    const quantum = 1000 / 60
    const viewers = 10
    const count = 600
    const stats = arr => {
      const sorted = [...arr].sort((a,b) => a-b)
      return [50,95,99,100].map(p => +sorted[Math.ceil(sorted.length*p/100)-1].toFixed(3))
    }
    const {makeFixture} = await import('/webcrypto.mjs')
    for (const backend of ['wasm','hybrid','webcrypto']) for (const signed of [false,true]) {
      const key = crypto.getRandomValues(new Uint8Array(32))
      const args = [4, 291n, key]
      const scope = [crypto.getRandomValues(new Uint8Array(32)), 1n, crypto.getRandomValues(new Uint8Array(16))]
      const meta = new Uint8Array(16).fill(0x45)
      let tx = null, pair = null, publicKey = null, sealWeb = null
      if (backend === 'wasm') {
        tx = signed
          ? FrameSender.signed(...args, ...scope, crypto.getRandomValues(new Uint8Array(32)))
          : new FrameSender(...args)
        if (signed) publicKey = tx.public_key()
      } else if (backend === 'hybrid') {
        tx = signed
          ? await SubtleSender.signed(...args, ...scope, crypto.getRandomValues(new Uint8Array(32)))
          : await SubtleSender.create(...args)
        if (signed) publicKey = tx.public_key()
      } else {
        pair = signed ? await crypto.subtle.generateKey('Ed25519',false,['sign','verify']) : null
        publicKey = pair ? new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)) : null
      }
      const rxArgs = signed ? [...args, ...scope, publicKey] : args
      if (backend === 'webcrypto') sealWeb = await makeFixture(rxArgs,meta,'encrypt',pair?.privateKey)
      const workers = Array.from({ length: viewers }, () => new Worker('/receiver.js', { type:'module' }))
      const finish = Array.from({length:count}, () => Promise.withResolvers())
      const pending = new Array(count).fill(viewers)
      const start = [], sent = [], seal = [], open = [], all = [], large = []
      const timeout = setTimeout(() => finish.forEach(f=>f.reject(Error('Worker timeout'))),30000)
      const ready = workers.map(w => new Promise((resolve,reject) => {
        w.onerror = e => {
          const err = Error(e.message)
          reject(err)
          for (const f of finish) f.reject(err)
        }
        w.onmessage = ({data}) => {
          if (data === 'ready') { resolve(); return }
          if (data.error) {
            reject(Error(data.error))
            for (const f of finish) f.reject(Error(data.error))
            return
          }
          const {id, elapsed} = data
          open.push(elapsed)
          if (--pending[id] === 0) {
            all[id] = performance.now() - start[id]
            if (id%120 === 0) large.push(all[id])
            finish[id].resolve()
          }
        }
        w.postMessage({ backend, signed, args: rxArgs, meta })
      }))
      const done = Promise.all(finish.map(f => f.promise))
      await Promise.race([Promise.all(ready),done])
      const initial = performance.now()
      for (let id=0; id<count; ++id) {
        const delay = initial + id*quantum - performance.now()
        if (delay>0) await new Promise(resolve => setTimeout(resolve,delay))
        const bytes = new Uint8Array(id%120 === 0 ? 131072 : 16384).fill(id%251)
        start[id] = performance.now()
        const wire = backend === 'wasm' ? tx.seal(bytes, meta)
          : backend === 'hybrid' ? await tx.seal(bytes, meta)
          : await sealWeb(bytes)
        seal.push(performance.now() - start[id])
        for (const w of workers) w.postMessage({id,wire})
        sent.push(performance.now() - start[id])
      }
      await done
      clearTimeout(timeout)
      results.push({ backend, signed, frames: count, viewers, receipts: open.length,
        wall_ms: +(performance.now()-initial).toFixed(3),
        seal_ms: stats(seal), seal_and_post_ms: stats(sent), open_ms: stats(open),
        all_receipts_ms: stats(all), keyframe_all_ms: large.map(v=>+v.toFixed(3)),
        all_receipts_over_interval: all.filter(v=>v>quantum).length,
        missed_schedule_deadline: all.filter((v,i)=>start[i]+v>initial+(i+1)*quantum).length })
      workers.forEach(w=>w.terminate())
      tx?.free()
    }
    return {crossOriginIsolated, quantiles: [50,95,99,100], results}
  })
  const json = JSON.stringify({ chromium: browser.version(), ...report }, null, 2)
  writeFileSync('target/browser.json', json+'\n')
  console.log(json)
} finally {
  await browser.close()
}
