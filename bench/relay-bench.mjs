#!/usr/bin/env node
/**
 * 网关传输基准 v2 —— 只量中转自身开销。
 *
 * 与 v1 的区别：
 *   - 客户端改用 node:http（undici 自身要 72ms/8MiB，会把中转收益淹掉）
 *   - 增加「直连 origin」对照组，给出本机理论上限，好算中转占比
 *   - 下行/上行/小包三类分别多次取样取最优，避免 GC 噪声
 *
 * 用法: node bench/relay-bench.mjs [--label 名称] [--json 路径]
 */
import http from 'node:http'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { createGatewayServer } from '../src/gateway-server.mjs'
import { createGatewayAgent } from '../src/gateway-agent.mjs'

const silentLogger = { info() {}, warn() {}, error() {}, debug() {}, log() {} }
const APP_KEY = '0123456789abcdef0123456789abcdef'
const BIG = 8 * 1024 * 1024
const ROUNDS = 5

function percentile(sorted, p) {
  if (sorted.length === 0) return 0
  const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return sorted[i]
}

/** 原始 http 请求：返回 { status, bytes, ms, headers } */
function request(url, { method = 'GET', body = null, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = process.hrtime.bigint()
    const req = http.request(url, { method, headers }, (res) => {
      let bytes = 0
      const hdrs = res.headers
      res.on('data', (c) => { bytes += c.length })
      res.on('end', () => {
        const ms = Number(process.hrtime.bigint() - t0) / 1e6
        resolve({ status: res.statusCode, bytes, ms, headers: hdrs })
      })
      res.on('error', reject)
    })
    req.on('error', reject)
    if (body) req.end(body)
    else req.end()
  })
}

async function bestOf(fn, rounds = ROUNDS) {
  let best = null
  for (let i = 0; i < rounds; i += 1) {
    const r = await fn()
    if (!best || r.ms < best.ms) best = r
  }
  return best
}

const mibps = (bytes, ms) => Number((bytes / 1048576 / (ms / 1000)).toFixed(2))

async function main() {
  const argOf = (flag) => {
    const i = process.argv.indexOf(flag)
    return i > 0 ? String(process.argv[i + 1]) : ''
  }
  const label = argOf('--label') || 'run'
  const jsonPath = argOf('--json')

  const dataDir = mkdtempSync(join(tmpdir(), 'quay-bench-'))
  const bigBody = Buffer.alloc(BIG, 0x5a)
  const localSrv = http.createServer((req, res) => {
    if (req.url === '/down') {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': BIG })
      res.end(bigBody)
      return
    }
    if (req.url === '/up' || req.url === '/__dsh/e2e') {
      const keep = req.url === '/__dsh/e2e'
      const n = Number(req.headers['content-length'] || 0)
      const chunks = []
      req.on('data', (c) => { if (keep) chunks.push(c) })
      req.on('end', () => {
        const out = keep ? Buffer.concat(chunks) : Buffer.from(JSON.stringify({ n }))
        res.writeHead(200, {
          'content-type': keep ? 'application/octet-stream' : 'application/json',
          'content-length': out.length,
        })
        res.end(out)
      })
      return
    }
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok')
  })
  await new Promise((r) => localSrv.listen(0, '127.0.0.1', r))
  const localPort = localSrv.address().port
  const origin = `http://127.0.0.1:${localPort}`

  const mails = []
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminPort: null,
    dataDir,
    publicUrl: 'https://bench.local',
    requireAccount: true,
    appLoginKey: APP_KEY,
    sendMail: async (m) => { mails.push(m) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`
  const appHeaders = { 'x-quaybot-app-key': APP_KEY, 'content-type': 'application/json' }

  const result = { label, node: process.version }
  let agent = null
  try {
    // ── 对照组：直连 origin（本机上限）
    const directDown = await bestOf(() => request(`${origin}/down`))
    const directUp = await bestOf(() => request(`${origin}/up`, { method: 'POST', body: Buffer.alloc(BIG, 0x33) }))
    result.direct = { downMiBps: mibps(directDown.bytes, directDown.ms), upMiBps: mibps(BIG, directUp.ms) }

    // ── 建账号 + 起 Agent
    await fetch(`${base}/api/auth/app-send-code`, {
      method: 'POST', headers: appHeaders,
      body: JSON.stringify({ email: 'bench@example.com', purpose: 'register' }),
    })
    const reg = await (await fetch(`${base}/api/auth/app-register`, {
      method: 'POST', headers: appHeaders,
      body: JSON.stringify({
        email: 'bench@example.com', code: mails[0]?.code, password: 'Password1234',
        confirmPassword: 'Password1234', registerDevice: true,
      }),
    })).json()
    const secret = reg?.user?.agentSecret
    if (!secret) throw new Error(`register_failed:${JSON.stringify(reg).slice(0, 200)}`)

    agent = createGatewayAgent({
      gatewayUrl: base,
      hostId: 'bench/remote1',
      secret,
      localPort,
      e2eStrict: false,
      lanes: ['rt', 'bulk'],
      logger: silentLogger,
    })
    agent.start()

    for (let i = 0; i < 200; i += 1) {
      if (hub.describe().agentConns >= 2) break
      await new Promise((r) => setTimeout(r, 25))
    }
    result.agentConns = hub.describe().agentConns
    if (result.agentConns < 2) throw new Error('agent_not_connected')

    const relayDown = `${base}/bench/remote1/down`
    const relayUp = `${base}/bench/remote1/up`
    const relaySmall = `${base}/bench/remote1/__dsh/e2e`

    await request(relaySmall, { method: 'POST', body: Buffer.alloc(1024, 1) })

    const MODE = process.env.BENCH_MODE || 'all'
    // ── 下行
    const down = MODE === 'up' ? { status: 0, bytes: 0, ms: 1, headers: {} } : await bestOf(() => request(relayDown))
    result.down = {
      status: down.status,
      bytes: down.bytes,
      ms: Math.round(down.ms),
      MiBps: mibps(down.bytes, down.ms),
      accel: down.headers['x-accel-buffering'] || '',
      pctOfDirect: Number((mibps(down.bytes, down.ms) / result.direct.downMiBps * 100).toFixed(1)),
    }

    // ── 上行
    const upBody = Buffer.alloc(BIG, 0x33)
    const up = await bestOf(() => request(relayUp, { method: 'POST', body: upBody, headers: { 'content-length': BIG } }))
    result.up = {
      status: up.status,
      bytesSent: BIG,
      ms: Math.round(up.ms),
      MiBps: mibps(BIG, up.ms),
      pctOfDirect: Number((mibps(BIG, up.ms) / result.direct.upMiBps * 100).toFixed(1)),
    }

    // ── 小包延迟（串行 60 次分位）+ 并发吞吐
    {
      const small = Buffer.from('x'.repeat(1024))
      const lat = []
      for (let i = 0; i < 60; i += 1) {
        const r = await request(relaySmall, { method: 'POST', body: small })
        lat.push(r.ms)
      }
      lat.sort((a, b) => a - b)
      const t0 = process.hrtime.bigint()
      const N = 200
      let ok = 0
      await Promise.all(Array.from({ length: N }, async () => {
        const r = await request(relaySmall, { method: 'POST', body: small })
        if (r.status === 200) ok += 1
      }))
      const concMs = Number(process.hrtime.bigint() - t0) / 1e6
      result.small = {
        p50ms: Number(percentile(lat, 50).toFixed(2)),
        p95ms: Number(percentile(lat, 95).toFixed(2)),
        maxMs: Number(lat[lat.length - 1].toFixed(2)),
        conc200Ms: Math.round(concMs),
        conc200Rps: Number((ok / (concMs / 1000)).toFixed(1)),
      }
    }
  } finally {
    try { agent?.stop() } catch {}
    await hub.close()
    await new Promise((r) => localSrv.close(r))
    rmSync(dataDir, { recursive: true, force: true })
  }

  console.log(JSON.stringify(result, null, 2))
  if (jsonPath) writeFileSync(jsonPath, `${JSON.stringify(result, null, 2)}\n`)
}

await main()
