import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { createGatewayServer, decodeBinFrame, encodeBinFrame, resolveInboundHost as resolveNodeInboundHost } from '../src/gateway-server.mjs'
import { createGatewayAgent, isAgentAllowedStrictHttpPath, isAgentAllowedStrictWsPath } from '../src/gateway-agent.mjs'
import { acceptUpgrade, connectWebSocket, encodeFrame, FrameParser, OPCODE } from '../src/ws.mjs'
import { HubAccountStore, validateAccountPassword, emailPrefixToSlugBase } from '../src/hub-accounts.mjs'
import { ClientDeviceIdentity, HostIdentityStore, parsePairingFragment } from '../src/e2ee-identity.mjs'
import { DshHub, resolveInboundHost } from '../workers/gateway-worker.js'

const silentLogger = { info() {}, warn() {}, error() {}, debug() {} }

async function startFakeRelay() {
  const server = http.createServer((req, res) => {
    if (req.url === '/__dsh/health') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, service: 'dsh-remote' }))
      return
    }
    if (req.url === '/echo' && req.method === 'POST') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ bodyLen: Buffer.concat(chunks).length }))
      })
      return
    }
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok')
  })
  server.on('upgrade', (req, socket, head) => {
    const ws = acceptUpgrade(req, socket, head)
    if (!ws) return
    ws.on('message', (payload, isText) => {
      if (isText) ws.sendText(`echo:${payload.toString('utf8')}`)
      else ws.sendBinary(payload)
    })
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  return {
    port: server.address().port,
    close: () => new Promise((r) => server.close(r)),
  }
}

test('QuayRemote 独立中转服务：账号注册/找回、密码策略(至少9位+字母数字)、Turnstile、双泳道转发与管理面板', async () => {
  assert.equal(validateAccountPassword('abc12345').ok, false)
  assert.equal(validateAccountPassword('abc123456').ok, true)
  assert.equal(validateAccountPassword('abcdefghi').ok, false)
  assert.equal(validateAccountPassword('123456789').ok, false)
  assert.equal(emailPrefixToSlugBase('Alice@example.com'), 'alice')

  const dataDir = mkdtempSync(join(tmpdir(), 'quayremote-test-'))
  const relay = await startFakeRelay()
  const sentEmails = []
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminHost: '127.0.0.1',
    adminPort: 0,
    adminMaxFailures: 5,
    dataDir,
    publicUrl: 'https://quaybot.cc.cd',
    requireAccount: true,
    turnstileSitekey: '0x4TEST_KEY',
    turnstileSecret: '0x4TEST_SECRET',
    turnstileVerifier: async ({ token }) => (token === 'ok-token'
      ? { ok: true }
      : { ok: false, error: 'turnstile_failed', message: '人机验证失败' }),
    adminPassword: 'UnitTestAdminPassword99',
    sendMail: async (mail) => { sentEmails.push(mail) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`
  const adminBase = `http://127.0.0.1:${addr.adminAddress.port}`
  let agent = null

  try {
    // 1) 未注册节点拒绝接入
    await assert.rejects(
      () => connectWebSocket(`${base.replace('http:', 'ws:')}/agent/ghost`, {
        headers: { 'X-Agent-Secret': '0123456789abcdef0123456789abcdef' },
      }),
      (err) => /\b403\b/.test(String(err?.message ?? err)),
    )

    // 2) 发送验证码并注册
    const codeRes = await fetch(`${base}/api/auth/send-code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', purpose: 'register' }),
    })
    assert.equal(codeRes.status, 200)
    const regCode = sentEmails[0].code

    const regRes = await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': '203.0.113.8' },
      body: JSON.stringify({
        email: 'alice@example.com',
        code: regCode,
        password: 'Pass12345',
        confirmPassword: 'Pass12345',
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(regRes.status, 201)
    const reg = await regRes.json()
    assert.equal(reg.user.slug, 'alice')
    assert.equal(reg.user.publicUrl, 'https://quaybot.cc.cd/alice/remote1')
    assert.equal(reg.user.accountUrl, 'https://quaybot.cc.cd/alice')

    // 3) Agent 双泳道连入并验证 HTTP + WS 透传与流量遥测
    agent = createGatewayAgent({
      gatewayUrl: base,
      hostId: reg.user.slug,
      secret: reg.user.agentSecret,
      localPort: relay.port,
      e2eStrict: false,
      logger: silentLogger,
    })
    agent.start()
    for (let i = 0; i < 40; i += 1) {
      if (hub.describe().agentConns >= 2) break
      await new Promise((r) => setTimeout(r, 50))
    }
    assert.ok(hub.describe().agentConns >= 2)

    const echo = await fetch(`${base}/alice/echo`, {
      method: 'POST',
      headers: { 'x-real-ip': '198.51.100.9' },
      body: Buffer.alloc(2048, 0x41),
    })
    assert.equal(echo.status, 200)
    assert.equal((await echo.json()).bodyLen, 2048)

    // 4) 主端口彻底移除管理面板，管理面板仅在独立端口可访问
    const homeHtml = await (await fetch(`${base}/`, { headers: { accept: 'text/html' } })).text()
    assert.equal(homeHtml.includes('/admin'), false, 'main portal must not expose /admin link')
    assert.equal((await fetch(`${base}/admin`)).status, 404)
    assert.equal((await fetch(`${base}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'UnitTestAdminPassword99' }),
    })).status, 404)
    assert.equal((await fetch(`${adminBase}/`, { headers: { accept: 'text/html' } })).status, 200)

    // 4b) 管理面板防暴力破解：单个 IP 连续错误 5 次即封禁该 IP（且持久化）
    for (let attempt = 1; attempt <= 4; attempt += 1) {
      const bad = await fetch(`${adminBase}/api/admin/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-real-ip': '198.51.100.77' },
        body: JSON.stringify({ password: `wrong-${attempt}` }),
      })
      assert.equal(bad.status, 401)
      const body = await bad.json()
      assert.equal(body.failures, attempt)
      assert.equal(body.remaining, 5 - attempt)
    }
    const fifth = await fetch(`${adminBase}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': '198.51.100.77' },
      body: JSON.stringify({ password: 'wrong-5' }),
    })
    assert.equal(fifth.status, 403)
    assert.equal((await fifth.json()).error, 'ip_banned')

    // 封禁后即使使用正确密码，也一律拒绝 403 ip_banned，页面同样 403
    const bannedCorrect = await fetch(`${adminBase}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': '198.51.100.77' },
      body: JSON.stringify({ password: 'UnitTestAdminPassword99' }),
    })
    assert.equal(bannedCorrect.status, 403)
    assert.equal((await bannedCorrect.json()).error, 'ip_banned')
    assert.equal((await fetch(`${adminBase}/`, { headers: { 'x-real-ip': '198.51.100.77', accept: 'text/html' } })).status, 403)

    // 验证封禁持久化到磁盘（重启后重新加载仍保持封禁）
    const reloadedStore = new HubAccountStore({ dataDir, adminPassword: 'UnitTestAdminPassword99', logger: silentLogger })
    assert.ok(reloadedStore.isAdminIpBanned('198.51.100.77'))

    // 4c) 未封禁 IP 正常登录独立管理面板、查看统计并解封指定 IP
    const loginAdmin = await fetch(`${adminBase}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': '203.0.113.10' },
      body: JSON.stringify({ password: 'UnitTestAdminPassword99' }),
    })
    assert.equal(loginAdmin.status, 200)
    const adminCookie = (loginAdmin.headers.getSetCookie?.()[0] || '').split(';')[0]
    const overview = await (await fetch(`${adminBase}/api/admin/overview`, {
      headers: { cookie: adminCookie, 'x-real-ip': '203.0.113.10' },
    })).json()
    assert.equal(overview.summary.totalUsers, 1)
    assert.equal(overview.summary.onlineHosts, 1)
    assert.ok(overview.summary.totalBytesUp >= 2048)
    assert.equal(overview.users[0].assignedUrl, 'https://quaybot.cc.cd/alice')

    const bansBefore = await (await fetch(`${adminBase}/api/admin/bans`, {
      headers: { cookie: adminCookie, 'x-real-ip': '203.0.113.10' },
    })).json()
    assert.equal(bansBefore.bans.length, 1)
    assert.equal(bansBefore.bans[0].ip, '198.51.100.77')

    const unbanRes = await fetch(`${adminBase}/api/admin/bans/unban`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: adminCookie, 'x-real-ip': '203.0.113.10' },
      body: JSON.stringify({ ip: '198.51.100.77' }),
    })
    assert.equal(unbanRes.status, 200)
    assert.equal((await unbanRes.json()).removed, true)
    assert.equal((await fetch(`${adminBase}/`, { headers: { 'x-real-ip': '198.51.100.77', accept: 'text/html' } })).status, 200)

    // 5) 严格零知识模式：Agent 上报 e2eStrict=true 后，自建枢纽边缘直接 403 拦截明文通道（不转发给 relay）
    agent.stop()
    agent = createGatewayAgent({
      gatewayUrl: base,
      hostId: reg.user.slug,
      secret: reg.user.agentSecret,
      localPort: relay.port,
      e2eStrict: true,
      logger: silentLogger,
    })
    agent.start()
    for (let i = 0; i < 40; i += 1) {
      const h = await fetch(`${base}/alice/__dsh/health`)
      if (h.status === 200) break
      await new Promise((r) => setTimeout(r, 50))
    }
    const edgeBlockedPw = await fetch(`${base}/alice/__dsh/connect?password=secret`)
    assert.equal(edgeBlockedPw.status, 403)
    assert.equal((await edgeBlockedPw.json()).error, 'e2e_strict_required')
    const edgeBlockedToken = await fetch(`${base}/alice/?token=secret`)
    assert.equal(edgeBlockedToken.status, 403)
    assert.equal((await edgeBlockedToken.json()).error, 'e2e_strict_required')
    const edgeBlockedApi = await fetch(`${base}/alice/api/status`)
    assert.equal(edgeBlockedApi.status, 403)
    assert.equal((await edgeBlockedApi.json()).error, 'e2e_strict_required')
    // 严格模式下 HTML 放行（宿主机自己的零知识解锁页 = E2EE v2 前端壳），明文业务接口仍 403
    const entryPage = await fetch(`${base}/alice`, { headers: { accept: 'text/html' } })
    assert.equal(entryPage.status, 200)
    assert.equal((await entryPage.text()).trim(), 'ok')
    const entryDevicePage = await fetch(`${base}/alice/remote1`, { headers: { accept: 'text/html' } })
    assert.equal(entryDevicePage.status, 200)
    const entryApi = await fetch(`${base}/alice/api/status`, { headers: { accept: 'application/json' } })
    assert.equal(entryApi.status, 403)
    assert.equal((await entryApi.json()).error, 'e2e_strict_required')
    const entryStatic = await fetch(`${base}/alice/assets/app.js`, { headers: { accept: '*/*' } })
    assert.equal(entryStatic.status, 200)

    // v2 端到端握手入口只交换临时公钥，严格模式下必须放行，否则旧客户端无法建立 E2EE 通道
    const edgeHandshake = await fetch(`${base}/alice/__dsh/handshake`)
    assert.equal(edgeHandshake.status, 200)
    const edgeHandshakeDevice = await fetch(`${base}/alice/remote1/__dsh/handshake`)
    assert.equal(edgeHandshakeDevice.status, 200)
    const edgeHandshakeSecret = await fetch(`${base}/alice/__dsh/handshake?password=leak`)
    assert.equal(edgeHandshakeSecret.status, 403)
    // 严格模式下 /__dsh/connect（明文解锁页）一律拒绝：边缘先拦，Agent 本地也拦
    const agentBlockedHtml = await fetch(`${base}/alice/__dsh/connect`, { headers: { accept: 'text/html' } })
    assert.equal(agentBlockedHtml.status, 403)
    assert.ok(['e2e_strict_required', 'e2e_strict_agent_blocked'].includes((await agentBlockedHtml.json()).error))

    // 显式开启 allowConnectHtml=true 兼容旧版浏览器解锁页时，无密码 GET /__dsh/connect 放行
    agent.stop()
    agent = createGatewayAgent({
      gatewayUrl: base,
      hostId: reg.user.slug,
      secret: reg.user.agentSecret,
      localPort: relay.port,
      e2eStrict: true,
      allowConnectHtml: true,
      logger: silentLogger,
    })
    agent.start()
    for (let i = 0; i < 40; i += 1) {
      const h = await fetch(`${base}/alice/__dsh/health`)
      if (h.status === 200) break
      await new Promise((r) => setTimeout(r, 50))
    }
    // 严格模式下边缘仍拒绝明文 connect（allowConnectHtml 只在非严格模式生效）
    const unlockHtml = await fetch(`${base}/alice/__dsh/connect`, { headers: { accept: 'text/html' } })
    assert.equal(unlockHtml.status, 403)
  } finally {
    try { agent?.stop() } catch {}
    await hub.close()
    await relay.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('Cloudflare Workers resolveInboundHost 与 DshHub 双泳道/严格零知识边缘隔离', async () => {
  const mkReq = (url, headers = {}) => ({ url, headers: new Headers(headers) })
  assert.deepEqual(
    resolveInboundHost(mkReq('https://dsh-gateway.example.workers.dev/h1234567890abcdef/__dsh/health'), new URL('https://dsh-gateway.example.workers.dev/h1234567890abcdef/__dsh/health')),
    { hostId: 'h1234567890abcdef', stripHostPrefix: true, setHostCookie: true },
  )
  assert.equal(
    resolveInboundHost(mkReq('https://dsh-gateway.example.workers.dev/api/remote.mux'), new URL('https://dsh-gateway.example.workers.dev/api/remote.mux')),
    null,
  )
  assert.deepEqual(
    resolveInboundHost(mkReq('https://h1234567890abcdef.gw.example.com/api/status'), new URL('https://h1234567890abcdef.gw.example.com/api/status')),
    { hostId: 'h1234567890abcdef', stripHostPrefix: false, setHostCookie: false },
  )

  const sentToAgent = []
  let attachment = { role: 'agent', hostId: 'hdddddddddddddddd', protoVer: 2, e2eMode: 'strict' }
  const fakeAgentWs = {
    deserializeAttachment: () => attachment,
    serializeAttachment: (next) => { attachment = next },
    send: (msg) => sentToAgent.push(msg),
    close: () => {},
  }
  const hub = new DshHub({ storage: new Map(), getWebSockets: (tag) => (tag === 'agent' ? [fakeAgentWs] : []) })
  const makeReq = (path) => new Request(`https://hdddddddddddddddd.mibaot.us.ci${path}`, {
    headers: { 'x-dsh-internal-host-id': 'hdddddddddddddddd' },
  })
  for (const blockedPath of ['/__dsh/connect', '/__dsh/connect?password=plain', '/?token=abc', '/api/remote.mux', '/botmode/api/state', '/gw/healthz']) {
    const res = await hub.fetch(makeReq(blockedPath))
    assert.equal(res.status, 403)
    assert.equal((await res.json()).error, 'e2e_strict_required')
  }
  // 浏览器带明文 ?password= 即便 Accept: text/html 也必须在边缘 403 拦截
  const blockedHtmlPw = await hub.fetch(new Request('https://hdddddddddddddddd.mibaot.us.ci/__dsh/connect?password=plain', {
    headers: { 'x-dsh-internal-host-id': 'hdddddddddddddddd', accept: 'text/html' },
  }))
  assert.equal(blockedHtmlPw.status, 403)
  assert.equal((await blockedHtmlPw.json()).error, 'e2e_strict_required')
  assert.equal(sentToAgent.length, 0)
})


test('零知识安全加固：无明文 agentSecret 落盘、密钥轮换踢下线、密码隔离与 CSP/postMessage/CORS/可信反代校验', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'quayremote-sec-'))
  const sentEmails = []
  const relay = await startFakeRelay()
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminHost: '127.0.0.1',
    adminPort: 0,
    adminMaxFailures: 2,
    dataDir,
    publicUrl: 'https://quaybot.cc.cd',
    requireAccount: true,
    randomSlug: true,
    blindRelayOnly: true,
    trustedProxyIps: [], // 模拟非反向代理直连场景：严禁信任伪造的 X-Real-IP
    authEmbedAllowedOrigins: ['http://127.0.0.1:44691'],
    corsAllowedOrigins: ['https://client.dsh.example'],
    turnstileVerifier: async () => ({ ok: true }),
    adminPassword: 'StrongAdminPassword99',
    sendMail: async (mail) => { sentEmails.push(mail) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`
  const adminBase = `http://127.0.0.1:${addr.adminAddress.port}`
  let agent = null

  try {
    // 1) /auth 页面密码隔离 + CSP frame-ancestors + 受限 postMessage targetOrigin
    const authRes = await fetch(`${base}/auth`)
    assert.equal(authRes.status, 200)
    assert.equal(authRes.headers.get('x-frame-options'), 'DENY')
    assert.equal(authRes.headers.get('content-security-policy'), "frame-ancestors 'none'")
    const authHtml = await authRes.text()
    assert.equal(authHtml.includes("postMessage(payload, '*')"), false)
    assert.equal(authHtml.includes('连接密码默认同步为账号登录密码'), false)

    // 恶意源嵌入 /auth?embed=1&parentOrigin=https://evil.example 不得下发 targetOrigin
    const evilEmbedRes = await fetch(`${base}/auth?embed=1&parentOrigin=https://evil.example`)
    const evilEmbedHtml = await evilEmbedRes.text()
    assert.equal(evilEmbedHtml.includes('"targetOrigin":""'), true)
    assert.equal(evilEmbedRes.headers.get('content-security-policy'), 'frame-ancestors http://127.0.0.1:44691')

    // 白名单源嵌入 /auth?embed=1&parentOrigin=http://127.0.0.1:44691 精准匹配 targetOrigin
    const okEmbedRes = await fetch(`${base}/auth?embed=1&parentOrigin=http://127.0.0.1:44691`)
    const okEmbedHtml = await okEmbedRes.text()
    assert.equal(okEmbedHtml.includes('"targetOrigin":"http://127.0.0.1:44691"'), true)

    // 2) 注册分配高熵不可枚举随机路径，且 accounts.json 中绝对不含明文 agentSecret
    await fetch(`${base}/api/auth/send-code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'bob@example.com', purpose: 'register' }),
    })
    const reg = await (await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'bob@example.com',
        code: sentEmails[0].code,
        password: 'HubOnlyPass12345',
        confirmPassword: 'HubOnlyPass12345',
        turnstileToken: 'ok',
      }),
    })).json()
    assert.equal(reg.ok, true)
    assert.match(reg.user.slug, /^h[0-9a-f]{32}$/)
    assert.ok(reg.user.agentSecret && reg.user.agentSecret.length === 64)

    const diskAccounts = JSON.parse(readFileSync(join(dataDir, 'accounts.json'), 'utf8'))
    assert.equal(diskAccounts.users[0].agentSecret, undefined, 'accounts.json 严禁存储明文 agentSecret')
    assert.ok(diskAccounts.users[0].agentSecretHash)

    // 3) 兼容清洗旧版遗留明文 agentSecret：写入旧格式再重载应自动清除磁盘明文
    const legacyDir = mkdtempSync(join(tmpdir(), 'quayremote-legacy-'))
    try {
      writeFileSync(join(legacyDir, 'accounts.json'), JSON.stringify({
        version: 1,
        users: [{
          email: 'old@example.com',
          slug: 'olduser',
          passwordSalt: 's',
          passwordHash: 'h',
          agentSecret: 'legacy-plaintext-secret-0123456789abcdef',
        }],
      }))
      const migratedStore = new HubAccountStore({ dataDir: legacyDir, logger: silentLogger })
      assert.equal(migratedStore.verifyAgentCredentials('olduser', 'legacy-plaintext-secret-0123456789abcdef').ok, true)
      const afterDisk = JSON.parse(readFileSync(join(legacyDir, 'accounts.json'), 'utf8'))
      assert.equal(afterDisk.users[0].agentSecret, undefined)
      assert.ok(afterDisk.users[0].agentSecretHash)
    } finally {
      rmSync(legacyDir, { recursive: true, force: true })
    }

    // 4) 常规登录不泄露也不轮换 agentSecret；轮换接口签发新密钥并立即踢掉旧 Agent
    agent = createGatewayAgent({
      gatewayUrl: base,
      hostId: reg.user.slug,
      secret: reg.user.agentSecret,
      localPort: relay.port,
      e2eStrict: true,
      logger: silentLogger,
    })
    agent.start()
    for (let i = 0; i < 40; i += 1) {
      if (hub.describe().agentConns >= 2) break
      await new Promise((r) => setTimeout(r, 50))
    }
    assert.ok(hub.describe().agentConns >= 2)

    const loginNoRotate = await (await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'bob@example.com', password: 'HubOnlyPass12345', turnstileToken: 'ok' }),
    })).json()
    assert.equal(loginNoRotate.ok, true)
    assert.equal(loginNoRotate.user.agentSecret, null)
    assert.equal(loginNoRotate.user.agentSecretIssued, false)
    assert.ok(hub.describe().agentConns >= 2)

    // CORS 预检与盲中转模式：独立静态客户端白名单源允许，非白名单源不反射，/__dsh/connect 直接 403
    const preflight = await fetch(`${base}/${reg.user.slug}/__dsh/e2e`, {
      method: 'OPTIONS',
      headers: { origin: 'https://client.dsh.example' },
    })
    assert.equal(preflight.status, 204)
    assert.equal(preflight.headers.get('access-control-allow-origin'), 'https://client.dsh.example')

    const healthWithCors = await fetch(`${base}/${reg.user.slug}/__dsh/health`, {
      headers: { origin: 'https://client.dsh.example' },
    })
    assert.equal(healthWithCors.status, 200)
    assert.equal(healthWithCors.headers.get('access-control-allow-origin'), 'https://client.dsh.example')

    const healthEvilOrigin = await fetch(`${base}/${reg.user.slug}/__dsh/health`, {
      headers: { origin: 'https://evil.example' },
    })
    assert.equal(healthEvilOrigin.headers.get('access-control-allow-origin'), null)

    const blindBlockedHtml = await fetch(`${base}/${reg.user.slug}/__dsh/connect`, {
      headers: { accept: 'text/html' },
    })
    assert.equal(blindBlockedHtml.status, 403)
    assert.equal((await blindBlockedHtml.json()).error, 'e2e_strict_required')

    // 轮换通道密钥：旧密钥立即失效且旧连接被踢断
    const rotated = await (await fetch(`${base}/api/auth/rotate-secret`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'bob@example.com', password: 'HubOnlyPass12345', turnstileToken: 'ok' }),
    })).json()
    assert.equal(rotated.ok, true)
    assert.equal(rotated.rotated, true)
    assert.ok(rotated.user.agentSecret && rotated.user.agentSecret !== reg.user.agentSecret)
    await assert.rejects(
      () => connectWebSocket(`${base.replace('http:', 'ws:')}/agent/${reg.user.slug}`, {
        headers: { 'X-Agent-Secret': reg.user.agentSecret },
      }),
      (err) => /\b403\b/.test(String(err?.message ?? err)),
    )

    // 5) 非可信反代直连管理端时，伪造不同 X-Real-IP 无法绕过连续 2 次错误封禁
    const fail1 = await fetch(`${adminBase}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': '1.1.1.1' },
      body: JSON.stringify({ password: 'bad-1' }),
    })
    assert.equal(fail1.status, 401)
    const fail2 = await fetch(`${adminBase}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': '2.2.2.2' },
      body: JSON.stringify({ password: 'bad-2' }),
    })
    assert.equal(fail2.status, 403)
    assert.equal((await fail2.json()).error, 'ip_banned')
  } finally {
    try { agent?.stop() } catch {}
    await hub.close()
    await relay.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('恶意中转服务器攻击模拟：绕过服务端拦截直接向 Agent 注入非 E2EE 请求，验证宿主机本地白名单强制拦截', async () => {
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/e2e', 'POST'), true)
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/handshake', 'GET'), true)
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/handshake', 'POST'), true)
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/handshake?password=x', 'GET'), false)
  assert.equal(isAgentAllowedStrictHttpPath('/', 'GET', { accept: 'text/html' }), true)
  assert.equal(isAgentAllowedStrictHttpPath('/assets/app.js', 'GET'), true)
  assert.equal(isAgentAllowedStrictHttpPath('/api/status', 'GET'), false)
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/connect', 'GET', { accept: 'text/html' }), false)
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/e2e/../api/status', 'POST'), false)
  assert.equal(isAgentAllowedStrictHttpPath('/__dsh/e2e?token=leak', 'POST'), false)
  assert.equal(isAgentAllowedStrictHttpPath('/api/status', 'GET'), false)
  assert.equal(isAgentAllowedStrictWsPath('/__dsh/ws'), true)
  assert.equal(isAgentAllowedStrictWsPath('/__dsh/ws?token=leak'), false)
  assert.equal(isAgentAllowedStrictWsPath('/api/remote.mux'), false)

  // 宿主机本地 DSH 探针：记录所有真正到达 127.0.0.1 的请求与头信息
  const receivedLocalHttp = []
  const receivedLocalWs = []
  const localDsh = http.createServer((req, res) => {
    receivedLocalHttp.push({ method: req.method, url: req.url, headers: { ...req.headers } })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true, path: req.url }))
  })
  localDsh.on('upgrade', (req, socket, head) => {
    receivedLocalWs.push({ url: req.url, headers: { ...req.headers } })
    const ws = acceptUpgrade(req, socket, head)
    if (!ws) return
    ws.on('message', (p, isText) => (isText ? ws.sendText(p.toString('utf8')) : ws.sendBinary(p)))
  })
  await new Promise((r) => localDsh.listen(0, '127.0.0.1', r))
  const localPort = localDsh.address().port

  // 模拟完全恶意的中转服务器：直接向已连接的 Agent 隧道下发非法 HTTP/WS 帧
  let agentWs = null
  const responsesById = new Map()
  const wsClosesById = new Map()
  const maliciousRelay = http.createServer((_req, res) => { res.writeHead(200); res.end('ok') })
  maliciousRelay.on('upgrade', (req, socket, head) => {
    const ws = acceptUpgrade(req, socket, head)
    if (!ws) return
    agentWs = ws
    ws.on('message', (payload, isText) => {
      if (isText) {
        const text = payload.toString('utf8')
        if (text === 'ping') { ws.sendText('pong'); return }
        const msg = JSON.parse(text)
        if (msg.type === 'ws-close') wsClosesById.set(msg.id, msg)
      } else {
        const frame = decodeBinFrame(payload)
        if (frame?.type === 0x11 && frame.meta?.id) {
          responsesById.set(frame.meta.id, { status: frame.meta.status, body: frame.payload.toString('utf8') })
        }
      }
    })
  })
  await new Promise((r) => maliciousRelay.listen(0, '127.0.0.1', r))
  const relayPort = maliciousRelay.address().port

  const agent = createGatewayAgent({
    gatewayUrl: `http://127.0.0.1:${relayPort}`,
    hostId: 'victim-host',
    secret: '0123456789abcdef0123456789abcdef',
    localPort,
    e2eStrict: true,
    allowConnectHtml: false,
    lockE2eStrict: true,
    lanes: ['rt'],
    logger: silentLogger,
  })
  agent.start()

  try {
    for (let i = 0; i < 40; i += 1) {
      if (agentWs) break
      await new Promise((r) => setTimeout(r, 50))
    }
    assert.ok(agentWs, 'agent should connect to relay')

    // 恶意中转尝试直接探测各种非法路径（包含路径穿越、明文密码查询、内部 API、伪造本机信任头）
    const illegalHttpProbes = [
      { id: 'atk-1', method: 'GET', path: '/api/status', headers: { cookie: 'sid=stolen', 'x-dsh-local-trusted': '1' } },
      { id: 'atk-2', method: 'GET', path: '/gw/admin', headers: {} },
      { id: 'atk-3', method: 'GET', path: '/__dsh/connect', headers: { accept: 'text/html' } },
      { id: 'atk-4', method: 'GET', path: '/__dsh/connect?password=123', headers: { accept: 'text/html' } },
      { id: 'atk-5', method: 'POST', path: '/__dsh/e2e/../api/status', headers: {} },
      { id: 'atk-6', method: 'POST', path: '/__dsh/e2e?token=leak', headers: {} },
    ]
    for (const p of illegalHttpProbes) {
      agentWs.sendBinary(encodeBinFrame(0x01, p, null))
    }

    // 恶意中转尝试直接打开非 /__dsh/ws 的本地 WebSocket
    agentWs.sendText(JSON.stringify({ type: 'ws-open', id: 'ws-atk-1', path: '/api/remote.mux', headers: { cookie: 'sid=stolen' } }))
    agentWs.sendText(JSON.stringify({ type: 'ws-open', id: 'ws-atk-2', path: '/__dsh/ws?password=123', headers: {} }))

    for (let i = 0; i < 40; i += 1) {
      if (responsesById.size === illegalHttpProbes.length && wsClosesById.size === 2) break
      await new Promise((r) => setTimeout(r, 30))
    }

    for (const p of illegalHttpProbes) {
      const resp = responsesById.get(p.id)
      assert.ok(resp, `missing blocked response for ${p.id}`)
      assert.equal(resp.status, 403)
      assert.equal(JSON.parse(resp.body).error, 'e2e_strict_agent_blocked')
    }
    assert.equal(wsClosesById.get('ws-atk-1')?.code, 4403)
    assert.equal(wsClosesById.get('ws-atk-2')?.code, 4403)
    assert.equal(receivedLocalHttp.length, 0, '任何非法 HTTP 请求都不得触达宿主机本地 DSH')
    assert.equal(receivedLocalWs.length, 0, '任何非法 WS 连接都不得触达宿主机本地 DSH')

    // 合法 E2EE 路径允许转发，但必须剥离 Cookie/Authorization 并注入不可信中转标记头
    agentWs.sendBinary(encodeBinFrame(0x01, {
      id: 'legit-e2e',
      method: 'POST',
      path: '/__dsh/e2e',
      headers: {
        cookie: 'plain_cookie=must_be_stripped',
        authorization: 'Bearer must_be_stripped',
        'x-dsh-local-trusted': '1',
      },
    }, Buffer.from('ciphertext-bytes')))

    for (let i = 0; i < 40; i += 1) {
      if (responsesById.has('legit-e2e')) break
      await new Promise((r) => setTimeout(r, 30))
    }
    assert.equal(responsesById.get('legit-e2e')?.status, 200)
    assert.equal(receivedLocalHttp.length, 1)
    assert.equal(receivedLocalHttp[0].headers.cookie, undefined)
    assert.equal(receivedLocalHttp[0].headers.authorization, undefined)
    assert.equal(receivedLocalHttp[0].headers['x-dsh-local-trusted'], undefined)
    assert.equal(receivedLocalHttp[0].headers['x-dsh-via-gateway'], '1')
    assert.equal(receivedLocalHttp[0].headers['x-dsh-untrusted-relay'], '1')
    assert.equal(receivedLocalHttp[0].headers['x-dsh-e2e-enforced'], 'strict')
  } finally {
    agent.stop()
    await new Promise((r) => maliciousRelay.close(r))
    await new Promise((r) => localDsh.close(r))
  }
})

test('端到端双向公钥认证与 AES-256-GCM 穿透盲中转：防中转窃听、防冒充宿主机(MITM)、防未授权登录、防重放与设备吊销', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'quayremote-e2ee-'))
  const hostIdDir = mkdtempSync(join(tmpdir(), 'dsh-host-id-'))
  const sentEmails = []

  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    dataDir,
    publicUrl: 'https://relay.example',
    requireAccount: true,
    randomSlug: true,
    blindRelayOnly: true,
    turnstileVerifier: async () => ({ ok: true }),
    sendMail: async (mail) => { sentEmails.push(mail) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`

  // 注册用户拿到高熵 slug 与 agentSecret
  await fetch(`${base}/api/auth/send-code`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'owner@example.com', purpose: 'register' }),
  })
  const reg = await (await fetch(`${base}/api/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@example.com',
      code: sentEmails[0].code,
      password: 'RelayOnlyPass999',
      confirmPassword: 'RelayOnlyPass999',
      turnstileToken: 'ok',
    }),
  })).json()
  const hostId = reg.user.slug

  // 宿主机本地身份存储与零知识 E2EE DSH 服务端
  const hostStore = new HostIdentityStore({ filePath: join(hostIdDir, 'host-identity.json'), hostId })
  const pendingHandshakes = new Map() // sid -> pendingSession
  const activeCiphers = new Map() // sid -> E2eeSessionCipher

  const readJson = (req) => new Promise((resolve) => {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')))
  })

  const dshHostServer = http.createServer(async (req, res) => {
    // 宿主机确认来自网关的请求均携带不可信中转标记
    assert.equal(req.headers['x-dsh-untrusted-relay'], '1')
    if (req.url === '/__dsh/v3/pair' && req.method === 'POST') {
      const body = await readJson(req)
      const r = hostStore.completePairing(body)
      res.writeHead(r.ok ? 200 : 403, { 'content-type': 'application/json' })
      res.end(JSON.stringify(r))
      return
    }
    if (req.url === '/__dsh/v3/challenge' && req.method === 'POST') {
      const body = await readJson(req)
      const r = hostStore.handleClientHello(body)
      if (!r.ok) {
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify(r))
        return
      }
      const sid = `sid_${Date.now()}_${Math.random().toString(36).slice(2)}`
      pendingHandshakes.set(sid, r.pendingSession)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, sid, hostHello: r.hostHello }))
      return
    }
    if (req.url === '/__dsh/v3/bind' && req.method === 'POST') {
      const body = await readJson(req)
      const pending = pendingHandshakes.get(body.sid)
      pendingHandshakes.delete(body.sid)
      const r = hostStore.finishClientAuth(pending, body)
      if (!r.ok) {
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify(r))
        return
      }
      activeCiphers.set(body.sid, r.cipher)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true }))
      return
    }
    if (req.url === '/__dsh/e2e' && req.method === 'POST') {
      const sid = String(req.headers['x-dsh-e2e-sid'] || '')
      const cipher = activeCiphers.get(sid)
      if (!cipher) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'no_e2ee_session' }))
        return
      }
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        try {
          const plain = cipher.decrypt(Buffer.concat(chunks)).toString('utf8')
          const replyEnc = cipher.encrypt(`dsh-ack:${plain}`)
          res.writeHead(200, { 'content-type': 'application/octet-stream' })
          res.end(replyEnc)
        } catch (err) {
          res.writeHead(403, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: String(err?.message || err) }))
        }
      })
      return
    }
    res.writeHead(404)
    res.end('not found')
  })
  await new Promise((r) => dshHostServer.listen(0, '127.0.0.1', r))

  const agent = createGatewayAgent({
    gatewayUrl: base,
    hostId,
    secret: reg.user.agentSecret,
    localPort: dshHostServer.address().port,
    e2eStrict: true,
    lockE2eStrict: true,
    logger: silentLogger,
  })
  agent.start()

  try {
    for (let i = 0; i < 40; i += 1) {
      if (hub.describe().agentConns >= 2) break
      await new Promise((r) => setTimeout(r, 50))
    }

    // 1) 生成 #fragment 带外配对链接（敏感信息绝不在 URL query/path 中）
    const bundle = hostStore.createPairingBundle({
      gatewayUrl: base,
      clientOrigin: 'https://static-client.dsh.example',
      label: 'owner-phone',
    })
    const parsedUrl = new URL(bundle.pairingUrl)
    assert.equal(parsedUrl.search, '', '配对密钥绝不得出现在发给服务器的 URL Query 中')
    const frag = parsePairingFragment(bundle.pairingUrl)
    assert.equal(frag.hostId, hostId)
    assert.equal(frag.hostPubKeyB64, hostStore.getHostPublicKey())

    // 2) 用户本人设备完成一次性配对；重用同一 pairSecret 立即失败
    const ownerClient = new ClientDeviceIdentity({ clientId: 'owner-phone-1' })
    const proof = ownerClient.buildPairingProof({ pairId: frag.pairId, pairSecret: frag.pairSecret, label: 'owner-phone' })
    const pairRes = await fetch(`${base}/${hostId}/__dsh/v3/pair`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(proof),
    })
    assert.equal(pairRes.status, 200)
    assert.equal((await pairRes.json()).ok, true)

    const replayPairRes = await fetch(`${base}/${hostId}/__dsh/v3/pair`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(proof),
    })
    assert.equal(replayPairRes.status, 403)
    assert.equal((await replayPairRes.json()).error, 'pair_not_found')

    // 3) 合法设备通过盲中转完成双向认证并收发 AES-256-GCM 加密业务载荷
    const { clientHello, state } = ownerClient.beginHandshake({
      hostId,
      expectedHostPubKeyB64: frag.hostPubKeyB64,
    })
    const chRes = await (await fetch(`${base}/${hostId}/__dsh/v3/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(clientHello),
    })).json()
    assert.equal(chRes.ok, true)

    // 模拟恶意中转篡改 hostHello（如替换临时密钥或冒充宿主机）→ 客户端立即验签失败拒绝
    const fakeHostStore = new HostIdentityStore({ hostId })
    const tamperedPub = ownerClient.verifyHostAndFinish(state, {
      ...chRes.hostHello,
      hostPubKeyB64: fakeHostStore.getHostPublicKey(),
    })
    assert.equal(tamperedPub.ok, false)
    assert.equal(tamperedPub.error, 'host_pubkey_mismatch')

    const tamperedNonce = ownerClient.verifyHostAndFinish(state, {
      ...chRes.hostHello,
      hostNonceB64: 'tampered-nonce-by-evil-relay',
    })
    assert.equal(tamperedNonce.ok, false)
    assert.equal(tamperedNonce.error, 'host_signature_invalid')

    // 正常完成客户端签名绑定
    const verified = ownerClient.verifyHostAndFinish(state, chRes.hostHello)
    assert.equal(verified.ok, true)
    const bindRes = await (await fetch(`${base}/${hostId}/__dsh/v3/bind`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sid: chRes.sid, ...verified.clientAuth }),
    })).json()
    assert.equal(bindRes.ok, true)

    // 发送加密业务请求（密文不含明文，且中转无法解密）
    const secretPayload = 'TOP_SECRET_DSH_COMMAND_987654321'
    const encPacket = verified.cipher.encrypt(secretPayload)
    assert.equal(encPacket.includes(Buffer.from(secretPayload)), false)

    const e2eResp = await fetch(`${base}/${hostId}/__dsh/e2e`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', 'x-dsh-e2e-sid': chRes.sid },
      body: encPacket,
    })
    assert.equal(e2eResp.status, 200)
    const encReply = Buffer.from(await e2eResp.arrayBuffer())
    assert.equal(encReply.includes(Buffer.from(secretPayload)), false)
    assert.equal(verified.cipher.decrypt(encReply).toString('utf8'), `dsh-ack:${secretPayload}`)

    // 4) 重放攻击防御：恶意中转重放同一密文包被立即拒绝
    const replayResp = await fetch(`${base}/${hostId}/__dsh/e2e`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', 'x-dsh-e2e-sid': chRes.sid },
      body: encPacket,
    })
    assert.equal(replayResp.status, 403)
    assert.equal((await replayResp.json()).error, 'e2ee_replay_or_out_of_order')

    // 5) 未授权第三方 / 恶意服务器管理员尝试直接连入 → 宿主机白名单直接拒绝
    const rogueClient = new ClientDeviceIdentity({ clientId: 'rogue-server-admin' })
    const rogueHello = rogueClient.beginHandshake({ hostId, expectedHostPubKeyB64: frag.hostPubKeyB64 }).clientHello
    const rogueRes = await fetch(`${base}/${hostId}/__dsh/v3/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(rogueHello),
    })
    assert.equal(rogueRes.status, 403)
    assert.equal((await rogueRes.json()).error, 'client_not_authorized')

    // 6) 宿主机一键吊销已授权设备后，该设备立即无法再次登录
    assert.equal(hostStore.revokeClient(ownerClient.clientId), true)
    const afterRevokeHello = ownerClient.beginHandshake({ hostId, expectedHostPubKeyB64: frag.hostPubKeyB64 }).clientHello
    const revokedRes = await fetch(`${base}/${hostId}/__dsh/v3/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(afterRevokeHello),
    })
    assert.equal(revokedRes.status, 403)
    assert.equal((await revokedRes.json()).error, 'client_not_authorized')
  } finally {
    agent.stop()
    await hub.close()
    await new Promise((r) => dshHostServer.close(r))
    rmSync(dataDir, { recursive: true, force: true })
    rmSync(hostIdDir, { recursive: true, force: true })
  }
})

test('多主机账号：登录后设备列表、点击跳转入口、独立通道密钥与吊销', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'quayremote-hosts-'))
  const sentEmails = []
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminPort: 0,
    adminHost: '127.0.0.1',
    dataDir,
    publicUrl: 'https://quaybot.cc.cd',
    requireAccount: true,
    turnstileSitekey: '0x4TEST_KEY',
    turnstileSecret: '0x4TEST_SECRET',
    turnstileVerifier: async () => ({ ok: true }),
    adminPassword: 'UnitTestAdminPassword99',
    sendMail: async (mail) => { sentEmails.push(mail) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`
  const wsBase = base.replace('http:', 'ws:')
  let agentWs = null

  try {
    // 1) 注册并拿到用户会话 Cookie
    await fetch(`${base}/api/auth/send-code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'multi@example.com', purpose: 'register' }),
    })
    const regRes = await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'multi@example.com',
        code: sentEmails[0].code,
        password: 'MultiHost12345',
        confirmPassword: 'MultiHost12345',
        turnstileToken: 'ok',
      }),
    })
    assert.equal(regRes.status, 201)
    const reg = await regRes.json()
    assert.equal(reg.user.hosts.length, 1)
    assert.equal(reg.user.hosts[0].hostId, 'multi/remote1')
    assert.equal(reg.user.hosts[0].deviceName, 'remote1')
    assert.equal(reg.user.primaryHostId, 'multi')
    const setCookies = typeof regRes.headers.getSetCookie === 'function'
      ? regRes.headers.getSetCookie()
      : [regRes.headers.get('set-cookie')]
    const cookie = setCookies.map((c) => String(c).split(';')[0]).filter(Boolean).join('; ')
    assert.match(cookie, /dsh_hub_user=/)
    assert.doesNotMatch(cookie, /MultiHost12345/)

    // 2) 未登录访问设备页 → 跳转登录；登录后 → 200 且含设备
    const anonPage = await fetch(`${base}/devices`, { redirect: 'manual' })
    assert.equal(anonPage.status, 302)
    assert.equal(anonPage.headers.get('location'), '/auth?next=/devices')

    const page = await fetch(`${base}/devices`, { headers: { cookie } })
    assert.equal(page.status, 200)
    const pageHtml = await page.text()
    assert.match(pageHtml, /我的设备/)
    assert.match(pageHtml, /multi/)

    // 3) 设备列表 API：初始只有主设备且离线
    const listRes = await fetch(`${base}/api/account/hosts`, { headers: { cookie } })
    assert.equal(listRes.status, 200)
    const list = await listRes.json()
    assert.equal(list.hosts.length, 1)
    assert.equal(list.hosts[0].online, false)
    assert.equal(list.hosts[0].publicUrl, 'https://quaybot.cc.cd/multi/remote1')
    assert.equal(list.hosts[0].entryUrl, 'https://quaybot.cc.cd/multi/remote1')

    // 4) 无会话不能新增设备
    const noSession = await fetch(`${base}/api/account/hosts`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ label: '越权设备' }),
    })
    assert.equal(noSession.status, 401)

    // 5) 新增第二台主机：独立 hostId + 一次性密钥
    const createRes = await fetch(`${base}/api/account/hosts`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie },
      body: JSON.stringify({ label: '客厅主机' }),
    })
    assert.equal(createRes.status, 201)
    const created = await createRes.json()
    assert.equal(created.host.hostId, 'multi/remote2')
    assert.equal(created.host.deviceName, 'remote2')
    assert.equal(created.host.label, '客厅主机')
    assert.match(created.agentSecret, /^[0-9a-f]{64}$/)

    // 5.1) 路径解析：/<account>/remoteN 与旧版 /<account> 都指向同一台规范主机
    const resolveHostId = (id) => hub.accountStore.findHostByHostId(id)?.host?.hostId || ''
    const devRoute = resolveNodeInboundHost({ headers: {} }, new URL('https://quaybot.cc.cd/multi/remote2/__dsh/ws'), { resolveHostId })
    assert.equal(devRoute.hostId, 'multi/remote2')
    assert.equal(devRoute.stripPrefix, '/multi/remote2')
    const legacyRoute = resolveNodeInboundHost({ headers: {} }, new URL('https://quaybot.cc.cd/multi/__dsh/ws'), { resolveHostId })
    assert.equal(legacyRoute.hostId, 'multi/remote1')
    assert.equal(legacyRoute.stripPrefix, '/multi')

    // 6) 用新设备密钥接入 Agent → 列表显示在线，页面含该设备入口
    agentWs = await connectWebSocket(`${wsBase}/agent/${created.host.hostId}`, {
      headers: { 'X-Agent-Secret': created.agentSecret, 'X-Agent-Lane': 'rt' },
    })
    const onlineList = await (await fetch(`${base}/api/account/hosts`, { headers: { cookie } })).json()
    const second = onlineList.hosts.find((h) => h.hostId === created.host.hostId)
    assert.equal(second.online, true)
    assert.ok(second.agentConns >= 1)
    const pageAfter = await (await fetch(`${base}/devices`, { headers: { cookie } })).text()
    assert.match(pageAfter, new RegExp(created.host.hostId))

    // 7) 轮换该设备密钥 → 旧密钥被拒绝，新密钥可接入
    const rotateRes = await fetch(`${base}/api/account/hosts/rotate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie },
      body: JSON.stringify({ hostId: created.host.hostId }),
    })
    assert.equal(rotateRes.status, 200)
    const rotated = await rotateRes.json()
    assert.notEqual(rotated.agentSecret, created.agentSecret)
    await assert.rejects(
      () => connectWebSocket(`${wsBase}/agent/${created.host.hostId}`, {
        headers: { 'X-Agent-Secret': created.agentSecret },
      }),
      (err) => /\b403\b/.test(String(err?.message ?? err)),
    )

    // 8) 吊销第二台设备；最后一台不允许吊销
    const revokeRes = await fetch(`${base}/api/account/hosts/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie },
      body: JSON.stringify({ hostId: created.host.hostId }),
    })
    assert.equal(revokeRes.status, 200)
    const afterRevoke = await (await fetch(`${base}/api/account/hosts`, { headers: { cookie } })).json()
    assert.equal(afterRevoke.hosts.length, 1)

    const revokeLast = await fetch(`${base}/api/account/hosts/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie },
      body: JSON.stringify({ hostId: 'multi/remote1' }),
    })
    assert.equal(revokeLast.status, 409)
    assert.equal((await revokeLast.json()).error, 'last_host')

    // 9) 退出登录后设备页回到登录页
    const logout = await fetch(`${base}/api/account/logout`, { method: 'POST', headers: { cookie } })
    assert.equal(logout.status, 200)
    const cleared = typeof logout.headers.getSetCookie === 'function'
      ? logout.headers.getSetCookie()
      : [logout.headers.get('set-cookie')]
    assert.match(String(cleared.join(';')), /dsh_hub_user=;/)

    // 10) Electron 桌面端（dsh-app://app）内嵌 /auth 允许 iframe，外部域拒绝
    const desktopEmbed = await fetch(`${base}/auth?embed=1&theme=dark&parentOrigin=${encodeURIComponent('dsh-app://app')}`)
    assert.equal(desktopEmbed.status, 200)
    assert.equal(desktopEmbed.headers.get('x-frame-options'), null)
    assert.equal(desktopEmbed.headers.get('content-security-policy'), 'frame-ancestors dsh-app://app dsh-app:')
    const desktopHtml = await desktopEmbed.text()
    assert.match(desktopHtml, /"targetOrigin":"dsh-app:\/\/app"/)

    const evilEmbed = await fetch(`${base}/auth?embed=1&parentOrigin=${encodeURIComponent('https://evil.example')}`)
    assert.equal(evilEmbed.status, 200)
    assert.equal(evilEmbed.headers.get('x-frame-options'), 'DENY')
    assert.equal(evilEmbed.headers.get('content-security-policy'), "frame-ancestors 'none'")
  } finally {
    try { agentWs?.close(1000, 'test done') } catch {}
    await hub.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('多设备自动登记：同账号多台插件登录自动分配 remote1/remote2 互不顶号，同机重登复用，网页访问总路径跳设备列表', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'quayremote-enroll-'))
  const sentEmails = []
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminPort: null,
    dataDir,
    publicUrl: 'https://quaybot.cc.cd',
    requireAccount: true,
    sendMail: async (m) => { sentEmails.push(m) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`
  const wsBase = base.replace(/^http/, 'ws')
  let wsLinux = null
  let wsMac = null
  try {
    // 1) Linux 主机注册并在线占用 remote1
    await fetch(`${base}/api/auth/send-code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'owner@example.com', purpose: 'register' }),
    })
    const regRes = await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'owner@example.com',
        code: sentEmails[0].code,
        password: 'Password1234',
        confirmPassword: 'Password1234',
        registerDevice: true,
        deviceKey: 'dev_linux_host_1',
        deviceLabel: 'Ubuntu-Server',
      }),
    })
    assert.equal(regRes.status, 201)
    const reg = await regRes.json()
    assert.equal(reg.user.hostId, 'owner/remote1')
    assert.equal(reg.user.deviceLabel, 'Ubuntu-Server')

    wsLinux = await connectWebSocket(`${wsBase}/agent/${reg.user.hostId}`, {
      headers: { 'X-Agent-Secret': reg.user.agentSecret, 'X-Agent-Lane': 'rt' },
    })

    // 2) Mac 主机用同一账号在通道二登录：自动新增 owner/remote2，不踢掉在线的 owner/remote1
    const macLoginRes = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'owner@example.com',
        password: 'Password1234',
        registerDevice: true,
        deviceKey: 'dev_mac_laptop_2',
        deviceLabel: 'My-MacBook',
      }),
    })
    assert.equal(macLoginRes.status, 200)
    const macLogin = await macLoginRes.json()
    assert.equal(macLogin.user.hostId, 'owner/remote2')
    assert.equal(macLogin.user.deviceCreated, true)
    assert.equal(macLogin.user.deviceLabel, 'My-MacBook')
    assert.equal(macLogin.user.publicUrl, 'https://quaybot.cc.cd/owner/remote2')
    assert.match(macLogin.user.agentSecret, /^[0-9a-f]{64}$/)

    // 验证 Linux 主机仍在线（没有被顶掉）
    const cookie = (macLoginRes.headers.getSetCookie?.()[0] || '').split(';')[0]
    wsMac = await connectWebSocket(`${wsBase}/agent/${macLogin.user.hostId}`, {
      headers: { 'X-Agent-Secret': macLogin.user.agentSecret, 'X-Agent-Lane': 'rt' },
    })
    const listBoth = await (await fetch(`${base}/api/account/hosts`, { headers: { cookie } })).json()
    assert.equal(listBoth.hosts.length, 2)
    assert.equal(listBoth.hosts.find((h) => h.hostId === 'owner/remote1')?.online, true)
    assert.equal(listBoth.hosts.find((h) => h.hostId === 'owner/remote2')?.online, true)

    // 3) Mac 主机再次用相同 deviceKey 登录：复用 owner/remote2，不创建 remote3
    const macReloginRes = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'owner@example.com',
        password: 'Password1234',
        registerDevice: true,
        deviceKey: 'dev_mac_laptop_2',
        deviceLabel: 'My-MacBook',
      }),
    })
    assert.equal(macReloginRes.status, 200)
    const macRelogin = await macReloginRes.json()
    assert.equal(macRelogin.user.hostId, 'owner/remote2')
    assert.equal(macRelogin.user.deviceCreated, false)
    assert.equal(macRelogin.user.hosts.length, 2)
    assert.equal(macRelogin.user.hosts.find((h) => h.hostId === 'owner/remote1')?.online, true)

    // 4) 网页改名 + 已登录浏览器访问账号总路径 /owner 自动跳到多设备列表 /devices
    const renameRes = await fetch(`${base}/api/account/hosts/rename`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie },
      body: JSON.stringify({ hostId: 'owner/remote2', label: '书房 MacBook' }),
    })
    assert.equal(renameRes.status, 200)
    assert.equal((await renameRes.json()).host.label, '书房 MacBook')

    const acctPage = await fetch(`${base}/owner`, {
      headers: { cookie, accept: 'text/html' },
      redirect: 'manual',
    })
    assert.equal(acctPage.status, 302)
    assert.equal(acctPage.headers.get('location'), '/devices')
  } finally {
    try { wsLinux?.close(1000, 'test done') } catch {}
    try { wsMac?.close(1000, 'test done') } catch {}
    await hub.close()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('高性能传输层：32位字长掩码/分片无损解析、小包 E2EE 走 rt 低延迟泳道、流式禁缓冲与僵尸 Agent 回收', async () => {
  // 1) 验证 FrameParser O(N) 分片队列与 32 位字长 XOR 掩码在各种边界长度下的字节级无损性
  const parser = new FrameParser({ expectMasked: true })
  const lengths = [0, 1, 3, 4, 7, 125, 126, 127, 4099, 65535, 65536, 300 * 1024 + 13]
  for (const len of lengths) {
    const raw = Buffer.allocUnsafe(len)
    for (let i = 0; i < len; i += 1) raw[i] = (i * 31 + 17) & 0xff
    const framed = encodeFrame({ opcode: OPCODE.BINARY, payload: raw, mask: true })
    // 故意按奇数字节分片喂入，覆盖跨 chunk 头部与跨 chunk 载荷路径
    const received = []
    for (let off = 0; off < framed.length; off += 137) {
      received.push(...parser.push(framed.subarray(off, Math.min(off + 137, framed.length))))
    }
    assert.equal(received.length, 1, `length=${len}`)
    assert.equal(Buffer.compare(received[0].payload, raw), 0, `payload mismatch at length=${len}`)
  }

  // 2) 验证双泳道并行传输（大响应流式 x-accel-buffering: no + 小包 /__dsh/e2e 低延迟）与僵尸连接回收
  const dataDir = mkdtempSync(join(tmpdir(), 'quayremote-perf-'))
  const bigBody = Buffer.alloc(1024 * 1024, 0x5a)
  const localSrv = http.createServer((req, res) => {
    if (req.url === '/big') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' })
      res.end(bigBody)
      return
    }
    if (req.url === '/__dsh/e2e' && req.method === 'POST') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/octet-stream' })
        res.end(Buffer.concat(chunks))
      })
      return
    }
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok')
  })
  await new Promise((r) => localSrv.listen(0, '127.0.0.1', r))
  const localPort = localSrv.address().port

  const sentEmails = []
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminPort: null,
    dataDir,
    publicUrl: 'https://quaybot.cc.cd',
    requireAccount: true,
    sendMail: async (m) => { sentEmails.push(m) },
    logger: silentLogger,
  })
  const addr = await hub.listen()
  const base = `http://127.0.0.1:${addr.port}`
  let agent = null
  try {
    await fetch(`${base}/api/auth/send-code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'fast@example.com', purpose: 'register' }),
    })
    const reg = await (await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'fast@example.com',
        code: sentEmails[0].code,
        password: 'Password1234',
        confirmPassword: 'Password1234',
      }),
    })).json()

    agent = createGatewayAgent({
      gatewayUrl: base,
      hostId: 'fast/remote1',
      secret: reg.user.agentSecret,
      localPort,
      e2eStrict: false,
      logger: silentLogger,
    })
    agent.start()
    for (let i = 0; i < 40; i += 1) {
      if (hub.describe().agentConns >= 2) break
      await new Promise((r) => setTimeout(r, 30))
    }
    assert.equal(hub.describe().agentConns, 2)

    // 并发 1MB 大流 + 10 次小包 E2EE 请求
    const smallPayload = Buffer.from('small-e2e-interactive-packet')
    const [bigRes, ...smallResList] = await Promise.all([
      fetch(`${base}/fast/remote1/big`),
      ...Array.from({ length: 10 }, () => fetch(`${base}/fast/remote1/__dsh/e2e`, {
        method: 'POST',
        body: smallPayload,
      })),
    ])
    assert.equal(bigRes.status, 200)
    assert.equal(bigRes.headers.get('x-accel-buffering'), 'no')
    const gotBig = Buffer.from(await bigRes.arrayBuffer())
    assert.equal(Buffer.compare(gotBig, bigBody), 0)
    for (const sr of smallResList) {
      assert.equal(sr.status, 200)
      assert.equal(Buffer.compare(Buffer.from(await sr.arrayBuffer()), smallPayload), 0)
    }

    // 僵尸连接超时回收测试：模拟 rt 泳道超过 65s 无任何活动，sweepLiveness 自动驱逐
    const room = hub.rooms.get('fast/remote1')
    const rtAgent = [...room.agentsByLane.get('rt')][0]
    assert.ok(rtAgent)
    rtAgent.lastActivityAt = Date.now() - 80_000
    room.sweepLiveness(Date.now())
    await new Promise((r) => setTimeout(r, 200))
    assert.equal(rtAgent.ws.closed, true)
  } finally {
    try { agent?.stop() } catch {}
    await hub.close()
    await new Promise((r) => localSrv.close(r))
    rmSync(dataDir, { recursive: true, force: true })
  }
})
