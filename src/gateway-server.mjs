#!/usr/bin/env node
/**
 * DSH Self-Hosted Gateway Hub — Cloudflare Workers (`gateway-worker.js`) 的原生 Node.js 复刻实现
 *
 * 100% 协议兼容 `gateway-worker.js` + `gateway-agent.mjs`：
 *   1. 按 hostId 独立隔离每个主机的房间状态、密钥哈希（0600 落盘持久化）、活跃双泳道与客户端会话；
 *   2. `/agent/<hostId>` 强制 `X-Agent-Secret` 鉴权（SHA-256 + timingSafeEqual），支持 `rt` / `bulk` 双泳道热备；
 *   3. 零 Base64 二进制帧协议（`[0x44][type][u16 metaLen][metaUTF8][rawBytes]`）+ v1 JSON 兼容；
 *   4. 流式 HTTP/SSE 分块透传（零缓冲、原样保留多条 `Set-Cookie` 与 `content-encoding`）+ 全双工 WebSocket 桥；
 *   5. 兼容泛域名（`https://<hostId>.<domain>`）与路径前缀（`https://quaybot.cc.cd/<hostId>/...` + 路由 Cookie）；
 *   6. 支持严格零知识模式边缘拦截（`X-DSH-E2E-Mode: strict` / `agent-policy`）。
 */

import http from 'node:http'
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { acceptKey, WebSocketConnection } from './ws.mjs'
import { HubAccountStore, RESERVED_SLUGS } from './hub-accounts.mjs'
import { sendVerificationEmail } from './hub-smtp.mjs'
import { renderAdminPage, renderAuthPage, renderDeviceEntryPage, renderDevicesPage } from './hub-pages.mjs'

const RESERVED_SEGMENTS = RESERVED_SLUGS

const HOST_ID_RE = /^[a-zA-Z0-9_-]{2,64}(?:\/remote[0-9]{1,3})?$/
const DEVICE_SEGMENT_RE = /^remote[0-9]{1,3}$/
const HOST_COOKIE_NAME = 'dsh-auth-gw-host'
const LEGACY_HOST_COOKIE_NAME = 'dsh_gw_host'
const ADMIN_COOKIE_NAME = 'dsh_hub_admin'
const USER_COOKIE_NAME = 'dsh_hub_user'
const REQ_CHUNK_BYTES = 64 * 1024
const FIRST_BYTE_TIMEOUT_MS = 90_000
const STREAM_IDLE_TIMEOUT_MS = 180_000
const MAX_REQ_BODY_BYTES = 100 * 1024 * 1024
const RT_E2E_MAX_REQ_BYTES = 16 * 1024
const AGENT_PING_IDLE_MS = 15_000
const AGENT_DEAD_RT_MS = 65_000
const AGENT_DEAD_BULK_MS = 110_000
const CLIENT_PING_IDLE_MS = 25_000
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])

const BIN_MAGIC = 0x44 // 'D'
const BIN_TYPE = {
  REQ: 0x01,
  REQ_CHUNK: 0x02,
  RES: 0x11,
  RES_CHUNK: 0x12,
  WS_BIN: 0x21,
}

export function encodeBinFrame(type, meta, payloadBytes) {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8')
  const body = payloadBytes && payloadBytes.length > 0
    ? (Buffer.isBuffer(payloadBytes) ? payloadBytes : Buffer.from(payloadBytes))
    : null
  const totalLen = 4 + metaBuf.length + (body ? body.length : 0)
  const out = Buffer.allocUnsafe(totalLen)
  out[0] = BIN_MAGIC
  out[1] = type
  out[2] = (metaBuf.length >> 8) & 0xff
  out[3] = metaBuf.length & 0xff
  metaBuf.copy(out, 4)
  if (body) body.copy(out, 4 + metaBuf.length)
  return out
}

export function decodeBinFrame(raw) {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw)
  if (buf.length < 4 || buf[0] !== BIN_MAGIC) return null
  const type = buf[1]
  const metaLen = (buf[2] << 8) | buf[3]
  if (buf.length < 4 + metaLen) return null
  let meta
  try {
    meta = JSON.parse(buf.subarray(4, 4 + metaLen).toString('utf8'))
  } catch {
    return null
  }
  const payload = buf.subarray(4 + metaLen)
  return { type, meta, payload }
}

function sha256Hex(text) {
  return createHash('sha256').update(String(text)).digest('hex')
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

function isValidHostId(raw) {
  if (typeof raw !== 'string') return false
  if (!HOST_ID_RE.test(raw)) return false
  const parts = raw.toLowerCase().split('/')
  if (parts.some((part) => RESERVED_SEGMENTS.has(part))) return false
  return true
}

function hostIdFromSubdomain(hostname) {
  if (!hostname || hostname.endsWith('.workers.dev')) return null
  const clean = hostname.split(':')[0]
  if (/^\d+\.\d+\.\d+\.\d+$/.test(clean) || clean === 'localhost') return null
  const firstLabel = clean.split('.')[0] || ''
  return /^h[0-9a-f]{12,63}$/i.test(firstLabel) ? firstLabel : null
}

function parseCookies(header) {
  const out = {}
  if (typeof header !== 'string' || !header) return out
  for (const seg of header.split(';')) {
    const idx = seg.indexOf('=')
    if (idx <= 0) continue
    const k = seg.slice(0, idx).trim()
    const v = seg.slice(idx + 1).trim()
    if (k && !(k in out)) out[k] = v
  }
  return out
}

/**
 * 解析入站主机：支持 `/<hostId>` 与多设备路径 `/<account>/remoteN`。
 * resolveHostId 可选：把请求里的路径 / 旧版别名解析成账号库中的规范 hostId（如 `1206047395/remote1`）。
 */
export function resolveInboundHost(req, url, { resolveHostId = null } = {}) {
  const canonical = (candidate) => {
    if (typeof resolveHostId === 'function') {
      const resolved = resolveHostId(candidate)
      if (resolved) return resolved
    }
    return isValidHostId(candidate) ? candidate : ''
  }

  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
  const subHost = hostIdFromSubdomain(hostHeader)
  if (subHost) {
    return { hostId: canonical(subHost) || subHost, stripPrefix: '', setHostCookie: false }
  }

  const segs = url.pathname.split('/')
  const firstSeg = segs[1] || ''
  const secondSeg = segs[2] || ''
  if (isValidHostId(firstSeg)) {
    // 多设备路径：/<account>/remoteN（只认 remoteN，避免与业务路径冲突）
    if (DEVICE_SEGMENT_RE.test(secondSeg)) {
      const composite = `${firstSeg}/${secondSeg}`
      const resolvedComposite = canonical(composite)
      if (resolvedComposite) {
        return {
          hostId: resolvedComposite,
          stripPrefix: `/${firstSeg}/${secondSeg}`,
          setHostCookie: true,
        }
      }
    }
    return {
      hostId: canonical(firstSeg) || firstSeg,
      stripPrefix: `/${firstSeg}`,
      setHostCookie: true,
    }
  }

  const queryHost = url.searchParams.get('__host') || url.searchParams.get('host') || ''
  if (isValidHostId(queryHost)) {
    return { hostId: canonical(queryHost) || queryHost, stripPrefix: '', setHostCookie: true }
  }

  const headerHost = String(req.headers['x-dsh-host'] || '')
  if (isValidHostId(headerHost)) {
    return { hostId: canonical(headerHost) || headerHost, stripPrefix: '', setHostCookie: true }
  }

  const cookies = parseCookies(req.headers.cookie || '')
  const cookieHost = cookies[HOST_COOKIE_NAME] || cookies[LEGACY_HOST_COOKIE_NAME] || ''
  if (isValidHostId(cookieHost)) {
    return { hostId: canonical(cookieHost) || cookieHost, stripPrefix: '', setHostCookie: false }
  }

  return null
}

function sanitizeCloseCode(code) {
  const n = Number(code)
  if (!Number.isInteger(n)) return 1000
  if (n === 1000) return 1000
  if (n >= 3000 && n <= 4999) return n
  if (n >= 1001 && n <= 1014 && n !== 1004 && n !== 1005 && n !== 1006) return n
  return 1000
}

function normalizeAgentLane(raw) {
  const v = String(raw || '').trim().toLowerCase()
  if (v === 'rt' || v === 'bulk') return v
  return 'default'
}

function isRealtimeControlPath(pathname) {
  return (
    pathname === '/__dsh/health'
    || pathname === '/__dsh/handshake'
    || pathname === '/__dsh/bind'
    || pathname === '/__dsh/pair'
    || pathname === '/__dsh/challenge'
    || pathname === '/__dsh/v3/pair'
    || pathname === '/__dsh/v3/challenge'
    || pathname === '/__dsh/v3/bind'
  )
}

const STRICT_EDGE_HTTP_WHITELIST = new Map([
  ['/__dsh/health', new Set(['GET', 'HEAD', 'OPTIONS'])],
  // v2 端到端握手入口：只交换临时公钥，不含任何明文凭据，严格模式下必须放行
  ['/__dsh/handshake', new Set(['GET', 'HEAD', 'POST', 'OPTIONS'])],
  // v2 设备绑定 / 配对 / 挑战：与 v3 等价，只走端到端密文，不含明文口令
  ['/__dsh/pair', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/challenge', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/bind', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/pair', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/challenge', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/bind', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/e2e', new Set(['POST', 'OPTIONS'])],
])

function hasForbiddenSecretQuery(url) {
  for (const key of url.searchParams.keys()) {
    const lower = key.toLowerCase()
    if (lower === 'token' || lower === 'password' || lower === 'secret' || lower === 'auth') {
      return true
    }
  }
  return false
}

function isStrictBlockedHttpPath(pathname, url, req = null, { blindRelayOnly = false } = {}) {
  const raw = String(pathname || '/')
  if (raw.includes('\0') || /(^|\/)\.\.(\/|$)/.test(raw)) return true
  if (hasForbiddenSecretQuery(url)) return true
  const method = String(req?.method || 'GET').toUpperCase()

  // 纯盲中转：不透传任何明文前端，只放行 E2EE 端点
  if (blindRelayOnly) {
    const allowedMethods = STRICT_EDGE_HTTP_WHITELIST.get(raw)
    if (allowedMethods) return !allowedMethods.has(method)
    return true
  }

  // 严格零知识：与宿主机保持一致——只挡明文业务接口与带口令的 connect，
  // 放行 HTML / 静态资源，让浏览器拿到宿主机自己的零知识解锁页（E2EE v2 前端壳）。
  if (raw === '/__dsh/connect' || raw.startsWith('/__dsh/connect/')) return true
  if (raw === '/api' || raw.startsWith('/api/')) return true
  if (raw === '/botmode/api' || raw.startsWith('/botmode/api/')) return true
  if (raw === '/gw' || raw.startsWith('/gw/')) return true
  // 控制面接口不允许走设备通道
  if (raw.startsWith('/__dsh/e2e') && method !== 'POST' && method !== 'OPTIONS') return true
  return false
}

function parseOriginList(raw) {
  if (!raw) return []
  const arr = Array.isArray(raw) ? raw : String(raw).split(',')
  const out = []
  for (const item of arr) {
    const s = String(item || '').trim()
    if (!s) continue
    try {
      const u = new URL(s)
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        out.push(u.origin)
      }
    } catch {}
  }
  return [...new Set(out)]
}

function isDesktopAppOriginUrl(u) {
  return (u.protocol === 'app:' || u.protocol === 'dsh:' || u.protocol === 'dsh-app:')
    && (u.hostname === 'app' || u.hostname === 'localhost')
}

function isLocalOrPrivateOrigin(origin, selfOrigin = '') {
  try {
    const u = new URL(origin)
    // 允许 DeepSeek Harness Electron 桌面端自定义协议源（dsh-app://app / app://app / dsh://app）
    if (isDesktopAppOriginUrl(u)) {
      return true
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false
    if (selfOrigin && u.origin === selfOrigin) return true
    const h = u.hostname.toLowerCase()
    if (h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h.endsWith('.local')) return true
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
    if (m) {
      const a = Number(m[1])
      const b = Number(m[2])
      if (a === 10) return true
      if (a === 192 && b === 168) return true
      if (a === 172 && b >= 16 && b <= 31) return true
      if (a === 100 && b >= 64 && b <= 127) return true // Tailscale CGNAT
    }
    return false
  } catch {
    return false
  }
}

function resolveAllowedEmbedOrigin(candidate, allowedOrigins = [], selfOrigin = '') {
  const s = String(candidate || '').trim()
  if (!s) return ''
  let normalized
  try {
    const u = new URL(s)
    const isDesktopApp = isDesktopAppOriginUrl(u)
    if (!isDesktopApp && u.protocol !== 'http:' && u.protocol !== 'https:') return ''
    normalized = isDesktopApp ? `${u.protocol}//${u.host}` : u.origin
  } catch {
    return ''
  }
  if (allowedOrigins.length > 0) {
    return allowedOrigins.includes(normalized) ? normalized : ''
  }
  return isLocalOrPrivateOrigin(normalized, selfOrigin) ? normalized : ''
}

function resolveCorsOrigin(req, allowedOrigins = []) {
  if (!allowedOrigins || allowedOrigins.length === 0) return ''
  const origin = String(req.headers.origin || '').trim()
  if (!origin) return ''
  return allowedOrigins.includes(origin) ? origin : ''
}

function isHttpsRequest(req) {
  const xfProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase()
  if (xfProto === 'https') return true
  return Boolean(req.socket?.encrypted)
}

function scrubForwardHeaders(req) {
  const out = {}
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (lower.startsWith('x-dsh-internal-') || lower === 'x-agent-secret') continue
    out[lower] = Array.isArray(v) ? v.join(', ') : String(v)
  }
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '')
  if (host) out['x-forwarded-host'] = host
  out['x-forwarded-proto'] = isHttpsRequest(req) ? 'https' : 'http'
  return out
}

function normalizeRemoteAddr(addr) {
  const remote = String(addr || '').trim()
  return remote.startsWith('::ffff:') ? remote.slice(7) : remote
}

function extractClientIp(req, trustedProxySet = null) {
  const peerIp = normalizeRemoteAddr(req.socket?.remoteAddress || '')
  // 仅当直连来源属于可信反向代理（如本机 Nginx 127.0.0.1 / ::1）时，才信任 X-Real-IP / X-Forwarded-For
  const trustProxyHeaders = !trustedProxySet
    ? (peerIp === '127.0.0.1' || peerIp === '::1')
    : trustedProxySet.has(peerIp)
  if (trustProxyHeaders) {
    const realIp = String(req.headers['x-real-ip'] || '').trim()
    if (realIp) return normalizeRemoteAddr(realIp)
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    if (xff) return normalizeRemoteAddr(xff)
  }
  return peerIp
}

function requestOrigin(req) {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').trim()
  if (!host) return ''
  return `${isHttpsRequest(req) ? 'https' : 'http'}://${host}`
}

function sendJson(res, status, obj, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded) return
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    ...extraHeaders,
  })
  res.end(body)
}

function sendHtml(res, status, html, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded) return
  const body = Buffer.from(String(html || ''), 'utf8')
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    ...extraHeaders,
  })
  res.end(body)
}

async function readJsonBody(req, maxBytes = 64 * 1024) {
  const buf = await readRequestBody(req, maxBytes)
  if (!buf || buf.length === 0) return {}
  try {
    const parsed = JSON.parse(buf.toString('utf8'))
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    throw new Error('invalid_json')
  }
}

function acceptUpgradeWithExtraHeaders(req, socket, head, { maxPayload = 64 * 1024 * 1024, extraHeaders = [] } = {}) {
  const key = req.headers['sec-websocket-key']
  if (!key || String(req.headers.upgrade ?? '').toLowerCase() !== 'websocket') {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
    return null
  }
  const protocol = String(req.headers['sec-websocket-protocol'] ?? '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
  const lines = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey(String(key))}`,
  ]
  if (protocol.length > 0) lines.push(`Sec-WebSocket-Protocol: ${protocol[0]}`)
  for (const h of extraHeaders) lines.push(h)
  socket.write(`${lines.join('\r\n')}\r\n\r\n`)
  return new WebSocketConnection(socket, { role: 'server', maxPayload, leftover: head })
}

function applyResponseHeaders(res, rawHeaders, { hostId, setHostCookie, isHttps, forceNoStore = false, corsOrigin = '' }) {
  const setCookies = []
  if (rawHeaders && typeof rawHeaders === 'object') {
    for (const [key, value] of Object.entries(rawHeaders)) {
      if (value === undefined || value === null) continue
      const lower = key.toLowerCase()
      if (lower === 'transfer-encoding' || lower === 'connection' || lower === 'keep-alive') continue
      if (corsOrigin && (lower === 'access-control-allow-origin' || lower === 'access-control-allow-credentials')) continue
      if (lower === 'set-cookie') {
        if (Array.isArray(value)) {
          for (const item of value) {
            if (item !== undefined && item !== null) setCookies.push(String(item))
          }
        } else {
          setCookies.push(String(value))
        }
        continue
      }
      if (Array.isArray(value)) {
        res.setHeader(key, value.map(String))
      } else {
        res.setHeader(key, String(value))
      }
    }
  }
  if (forceNoStore) {
    res.setHeader('cache-control', 'no-store')
  }
  if (corsOrigin) {
    res.setHeader('access-control-allow-origin', corsOrigin)
    res.setHeader('vary', 'Origin')
  }
  if (setHostCookie && hostId) {
    const secureAttr = isHttps ? '; Secure' : ''
    setCookies.push(`${HOST_COOKIE_NAME}=${hostId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`)
  }
  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies)
  }
}

function readRequestBody(req, maxBytes = MAX_REQ_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    req.on('data', (chunk) => {
      total += chunk.length
      if (total > maxBytes) {
        reject(new Error('request_body_too_large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(chunks.length > 0 ? Buffer.concat(chunks) : null))
    req.on('error', reject)
  })
}

/** 持久化 hostId → secretHash 存储（对标 Cloudflare DO storage，重启不丢）。 */
class HostSecretStore {
  constructor(filePath) {
    this.filePath = filePath
    this.records = new Map()
    this.#load()
  }

  #load() {
    if (!this.filePath || !existsSync(this.filePath)) return
    try {
      const parsed = JSON.parse(readFileSync(this.filePath, 'utf8'))
      if (parsed && typeof parsed === 'object') {
        for (const [hostId, rec] of Object.entries(parsed)) {
          if (rec && typeof rec.secretHash === 'string') {
            this.records.set(hostId, rec)
          }
        }
      }
    } catch {}
  }

  #save() {
    if (!this.filePath) return
    try {
      mkdirSync(dirname(this.filePath), { recursive: true })
      const obj = {}
      for (const [k, v] of this.records.entries()) obj[k] = v
      const tmp = `${this.filePath}.tmp-${process.pid}-${Date.now()}`
      writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode: 0o600 })
      renameSync(tmp, this.filePath)
    } catch {}
  }

  verifyOrBind(hostId, secret) {
    const incomingHash = sha256Hex(secret)
    const existing = this.records.get(hostId)
    if (!existing) {
      this.records.set(hostId, { secretHash: incomingHash, boundAt: Date.now() })
      this.#save()
      return true
    }
    return safeEqualHex(existing.secretHash, incomingHash)
  }
}

/** 单个 hostId 的隔离房间（对标 Cloudflare Durable Object DshHub）。 */
class HostRoom {
  constructor(hostId, logger, accountStore = null, { blindRelayOnly = false, trustedProxySet = null, corsAllowedOrigins = [] } = {}) {
    this.hostId = hostId
    this.logger = logger
    this.accountStore = accountStore
    this.blindRelayOnly = Boolean(blindRelayOnly)
    this.trustedProxySet = trustedProxySet
    this.corsAllowedOrigins = corsAllowedOrigins
    /** @type {Map<string, Set<{ ws: WebSocketConnection, lane: string, protoVer: number, e2eMode: string, ip: string, connectedAt: number }>>} */
    this.agentsByLane = new Map([
      ['rt', new Set()],
      ['bulk', new Set()],
      ['default', new Set()],
    ])
    this.allAgents = new Set()
    this.pending = new Map() // reqId -> pending http entry
    this.clients = new Map() // bridgeId -> { ws, lane, ip, connectedAt, bytesUp, bytesDown }
    this.onlineSince = 0
    this.lastHostIp = ''
  }

  addAgent(ws, { lane, protoVer, e2eMode, ip = '' }) {
    const now = Date.now()
    const wasOffline = this.allAgents.size === 0
    const record = { ws, lane, protoVer, e2eMode, ip: String(ip || ''), connectedAt: now, lastActivityAt: now }
    // 按泳道踢除旧僵尸连接：rt 与 bulk 双泳道并存互不干扰
    if (lane === 'default') {
      for (const old of [...this.allAgents]) {
        try { old.ws.close(4000, 'replaced') } catch {}
      }
    } else {
      for (const old of [...this.agentsByLane.get(lane), ...this.agentsByLane.get('default')]) {
        try { old.ws.close(4000, 'replaced') } catch {}
      }
    }

    this.agentsByLane.get(lane).add(record)
    this.allAgents.add(record)
    if (wasOffline || !this.onlineSince) {
      this.onlineSince = now
    }
    if (record.ip) this.lastHostIp = record.ip
    this.accountStore?.recordAgentConnect?.(this.hostId, {
      ip: record.ip,
      lane,
      firstOnline: wasOffline,
    })

    ws.on('pong', () => { record.lastActivityAt = Date.now() })
    ws.on('ping', () => { record.lastActivityAt = Date.now() })
    ws.on('message', (payload, isText) => {
      record.lastActivityAt = Date.now()
      if (isText) {
        const text = payload.toString('utf8')
        if (text === 'ping') {
          ws.sendText('pong')
          return
        }
        this.#onAgentText(record, text)
      } else {
        this.#onAgentBinary(record, payload)
      }
    })

    const handleDisconnect = () => {
      if (!this.allAgents.has(record)) return
      this.agentsByLane.get(lane).delete(record)
      this.allAgents.delete(record)
      this.#onAgentClosed(record)
    }

    ws.on('close', (code, reason) => {
      this.logger?.warn?.(`dsh-gateway-hub: agent closed host=${this.hostId} lane=${lane} code=${code} reason=${reason || ''}`)
      handleDisconnect()
    })

    ws.on('error', (err) => {
      this.logger?.warn?.(`dsh-gateway-hub: agent error host=${this.hostId} lane=${lane} err=${String(err?.message || err)}`)
      handleDisconnect()
    })

    return record
  }

  getStatsSnapshot(now = Date.now()) {
    const online = this.allAgents.size > 0
    const hostIps = new Set()
    for (const a of this.allAgents) {
      if (a.ip) hostIps.add(a.ip)
    }
    const clientIps = new Set()
    for (const c of this.clients.values()) {
      if (c.ip) clientIps.add(c.ip)
    }
    return {
      online,
      agentConns: this.allAgents.size,
      hostDeviceCount: online ? Math.max(1, hostIps.size) : 0,
      clientDeviceCount: this.clients.size,
      activeHostIps: [...hostIps],
      activeClientIps: [...clientIps],
      onlineSince: online ? this.onlineSince : 0,
      liveOnlineMs: online && this.onlineSince ? Math.max(0, now - this.onlineSince) : 0,
    }
  }

  kickAll(reason = 'kicked by admin') {
    for (const a of [...this.allAgents]) {
      try { a.ws.close(4003, reason) } catch {}
    }
    for (const c of [...this.clients.values()]) {
      try { c.ws.close(4003, reason) } catch {}
    }
  }

  pickAgent(preferredLane = null) {
    const bestOf = (lane) => {
      const set = this.agentsByLane.get(lane)
      if (!set || set.size === 0) return null
      let best = null
      for (const item of set) {
        if (!item.ws || item.ws.closed) continue
        if (!best || item.ws.bufferedAmount <= best.ws.bufferedAmount) best = item
      }
      return best
    }
    if (preferredLane === 'rt') {
      return bestOf('rt') || bestOf('default') || bestOf('bulk')
    }
    if (preferredLane === 'bulk') {
      return bestOf('bulk') || bestOf('default') || bestOf('rt')
    }
    return bestOf('rt') || bestOf('default') || bestOf('bulk')
  }

  /** 服务端周期保活与僵尸连接回收：防止 NAT 静默断流及半开连接长期阻塞用户请求。 */
  sweepLiveness(now = Date.now()) {
    for (const record of [...this.allAgents]) {
      if (!record.ws || record.ws.closed) continue
      const idleMs = now - (record.lastActivityAt || record.connectedAt || now)
      const deadLimit = record.lane === 'bulk' ? AGENT_DEAD_BULK_MS : AGENT_DEAD_RT_MS
      if (idleMs > deadLimit) {
        this.logger?.warn?.(`dsh-gateway-hub: evicting stale agent host=${this.hostId} lane=${record.lane} idleMs=${idleMs}`)
        try { record.ws.close(4001, 'agent heartbeat timeout') } catch {}
        continue
      }
      if (idleMs >= AGENT_PING_IDLE_MS && record.ws.bufferedAmount < 64 * 1024) {
        try { record.ws.ping() } catch {}
      }
    }
    for (const client of [...this.clients.values()]) {
      if (!client.ws || client.ws.closed) continue
      const idleMs = now - (client.lastActivityAt || client.connectedAt || now)
      if (idleMs >= CLIENT_PING_IDLE_MS && client.ws.bufferedAmount < 64 * 1024) {
        try { client.ws.ping() } catch {}
      }
    }
  }

  isStrictE2e() {
    for (const a of this.allAgents) {
      if (a.e2eMode === 'strict') return true
    }
    return false
  }

  async handleHttp(req, res, url, { upstreamPath, setHostCookie }) {
    const corsOrigin = resolveCorsOrigin(req, this.corsAllowedOrigins)
    const corsHeaders = corsOrigin ? { 'access-control-allow-origin': corsOrigin, vary: 'Origin' } : {}

    // 独立静态前端域的 CORS 预检（支持静态壳与中转服务器彻底分离，避免中转下发 HTML/JS）
    if (req.method === 'OPTIONS' && corsOrigin && upstreamPath.startsWith('/__dsh/')) {
      res.writeHead(204, {
        'access-control-allow-origin': corsOrigin,
        'access-control-allow-methods': 'GET, POST, OPTIONS',
        'access-control-allow-headers': 'Content-Type, X-DSH-E2E-Sid, X-DSH-Host',
        'access-control-max-age': '86400',
        vary: 'Origin',
      })
      res.end()
      return
    }

    const strictEnforced = this.blindRelayOnly || this.isStrictE2e()
    if (strictEnforced && isStrictBlockedHttpPath(upstreamPath, url, req, { blindRelayOnly: this.blindRelayOnly })) {
      return sendJson(res, 403, {
        error: 'e2e_strict_required',
        hostId: this.hostId,
        hint: this.blindRelayOnly
          ? '纯盲中转模式已开启，仅允许 E2EE v3 密文通道，不透传任何明文接口或前端页面'
          : '严格零知识模式已开启，明文业务路径已被边缘拦截；请使用 /__dsh/e2e 密文通道',
      }, corsHeaders)
    }

    const hasBody = !['GET', 'HEAD'].includes(req.method)
    let bodyBuf = null
    if (hasBody) {
      try {
        bodyBuf = await readRequestBody(req)
      } catch (err) {
        return sendJson(res, 413, { error: String(err?.message || 'body_error') }, corsHeaders)
      }
    }

    // 交互式小包 E2EE API（<= 16KB，如聊天、点击、状态查询）与握手控制路径走低延迟 rt 泳道，大文件/静态资源走 bulk 泳道
    const isSmallE2e = upstreamPath === '/__dsh/e2e' && (!bodyBuf || bodyBuf.length <= RT_E2E_MAX_REQ_BYTES)
    const preferredLane = (isRealtimeControlPath(upstreamPath) || isSmallE2e) ? 'rt' : 'bulk'
    const agent = this.pickAgent(preferredLane)
    if (!agent) {
      return sendJson(res, 503, { error: 'agent_offline', hostId: this.hostId }, corsHeaders)
    }

    const id = randomUUID()
    const clientIp = extractClientIp(req, this.trustedProxySet)
    this.accountStore?.recordTraffic?.(this.hostId, {
      bytesUp: bodyBuf ? bodyBuf.length : 0,
      requests: 1,
      clientIp,
    })
    const fwdHeaders = scrubForwardHeaders(req)
    const isHttps = isHttpsRequest(req)
    const entry = {
      res,
      agent,
      hostId: this.hostId,
      clientIp,
      setHostCookie,
      isHttps,
      corsOrigin,
      forceNoStore: upstreamPath.startsWith('/__dsh/'),
      started: false,
      timer: null,
    }

    const armTimer = (ms) => {
      if (entry.timer) clearTimeout(entry.timer)
      entry.timer = setTimeout(() => {
        this.pending.delete(id)
        if (!entry.started) {
          sendJson(res, 504, { error: 'agent_timeout', hostId: this.hostId })
        } else if (!res.writableEnded) {
          try { res.destroy(new Error('stream timeout')) } catch {}
        }
      }, ms)
      entry.timer.unref?.()
    }
    entry.armTimer = armTimer
    armTimer(FIRST_BYTE_TIMEOUT_MS)
    this.pending.set(id, entry)

    res.on('close', () => {
      if (this.pending.has(id) && !res.writableEnded) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        // 通知宿主机立即取消对应的上游请求，避免已断开的下载继续白白占用上行带宽
        try {
          if (entry.agent?.ws && !entry.agent.ws.closed) {
            entry.agent.ws.sendText(JSON.stringify({ type: 'req-cancel', id }))
          }
        } catch {}
      }
    })

    const meta = {
      id,
      method: req.method,
      path: `${upstreamPath}${url.search}`,
      headers: fwdHeaders,
    }

    try {
      if (agent.protoVer >= 2) {
        if (!bodyBuf || bodyBuf.length <= REQ_CHUNK_BYTES) {
          agent.ws.sendBinary(encodeBinFrame(BIN_TYPE.REQ, meta, bodyBuf))
        } else {
          agent.ws.sendText(JSON.stringify({ type: 'req-start', ...meta }))
          for (let off = 0; off < bodyBuf.length; off += REQ_CHUNK_BYTES) {
            const slice = bodyBuf.subarray(off, Math.min(off + REQ_CHUNK_BYTES, bodyBuf.length))
            agent.ws.sendBinary(encodeBinFrame(BIN_TYPE.REQ_CHUNK, { id }, slice))
          }
          agent.ws.sendText(JSON.stringify({ type: 'req-end', id }))
        }
      } else {
        if (!bodyBuf || bodyBuf.length <= REQ_CHUNK_BYTES) {
          agent.ws.sendText(JSON.stringify({
            type: 'req',
            ...meta,
            bodyB64: bodyBuf && bodyBuf.length > 0 ? bodyBuf.toString('base64') : null,
          }))
        } else {
          agent.ws.sendText(JSON.stringify({ type: 'req-start', ...meta }))
          for (let off = 0; off < bodyBuf.length; off += REQ_CHUNK_BYTES) {
            const slice = bodyBuf.subarray(off, Math.min(off + REQ_CHUNK_BYTES, bodyBuf.length))
            agent.ws.sendText(JSON.stringify({ type: 'req-chunk', id, dataB64: slice.toString('base64') }))
          }
          agent.ws.sendText(JSON.stringify({ type: 'req-end', id }))
        }
      }
    } catch (err) {
      clearTimeout(entry.timer)
      this.pending.delete(id)
      sendJson(res, 502, { error: 'agent_send_failed', detail: String(err?.message || err) })
    }
  }

  handleClientWsUpgrade(req, socket, head, url, { upstreamPath, setHostCookie }) {
    const agent = this.pickAgent('rt')
    if (!agent) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\r\n{"error":"agent_offline"}')
      return
    }
    const strictEnforced = this.blindRelayOnly || this.isStrictE2e()
    if (strictEnforced && (upstreamPath !== '/__dsh/ws' || hasForbiddenSecretQuery(url))) {
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"e2e_strict_required"}')
      return
    }

    const extraHeaders = []
    if (setHostCookie && this.hostId) {
      const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
      extraHeaders.push(`Set-Cookie: ${HOST_COOKIE_NAME}=${this.hostId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`)
    }
    const clientWs = acceptUpgradeWithExtraHeaders(req, socket, head, { maxPayload: 64 * 1024 * 1024, extraHeaders })
    if (!clientWs) return

    const bridgeId = randomUUID()
    const clientLane = agent.lane || 'rt'
    const clientIp = extractClientIp(req, this.trustedProxySet)
    const clientRec = {
      ws: clientWs,
      lane: clientLane,
      ip: clientIp,
      connectedAt: Date.now(),
      lastActivityAt: Date.now(),
      bytesUp: 0,
      bytesDown: 0,
    }
    this.clients.set(bridgeId, clientRec)
    this.accountStore?.recordTraffic?.(this.hostId, { clientIp })
    clientWs.on('pong', () => { clientRec.lastActivityAt = Date.now() })
    clientWs.on('ping', () => { clientRec.lastActivityAt = Date.now() })

    const fwdHeaders = scrubForwardHeaders(req)
    try {
      agent.ws.sendText(JSON.stringify({
        type: 'ws-open',
        id: bridgeId,
        path: `${upstreamPath}${url.search}`,
        headers: fwdHeaders,
      }))
    } catch {
      this.clients.delete(bridgeId)
      try { clientWs.close(1011, 'agent send failed') } catch {}
      return
    }

    clientWs.on('message', (payload, isText) => {
      clientRec.lastActivityAt = Date.now()
      const targetAgent = this.pickAgent(clientLane)
      if (!targetAgent) {
        try { clientWs.close(1011, 'agent offline') } catch {}
        return
      }
      const nBytes = payload?.length || 0
      clientRec.bytesUp += nBytes
      if (nBytes > 0) this.accountStore?.recordTraffic?.(this.hostId, { bytesUp: nBytes })
      try {
        if (isText) {
          targetAgent.ws.sendText(JSON.stringify({ type: 'ws-frame', id: bridgeId, bin: false, data: payload.toString('utf8') }))
        } else if (targetAgent.protoVer >= 2) {
          targetAgent.ws.sendBinary(encodeBinFrame(BIN_TYPE.WS_BIN, { id: bridgeId }, payload))
        } else {
          targetAgent.ws.sendText(JSON.stringify({ type: 'ws-frame', id: bridgeId, bin: true, data: payload.toString('base64') }))
        }
      } catch {}
    })

    const onClientClose = (code = 1000, reason = '') => {
      const cur = this.clients.get(bridgeId)
      if (!cur) return
      this.clients.delete(bridgeId)
      this.accountStore?.recordClientWsSession?.(this.hostId, {
        ip: cur.ip,
        startedAt: cur.connectedAt,
        endedAt: Date.now(),
        bytesUp: cur.bytesUp,
        bytesDown: cur.bytesDown,
      })
      const targetAgent = this.pickAgent(clientLane)
      if (targetAgent) {
        try {
          targetAgent.ws.sendText(JSON.stringify({
            type: 'ws-close',
            id: bridgeId,
            code: sanitizeCloseCode(code),
            reason: String(reason || '').slice(0, 120),
          }))
        } catch {}
      }
    }
    clientWs.on('close', onClientClose)
    clientWs.on('error', () => onClientClose(1011, 'client error'))
  }

  #onAgentBinary(record, raw) {
    const frame = decodeBinFrame(raw)
    if (!frame) return
    const { type, meta, payload } = frame
    if (type === BIN_TYPE.RES && meta?.id) {
      const entry = this.pending.get(meta.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(meta.id)
      const status = Number(meta.status) || 200
      if (!NULL_BODY_STATUSES.has(status) && payload.length > 0) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: payload.length })
      }
      if (!entry.res.headersSent) {
        applyResponseHeaders(entry.res, meta.headers, entry)
        if (!NULL_BODY_STATUSES.has(status)) {
          entry.res.setHeader('content-length', payload.length)
        }
        entry.res.writeHead(status)
      }
      if (!entry.res.writableEnded) {
        if (NULL_BODY_STATUSES.has(status)) entry.res.end()
        else entry.res.end(payload)
      }
      return
    }
    if (type === BIN_TYPE.RES_CHUNK && meta?.id) {
      const entry = this.pending.get(meta.id)
      if (!entry || !entry.started) return
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      if (payload.length > 0 && !entry.res.writableEnded) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: payload.length })
        try {
          entry.res.write(payload)
        } catch {
          clearTimeout(entry.timer)
          this.pending.delete(meta.id)
        }
      }
      return
    }
    if (type === BIN_TYPE.WS_BIN && meta?.id) {
      const client = this.clients.get(meta.id)
      if (client) {
        client.lastActivityAt = Date.now()
        if (payload.length > 0) {
          client.bytesDown += payload.length
          this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: payload.length })
        }
        try { client.ws.sendBinary(payload) } catch {}
      }
    }
  }

  #onAgentText(record, raw) {
    let msg
    try { msg = JSON.parse(raw) } catch { return }

    if (msg.type === 'agent-policy') {
      const nextMode = msg.e2eStrict ? 'strict' : 'optional'
      for (const a of this.allAgents) a.e2eMode = nextMode
      return
    }

    if (msg.type === 'res' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(msg.id)
      const status = Number(msg.status) || 200
      const body = msg.bodyB64
        ? Buffer.from(msg.bodyB64, 'base64')
        : (msg.body ? Buffer.from(msg.body) : Buffer.alloc(0))
      if (!NULL_BODY_STATUSES.has(status) && body.length > 0) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: body.length })
      }
      if (!entry.res.headersSent) {
        applyResponseHeaders(entry.res, msg.headers, entry)
        if (!NULL_BODY_STATUSES.has(status)) {
          entry.res.setHeader('content-length', body.length)
        }
        entry.res.writeHead(status)
      }
      if (!entry.res.writableEnded) {
        if (NULL_BODY_STATUSES.has(status)) entry.res.end()
        else entry.res.end(body)
      }
      return
    }

    if (msg.type === 'res-start' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry || entry.started) return
      entry.started = true
      const status = Number(msg.status) || 200
      if (!entry.res.headersSent) {
        applyResponseHeaders(entry.res, msg.headers, entry)
        // 禁止 Nginx/反代缓冲流式分块与 SSE，确保首字节和每块数据零延迟直达浏览器
        entry.res.setHeader('x-accel-buffering', 'no')
        entry.res.writeHead(status)
      }
      if (NULL_BODY_STATUSES.has(status)) {
        clearTimeout(entry.timer)
        this.pending.delete(msg.id)
        if (!entry.res.writableEnded) entry.res.end()
        return
      }
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      return
    }

    if (msg.type === 'res-chunk' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry || !entry.started) return
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      const bytes = msg.dataB64 ? Buffer.from(msg.dataB64, 'base64') : Buffer.alloc(0)
      if (bytes.length > 0 && !entry.res.writableEnded) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: bytes.length })
        try {
          entry.res.write(bytes)
        } catch {
          clearTimeout(entry.timer)
          this.pending.delete(msg.id)
        }
      }
      return
    }

    if (msg.type === 'res-end' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(msg.id)
      if (!entry.res.writableEnded) {
        if (msg.error) {
          try { entry.res.destroy(new Error(String(msg.error))) } catch {}
        } else {
          entry.res.end()
        }
      }
      return
    }

    if (msg.type === 'ws-frame' && msg.id) {
      const client = this.clients.get(msg.id)
      if (client) {
        try {
          if (msg.bin) {
            const buf = Buffer.from(msg.data || '', 'base64')
            client.bytesDown += buf.length
            if (buf.length > 0) this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: buf.length })
            client.ws.sendBinary(buf)
          } else {
            const txt = String(msg.data ?? '')
            const n = Buffer.byteLength(txt, 'utf8')
            client.bytesDown += n
            if (n > 0) this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: n })
            client.ws.sendText(txt)
          }
        } catch {}
      }
      return
    }

    if (msg.type === 'ws-close' && msg.id) {
      const client = this.clients.get(msg.id)
      if (client) {
        this.clients.delete(msg.id)
        this.accountStore?.recordClientWsSession?.(this.hostId, {
          ip: client.ip,
          startedAt: client.connectedAt,
          endedAt: Date.now(),
          bytesUp: client.bytesUp,
          bytesDown: client.bytesDown,
        })
        try {
          client.ws.close(sanitizeCloseCode(msg.code), String(msg.reason || '').slice(0, 120))
        } catch {}
      }
    }
  }

  #onAgentClosed(record) {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.agent === record) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        if (!entry.started) {
          sendJson(entry.res, 502, { error: 'agent_disconnected', hostId: this.hostId })
        } else if (!entry.res.writableEnded) {
          try { entry.res.destroy(new Error('agent disconnected')) } catch {}
        }
      }
    }
    if (this.allAgents.size === 0) {
      const startedAt = this.onlineSince
      this.onlineSince = 0
      this.accountStore?.recordAgentDisconnect?.(this.hostId, {
        ip: record.ip || this.lastHostIp || '',
        startedAt,
        endedAt: Date.now(),
        fullyOffline: true,
      })
      for (const [bridgeId, client] of [...this.clients.entries()]) {
        this.clients.delete(bridgeId)
        this.accountStore?.recordClientWsSession?.(this.hostId, {
          ip: client.ip,
          startedAt: client.connectedAt,
          endedAt: Date.now(),
          bytesUp: client.bytesUp,
          bytesDown: client.bytesDown,
        })
        try { client.ws.close(1011, 'agent disconnected') } catch {}
      }
    }
  }
}

/** 创建自托管中转枢纽服务实例（支持编程式单测与独立常驻运行）。 */
export function createGatewayServer({
  host = '127.0.0.1',
  port = 44692,
  adminHost = host,
  adminPort = null,
  adminMaxFailures = 5,
  dataDir = join(homedir(), '.dsh-gateway-hub'),
  publicUrl = '',
  clientUrlTemplate = '',
  requireAccount = true,
  randomSlug = false,
  blindRelayOnly = false,
  trustedProxyIps = ['127.0.0.1', '::1'],
  authEmbedAllowedOrigins = [],
  corsAllowedOrigins = [],
  smtp = null,
  sendMail = null,
  turnstileSitekey = '',
  turnstileSecret = '',
  turnstileVerifier = null,
  adminPassword = '',
  sessionSecret = '',
  logger = console,
} = {}) {
  const store = new HostSecretStore(dataDir ? join(dataDir, 'hosts.json') : null)
  const trustedProxySet = new Set(
    (Array.isArray(trustedProxyIps) ? trustedProxyIps : String(trustedProxyIps || '').split(','))
      .map((s) => normalizeRemoteAddr(s))
      .filter(Boolean),
  )
  const allowedEmbedOrigins = parseOriginList(authEmbedAllowedOrigins)
  const allowedCorsOrigins = parseOriginList(corsAllowedOrigins)
  const resolvedSendMail = typeof sendMail === 'function'
    ? sendMail
    : (smtp?.user && smtp?.pass
      ? (payload) => sendVerificationEmail(smtp, payload)
      : null)

  const accountStore = new HubAccountStore({
    dataDir,
    publicUrl,
    randomSlug,
    turnstileSitekey,
    turnstileSecret,
    turnstileVerifier,
    adminPassword,
    adminMaxFailures,
    sessionSecret,
    sendMail: resolvedSendMail,
    logger,
  })
  const rooms = new Map() // hostId -> HostRoom
  const clientEntryTemplate = String(clientUrlTemplate || '').trim()

  function getRoom(hostId) {
    const key = String(hostId || '').toLowerCase()
    let room = rooms.get(key)
    if (!room) {
      room = new HostRoom(key, logger, accountStore, {
        blindRelayOnly,
        trustedProxySet,
        corsAllowedOrigins: allowedCorsOrigins,
      })
      rooms.set(key, room)
    }
    return room
  }

  function stripHostPrefixPath(pathname, stripPrefix) {
    if (!stripPrefix) return pathname
    if (pathname === stripPrefix) return '/'
    if (pathname.startsWith(`${stripPrefix}/`)) return pathname.slice(stripPrefix.length) || '/'
    return pathname
  }

  function isAdminAuthed(req) {
    const cookies = parseCookies(req.headers.cookie || '')
    return accountStore.verifyAdminCookieToken(cookies[ADMIN_COOKIE_NAME] || '')
  }

  function currentUserEmail(req) {
    const cookies = parseCookies(req.headers.cookie || '')
    return accountStore.verifyUserCookieToken(cookies[USER_COOKIE_NAME] || '')
  }

  function userCookieHeader(email, req) {
    const token = accountStore.issueUserCookieToken(email)
    const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
    return `${USER_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200${secureAttr}`
  }

  function buildEntryUrl(hostId, reqOrigin) {
    const base = String(reqOrigin || publicUrl || '').replace(/\/+$/, '')
    if (clientEntryTemplate) {
      return clientEntryTemplate
        .replace(/\{hostId\}/g, encodeURIComponent(hostId))
        .replace(/\{host\}/g, encodeURIComponent(hostId))
    }
    return base ? `${base}/${hostId}` : `/${hostId}`
  }

  function decorateHosts(hosts, reqOrigin) {
    return (Array.isArray(hosts) ? hosts : []).map((h) => {
      const stats = getRoom(h.hostId).getStatsSnapshot()
      return {
        ...h,
        entryUrl: h.entryUrl || buildEntryUrl(h.hostId, reqOrigin),
        online: Boolean(stats.online),
        agentConns: stats.agentConns,
      }
    })
  }

  function describeHosts(email, reqOrigin) {
    return accountStore.listHosts(email, reqOrigin).map((h) => {
      const stats = getRoom(h.hostId).getStatsSnapshot()
      return {
        ...h,
        online: Boolean(stats.online),
        agentConns: stats.agentConns,
        clientDeviceCount: stats.clientDeviceCount,
        entryUrl: buildEntryUrl(h.hostId, reqOrigin),
      }
    })
  }

  function kickUserHosts(email, reason) {
    for (const h of accountStore.listHosts(email)) {
      rooms.get(h.hostId)?.kickAll(reason)
    }
  }

  async function handleControlRoutes(req, res, url) {
    const { pathname } = url
    const method = req.method || 'GET'
    const remoteIp = extractClientIp(req, trustedProxySet)
    const origin = requestOrigin(req)
    const effectivePublicUrl = publicUrl || origin

    // ── 认证页面 ──
    if (method === 'GET' && (pathname === '/auth' || pathname === '/login' || pathname === '/register' || pathname === '/reset')) {
      const embed = url.searchParams.get('embed') === '1'
      const theme = url.searchParams.get('theme') === 'light' ? 'light' : 'dark'
      const initialMode = url.searchParams.get('mode')
        || (pathname === '/register' ? 'register' : (pathname === '/reset' ? 'reset' : 'login'))
      const requestedParentOrigin = url.searchParams.get('parentOrigin') || ''
      const deviceKey = url.searchParams.get('deviceKey') || ''
      const deviceLabel = url.searchParams.get('deviceLabel') || ''
      const rawNext = String(url.searchParams.get('next') || '').trim()
      const nextPath = rawNext.startsWith('/') && !rawNext.startsWith('//') ? rawNext : '/devices'
      let selfOrigin = ''
      try { selfOrigin = effectivePublicUrl ? new URL(effectivePublicUrl).origin : '' } catch {}
      const targetOrigin = embed ? resolveAllowedEmbedOrigin(requestedParentOrigin, allowedEmbedOrigins, selfOrigin) : ''
      let targetFrameSource = targetOrigin
      if (targetOrigin) {
        try {
          const tu = new URL(targetOrigin)
          if (isDesktopAppOriginUrl(tu)) {
            targetFrameSource = `${targetOrigin} ${tu.protocol}`
          }
        } catch {}
      }
      const frameAncestors = embed
        ? (allowedEmbedOrigins.length > 0
          ? allowedEmbedOrigins.join(' ')
          : (targetFrameSource || "'none'"))
        : "'none'"
      const authSecHeaders = {
        'content-security-policy': `frame-ancestors ${frameAncestors}`,
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        ...(frameAncestors === "'none'" ? { 'x-frame-options': 'DENY' } : {}),
      }
      sendHtml(res, 200, renderAuthPage({
        sitekey: turnstileSitekey,
        publicUrl: effectivePublicUrl,
        embed,
        targetOrigin,
        randomSlug,
        theme,
        initialMode,
        deviceKey,
        deviceLabel,
        nextPath,
      }), authSecHeaders)
      return true
    }

    // ── 我的设备（多主机）页面 ──
    if (method === 'GET' && (pathname === '/devices' || pathname === '/account')) {
      const email = currentUserEmail(req)
      if (!email) {
        res.writeHead(302, { location: '/auth?next=/devices', 'cache-control': 'no-store' })
        res.end()
        return true
      }
      const hosts = describeHosts(email, effectivePublicUrl)
      sendHtml(res, 200, renderDevicesPage({
        email,
        accountSlug: accountStore.getUserByEmail(email)?.slug || '',
        hosts,
        publicUrl: effectivePublicUrl,
        randomSlug,
      }), {
        'content-security-policy': "frame-ancestors 'none'",
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'cache-control': 'no-store',
      })
      return true
    }

    // ── 账号认证 API ──
    if (method === 'POST' && pathname === '/api/auth/send-code') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.sendEmailCode({
        email: body.email,
        purpose: body.purpose,
        remoteIp,
        reqOrigin: origin,
      })
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/register') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.register({
        email: body.email,
        code: body.code,
        password: body.password,
        confirmPassword: body.confirmPassword,
        turnstileToken: body.turnstileToken,
        deviceKey: body.deviceKey,
        deviceLabel: body.deviceLabel,
        remoteIp,
        reqOrigin: origin,
      })
      if (r.ok && r.user?.email) {
        const hosts = describeHosts(r.user.email, effectivePublicUrl)
        r.user.hosts = hosts
        if (body.registerDevice === true && hosts[0]) {
          r.user.hostId = hosts[0].hostId
          r.user.publicUrl = hosts[0].publicUrl
          r.user.deviceLabel = hosts[0].label
          r.user.deviceCreated = true
        }
      }
      sendJson(res, r.status || (r.ok ? 201 : 400), r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.login({
        email: body.email,
        password: body.password,
        turnstileToken: body.turnstileToken,
        // 普通网页登录绝不轮换已有设备密钥，避免在线宿主机被无声踢下线
        rotateAgentSecret: false,
        remoteIp,
        reqOrigin: origin,
      })
      if (r.ok && r.user?.email && body.registerDevice === true) {
        // 插件通道二登录：自动将当前宿主机加入设备列表（同机复用，新机自动分配 remote2/remote3…），互不顶号
        const enrolled = accountStore.enrollDeviceHost({
          email: r.user.email,
          deviceKey: body.deviceKey,
          deviceLabel: body.deviceLabel,
          isHostOnline: (hid) => (rooms.get(hid)?.allAgents?.size || 0) > 0,
          reqOrigin: effectivePublicUrl,
        })
        if (!enrolled.ok) {
          sendJson(res, enrolled.status || 400, enrolled, { 'set-cookie': userCookieHeader(r.user.email, req) })
          return true
        }
        if (enrolled.rotated) {
          rooms.get(enrolled.hostId)?.kickAll('host secret rotated')
        }
        r.user.hostId = enrolled.hostId
        r.user.agentSecret = enrolled.agentSecret
        r.user.agentSecretIssued = true
        r.user.publicUrl = enrolled.host.publicUrl
        r.user.deviceLabel = enrolled.host.label
        r.user.deviceCreated = enrolled.created
      }
      if (r.ok && r.user?.email) {
        r.user.hosts = describeHosts(r.user.email, effectivePublicUrl)
      }
      sendJson(res, r.status || (r.ok ? 200 : 401), r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/rotate-secret') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.login({
        email: body.email,
        password: body.password,
        turnstileToken: body.turnstileToken,
        rotateAgentSecret: true,
        remoteIp,
        reqOrigin: origin,
      })
      if (r.ok && r.rotated && r.user?.slug) {
        rooms.get(r.user.slug)?.kickAll('agent secret rotated')
      }
      sendJson(res, r.status || (r.ok ? 200 : 401), r)
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/reset-password') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const enrollFromPlugin = body.registerDevice === true
      const r = await accountStore.resetPassword({
        email: body.email,
        code: body.code,
        password: body.password,
        confirmPassword: body.confirmPassword,
        turnstileToken: body.turnstileToken,
        rotateAgentSecret: enrollFromPlugin ? false : (body.rotateAgentSecret !== false),
        remoteIp,
        reqOrigin: origin,
      })
      if (r.ok && r.user?.email && enrollFromPlugin) {
        const enrolled = accountStore.enrollDeviceHost({
          email: r.user.email,
          deviceKey: body.deviceKey,
          deviceLabel: body.deviceLabel,
          isHostOnline: (hid) => (rooms.get(hid)?.allAgents?.size || 0) > 0,
          reqOrigin: effectivePublicUrl,
        })
        if (!enrolled.ok) {
          sendJson(res, enrolled.status || 400, enrolled, { 'set-cookie': userCookieHeader(r.user.email, req) })
          return true
        }
        if (enrolled.rotated) {
          rooms.get(enrolled.hostId)?.kickAll('host secret rotated')
        }
        r.user.hostId = enrolled.hostId
        r.user.agentSecret = enrolled.agentSecret
        r.user.agentSecretIssued = true
        r.user.publicUrl = enrolled.host.publicUrl
        r.user.deviceLabel = enrolled.host.label
        r.user.deviceCreated = enrolled.created
      } else if (r.ok && r.rotated && r.user?.email) {
        kickUserHosts(r.user.email, 'agent secret rotated')
      }
      if (r.ok && r.user?.email) r.user.hosts = describeHosts(r.user.email, effectivePublicUrl)
      sendJson(res, r.status || (r.ok ? 200 : 400), r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    // ── 账号会话与多主机（设备）管理 ──
    if (method === 'POST' && (pathname === '/api/auth/logout' || pathname === '/api/account/logout')) {
      sendJson(res, 200, { ok: true }, {
        'set-cookie': `${USER_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
      })
      return true
    }

    if (pathname === '/api/account/hosts') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      if (method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          email,
          hosts: describeHosts(email, effectivePublicUrl),
          gatewayUrl: effectivePublicUrl,
        })
        return true
      }
      if (method === 'POST') {
        let body
        try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
        const r = accountStore.createHost({
          email,
          label: body.label,
          reqOrigin: effectivePublicUrl,
        })
        if (r.ok) {
          r.host = { ...r.host, online: false, agentConns: 0, entryUrl: buildEntryUrl(r.host.hostId, effectivePublicUrl) }
        }
        sendJson(res, r.status || (r.ok ? 201 : 400), r)
        return true
      }
      sendJson(res, 405, { ok: false, error: 'method_not_allowed' })
      return true
    }

    if (method === 'POST' && pathname === '/api/account/hosts/rename') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = accountStore.renameHost({ email, hostId: body.hostId, label: body.label })
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    if (method === 'POST' && (pathname === '/api/account/hosts/revoke' || pathname === '/api/account/hosts/rotate')) {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const hostId = String(body.hostId || '').toLowerCase()
      const r = pathname.endsWith('/revoke')
        ? accountStore.revokeHost({ email, hostId })
        : accountStore.rotateHostSecret({ email, hostId })
      if (r.ok) {
        rooms.get(hostId)?.kickAll(pathname.endsWith('/revoke') ? 'host revoked' : 'host secret rotated')
      }
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    return false
  }

  async function handleAdminRoutes(req, res, url) {
    const { pathname } = url
    const method = req.method || 'GET'
    const remoteIp = extractClientIp(req, trustedProxySet)
    const origin = requestOrigin(req)
    const effectivePublicUrl = publicUrl || origin
    const secHeaders = {
      'x-frame-options': 'DENY',
      'x-robots-tag': 'noindex, nofollow',
    }

    // 前置 IP 封禁拦截：已被封禁的 IP 禁止访问管理面板页面与所有管理接口
    const bannedRec = accountStore.isAdminIpBanned(remoteIp)
    if (bannedRec) {
      if (pathname.startsWith('/api/')) {
        sendJson(res, 403, {
          ok: false,
          error: 'ip_banned',
          banned: true,
          ip: bannedRec.ip,
          failures: bannedRec.failures,
          bannedAt: bannedRec.bannedAt,
          message: '当前 IP 因多次管理员密码尝试错误已被封禁',
        }, secHeaders)
      } else {
        sendHtml(
          res,
          403,
          `<!doctype html><meta charset="utf-8"><title>403 Forbidden</title><body style="font-family:system-ui,-apple-system,sans-serif;background:#0b101b;color:#f1f5f9;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px"><div style="max-width:440px;width:100%;padding:28px;border:1px solid #7f1d1d;border-radius:16px;background:#131b2b"><h2 style="margin:0 0 10px;color:#f87171">访问已被拒绝 (IP 已封禁)</h2><p style="color:#94a3b8;margin:0;line-height:1.65;font-size:14px">当前 IP 因管理员密码连续错误达到上限已被封禁，请联系服务器管理员处理。</p></div></body>`,
          secHeaders,
        )
      }
      return true
    }

    if (method === 'GET' && (pathname === '/' || pathname === '/admin' || pathname === '/admin/')) {
      sendHtml(res, 200, renderAdminPage({
        publicUrl: effectivePublicUrl,
        authenticated: isAdminAuthed(req),
      }), secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/login') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }, secHeaders), true }
      if (!accountStore.verifyAdminPassword(body.password)) {
        const fail = accountStore.recordAdminLoginFailure(remoteIp)
        if (fail.banned) {
          sendJson(res, 403, {
            ok: false,
            error: 'ip_banned',
            banned: true,
            failures: fail.failures,
            remaining: 0,
            message: `管理员密码连续错误 ${fail.failures} 次，当前 IP 已被封禁`,
          }, secHeaders)
          return true
        }
        sendJson(res, 401, {
          ok: false,
          error: 'invalid_admin_password',
          failures: fail.failures,
          remaining: fail.remaining,
          message: `管理员密码错误（还可尝试 ${fail.remaining} 次，连续错误 ${fail.maxFailures} 次将封禁 IP）`,
        }, secHeaders)
        return true
      }
      accountStore.clearAdminLoginFailures(remoteIp)
      accountStore.recordEvent('admin_login_ok', { ip: remoteIp })
      const token = accountStore.issueAdminCookieToken()
      const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
      sendJson(res, 200, { ok: true }, {
        ...secHeaders,
        'set-cookie': `${ADMIN_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${secureAttr}`,
      })
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/logout') {
      const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
      sendJson(res, 200, { ok: true }, {
        ...secHeaders,
        'set-cookie': `${ADMIN_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureAttr}`,
      })
      return true
    }

    if (method === 'GET' && pathname === '/api/admin/overview') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      sendJson(res, 200, accountStore.buildAdminOverview(rooms, effectivePublicUrl), secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/user/toggle') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }, secHeaders), true }
      const user = accountStore.setUserDisabled(body.slug || body.email, Boolean(body.disabled))
      if (!user) {
        sendJson(res, 404, { ok: false, error: 'user_not_found' }, secHeaders)
        return true
      }
      if (user.disabled) {
        kickUserHosts(user.email, 'account disabled by admin')
      }
      sendJson(res, 200, { ok: true, slug: user.slug, disabled: user.disabled }, secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/user/kick') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }, secHeaders), true }
      const slug = String(body.slug || '').trim().toLowerCase()
      const target = accountStore.getUserBySlug(slug)
      if (target) {
        kickUserHosts(target.email, 'kicked by admin')
      } else {
        rooms.get(slug)?.kickAll('kicked by admin')
      }
      accountStore.recordEvent('admin_kick', { slug, ip: remoteIp })
      sendJson(res, 200, { ok: true, slug }, secHeaders)
      return true
    }

    if (method === 'GET' && pathname === '/api/admin/bans') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      sendJson(res, 200, { ok: true, maxFailures: accountStore.adminMaxFailures, bans: accountStore.listAdminBans() }, secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/bans/unban') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }, secHeaders), true }
      const targetIp = String(body.ip || '').trim()
      if (!targetIp) {
        sendJson(res, 400, { ok: false, error: 'ip_required' }, secHeaders)
        return true
      }
      const removed = accountStore.unbanAdminIp(targetIp)
      sendJson(res, 200, { ok: true, ip: targetIp, removed, bans: accountStore.listAdminBans() }, secHeaders)
      return true
    }

    return false
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://hub.invalid')
    if (url.pathname === '/ping' || url.pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('ok')
      return
    }
    if (url.pathname.startsWith('/agent/')) {
      return sendJson(res, 426, { error: 'expected_websocket' })
    }

    // 主服务端口明确拒绝 /admin 与 /api/admin/*（管理面板仅在独立管理端口提供）
    if (
      url.pathname === '/admin'
      || url.pathname === '/admin/'
      || url.pathname.startsWith('/admin/')
      || url.pathname.startsWith('/api/admin/')
    ) {
      return sendJson(res, 404, { error: 'not_found' })
    }

    // 控制面路由（认证页、账号 API）优先处理，避免被 Cookie 里的 dsh-auth-gw-host 劫持
    if (
      url.pathname === '/auth'
      || url.pathname === '/login'
      || url.pathname === '/register'
      || url.pathname === '/reset'
      || url.pathname === '/devices'
      || url.pathname === '/account'
      || url.pathname.startsWith('/api/auth/')
      || url.pathname.startsWith('/api/account/')
    ) {
      handleControlRoutes(req, res, url).then((handled) => {
        if (!handled) sendJson(res, 404, { error: 'not_found' })
      }).catch((err) => {
        logger?.warn?.(`dsh-gateway-hub control route error: ${String(err?.message ?? err)}`)
        sendJson(res, 500, { ok: false, error: 'internal_error', message: '服务内部错误' })
      })
      return
    }

    const resolved = resolveInboundHost(req, url, {
      resolveHostId: (id) => accountStore.findHostByHostId(id)?.host?.hostId || '',
    })
    if (!resolved) {
      // 已登录的账号直接进入「我的设备」，不再看落地页
      if (req.method === 'GET' && url.pathname === '/' && currentUserEmail(req)) {
        res.writeHead(302, { location: '/devices', 'cache-control': 'no-store' })
        res.end()
        return
      }
      const accept = String(req.headers.accept || '')
      if (req.method === 'GET' && accept.includes('text/html')) {
        sendHtml(
          res,
          200,
          `<!doctype html><meta charset="utf-8"><title>QuayRemote 自建直连中转网关</title><body style="font-family:system-ui,-apple-system,sans-serif;background:#0b101b;color:#f1f5f9;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px"><div style="max-width:460px;width:100%;padding:28px;border:1px solid #24314a;border-radius:16px;background:#131b2b"><h2 style="margin:0 0 10px">QuayRemote 自建直连中转网关</h2><p style="color:#94a3b8;margin:0 0 18px;line-height:1.65;font-size:14px">请先注册并登录中转账号以获取专属中转通道。中转账号密码与 DSH 远程解锁密钥完全隔离，中转服务器仅盲转发加密数据帧。</p><div style="display:flex;gap:10px;flex-wrap:wrap"><a href="/auth" style="padding:10px 16px;border-radius:9px;background:#3b82f6;color:#fff;text-decoration:none;font-weight:600;font-size:13.5px">账号登录 / 注册</a></div></div></body>`,
          { 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'none'" },
        )
        return
      }
      return sendJson(res, 404, { error: 'missing_host', hint: 'login at /auth or use your dedicated /<slug>/ link' })
    }

    const acct = accountStore.getUserBySlug(resolved.hostId)
    if (acct?.disabled) {
      return sendJson(res, 403, { error: 'account_disabled', hostId: resolved.hostId })
    }

    // 网页已登录账号且绑定多台设备时，访问账号总路径 /<accountSlug> 直接跳到多设备远控列表 /devices
    if (
      acct
      && req.method === 'GET'
      && String(req.headers.accept || '').includes('text/html')
      && (url.pathname === `/${acct.slug}` || url.pathname === `/${acct.slug}/`)
      && currentUserEmail(req) === acct.email
      && Array.isArray(acct.hosts)
      && acct.hosts.length > 1
    ) {
      res.writeHead(302, { location: '/devices', 'cache-control': 'no-store' })
      res.end()
      return
    }

    const room = getRoom(resolved.hostId)

    // 浏览器直接打开设备入口 /<账号>/remoteN：严格模式下宿主机不下发明文解锁页，
    // 由网关给出落地页（无任何密钥），避免用户看到裸 403 JSON。
    const entryPath = resolved.stripPrefix
    const entryStats = room.getStatsSnapshot()
    if (
      req.method === 'GET'
      && entryPath
      && (url.pathname === entryPath || url.pathname === `${entryPath}/`)
      && String(req.headers.accept || '').includes('text/html')
      && (blindRelayOnly || !entryStats.online)
    ) {
      const found = accountStore.findHostByHostId(resolved.hostId)
      const stats = entryStats
      const deviceBase = String(publicUrl || requestOrigin(req) || '').replace(/\/+$/, '')
      const clientUrl = clientEntryTemplate
        ? clientEntryTemplate.replace(/\{hostId\}/g, encodeURIComponent(resolved.hostId)).replace(/\{host\}/g, encodeURIComponent(resolved.hostId))
        : ''
      sendHtml(res, 200, renderDeviceEntryPage({
        hostId: resolved.hostId,
        label: found?.host?.label || '设备',
        accountSlug: found?.user?.slug || '',
        online: Boolean(stats.online),
        publicUrl: `${deviceBase}/${resolved.hostId}`,
        clientUrl,
        gatewayUrl: deviceBase,
      }), {
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'content-security-policy': "frame-ancestors 'none'",
      })
      return
    }

    const upstreamPath = stripHostPrefixPath(url.pathname, resolved.stripPrefix)
    room.handleHttp(req, res, url, {
      upstreamPath,
      setHostCookie: resolved.setHostCookie,
    }).catch((err) => {
      logger?.warn?.(`dsh-gateway-hub http error: ${String(err?.message ?? err)}`)
      sendJson(res, 502, { error: 'gateway_error' })
    })
  })

  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', 'http://hub.invalid')

    // 1) Agent 反向注册通道：wss://<hub>/agent/<hostId>
    if (url.pathname.startsWith('/agent/')) {
      let hostId = ''
      try { hostId = decodeURIComponent(url.pathname.slice('/agent/'.length)) } catch {}
      hostId = hostId.replace(/\/+$/, '').slice(0, 96)
      if (isValidHostId(hostId)) {
        hostId = accountStore.findHostByHostId(hostId)?.host?.hostId || hostId
      }
      if (!isValidHostId(hostId)) {
        socket.end('HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n{"error":"bad_host_id"}')
        return
      }
      const secret = String(req.headers['x-agent-secret'] || url.searchParams.get('secret') || '')
      if (secret.length < 16 || secret.length > 256) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{"error":"agent_secret_required"}')
        return
      }

      if (requireAccount) {
        const authCheck = accountStore.verifyAgentCredentials(hostId, secret)
        if (!authCheck.ok) {
          socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"${authCheck.error}"}`)
          return
        }
      } else {
        const acct = accountStore.getUserBySlug(hostId)
        if (acct) {
          const authCheck = accountStore.verifyAgentCredentials(hostId, secret)
          if (!authCheck.ok) {
            socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"${authCheck.error}"}`)
            return
          }
        } else if (!store.verifyOrBind(hostId, secret)) {
          socket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"agent_secret_mismatch"}')
          return
        }
      }

      const lane = normalizeAgentLane(req.headers['x-agent-lane'])
      const protoVer = Number(req.headers['x-agent-proto'] || 1) >= 2 ? 2 : 1
      const rawE2e = String(req.headers['x-agent-e2e'] || req.headers['x-dsh-e2e-mode'] || '').toLowerCase()
      const e2eMode = rawE2e === 'strict' ? 'strict' : 'optional'
      const agentWs = acceptUpgradeWithExtraHeaders(req, socket, head, { maxPayload: 64 * 1024 * 1024 })
      if (!agentWs) return
      const room = getRoom(hostId)
      const hostIp = extractClientIp(req, trustedProxySet)
      room.addAgent(agentWs, { lane, protoVer, e2eMode, ip: hostIp })
      logger?.info?.(`dsh-gateway-hub: agent connected host=${hostId} lane=${lane} proto=v${protoVer} e2e=${e2eMode} ip=${hostIp}`)
      return
    }

    // 2) 客户端入站 WS（如 /__dsh/ws）
    const resolved = resolveInboundHost(req, url, {
      resolveHostId: (id) => accountStore.findHostByHostId(id)?.host?.hostId || '',
    })
    if (!resolved) {
      socket.end('HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{"error":"missing_host"}')
      return
    }
    const acct = accountStore.getUserBySlug(resolved.hostId)
    if (acct?.disabled) {
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"account_disabled"}')
      return
    }
    const room = getRoom(resolved.hostId)
    const upstreamPath = stripHostPrefixPath(url.pathname, resolved.stripPrefix)
    room.handleClientWsUpgrade(req, socket, head, url, {
      upstreamPath,
      setHostCookie: resolved.setHostCookie,
    })
  })

  // HTTP 传输层低延迟与持久连接调优：复用反代 keep-alive 连接，关闭 Nagle，不截断长流式请求
  server.keepAliveTimeout = 65_000
  server.headersTimeout = 66_000
  server.requestTimeout = 0
  server.on('connection', (sock) => {
    sock.setNoDelay?.(true)
    sock.setKeepAlive?.(true, 15_000)
  })

  // 共享低开销保活巡检（每 15s）：原生 WS ping 保活 + 回收半开僵尸 Agent
  const livenessTimer = setInterval(() => {
    const now = Date.now()
    for (const room of rooms.values()) {
      room.sweepLiveness(now)
    }
  }, AGENT_PING_IDLE_MS)
  livenessTimer.unref?.()

  const adminEnabled = adminPort !== null && adminPort !== undefined && adminPort !== '' && Number.isInteger(Number(adminPort)) && Number(adminPort) >= 0
  const adminServer = adminEnabled
    ? http.createServer((req, res) => {
        const url = new URL(req.url || '/', 'http://admin.invalid')
        handleAdminRoutes(req, res, url).then((handled) => {
          if (!handled) sendJson(res, 404, { error: 'not_found' })
        }).catch((err) => {
          logger?.warn?.(`dsh-gateway-hub admin route error: ${String(err?.message ?? err)}`)
          sendJson(res, 500, { ok: false, error: 'internal_error', message: '服务内部错误' })
        })
      })
    : null

  return {
    server,
    adminServer,
    rooms,
    accountStore,
    async listen() {
      const mainAddr = await new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(port, host, () => {
          server.removeListener('error', reject)
          resolve(server.address())
        })
      })
      let adminAddr = null
      if (adminServer) {
        adminAddr = await new Promise((resolve, reject) => {
          adminServer.once('error', reject)
          adminServer.listen(Number(adminPort), adminHost, () => {
            adminServer.removeListener('error', reject)
            resolve(adminServer.address())
          })
        })
      }
      return { ...mainAddr, adminAddress: adminAddr }
    },
    close() {
      return new Promise((resolve) => {
        clearInterval(livenessTimer)
        for (const room of rooms.values()) {
          for (const a of [...room.allAgents]) {
            try { a.ws.close(1001, 'server shutdown') } catch {}
          }
          for (const c of [...room.clients.values()]) {
            try { c.ws.close(1001, 'server shutdown') } catch {}
          }
        }
        accountStore.flushTelemetry()
        const closeOne = (srv) => new Promise((done) => {
          if (!srv) return done()
          try { srv.closeIdleConnections?.() } catch {}
          try { srv.closeAllConnections?.() } catch {}
          srv.close(() => done())
        })
        Promise.all([closeOne(server), closeOne(adminServer)]).then(() => resolve())
      })
    },
    describe() {
      let onlineHosts = 0
      let agentConns = 0
      for (const r of rooms.values()) {
        if (r.allAgents.size > 0) onlineHosts += 1
        agentConns += r.allAgents.size
      }
      return {
        host,
        port: server.address()?.port ?? port,
        adminHost: adminServer ? adminHost : null,
        adminPort: adminServer ? (adminServer.address()?.port ?? Number(adminPort)) : null,
        adminBannedIps: accountStore.listAdminBans().length,
        onlineHosts,
        agentConns,
        registeredUsers: accountStore.usersByEmail.size,
      }
    },
  }
}

// 独立启动入口：`node src/gateway-server.mjs`
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const host = process.env.DSH_GATEWAY_HOST || '127.0.0.1'
  const port = Number(process.env.DSH_GATEWAY_PORT || 44692)
  const adminHost = process.env.DSH_ADMIN_HOST || host
  const rawAdminPort = process.env.DSH_ADMIN_PORT
  const adminPort = rawAdminPort === 'off' || rawAdminPort === 'false' || rawAdminPort === 'none'
    ? null
    : Number(rawAdminPort || 44693)
  const adminMaxFailures = Math.max(1, Number(process.env.DSH_ADMIN_MAX_FAILURES || 5))
  const dataDir = process.env.DSH_GATEWAY_DATA_DIR || join(homedir(), '.dsh-gateway-hub')
  const publicUrl = process.env.DSH_GATEWAY_PUBLIC_URL || ''
  const clientUrlTemplate = process.env.DSH_GATEWAY_CLIENT_URL || ''
  const requireAccount = process.env.DSH_GATEWAY_REQUIRE_ACCOUNT !== '0'
    && process.env.DSH_GATEWAY_REQUIRE_ACCOUNT !== 'false'
  const randomSlug = process.env.DSH_GATEWAY_RANDOM_SLUG === '1'
    || process.env.DSH_GATEWAY_RANDOM_SLUG === 'true'
  const blindRelayOnly = process.env.DSH_BLIND_RELAY_ONLY === '1'
    || process.env.DSH_BLIND_RELAY_ONLY === 'true'
  const trustedProxyIps = process.env.DSH_TRUSTED_PROXIES !== undefined
    ? process.env.DSH_TRUSTED_PROXIES.split(',').map((s) => s.trim()).filter(Boolean)
    : ['127.0.0.1', '::1']
  const authEmbedAllowedOrigins = parseOriginList(process.env.DSH_AUTH_ALLOWED_ORIGINS || '')
  const corsAllowedOrigins = parseOriginList(process.env.DSH_CORS_ALLOWED_ORIGINS || '')
  const smtp = process.env.DSH_SMTP_USER && process.env.DSH_SMTP_PASS
    ? {
        host: process.env.DSH_SMTP_HOST || 'smtp.gmail.com',
        port: Number(process.env.DSH_SMTP_PORT || 465),
        user: process.env.DSH_SMTP_USER,
        pass: process.env.DSH_SMTP_PASS,
      }
    : null
  const turnstileSitekey = process.env.DSH_TURNSTILE_SITEKEY || ''
  const turnstileSecret = process.env.DSH_TURNSTILE_SECRET || ''
  const adminPassword = process.env.DSH_ADMIN_PASSWORD || ''
  const sessionSecret = process.env.DSH_HUB_SESSION_SECRET || ''

  const hub = createGatewayServer({
    host,
    port,
    adminHost,
    adminPort,
    adminMaxFailures,
    dataDir,
    publicUrl,
    clientUrlTemplate,
    requireAccount,
    randomSlug,
    blindRelayOnly,
    trustedProxyIps,
    authEmbedAllowedOrigins,
    corsAllowedOrigins,
    smtp,
    turnstileSitekey,
    turnstileSecret,
    adminPassword,
    sessionSecret,
    logger: console,
  })
  hub.listen().then((addr) => {
    const adminInfo = addr.adminAddress
      ? `http://${addr.adminAddress.address}:${addr.adminAddress.port} (maxFailures=${adminMaxFailures})`
      : 'disabled'
    console.log(`[dsh-gateway-hub] listening on http://${addr.address}:${addr.port}, admin=${adminInfo} (dataDir=${dataDir}, requireAccount=${requireAccount}, randomSlug=${randomSlug}, blindRelayOnly=${blindRelayOnly}, smtp=${Boolean(smtp)}, turnstile=${Boolean(turnstileSitekey && turnstileSecret)})`)
  }).catch((err) => {
    console.error(`[dsh-gateway-hub] failed to start:`, err)
    process.exit(1)
  })
  const shutdown = () => {
    hub.close().finally(() => process.exit(0))
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}
