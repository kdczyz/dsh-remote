/**
 * DSH Central Gateway Worker — 高性能多用户隔离 Durable Object 反向 WebSocket 中转枢纽
 *
 * 架构与性能优化：
 *   1. 按 hostId 独立路由到各自 Durable Object（env.HUB.idFromName(hostId) + locationHint 就近锚定）；
 *   2. /agent/<hostId> 强制 X-Agent-Secret 鉴权（SHA-256 落盘 + 恒定时间比对），新合法连接踢除旧僵尸；
 *   3. 隧道支持零 Base64 二进制帧协议（[0x44][type][u16 metaLen][metaUTF8][rawBytes]），
 *      彻底消除 33% Base64 膨胀与 V8 atob 逐字节拷贝，同时完全向后兼容 JSON 帧；
 *   4. 支持 Agent 侧高速 gzip 预压缩透传（encodeBody: 'manual'），大幅压缩公网上行带宽；
 *   5. 全双工 HTTP（64KB 分块 + TransformStream 流式）+ WebSocket（文本/二进制无损透传）；
 *   6. Hibernation Auto-Response（ping/pong）零成本保活，完整保留多条 Set-Cookie。
 */

const RESERVED_SEGMENTS = new Set([
  'api',
  'botmode',
  '__dsh',
  'gw',
  'ping',
  'healthz',
  'agent',
  'assets',
  'static',
  'favicon',
  'robots',
])

const HOST_ID_RE = /^[a-zA-Z0-9_-]{2,64}(?:\/remote[0-9]{1,3})?$/
const DEVICE_SEGMENT_RE = /^remote[0-9]{1,3}$/
const HOST_COOKIE_NAME = 'dsh-auth-gw-host'
const LEGACY_HOST_COOKIE_NAME = 'dsh_gw_host'
const REQ_CHUNK_BYTES = 64 * 1024
const FIRST_BYTE_TIMEOUT_MS = 45_000
const STREAM_IDLE_TIMEOUT_MS = 120_000
const LATENCY_RATE_CAPACITY = 20
const LATENCY_RATE_REFILL_PER_SEC = 1
const LATENCY_RATE_TTL_MS = 10 * 60_000
const latencyRateBuckets = new Map()
let latencySweepAt = Date.now()
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])

const BIN_MAGIC = 0x44 // 'D'
const BIN_TYPE = {
  REQ: 0x01,
  REQ_CHUNK: 0x02,
  RES: 0x11,
  RES_CHUNK: 0x12,
  WS_BIN: 0x21,
}

const INTERNAL_HEADERS = [
  'x-dsh-internal-host-id',
  'x-dsh-internal-strip-prefix',
  'x-dsh-internal-set-cookie',
]

const TEXT_ENCODER = new TextEncoder()
const TEXT_DECODER = new TextDecoder()

export function encodeBinFrame(type, meta, payloadBytes) {
  const metaBytes = TEXT_ENCODER.encode(JSON.stringify(meta))
  const body = payloadBytes && payloadBytes.byteLength > 0 ? payloadBytes : null
  const totalLen = 4 + metaBytes.byteLength + (body ? body.byteLength : 0)
  const out = new Uint8Array(totalLen)
  out[0] = BIN_MAGIC
  out[1] = type
  out[2] = (metaBytes.byteLength >> 8) & 0xff
  out[3] = metaBytes.byteLength & 0xff
  out.set(metaBytes, 4)
  if (body) out.set(body, 4 + metaBytes.byteLength)
  return out
}

export function decodeBinFrame(raw) {
  const bytes = raw instanceof Uint8Array
    ? raw
    : (raw instanceof ArrayBuffer ? new Uint8Array(raw) : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength))
  if (bytes.byteLength < 4 || bytes[0] !== BIN_MAGIC) return null
  const type = bytes[1]
  const metaLen = (bytes[2] << 8) | bytes[3]
  if (bytes.byteLength < 4 + metaLen) return null
  let meta
  try {
    meta = JSON.parse(TEXT_DECODER.decode(bytes.subarray(4, 4 + metaLen)))
  } catch {
    return null
  }
  const payload = bytes.subarray(4 + metaLen)
  return { type, meta, payload }
}

function resolveLocationHint(request) {
  const continent = String(request.cf?.continent || '').toUpperCase()
  if (continent === 'AS' || continent === 'OC') return 'apac'
  if (continent === 'EU' || continent === 'AF') return 'weur'
  if (continent === 'NA' || continent === 'SA') return 'wnam'
  return 'apac'
}

function normalizeIp(raw) {
  const value = String(raw || '').trim()
  return value.startsWith('::ffff:') ? value.slice(7) : value
}

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extraHeaders },
  })
}

function parseCookies(header) {
  const out = {}
  if (!header) return out
  for (const seg of header.split(';')) {
    const idx = seg.indexOf('=')
    if (idx <= 0) continue
    const k = seg.slice(0, idx).trim()
    const v = seg.slice(idx + 1).trim()
    if (k && !(k in out)) out[k] = v
  }
  return out
}

function isValidHostId(raw) {
  if (typeof raw !== 'string') return false
  if (!HOST_ID_RE.test(raw)) return false
  const parts = raw.toLowerCase().split('/')
  if (parts.some((part) => RESERVED_SEGMENTS.has(part))) return false
  return true
}

/** 从子域名提取 hostId（仅在非 workers.dev 的自定义泛域名下启用，如 h0123456789abcdef.mibaot.us.ci）。 */
function hostIdFromSubdomain(hostname) {
  if (!hostname || hostname.endsWith('.workers.dev')) return null
  const firstLabel = hostname.split('.')[0] || ''
  return /^h[0-9a-f]{12,63}$/i.test(firstLabel) ? firstLabel : null
}

/** 解析入站请求的 hostId（绝不做跨用户随机 fallback）。 */
export function resolveInboundHost(request, url) {
  const subHost = hostIdFromSubdomain(url.hostname)
  if (subHost) {
    return { hostId: subHost, stripHostPrefix: false, setHostCookie: false }
  }

  const segs = url.pathname.split('/')
  const firstSeg = segs[1] || ''
  const secondSeg = segs[2] || ''
  if (isValidHostId(firstSeg)) {
    // 多设备路径：/<account>/remoteN
    if (DEVICE_SEGMENT_RE.test(secondSeg)) {
      return { hostId: `${firstSeg}/${secondSeg}`, stripHostPrefix: true, setHostCookie: true }
    }
    return { hostId: firstSeg, stripHostPrefix: true, setHostCookie: true }
  }

  const queryHost = url.searchParams.get('__host') || url.searchParams.get('host') || ''
  if (isValidHostId(queryHost)) {
    return { hostId: queryHost, stripHostPrefix: false, setHostCookie: true }
  }

  const headerHost = request.headers.get('x-dsh-host') || ''
  if (isValidHostId(headerHost)) {
    return { hostId: headerHost, stripHostPrefix: false, setHostCookie: true }
  }

  const cookies = parseCookies(request.headers.get('cookie') || '')
  const cookieHost = cookies[HOST_COOKIE_NAME] || cookies[LEGACY_HOST_COOKIE_NAME] || ''
  if (isValidHostId(cookieHost)) {
    return { hostId: cookieHost, stripHostPrefix: false, setHostCookie: false }
  }

  return null
}

function base64ToBytes(b64) {
  if (!b64) return new Uint8Array(0)
  const binary = atob(b64)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i)
  return out
}

async function sha256Hex(text) {
  const data = TEXT_ENCODER.encode(String(text))
  const digest = await crypto.subtle.digest('SHA-256', data)
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  }
  return diff === 0
}

function sanitizeCloseCode(code) {
  const n = Number(code)
  if (!Number.isInteger(n)) return 1000
  if (n === 1000) return 1000
  if (n >= 3000 && n <= 4999) return n
  if (n >= 1001 && n <= 1014 && n !== 1004 && n !== 1005 && n !== 1006) return n
  return 1000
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

function normalizeAgentLane(raw) {
  const v = String(raw || '').trim().toLowerCase()
  if (v === 'rt' || v === 'bulk') return v
  return 'default'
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

function isStrictBlockedHttpPath(pathname, url, request = null, { blindRelayOnly = false } = {}) {
  const raw = String(pathname || '/')
  if (raw.includes('\0') || /(^|\/)\.\.(\/|$)/.test(raw)) return true
  if (hasForbiddenSecretQuery(url)) return true
  const method = String(request?.method || 'GET').toUpperCase()

  // 纯盲中转：只放行 E2EE 端点，不透传任何明文前端
  if (blindRelayOnly) {
    const allowedMethods = STRICT_EDGE_HTTP_WHITELIST.get(raw)
    if (allowedMethods) return !allowedMethods.has(method)
    return true
  }

  // 严格零知识：只挡明文业务接口与带口令的 connect，HTML/静态资源放行给宿主机零知识页
  if (raw === '/__dsh/connect' || raw.startsWith('/__dsh/connect/')) return true
  if (raw === '/api' || raw.startsWith('/api/')) return true
  if (raw === '/botmode/api' || raw.startsWith('/botmode/api/')) return true
  if (raw === '/gw' || raw.startsWith('/gw/')) return true
  if (raw.startsWith('/__dsh/e2e') && method !== 'POST' && method !== 'OPTIONS') return true
  return false
}

function buildResponseHeaders(rawHeaders, { hostId, setHostCookie, isHttps, forceNoStore = false }) {
  const headers = new Headers()
  let hasContentEncoding = false
  if (rawHeaders && typeof rawHeaders === 'object') {
    for (const [key, value] of Object.entries(rawHeaders)) {
      if (value === undefined || value === null) continue
      const lower = key.toLowerCase()
      if (lower === 'transfer-encoding' || lower === 'connection' || lower === 'keep-alive') continue
      if (lower === 'content-encoding') hasContentEncoding = true
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null) headers.append(key, String(item))
        }
      } else {
        headers.append(key, String(value))
      }
    }
  }
  if (forceNoStore) {
    headers.set('cache-control', 'no-store')
  }
  if (setHostCookie && hostId) {
    const secureAttr = isHttps ? '; Secure' : ''
    headers.append(
      'set-cookie',
      `${HOST_COOKIE_NAME}=${hostId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`,
    )
  }
  return { headers, hasContentEncoding }
}

function createWorkerResponse(body, status, rawHeaders, entry) {
  const { headers, hasContentEncoding } = buildResponseHeaders(rawHeaders, entry)
  const init = hasContentEncoding
    ? { status, headers, encodeBody: 'manual' }
    : { status, headers }
  if (NULL_BODY_STATUSES.has(status)) return new Response(null, init)
  return new Response(body, init)
}

function scrubForwardHeaders(request, url) {
  const out = {}
  for (const [k, v] of request.headers.entries()) {
    const lower = k.toLowerCase()
    if (lower.startsWith('x-dsh-internal-') || lower === 'x-agent-secret') continue
    out[lower] = v
  }
  out['x-forwarded-host'] = url.host
  out['x-forwarded-proto'] = url.protocol.replace(/:$/, '')
  return out
}

export class DshHub {
  constructor(state) {
    this.state = state
    // Hibernation 零成本应用层心跳：agent 每 20s 发 "ping"，边缘直接回 "pong" 不唤醒 DO
    try {
      if (typeof WebSocketRequestResponsePair === 'function' && typeof state.setWebSocketAutoResponse === 'function') {
        state.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'))
      }
    } catch {}
    this.pending = new Map() // requestId -> pending entry
  }

  async fetch(request) {
    const url = new URL(request.url)

    // 1) 本机 agent 反向注册通道：wss://<worker>/agent/<hostId>
    if (url.pathname.startsWith('/agent/')) {
      let hostId = ''
      try { hostId = decodeURIComponent(url.pathname.slice('/agent/'.length)) } catch {}
      hostId = hostId.replace(/\/+$/, '').slice(0, 96)
      if (!isValidHostId(hostId)) return json({ error: 'bad_host_id' }, 400)
      if ((request.headers.get('upgrade') || '').toLowerCase() !== 'websocket') {
        return json({ error: 'expected_websocket' }, 426)
      }

      const secret = request.headers.get('x-agent-secret') || url.searchParams.get('secret') || ''
      if (secret.length < 16 || secret.length > 256) {
        return json({ error: 'agent_secret_required' }, 401)
      }

      const incomingHash = await sha256Hex(secret)
      const storedHash = await this.state.storage.get('secretHash')
      if (!storedHash) {
        await this.state.storage.put('secretHash', incomingHash)
        await this.state.storage.put('boundAt', Date.now())
      } else if (!timingSafeEqualStr(String(storedHash), incomingHash)) {
        return json({ error: 'agent_secret_mismatch' }, 403)
      }

      const lane = normalizeAgentLane(request.headers.get('x-agent-lane'))
      // 按泳道隔离踢除旧僵尸连接：rt 与 bulk 双泳道并存互不干扰，消除国内跨境 TCP 丢包队头阻塞
      if (lane === 'default') {
        for (const oldSock of this.state.getWebSockets('agent')) {
          try { oldSock.close(4000, 'replaced') } catch {}
        }
      } else {
        for (const oldSock of this.state.getWebSockets(`agent:${lane}`)) {
          try { oldSock.close(4000, 'replaced') } catch {}
        }
        for (const oldDef of this.state.getWebSockets('agent:default')) {
          try { oldDef.close(4000, 'upgraded-dual-lane') } catch {}
        }
      }

      const pair = new WebSocketPair()
      const client = pair[0]
      const server = pair[1]
      const protoVer = Number(request.headers.get('x-agent-proto') || '1')
      const rawE2e = (request.headers.get('x-agent-e2e') || request.headers.get('x-dsh-e2e-mode') || '').toLowerCase()
      const e2eMode = rawE2e === 'strict' ? 'strict' : 'optional'
      this.state.acceptWebSocket(server, ['agent', `agent:${lane}`])
      server.serializeAttachment({ role: 'agent', hostId, lane, protoVer, e2eMode, connectedAt: Date.now() })
      return new Response(null, { status: 101, webSocket: client })
    }

    // 2) 客户端入站请求（已由顶层按 hostId 路由到此独立 DO）
    const hostId = request.headers.get('x-dsh-internal-host-id') || ''
    const stripHostPrefix = request.headers.get('x-dsh-internal-strip-prefix') === '1'
    const setHostCookie = request.headers.get('x-dsh-internal-set-cookie') === '1'

    let upstreamPath = url.pathname
    if (stripHostPrefix && (upstreamPath === `/${hostId}` || upstreamPath.startsWith(`/${hostId}/`))) {
      upstreamPath = upstreamPath.slice(hostId.length + 1) || '/'
    }

    const fwdHeaders = scrubForwardHeaders(request, url)
    const isHttps = url.protocol === 'https:'
    const upgrade = (request.headers.get('upgrade') || '').toLowerCase()

    // 双泳道智能分流：实时 WS 与控制面走 rt 快车道，普通 HTTP / E2EE 大载荷走 bulk 数据车道（互为热备）
    const preferredLane = (upgrade === 'websocket' || isRealtimeControlPath(upstreamPath)) ? 'rt' : 'bulk'
    const agent = this.#findAgentWs(preferredLane)
    if (!agent) {
      return json({ error: 'agent_offline', hostId }, 503)
    }

    let agentAtt = {}
    try { agentAtt = agent.deserializeAttachment() || {} } catch {}
    // 严格主机隔离防御：确保本 DO 的 agent socket 明确归属目标 hostId
    if (agentAtt.hostId && hostId && agentAtt.hostId !== hostId) {
      return json({ error: 'host_isolation_mismatch', hostId }, 403)
    }
    const agentProto = Number(agentAtt.protoVer || 1)
    const strictE2e = agentAtt.e2eMode === 'strict'

    // 2a) 客户端 WebSocket 升级（/__dsh/ws 等）
    if (upgrade === 'websocket') {
      if (strictE2e && (upstreamPath !== '/__dsh/ws' || hasForbiddenSecretQuery(url))) {
        return json({
          error: 'e2e_strict_required',
          hostId,
          hint: '严格零知识模式下仅允许经 /__dsh/ws 建立端到端加密 WebSocket',
        }, 403)
      }
      const pair = new WebSocketPair()
      const client = pair[0]
      const server = pair[1]
      const id = crypto.randomUUID()
      const chosenLane = agentAtt.lane || 'rt'
      this.state.acceptWebSocket(server, [`client:${id}`, 'client'])
      server.serializeAttachment({ role: 'client', bridgeId: id, lane: chosenLane })
      try {
        agent.send(JSON.stringify({
          type: 'ws-open',
          id,
          path: `${upstreamPath}${url.search}`,
          headers: fwdHeaders,
        }))
      } catch (e) {
        try { server.close(1011, 'agent send failed') } catch {}
        return json({ error: 'agent_send_failed', detail: String(e?.message || e) }, 502)
      }
      const respHeaders = new Headers()
      if (setHostCookie && hostId) {
        const secureAttr = isHttps ? '; Secure' : ''
        respHeaders.append(
          'set-cookie',
          `${HOST_COOKIE_NAME}=${hostId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`,
        )
      }
      const requestedProto = request.headers.get('sec-websocket-protocol')
      if (requestedProto) {
        const firstProto = requestedProto.split(',')[0]?.trim()
        if (firstProto) respHeaders.set('sec-websocket-protocol', firstProto)
      }
      return new Response(null, { status: 101, webSocket: client, headers: respHeaders })
    }

    // 2b) 普通 HTTP / SSE 请求
    if (strictE2e && isStrictBlockedHttpPath(upstreamPath, url, request)) {
      return json({
        error: 'e2e_strict_required',
        hostId,
        hint: '严格零知识模式已开启，明文业务路径已被边缘拦截；请使用 /__dsh/e2e 密文通道',
      }, 403)
    }
    const id = crypto.randomUUID()
    const hasBody = !['GET', 'HEAD'].includes(request.method)
    const bodyBytes = hasBody ? new Uint8Array(await request.arrayBuffer()) : null

    return await new Promise((resolve) => {
      const entry = {
        resolve,
        sock: agent,
        hostId,
        setHostCookie,
        isHttps,
        forceNoStore: upstreamPath.startsWith('/__dsh/'),
        started: false,
        writer: null,
        timer: null,
      }

      const armTimer = (ms) => {
        if (entry.timer) clearTimeout(entry.timer)
        entry.timer = setTimeout(() => {
          this.pending.delete(id)
          if (!entry.started) {
            resolve(json({ error: 'agent_timeout', hostId }, 504))
          } else if (entry.writer) {
            entry.writer.abort(new Error('stream timeout')).catch(() => {})
          }
        }, ms)
      }
      entry.armTimer = armTimer
      armTimer(FIRST_BYTE_TIMEOUT_MS)
      this.pending.set(id, entry)

      try {
        const meta = {
          id,
          method: request.method,
          path: `${upstreamPath}${url.search}`,
          headers: fwdHeaders,
        }
        if (agentProto >= 2) {
          // v2 二进制零 Base64 路径
          if (!bodyBytes || bodyBytes.byteLength <= REQ_CHUNK_BYTES) {
            agent.send(encodeBinFrame(BIN_TYPE.REQ, meta, bodyBytes))
          } else {
            agent.send(JSON.stringify({ type: 'req-start', ...meta }))
            for (let off = 0; off < bodyBytes.byteLength; off += REQ_CHUNK_BYTES) {
              const slice = bodyBytes.subarray(off, Math.min(off + REQ_CHUNK_BYTES, bodyBytes.byteLength))
              agent.send(encodeBinFrame(BIN_TYPE.REQ_CHUNK, { id }, slice))
            }
            agent.send(JSON.stringify({ type: 'req-end', id }))
          }
        } else {
          // v1 兼容旧 Agent
          const toB64 = (bytes) => {
            let bin = ''
            for (let i = 0; i < bytes.length; i += 0x8000) {
              bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000))
            }
            return btoa(bin)
          }
          if (!bodyBytes || bodyBytes.length <= REQ_CHUNK_BYTES) {
            agent.send(JSON.stringify({
              type: 'req',
              ...meta,
              bodyB64: bodyBytes && bodyBytes.length > 0 ? toB64(bodyBytes) : null,
            }))
          } else {
            agent.send(JSON.stringify({ type: 'req-start', ...meta }))
            for (let off = 0; off < bodyBytes.length; off += REQ_CHUNK_BYTES) {
              const slice = bodyBytes.subarray(off, Math.min(off + REQ_CHUNK_BYTES, bodyBytes.length))
              agent.send(JSON.stringify({ type: 'req-chunk', id, dataB64: toB64(slice) }))
            }
            agent.send(JSON.stringify({ type: 'req-end', id }))
          }
        }
      } catch (e) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        resolve(json({ error: 'agent_send_failed', detail: String(e?.message || e) }, 502))
      }
    })
  }

  #findClientWs(bridgeId) {
    const tagged = this.state.getWebSockets(`client:${bridgeId}`)
    if (tagged.length > 0) return tagged[0]
    for (const w of this.state.getWebSockets('client')) {
      try {
        const a = w.deserializeAttachment()
        if (a?.role === 'client' && a.bridgeId === bridgeId) return w
      } catch {}
    }
    return null
  }

  #findAgentWs(preferredLane = null) {
    const pick = (tag) => {
      const list = this.state.getWebSockets(tag)
      return list && list.length > 0 ? list[list.length - 1] : null
    }
    if (preferredLane === 'rt') {
      return pick('agent:rt') || pick('agent:default') || pick('agent:bulk') || pick('agent')
    }
    if (preferredLane === 'bulk') {
      return pick('agent:bulk') || pick('agent:default') || pick('agent:rt') || pick('agent')
    }
    return pick('agent:rt') || pick('agent:default') || pick('agent:bulk') || pick('agent')
  }

  async webSocketMessage(ws, raw) {
    let att = {}
    try { att = ws.deserializeAttachment() || {} } catch {}

    // 客户端 WS → agent WS（优先发回建链时的实时泳道，故障时自动切换热备泳道）
    if (att.role === 'client') {
      const agent = this.#findAgentWs(att.lane || 'rt')
      if (!agent) {
        try { ws.close(1011, 'agent offline') } catch {}
        return
      }
      try {
        if (typeof raw === 'string') {
          agent.send(JSON.stringify({ type: 'ws-frame', id: att.bridgeId, bin: false, data: raw }))
        } else {
          const bytes = raw instanceof ArrayBuffer
            ? new Uint8Array(raw)
            : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
          let agentProto = 1
          try { agentProto = Number(agent.deserializeAttachment()?.protoVer || 1) } catch {}
          if (agentProto >= 2) {
            agent.send(encodeBinFrame(BIN_TYPE.WS_BIN, { id: att.bridgeId }, bytes))
          } else {
            let bin = ''
            for (let i = 0; i < bytes.length; i += 0x8000) {
              bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000))
            }
            agent.send(JSON.stringify({ type: 'ws-frame', id: att.bridgeId, bin: true, data: btoa(bin) }))
          }
        }
      } catch {}
      return
    }

    // agent WS → 客户端：v2 二进制快路径（零 Base64 / 零拷贝）
    if (typeof raw !== 'string') {
      const frame = decodeBinFrame(raw)
      if (!frame) return
      const { type, meta, payload } = frame
      if (type === BIN_TYPE.RES && meta?.id) {
        const entry = this.pending.get(meta.id)
        if (!entry) return
        clearTimeout(entry.timer)
        this.pending.delete(meta.id)
        const status = Number(meta.status) || 200
        entry.resolve(createWorkerResponse(payload, status, meta.headers, entry))
        return
      }
      if (type === BIN_TYPE.RES_CHUNK && meta?.id) {
        const entry = this.pending.get(meta.id)
        if (!entry || !entry.writer) return
        entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
        if (payload.byteLength > 0) {
          // 复制独立 view 避免底层 buffer 复用风险
          const copy = new Uint8Array(payload)
          entry.writer.write(copy).catch(() => {
            clearTimeout(entry.timer)
            this.pending.delete(meta.id)
          })
        }
        return
      }
      if (type === BIN_TYPE.WS_BIN && meta?.id) {
        const client = this.#findClientWs(meta.id)
        if (client) {
          try { client.send(payload) } catch {}
        }
        return
      }
      return
    }

    // agent WS → 客户端：文本 JSON 控制帧（兼容 v1）
    let msg
    try { msg = JSON.parse(raw) } catch { return }

    if (msg.type === 'agent-policy') {
      // 同步更新本 DO 下所有活跃泳道的严格模式策略
      for (const sock of this.state.getWebSockets('agent')) {
        try {
          const prev = sock.deserializeAttachment() || {}
          sock.serializeAttachment({
            ...prev,
            role: 'agent',
            e2eMode: msg.e2eStrict ? 'strict' : 'optional',
          })
        } catch {}
      }
      return
    }

    if (msg.type === 'res' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(msg.id)
      const status = Number(msg.status) || 200
      const body = msg.bodyB64 ? base64ToBytes(msg.bodyB64) : (msg.body ? new Uint8Array(msg.body) : new Uint8Array(0))
      entry.resolve(createWorkerResponse(body, status, msg.headers, entry))
      return
    }

    if (msg.type === 'res-start' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry || entry.started) return
      entry.started = true
      const status = Number(msg.status) || 200
      if (NULL_BODY_STATUSES.has(status)) {
        clearTimeout(entry.timer)
        this.pending.delete(msg.id)
        entry.resolve(createWorkerResponse(null, status, msg.headers, entry))
        return
      }
      const { readable, writable } = new TransformStream()
      entry.writer = writable.getWriter()
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      entry.resolve(createWorkerResponse(readable, status, msg.headers, entry))
      return
    }

    if (msg.type === 'res-chunk' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry || !entry.writer) return
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      const bytes = msg.dataB64 ? base64ToBytes(msg.dataB64) : new Uint8Array(0)
      if (bytes.length > 0) {
        entry.writer.write(bytes).catch(() => {
          clearTimeout(entry.timer)
          this.pending.delete(msg.id)
        })
      }
      return
    }

    if (msg.type === 'res-end' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(msg.id)
      if (entry.writer) {
        if (msg.error) entry.writer.abort(new Error(String(msg.error))).catch(() => {})
        else entry.writer.close().catch(() => {})
      }
      return
    }

    if (msg.type === 'ws-frame' && msg.id) {
      const client = this.#findClientWs(msg.id)
      if (client) {
        try {
          if (msg.bin) client.send(base64ToBytes(msg.data || ''))
          else client.send(String(msg.data ?? ''))
        } catch {}
      }
      return
    }

    if (msg.type === 'ws-close' && msg.id) {
      const client = this.#findClientWs(msg.id)
      if (client) {
        try {
          client.close(sanitizeCloseCode(msg.code), String(msg.reason || '').slice(0, 120))
        } catch {}
      }
      return
    }
  }

  async webSocketClose(ws, code, reason) {
    let att = {}
    try { att = ws.deserializeAttachment() || {} } catch {}
    if (att.role === 'client') {
      const agent = this.#findAgentWs(att.lane || 'rt')
      if (agent) {
        try {
          agent.send(JSON.stringify({
            type: 'ws-close',
            id: att.bridgeId,
            code: sanitizeCloseCode(code),
            reason: String(reason || '').slice(0, 120),
          }))
        } catch {}
      }
      return
    }

    for (const [id, entry] of this.pending.entries()) {
      if (entry.sock === ws) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        if (!entry.started) {
          entry.resolve(json({ error: 'agent_disconnected' }, 502))
        } else if (entry.writer) {
          entry.writer.abort(new Error('agent disconnected')).catch(() => {})
        }
      }
    }
    const remainingAgents = this.state.getWebSockets('agent').filter((s) => s !== ws)
    if (remainingAgents.length === 0) {
      for (const clientWs of this.state.getWebSockets('client')) {
        try { clientWs.close(1011, 'agent disconnected') } catch {}
      }
    }
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws, 1011, 'socket error')
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url)

    // 延迟探测在 Worker 边缘直接响应，不唤醒 Durable Object 或宿主 Agent。
    if (url.pathname === '/api/latency') {
      const headers = {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store, no-cache, must-revalidate',
        pragma: 'no-cache',
        expires: '0',
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'GET, OPTIONS',
        'access-control-allow-headers': 'Accept, Content-Type',
        'access-control-max-age': '600',
        'timing-allow-origin': '*',
        vary: 'Origin',
      }
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers })
      if (request.method !== 'GET') {
        return json({ ok: false, error: 'method_not_allowed' }, 405, { ...headers, allow: 'GET, OPTIONS' })
      }

      const now = Date.now()
      if (now - latencySweepAt >= 60_000) {
        for (const [key, bucket] of latencyRateBuckets) {
          if (now - bucket.lastSeenAt > LATENCY_RATE_TTL_MS) latencyRateBuckets.delete(key)
        }
        latencySweepAt = now
      }
      const ip = normalizeIp(request.headers.get('cf-connecting-ip') || request.headers.get('x-real-ip') || 'unknown')
      let bucket = latencyRateBuckets.get(ip)
      if (!bucket) {
        bucket = { tokens: LATENCY_RATE_CAPACITY, updatedAt: now, lastSeenAt: now }
        latencyRateBuckets.set(ip, bucket)
      }
      bucket.tokens = Math.min(
        LATENCY_RATE_CAPACITY,
        bucket.tokens + Math.max(0, now - bucket.updatedAt) / 1000 * LATENCY_RATE_REFILL_PER_SEC,
      )
      bucket.updatedAt = now
      bucket.lastSeenAt = now
      if (bucket.tokens < 1) {
        const retryAfter = Math.max(1, Math.ceil((1 - bucket.tokens) / LATENCY_RATE_REFILL_PER_SEC))
        return json({ ok: false, error: 'rate_limited', retryAfterSec: retryAfter }, 429, {
          ...headers,
          'retry-after': String(retryAfter),
        })
      }
      bucket.tokens -= 1
      const requestId = crypto.randomUUID()
      return json({ ok: true, serverTime: new Date().toISOString(), requestId }, 200, {
        ...headers,
        'x-request-id': requestId,
      })
    }

    // 顶层健康检查（不打 Durable Object，零 DO 配额消耗）
    if (url.pathname === '/ping' || url.pathname === '/healthz') {
      return new Response('ok', { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } })
    }

    const locationHint = resolveLocationHint(request)

    // 本机 agent 反向连接：每个 hostId 独占一个 Durable Object，就近锚定区域
    if (url.pathname.startsWith('/agent/')) {
      let hostId = ''
      try { hostId = decodeURIComponent(url.pathname.slice('/agent/'.length)) } catch {}
      hostId = hostId.replace(/\/+$/, '').slice(0, 96)
      if (!isValidHostId(hostId)) return json({ error: 'bad_host_id' }, 400)
      const stub = env.HUB.get(env.HUB.idFromName(hostId), { locationHint })
      return stub.fetch(request)
    }

    // 入站客户端请求：解析 hostId，严禁跨用户 fallback
    const resolved = resolveInboundHost(request, url)
    if (!resolved) {
      // 自定义域名下若命中其他既有子域（如 arm.mibaot.us.ci、dsh.mibaot.us.ci），透明放行给原始 DNS/Tunnel
      const isWorkersDev = url.hostname.endsWith('.workers.dev')
      const labels = url.hostname.split('.')
      if (!isWorkersDev && labels.length >= 4 && !/^h[0-9a-f]{12,63}$/i.test(labels[0])) {
        return fetch(request)
      }
      // bot 网关不提供浏览器页面：无 host 只返回 JSON
      return json({ error: 'missing_host', hint: 'use your dedicated host subdomain or /<hostId>/ link' }, 404)
    }

    const headers = new Headers(request.headers)
    for (const h of INTERNAL_HEADERS) headers.delete(h)
    headers.set('x-dsh-internal-host-id', resolved.hostId)
    headers.set('x-dsh-internal-strip-prefix', resolved.stripHostPrefix ? '1' : '0')
    headers.set('x-dsh-internal-set-cookie', resolved.setHostCookie ? '1' : '0')

    const forwarded = new Request(request, { headers })
    const stub = env.HUB.get(env.HUB.idFromName(resolved.hostId), { locationHint })
    return stub.fetch(forwarded)
  },
}
