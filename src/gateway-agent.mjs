#!/usr/bin/env node
/**
 * DSH Gateway Agent — 高性能本机反向连接客户端（对接中心 Cloudflare Worker 中转）
 *
 * 性能优化特性（v2 协议）：
 *   1. 二进制帧直传（[0x44][type][u16 metaLen][metaJSON][rawBytes]），零 Base64 膨胀、零逐字节拷贝；
 *   2. 隧道上行极速 gzip（level 1，<1ms），对 JSON/JS/HTML/CSS/SVG 压缩率 80%~92%，大幅缓解家用宽带上行瓶颈；
 *   3. 双优先级发送调度器 + 64KB 小分片交错发送：实时 WS 帧（/api/remote.mux、虚拟屏）与轻量 API 永远插队先发，消除队头阻塞；
 *   4. 本地 127.0.0.1:44691 持久化 HTTP keep-alive 连接池；
 *   5. 20s 应用层心跳（Worker Hibernation Auto-Response 零成本保活）+ 指数退避重连 + 4000 顶替防互踢。
 */
import http from 'node:http'
import { createGzip, gzipSync } from 'node:zlib'
import { mkdirSync, readFileSync, writeFileSync, renameSync, chmodSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { connectWebSocket } from './ws.mjs'

const CHUNK_BYTES = 128 * 1024
const STREAM_WRITE_COALESCE = 1024 * 1024
const HIGH_PRIO_MAX_RES = 32 * 1024
const GZIP_MIN_BYTES = 1024
const GZIP_LEVEL = 1
const BULK_BACKPRESSURE_BYTES = 512 * 1024
const HEARTBEAT_INTERVAL_MS = 15_000
const HEARTBEAT_TIMEOUT_RT_MS = 45_000
const HEARTBEAT_TIMEOUT_BULK_MS = 90_000
const INITIAL_BACKOFF_MS = 200
const MAX_BACKOFF_MS = 8_000
const MAX_WS_QUEUE = 512
const MAX_REQ_BODY_BYTES = 64 * 1024 * 1024
const DEFAULT_SECRET_ROTATE_INTERVAL_MS = 6 * 60 * 60 * 1000 // 默认每 6 小时自动平滑轮换通道密钥（密钥自托管）

const BIN_MAGIC = 0x44 // 'D'
const BIN_TYPE = {
  REQ: 0x01,
  REQ_CHUNK: 0x02,
  RES: 0x11,
  RES_CHUNK: 0x12,
  WS_BIN: 0x21,
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])

const STRICT_HTTP_WHITELIST = new Map([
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

/**
 * 宿主机 Agent 本地严格零知识 HTTP 白名单（Default-Deny）：
 * 不信任中转服务器的边缘拦截，任何非 E2EE 路径都在宿主机本地直接拒绝，绝不转发到本机 DSH。
 */
export function isAgentAllowedStrictHttpPath(rawPath, method = 'GET', headers = {}, { allowConnectHtml = false } = {}) {
  const raw = String(rawPath || '/')
  // 拒绝明显路径穿越或空字节探测
  if (raw.includes('\0') || /(^|\/)\.\.(\/|$)/.test(raw)) return false
  let parsed
  try {
    parsed = new URL(raw, 'http://local.invalid')
  } catch {
    return false
  }
  if (hasForbiddenSecretQuery(parsed)) return false
  const upperMethod = String(method || 'GET').toUpperCase()

  // 与宿主机一致的严格零知识策略：只挡明文业务接口与带口令的 connect，
  // HTML/静态资源放行，让浏览器加载宿主机自己的零知识解锁页（E2EE v2 前端壳）。
  if (parsed.pathname === '/__dsh/connect' || parsed.pathname.startsWith('/__dsh/connect/')) {
    if (allowConnectHtml) {
      const accept = String(headers?.accept || headers?.Accept || '').toLowerCase()
      return upperMethod === 'GET' && parsed.search === '' && accept.includes('text/html')
    }
    return false
  }
  if (parsed.pathname === '/api' || parsed.pathname.startsWith('/api/')) return false
  if (parsed.pathname === '/botmode/api' || parsed.pathname.startsWith('/botmode/api/')) return false
  if (parsed.pathname === '/gw' || parsed.pathname.startsWith('/gw/')) return false
  if (parsed.pathname.startsWith('/__dsh/e2e') && upperMethod !== 'POST' && upperMethod !== 'OPTIONS') return false
  return true
}

export function isAgentAllowedStrictWsPath(rawPath) {
  const raw = String(rawPath || '/')
  if (raw.includes('\0') || /(^|\/)\.\.(\/|$)/.test(raw)) return false
  let parsed
  try {
    parsed = new URL(raw, 'http://local.invalid')
  } catch {
    return false
  }
  if (hasForbiddenSecretQuery(parsed)) return false
  return parsed.pathname === '/__dsh/ws'
}

export function encodeBinFrame(type, meta, payloadBuf) {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8')
  const body = payloadBuf && payloadBuf.length > 0 ? payloadBuf : null
  const out = Buffer.allocUnsafe(4 + metaBuf.length + (body ? body.length : 0))
  out[0] = BIN_MAGIC
  out[1] = type
  out.writeUInt16BE(metaBuf.length, 2)
  metaBuf.copy(out, 4)
  if (body) body.copy(out, 4 + metaBuf.length)
  return out
}

export function decodeBinFrame(buf) {
  if (!buf || buf.length < 4 || buf[0] !== BIN_MAGIC) return null
  const type = buf[1]
  const metaLen = buf.readUInt16BE(2)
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

function stripGatewayRoutingCookie(cookieHeader) {
  if (!cookieHeader || typeof cookieHeader !== 'string') return ''
  return cookieHeader
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith('dsh-auth-gw-host=') && !s.startsWith('dsh_gw_host='))
    .join('; ')
}

/** 严格零知识模式下仅提取非敏感的 E2EE 会话路由 ID（dshr_sid / dsh_e2e_sid），彻底剥离所有明文认证 Cookie。 */
function extractE2eSidCookieOnly(cookieHeader) {
  if (!cookieHeader || typeof cookieHeader !== 'string') return ''
  const kept = []
  for (const seg of cookieHeader.split(';')) {
    const trimmed = seg.trim()
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    const name = trimmed.slice(0, eq).trim()
    const val = trimmed.slice(eq + 1).trim()
    if ((name === 'dshr_sid' || name === 'dsh_e2e_sid') && /^[A-Za-z0-9_-]{12,128}$/.test(val)) {
      kept.push(`${name}=${val}`)
    }
  }
  return kept.join('; ')
}

function toWssAgentUrl(gatewayUrl, hostId) {
  const parsed = new URL(gatewayUrl)
  const proto = parsed.protocol === 'http:' || parsed.protocol === 'ws:' ? 'ws:' : 'wss:'
  return `${proto}//${parsed.host}/agent/${encodeURIComponent(hostId)}`
}

function writeJsonAtomicSync(filePath, payload) {
  try {
    mkdirSync(dirname(filePath), { recursive: true })
    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`
    writeFileSync(tmp, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, 0o600) } catch {}
    }
    renameSync(tmp, filePath)
  } catch {}
}

function sanitizeResponseHeaders(headers) {
  const out = {}
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (lower === 'transfer-encoding' || lower === 'connection' || lower === 'keep-alive') continue
    out[lower] = v
  }
  return out
}

function shouldStreamImmediately(headers) {
  const ct = String(headers?.['content-type'] || '').toLowerCase()
  return ct.includes('text/event-stream') || ct.includes('application/octet-stream')
}

function isCompressibleResponse(status, headers, clientAcceptsGzip) {
  if (!clientAcceptsGzip) return false
  if (NULL_BODY_STATUSES.has(status)) return false
  if (headers['content-encoding']) return false
  const ct = String(headers['content-type'] || '').toLowerCase()
  if (!ct || ct.includes('text/event-stream') || ct.includes('application/octet-stream')) return false
  return (
    ct.includes('json')
    || ct.includes('javascript')
    || ct.includes('ecmascript')
    || ct.startsWith('text/')
    || ct.includes('svg')
    || ct.includes('xml')
    || ct.includes('wasm')
  )
}

export function createGatewayAgent({
  gatewayUrl,
  hostId,
  secret,
  localHost = '127.0.0.1',
  localPort = 44691,
  e2eStrict = true,
  allowConnectHtml = false,
  lockE2eStrict = false,
  lanes = ['rt', 'bulk'],
  configPath = null,
  statusPath = null,
  secretRotateIntervalMs = DEFAULT_SECRET_ROTATE_INTERVAL_MS,
  onSecretRotated = null,
  logger = console,
} = {}) {
  if (!gatewayUrl || !hostId || !secret) {
    throw new Error('gatewayUrl, hostId, secret are required')
  }

  const laneNames = Array.isArray(lanes) && lanes.length > 0 ? [...new Set(lanes)] : ['rt', 'bulk']
  const wssUrl = toWssAgentUrl(gatewayUrl, hostId)
  const localHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 64, maxFreeSockets: 16, keepAliveMsecs: 30_000 })
  const bridges = new Map() // id -> { ws, queue, open, closed }
  const incomingReqs = new Map() // id -> { method, path, headers, chunks, totalBytes }
  const activeReqs = new Map() // id -> { req, cancel }

  let stopped = false
  let reconnects = 0
  let connectedAt = null
  let lastError = null
  let currentSecret = String(secret)
  let lastSecretRotateAt = Date.now()
  let secretRotateInFlight = false
  let secretRotateWaiters = []
  let currentE2eStrict = Boolean(e2eStrict)
  const strictLocked = Boolean(lockE2eStrict && currentE2eStrict)
  const cleanRotateIntervalMs = Math.max(0, Number(secretRotateIntervalMs) || 0)

  // 每条泳道独立的连接状态与双优先级发送队列，避免跨境单 TCP 丢包时大块传输拖垮实时 WS
  const laneMap = new Map() // laneName -> laneObj
  const wsToLane = new WeakMap() // ws -> laneObj

  const readLatestE2eStrict = () => {
    if (strictLocked) return true
    if (!configPath) return currentE2eStrict
    try {
      const cfg = JSON.parse(readFileSync(configPath, 'utf8'))
      if (typeof cfg?.e2e?.strict === 'boolean') return cfg.e2e.strict
    } catch {}
    return currentE2eStrict
  }

  const clearLaneQueues = (lane) => {
    lane.highQueue = []
    lane.highHead = 0
    lane.bulkQueue = []
    lane.bulkHead = 0
    lane.draining = false
    if (lane.drainTimer) {
      clearTimeout(lane.drainTimer)
      lane.drainTimer = null
    }
  }

  const popQueue = (arr, headKey, lane) => {
    const idx = lane[headKey]
    const item = arr[idx]
    arr[idx] = undefined
    const next = idx + 1
    if (next >= arr.length) {
      arr.length = 0
      lane[headKey] = 0
    } else if (next >= 64 && next * 2 >= arr.length) {
      arr.splice(0, next)
      lane[headKey] = 0
    } else {
      lane[headKey] = next
    }
    return item
  }

  const scheduleLaneDrain = (lane) => {
    if (lane.draining) return
    lane.draining = true
    setImmediate(() => drainLaneQueues(lane))
  }

  const drainLaneQueues = (lane) => {
    lane.draining = false
    const ws = lane.ws
    if (!ws || ws.closed) {
      clearLaneQueues(lane)
      return
    }
    // 高优先级帧（ping、控制帧、实时 WS、小接口）始终优先零延迟下发
    while (lane.highHead < lane.highQueue.length) {
      const item = popQueue(lane.highQueue, 'highHead', lane)
      if (item.bin) ws.sendBinary(item.data)
      else ws.sendText(item.data)
    }
    // 大包分片受内核 TCP 发送缓冲区背压控制（≤ 512KB）：吞吐拉满同时不阻塞高优帧与心跳
    let bulkSent = 0
    while (lane.bulkHead < lane.bulkQueue.length && bulkSent < 4) {
      const bufferedBytes = ws.bufferedAmount
      if (bufferedBytes > BULK_BACKPRESSURE_BYTES) {
        if (!lane.drainTimer) {
          const resume = () => {
            if (lane.drainTimer) {
              clearTimeout(lane.drainTimer)
              lane.drainTimer = null
            }
            lane.lastDrainAt = Date.now()
            scheduleLaneDrain(lane)
          }
          ws.socket?.once?.('drain', resume)
          lane.drainTimer = setTimeout(() => {
            lane.drainTimer = null
            ws.socket?.removeListener?.('drain', resume)
            scheduleLaneDrain(lane)
          }, 50)
          lane.drainTimer.unref?.()
        }
        return
      }
      const item = popQueue(lane.bulkQueue, 'bulkHead', lane)
      if (item.bin) ws.sendBinary(item.data)
      else ws.sendText(item.data)
      lane.lastDrainAt = Date.now()
      bulkSent += 1
      if (lane.highHead < lane.highQueue.length) break
    }
    if (lane.highHead < lane.highQueue.length || lane.bulkHead < lane.bulkQueue.length) {
      scheduleLaneDrain(lane)
    }
  }

  const resolveOutboundLane = (ws) => {
    if (ws && !ws.closed) {
      const lane = wsToLane.get(ws)
      if (lane && lane.ws === ws) return lane
    }
    // 故障热备：若原泳道瞬断，优先回退到 rt 或任意存活泳道
    for (const pref of ['rt', 'bulk', ...laneNames]) {
      const l = laneMap.get(pref)
      if (l && l.ws && !l.ws.closed) return l
    }
    return null
  }

  const enqueueText = (ws, text, high = true) => {
    const lane = resolveOutboundLane(ws)
    if (!lane) return false
    if (high) lane.highQueue.push({ bin: false, data: text })
    else lane.bulkQueue.push({ bin: false, data: text })
    scheduleLaneDrain(lane)
    return true
  }

  const enqueueBin = (ws, buf, high = true) => {
    const lane = resolveOutboundLane(ws)
    if (!lane) return false
    if (high) lane.highQueue.push({ bin: true, data: buf })
    else lane.bulkQueue.push({ bin: true, data: buf })
    scheduleLaneDrain(lane)
    return true
  }

  const sendJson = (ws, obj, high = true) => enqueueText(ws, JSON.stringify(obj), high)

  const writeStatus = (overrideState = null) => {
    if (!statusPath) return
    const lanesSummary = {}
    let anyConnected = false
    let anyConnecting = false
    let allReplaced = laneMap.size > 0
    for (const [name, lane] of laneMap.entries()) {
      lanesSummary[name] = lane.state
      if (lane.state === 'connected') anyConnected = true
      if (lane.state === 'connecting' || lane.state === 'reconnecting') anyConnecting = true
      if (lane.state !== 'replaced') allReplaced = false
    }
    const aggState = overrideState
      ?? (stopped
        ? (allReplaced ? 'replaced' : 'stopped')
        : (anyConnected ? 'connected' : (anyConnecting ? 'reconnecting' : 'disconnected')))
    writeJsonAtomicSync(statusPath, {
      pid: process.pid,
      hostId,
      gatewayUrl,
      wssUrl,
      localPort,
      state: aggState,
      connected: aggState === 'connected',
      lanes: lanesSummary,
      connectedAt,
      lastError,
      reconnects,
      updatedAt: new Date().toISOString(),
    })
  }

  const forwardHttpRequest = (ws, { id, method, path, headers: rawHeaders, bodyBuf, pipeFrom = null, streaming = false, onUpstreamReq = null, onCancel = null }) => {
    const headers = {}
    for (const [k, v] of Object.entries(rawHeaders || {})) {
      if (v === undefined) continue
      const lower = k.toLowerCase()
      // 剥离任何可能伪造本机信任边界的保留头
      if (lower.startsWith('x-dsh-local-') || lower === 'x-dsh-via-gateway' || lower === 'x-dsh-untrusted-relay' || lower === 'x-dsh-e2e-enforced') continue
      headers[lower] = v
    }

    let reqPath = path || '/'
    if (reqPath === `/${hostId}` || reqPath.startsWith(`/${hostId}/`)) {
      reqPath = reqPath.slice(hostId.length + 1) || '/'
    }

    // 宿主机本地强制零知识白名单校验（不信任中转服务器是否诚实执行了边缘拦截）
    if (currentE2eStrict && !isAgentAllowedStrictHttpPath(reqPath, method, headers, { allowConnectHtml })) {
      logger.warn?.(`[agent] blocked non-E2EE HTTP path locally: ${method || 'GET'} ${reqPath}`)
      const errBody = Buffer.from(JSON.stringify({
        error: 'e2e_strict_agent_blocked',
        hint: '宿主机 Agent 严格零知识模式已在本地拦截非 E2EE 请求',
      }), 'utf8')
      enqueueBin(
        ws,
        encodeBinFrame(BIN_TYPE.RES, {
          id,
          status: 403,
          headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
        }, errBody),
        true,
      )
      return
    }

    const clientAcceptsGzip = /\bgzip\b/i.test(String(headers['accept-encoding'] || ''))
    const originalHost = headers['x-forwarded-host'] || headers.host || ''
    delete headers.host
    // 流式上行时保留原始 content-length：否则本机请求会退化成 chunked 编码，origin 侧多一层封装
    const keepLen = streaming ? headers['content-length'] : undefined
    delete headers['content-length']
    delete headers['transfer-encoding']
    delete headers.connection
    if (originalHost && !headers['x-forwarded-host']) headers['x-forwarded-host'] = originalHost
    if (!headers['x-forwarded-proto']) headers['x-forwarded-proto'] = 'https'

    if (currentE2eStrict) {
      // 严格零知识模式下彻底剥离所有明文认证 Cookie 与 Authorization，仅保留无密钥含义的 dsh_e2e_sid 路由标识
      const e2eCookie = extractE2eSidCookieOnly(headers.cookie)
      if (e2eCookie) headers.cookie = e2eCookie
      else delete headers.cookie
      delete headers.authorization
    } else if (headers.cookie) {
      const cleaned = stripGatewayRoutingCookie(headers.cookie)
      if (cleaned) headers.cookie = cleaned
      else delete headers.cookie
    }

    // 显式标记请求来自不可信公网中转，防止本机 DSH 将 127.0.0.1 误判为本机免密访问
    if (keepLen) headers['content-length'] = keepLen
    headers['x-dsh-via-gateway'] = '1'
    headers['x-dsh-untrusted-relay'] = '1'
    headers['x-dsh-e2e-enforced'] = currentE2eStrict ? 'strict' : 'optional'

    let cancelled = false
    let activeRes = null
    let activeGzip = null

    const req = http.request(
      {
        host: localHost,
        port: localPort,
        agent: localHttpAgent,
        method: method || 'GET',
        path: reqPath,
        headers,
      },
      (res) => {
        activeRes = res
        if (cancelled) {
          try { res.destroy() } catch {}
          return
        }
        const status = res.statusCode || 200
        const outHeaders = sanitizeResponseHeaders(res.headers)
        const streamNow = shouldStreamImmediately(outHeaders)
        const streamImmediate = streamNow
        const canGzip = isCompressibleResponse(status, outHeaders, clientAcceptsGzip)

        let streaming = false
        let gzipStream = null
        let buffered = []
        let bufferedLen = 0

        // 聚合 + 直接封帧：把 origin 的小 data 事件按隧道帧载荷粒度直接写进同一个缓冲区，
        // 一次成帧、一次拷贝。旧实现先 Buffer.concat 再 encodeBinFrame，同一批字节要复制两遍。
        const frameMeta = Buffer.from(JSON.stringify({ id }), 'utf8')
        const frameHeaderLen = 4 + frameMeta.length
        let pending = []      // 尚未凑满一帧的零散片段
        let pendingLen = 0
        let flushScheduled = false

        /** 把一段 body 封成一个 RES_CHUNK 隧道帧（帧头 + body 一次性分配写入） */
        const emitFrame = (body) => {
          const out = Buffer.allocUnsafe(frameHeaderLen + body.length)
          out[0] = BIN_MAGIC
          out[1] = BIN_TYPE.RES_CHUNK
          out[2] = (frameMeta.length >> 8) & 0xff
          out[3] = frameMeta.length & 0xff
          frameMeta.copy(out, 4)
          body.copy(out, frameHeaderLen)
          enqueueBin(ws, out, false)
        }

        /** 从 pending 头部取满一帧并封帧 */
        const drainFullFrame = () => {
          const take = Math.min(CHUNK_BYTES, pendingLen)
          const body = Buffer.allocUnsafe(take)
          let off = 0
          while (off < take) {
            const head = pending[0]
            const n = Math.min(head.length, take - off)
            head.copy(body, off, 0, n)
            off += n
            if (n === head.length) pending.shift()
            else pending[0] = head.subarray(n)
          }
          pendingLen -= off
          emitFrame(body)
        }

        const flushPending = () => {
          flushScheduled = false
          if (cancelled || pendingLen === 0) return
          while (pendingLen >= CHUNK_BYTES) drainFullFrame()
          if (pendingLen > 0) {
            const body = pending.length === 1 ? pending[0] : Buffer.concat(pending, pendingLen)
            pending = []
            pendingLen = 0
            emitFrame(body)
          }
        }

        // 流式/SSE 必须逐事件立即下发：聚合会把「不足一帧就暂停」的流卡住。
        // 普通响应凑帧发送，并由下一 tick 兜底冲刷，保证小尾巴与慢速流不被延迟。
        const aggregate = !streamImmediate
        const sendRawChunks = (buf) => {
          if (cancelled || buf.length === 0) return
          if (!aggregate) {
            for (let off = 0; off < buf.length; off += CHUNK_BYTES) {
              emitFrame(buf.subarray(off, Math.min(off + CHUNK_BYTES, buf.length)))
            }
            return
          }
          pending.push(buf)
          pendingLen += buf.length
          while (pendingLen >= CHUNK_BYTES) drainFullFrame()
          if (!flushScheduled) {
            flushScheduled = true
            setImmediate(flushPending)
          }
        }

        const startStream = (useGzip) => {
          if (streaming || cancelled) return
          streaming = true
          if (useGzip) {
            outHeaders['content-encoding'] = 'gzip'
            delete outHeaders['content-length']
            sendJson(ws, { type: 'res-start', id, status, headers: outHeaders }, false)
            gzipStream = createGzip({ level: GZIP_LEVEL })
            activeGzip = gzipStream
            gzipStream.on('data', (gzChunk) => {
              sendRawChunks(Buffer.isBuffer(gzChunk) ? gzChunk : Buffer.from(gzChunk))
            })
            gzipStream.on('end', () => { flushPending() })
            gzipStream.on('end', () => {
              activeReqs.delete(id)
              if (!cancelled) sendJson(ws, { type: 'res-end', id }, false)
            })
            gzipStream.on('error', (err) => {
              activeReqs.delete(id)
              if (!cancelled) sendJson(ws, { type: 'res-end', id, error: String(err?.message || err) }, false)
            })
            if (buffered.length > 0) {
              gzipStream.write(Buffer.concat(buffered, bufferedLen))
              buffered = []
              bufferedLen = 0
            }
          } else {
            sendJson(ws, { type: 'res-start', id, status, headers: outHeaders }, false)
            if (buffered.length > 0) {
              sendRawChunks(Buffer.concat(buffered, bufferedLen))
              buffered = []
              bufferedLen = 0
            }
            flushPending()
          }
        }

        if (streamNow) startStream(false)

        res.on('data', (chunk) => {
          if (cancelled) return
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          if (streaming) {
            if (gzipStream) gzipStream.write(buf)
            else sendRawChunks(buf)
          } else {
            buffered.push(buf)
            bufferedLen += buf.length
            if (bufferedLen > CHUNK_BYTES) startStream(canGzip)
          }
        })

        res.on('end', () => {
          if (cancelled) {
            activeReqs.delete(id)
            return
          }
          if (streaming) {
            if (gzipStream) gzipStream.end()
            else {
              flushPending()
              activeReqs.delete(id)
              sendJson(ws, { type: 'res-end', id }, false)
            }
          } else {
            activeReqs.delete(id)
            let total = buffered.length === 1 ? buffered[0] : (buffered.length > 1 ? Buffer.concat(buffered, bufferedLen) : Buffer.alloc(0))
            if (canGzip && total.length >= GZIP_MIN_BYTES) {
              try {
                const compressed = gzipSync(total, { level: GZIP_LEVEL })
                if (compressed.length < total.length) {
                  total = compressed
                  outHeaders['content-encoding'] = 'gzip'
                  delete outHeaders['content-length']
                }
              } catch {}
            }
            const isSmall = total.length <= HIGH_PRIO_MAX_RES
            enqueueBin(ws, encodeBinFrame(BIN_TYPE.RES, { id, status, headers: outHeaders }, total), isSmall)
          }
        })

        res.on('error', (err) => {
          activeReqs.delete(id)
          if (cancelled) return
          if (streaming) {
            if (gzipStream) { try { gzipStream.destroy() } catch {} }
            sendJson(ws, { type: 'res-end', id, error: String(err?.message || err) }, false)
          } else {
            const errBuf = Buffer.from(`origin stream error: ${String(err?.message || err)}`)
            enqueueBin(
              ws,
              encodeBinFrame(BIN_TYPE.RES, { id, status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } }, errBuf),
              true,
            )
          }
        })
      },
    )

    try { onUpstreamReq?.(req) } catch {}

    activeReqs.set(id, {
      cancel() {
        cancelled = true
        pending = []
        pendingLen = 0
        try { onCancel?.() } catch {}
        activeReqs.delete(id)
        try { activeGzip?.destroy() } catch {}
        try { activeRes?.destroy() } catch {}
        try { req.destroy() } catch {}
      },
    })

    req.setNoDelay?.(true)
    req.on('error', (err) => {
      activeReqs.delete(id)
      if (cancelled) return
      const errBuf = Buffer.from(`origin error: ${String(err?.message || err)}`)
      enqueueBin(
        ws,
        encodeBinFrame(BIN_TYPE.RES, { id, status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } }, errBuf),
        true,
      )
    })
    req.setTimeout(120_000, () => req.destroy(new Error('origin timeout')))
    if (pipeFrom) {
      pipeFrom.pipe(req)
      pipeFrom.on('error', (err) => { try { req.destroy(err) } catch {} })
    } else if (streaming) {
      // 由调用方在 req-start/req-chunk/req-end 里直接写，这里不能提前 end
    } else if (bodyBuf && bodyBuf.length > 0) {
      req.end(bodyBuf)
    } else {
      req.end()
    }
  }

  const openLocalWs = async (ws, msg) => {
    const id = msg.id
    if (!id) return

    let pathAndQuery = msg.path || '/'
    if (pathAndQuery === `/${hostId}` || pathAndQuery.startsWith(`/${hostId}/`)) {
      pathAndQuery = pathAndQuery.slice(hostId.length + 1) || '/'
    }

    // 宿主机本地强制零知识 WS 白名单：不信任中转服务器，非 /__dsh/ws 直接本地拒绝
    if (currentE2eStrict && !isAgentAllowedStrictWsPath(pathAndQuery)) {
      logger.warn?.(`[agent] blocked non-E2EE WS path locally: ${pathAndQuery}`)
      sendJson(ws, { type: 'ws-close', id, code: 4403, reason: 'e2e_strict_agent_blocked' }, true)
      return
    }

    const bridge = { ws: null, queue: [], open: false, closed: false }
    bridges.set(id, bridge)

    const hs = msg.headers || {}
    const wsHeaders = {}
    if (currentE2eStrict) {
      // 浏览器原生 WebSocket 无法附带自定义 X-DSH-E2E-Sid 头，严格模式下仅保留 dsh_e2e_sid 路由标识（不含任何明文认证凭据）
      const e2eCookie = extractE2eSidCookieOnly(hs.cookie)
      if (e2eCookie) wsHeaders.Cookie = e2eCookie
    } else {
      const cleanedCookie = stripGatewayRoutingCookie(hs.cookie)
      if (cleanedCookie) wsHeaders.Cookie = cleanedCookie
    }
    const originalHost = hs['x-forwarded-host'] || hs.host || ''
    if (originalHost) wsHeaders['X-Forwarded-Host'] = originalHost
    wsHeaders['X-Forwarded-Proto'] = hs['x-forwarded-proto'] || 'https'
    if (hs.origin) wsHeaders.Origin = hs.origin
    if (hs['sec-websocket-protocol']) wsHeaders['Sec-WebSocket-Protocol'] = hs['sec-websocket-protocol']
    if (hs['user-agent']) wsHeaders['User-Agent'] = hs['user-agent']
    if (hs['x-dsh-e2e-sid']) wsHeaders['X-DSH-E2E-Sid'] = hs['x-dsh-e2e-sid']
    wsHeaders['X-DSH-Via-Gateway'] = '1'
    wsHeaders['X-DSH-Untrusted-Relay'] = '1'
    wsHeaders['X-DSH-E2E-Enforced'] = currentE2eStrict ? 'strict' : 'optional'

    const localUrl = `ws://${localHost}:${localPort}${pathAndQuery}`

    try {
      const localWs = await connectWebSocket(localUrl, { headers: wsHeaders, timeoutMs: 15_000 })
      if (bridge.closed) {
        try { localWs.close(1000, 'closed before open') } catch {}
        return
      }
      bridge.ws = localWs
      bridge.open = true

      localWs.on('message', (payload, isText) => {
        if (bridge.closed) return
        if (isText) {
          sendJson(ws, { type: 'ws-frame', id, bin: false, data: payload.toString('utf8') }, true)
        } else {
          // v2 零 Base64 二进制直传（E2E / 虚拟屏画面流）
          enqueueBin(ws, encodeBinFrame(BIN_TYPE.WS_BIN, { id }, payload), true)
        }
      })

      localWs.on('close', (code, reason) => {
        if (bridge.closed) return
        bridge.closed = true
        bridges.delete(id)
        sendJson(ws, { type: 'ws-close', id, code: code || 1000, reason: String(reason || '') }, true)
      })

      localWs.on('error', (err) => {
        logger.warn?.(`[agent] local ws error ${id}: ${String(err?.message || err)}`)
      })

      // 按顺序冲刷建连期间排队的首帧，彻底避免首帧丢失导致客户端无限重连
      for (const queued of bridge.queue.splice(0)) {
        if (queued.bin) localWs.sendBinary(queued.buf)
        else localWs.sendText(String(queued.data ?? ''))
      }
    } catch (err) {
      bridge.closed = true
      bridges.delete(id)
      const reason = String(err?.message || err)
      logger.warn?.(`[agent] local ws connect failed ${id} (${pathAndQuery}): ${reason}`)
      sendJson(ws, { type: 'ws-close', id, code: 1011, reason: reason.slice(0, 120) }, true)
    }
  }

  const pushWsToBridge = (id, isBin, dataOrBuf) => {
    const bridge = bridges.get(id)
    if (!bridge || bridge.closed) return
    if (!bridge.open || !bridge.ws) {
      if (bridge.queue.length < MAX_WS_QUEUE) {
        bridge.queue.push(isBin ? { bin: true, buf: dataOrBuf } : { bin: false, data: dataOrBuf })
      }
      return
    }
    if (isBin) bridge.ws.sendBinary(dataOrBuf)
    else bridge.ws.sendText(String(dataOrBuf ?? ''))
  }

  const handleTunnelMessage = (lane, ws, payload, isText) => {
    lane.lastPongAt = Date.now()

    // v2 二进制快路径
    if (!isText) {
      const frame = decodeBinFrame(payload)
      if (!frame) return
      const { type, meta, payload: body } = frame
      if (type === BIN_TYPE.REQ && meta?.id) {
        forwardHttpRequest(ws, {
          id: meta.id,
          method: meta.method,
          path: meta.path,
          headers: meta.headers,
          bodyBuf: body.length > 0 ? body : null,
        })
        return
      }
      if (type === BIN_TYPE.REQ_CHUNK && meta?.id) {
        const entry = incomingReqs.get(meta.id)
        if (!entry) return
        entry.totalBytes += body.length
        if (entry.totalBytes > MAX_REQ_BODY_BYTES) {
          incomingReqs.delete(meta.id)
          try { entry.stream?.destroy() } catch {}
          enqueueBin(
            ws,
            encodeBinFrame(BIN_TYPE.RES, { id: meta.id, status: 413, headers: { 'content-type': 'text/plain; charset=utf-8' } }, Buffer.from('payload too large')),
            true,
          )
          return
        }
        if (entry.streaming) {
          entry.emit(body)
          return
        }
        entry.chunks.push(body)
        return
      }
      if (type === BIN_TYPE.WS_BIN && meta?.id) {
        pushWsToBridge(meta.id, true, body)
        return
      }
      return
    }

    const text = payload.toString('utf8')
    if (text === 'pong') return
    let msg
    try { msg = JSON.parse(text) } catch { return }

    if (msg.type === 'req' && msg.id) {
      const bodyBuf = msg.bodyB64
        ? Buffer.from(msg.bodyB64, 'base64')
        : (msg.body ? Buffer.from(msg.body) : null)
      forwardHttpRequest(ws, {
        id: msg.id,
        method: msg.method,
        path: msg.path,
        headers: msg.headers,
        bodyBuf,
      })
      return
    }

    if (msg.type === 'req-start' && msg.id) {
      // 流式上行：立刻建连并把网关侧数据直接灌进本机请求，
      // 不再把整个 body 攒在 incomingReqs 里等 req-end（那样内存峰值等于请求体大小）。
      // 直接把网关侧字节写进本机请求；建连完成前先小量暂存，避免多加一层流对象拷贝。
      const entry = {
        req: null, streaming: true, totalBytes: 0,
        method: msg.method, path: msg.path, headers: msg.headers,
        // 本机 loopback 对写入块大小很敏感（实测 64KB→231MiB/s、1MB→494MiB/s），
        // 因此这里合到 1MiB 再写，既保留流式内存上限，又拿回大块写入的吞吐。
        acc: [], accLen: 0,
        creditPending: 0,
        blocked: false,
        endRequested: false,
      }
      incomingReqs.set(msg.id, entry)

      const flushEntry = () => {
        if (!entry.req || entry.blocked) return
        while (entry.accLen >= STREAM_WRITE_COALESCE || (entry.endRequested && entry.accLen > 0)) {
          const take = entry.accLen >= STREAM_WRITE_COALESCE ? STREAM_WRITE_COALESCE : entry.accLen
          let merged
          if (entry.acc.length === 1 && entry.acc[0].length === take) {
            merged = entry.acc[0]
            entry.acc = []
            entry.accLen = 0
          } else {
            merged = Buffer.allocUnsafe(take)
            let copied = 0
            while (copied < take) {
              const head = entry.acc[0]
              const n = Math.min(head.length, take - copied)
              head.copy(merged, copied, 0, n)
              copied += n
              if (n === head.length) entry.acc.shift()
              else entry.acc[0] = head.subarray(n)
            }
            entry.accLen -= take
          }
          const accepted = entry.req.write(merged)
          entry.creditPending += take
          if (!accepted) {
            entry.blocked = true
            entry.req.once('drain', () => {
              entry.blocked = false
              const bytes = entry.creditPending
              entry.creditPending = 0
              sendJson(ws, { type: 'upload-credit', id: msg.id, bytes }, true)
              flushEntry()
            })
            return
          }
          const bytes = entry.creditPending
          entry.creditPending = 0
          sendJson(ws, { type: 'upload-credit', id: msg.id, bytes }, true)
        }
        if (entry.endRequested && entry.accLen === 0 && !entry.blocked) {
          incomingReqs.delete(msg.id)
          try { entry.req.end() } catch {}
        }
      }

      entry.emit = (body) => {
        entry.acc.push(body)
        entry.accLen += body.length
        flushEntry()
      }
      entry.finish = () => {
        entry.endRequested = true
        if (entry.accLen === 0 && !entry.req) {
          incomingReqs.delete(msg.id)
          return
        }
        flushEntry()
      }

      forwardHttpRequest(ws, {
        id: msg.id,
        method: msg.method,
        path: msg.path,
        headers: msg.headers,
        bodyBuf: null,
        streaming: true,
        onCancel: () => {
          incomingReqs.delete(msg.id)
          entry.acc = []
          entry.accLen = 0
        },
        onUpstreamReq: (req) => {
          entry.req = req
          flushEntry()
        },
      })
      return
    }

    if (msg.type === 'req-chunk' && msg.id) {
      const entry = incomingReqs.get(msg.id)
      if (!entry) return
      const buf = msg.dataB64 ? Buffer.from(msg.dataB64, 'base64') : Buffer.alloc(0)
      entry.totalBytes += buf.length
      if (entry.totalBytes > MAX_REQ_BODY_BYTES) {
        incomingReqs.delete(msg.id)
        if (entry.streaming) {
          entry.acc = []
          entry.accLen = 0
          try { activeReqs.get(msg.id)?.cancel() } catch {}
        }
        enqueueBin(
          ws,
          encodeBinFrame(BIN_TYPE.RES, { id: msg.id, status: 413, headers: { 'content-type': 'text/plain; charset=utf-8' } }, Buffer.from('payload too large')),
          true,
        )
        return
      }
      if (entry.streaming) {
        entry.emit(buf)
      } else {
        entry.chunks.push(buf)
      }
      return
    }

    if (msg.type === 'req-end' && msg.id) {
      const entry = incomingReqs.get(msg.id)
      if (!entry) return
      incomingReqs.delete(msg.id)
      if (entry.streaming) {
        entry.finish()
        return
      }
      forwardHttpRequest(ws, {
        id: msg.id,
        method: entry.method,
        path: entry.path,
        headers: entry.headers,
        bodyBuf: entry.chunks.length > 0 ? Buffer.concat(entry.chunks) : null,
      })
      return
    }

    if (msg.type === 'req-cancel' && msg.id) {
      incomingReqs.delete(msg.id)
      activeReqs.get(msg.id)?.cancel()
      return
    }

    if (msg.type === 'ws-open' && msg.id) {
      void openLocalWs(ws, msg)
      return
    }

    if (msg.type === 'ws-frame' && msg.id) {
      if (msg.bin) pushWsToBridge(msg.id, true, Buffer.from(msg.data || '', 'base64'))
      else pushWsToBridge(msg.id, false, msg.data)
      return
    }

    if (msg.type === 'ws-close' && msg.id) {
      const bridge = bridges.get(msg.id)
      if (!bridge) return
      bridge.closed = true
      bridges.delete(msg.id)
      if (bridge.ws) {
        try { bridge.ws.close(msg.code || 1000, msg.reason || '') } catch {}
      }
      return
    }

    if (msg.type === 'channel-secret-rotated' && typeof msg.secret === 'string' && msg.secret.length >= 32) {
      currentSecret = msg.secret
      lastSecretRotateAt = Date.now()
      secretRotateInFlight = false
      const payload = {
        ok: true,
        hostId: msg.hostId || hostId,
        secret: currentSecret,
        rotatedAt: Number(msg.rotatedAt) || lastSecretRotateAt,
      }
      Promise.resolve()
        .then(() => onSecretRotated?.(payload))
        .catch((err) => {
          logger.warn?.(`[agent:${lane.name}] persist rotated secret failed: ${String(err?.message || err)}`)
        })
        .finally(() => {
          const waiters = secretRotateWaiters
          secretRotateWaiters = []
          for (const resolve of waiters) resolve(payload)
        })
      logger.log?.(`[agent:${lane.name}] channel secret auto-rotated (self-hosted)`)
      return
    }

    if (msg.type === 'channel-secret-rotate-failed') {
      secretRotateInFlight = false
      const waiters = secretRotateWaiters
      secretRotateWaiters = []
      for (const resolve of waiters) resolve({ ok: false, error: msg.error || 'rotate_failed' })
      return
    }
  }

  const requestSecretRotation = () => {
    const targetLane = laneMap.get('rt') || [...laneMap.values()].find((l) => l.ws && !l.ws.closed)
    if (!targetLane || !targetLane.ws || targetLane.ws.closed) {
      return Promise.resolve({ ok: false, error: 'not_connected' })
    }
    if (secretRotateInFlight) {
      return new Promise((resolve) => { secretRotateWaiters.push(resolve) })
    }
    secretRotateInFlight = true
    const reqId = `rot-${Date.now().toString(36)}`
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        secretRotateInFlight = false
        secretRotateWaiters = secretRotateWaiters.filter((fn) => fn !== wrappedResolve)
        resolve({ ok: false, error: 'timeout' })
      }, 15_000)
      timer.unref?.()
      const wrappedResolve = (result) => {
        clearTimeout(timer)
        resolve(result)
      }
      secretRotateWaiters.push(wrappedResolve)
      sendJson(targetLane.ws, { type: 'rotate-channel-secret', reqId }, true)
    })
  }

  const cleanupBridges = () => {
    for (const bridge of bridges.values()) {
      bridge.closed = true
      try { bridge.ws?.close(1011, 'tunnel disconnected') } catch {}
    }
    bridges.clear()
    incomingReqs.clear()
    for (const active of [...activeReqs.values()]) {
      try { active.cancel() } catch {}
    }
    activeReqs.clear()
    for (const lane of laneMap.values()) clearLaneQueues(lane)
  }

  const hasAnyLiveLane = () => {
    for (const lane of laneMap.values()) {
      if (lane.ws && !lane.ws.closed) return true
    }
    return false
  }

  const clearLaneTimers = (lane) => {
    if (lane.heartbeatTimer) { clearInterval(lane.heartbeatTimer); lane.heartbeatTimer = null }
    if (lane.reconnectTimer) { clearTimeout(lane.reconnectTimer); lane.reconnectTimer = null }
  }

  const scheduleLaneReconnect = (lane, delayMs) => {
    if (stopped) return
    clearLaneTimers(lane)
    reconnects += 1
    lane.state = 'reconnecting'
    writeStatus()
    logger.log?.(`[agent:${lane.name}] reconnecting in ${delayMs}ms (attempt #${reconnects})`)
    lane.reconnectTimer = setTimeout(() => { void connectLane(lane) }, delayMs)
  }

  const connectLane = async (lane) => {
    if (stopped) return
    clearLaneTimers(lane)
    lane.state = lane.attempts === 0 ? 'connecting' : 'reconnecting'
    lane.attempts += 1
    writeStatus()
    try {
      currentE2eStrict = readLatestE2eStrict()
      const headers = {
        'X-Agent-Secret': currentSecret,
        'X-Agent-Proto': '2',
        'X-Agent-Capabilities': 'upload-credit-v1',
        'X-Agent-E2E': currentE2eStrict ? 'strict' : 'optional',
        'X-DSH-E2E-Mode': currentE2eStrict ? 'strict' : 'optional',
        'X-Agent-Lane': lane.name,
      }
      const ws = await connectWebSocket(wssUrl, {
        headers,
        timeoutMs: 15_000,
      })
      if (stopped) {
        ws.close(1000, 'stopped')
        return
      }
      lane.ws = ws
      wsToLane.set(ws, lane)
      lane.backoffMs = INITIAL_BACKOFF_MS
      lane.state = 'connected'
      lane.lastPongAt = Date.now()
      lane.lastDrainAt = Date.now()
      lastError = null
      connectedAt = connectedAt || new Date().toISOString()
      writeStatus()
      logger.log?.(`[agent:${lane.name}] connected v2 ${wssUrl} -> ${localHost}:${localPort} (e2e=${currentE2eStrict ? 'strict' : 'optional'})`)

      ws.on('message', (payload, isText) => handleTunnelMessage(lane, ws, payload, isText))
      ws.on('pong', () => { lane.lastPongAt = Date.now() })
      ws.on('ping', () => { lane.lastPongAt = Date.now() })

      const laneTimeoutMs = lane.name === 'bulk' ? HEARTBEAT_TIMEOUT_BULK_MS : HEARTBEAT_TIMEOUT_RT_MS
      lane.heartbeatTimer = setInterval(() => {
        if (ws.closed) return
        const now = Date.now()
        // bulk 泳道正在大流量上行大文件时，若 TCP 缓冲区近期仍在持续 drain，不误判心跳超时
        const bulkActivelyDraining = lane.name === 'bulk'
          && (lane.bulkHead < lane.bulkQueue.length || ws.bufferedAmount > 0)
          && (now - lane.lastDrainAt < 30_000)
        if (!bulkActivelyDraining && now - lane.lastPongAt > laneTimeoutMs) {
          lastError = `${lane.name}: heartbeat timeout`
          logger.warn?.(`[agent:${lane.name}] heartbeat timeout, reconnecting`)
          ws.close(4001, 'heartbeat timeout')
          return
        }
        const latestStrict = readLatestE2eStrict()
        if (latestStrict !== currentE2eStrict) {
          currentE2eStrict = latestStrict
          sendJson(ws, { type: 'agent-policy', e2eStrict: currentE2eStrict }, true)
        }
        if (
          cleanRotateIntervalMs > 0
          && (lane.name === 'rt' || !laneMap.has('rt'))
          && !secretRotateInFlight
          && (now - lastSecretRotateAt) >= cleanRotateIntervalMs
        ) {
          void requestSecretRotation()
        }
        enqueueText(ws, 'ping', true)
      }, HEARTBEAT_INTERVAL_MS)

      ws.on('close', (code, reason) => {
        if (lane.ws === ws) lane.ws = null
        clearLaneTimers(lane)
        clearLaneQueues(lane)
        if (!hasAnyLiveLane()) {
          cleanupBridges()
        }
        if (stopped) {
          lane.state = 'stopped'
          writeStatus('stopped')
          return
        }
        if (code === 4000) {
          lane.state = 'replaced'
          lastError = 'replaced by newer agent'
          logger.log?.(`[agent:${lane.name}] replaced by newer agent instance`)
          // 仅当全部泳道均被新实例接管时彻底退出
          const allReplaced = [...laneMap.values()].every((l) => l.state === 'replaced' || !l.ws)
          if (allReplaced) {
            stopped = true
            for (const other of laneMap.values()) {
              clearLaneTimers(other)
              try { other.ws?.close(1000, 'replaced') } catch {}
              other.ws = null
            }
            writeStatus('replaced')
          } else {
            writeStatus()
          }
          return
        }
        lastError = `${lane.name}: closed (${code}${reason ? `: ${reason}` : ''})`
        const jitter = 0.8 + Math.random() * 0.4
        const delay = Math.round(lane.backoffMs * jitter)
        lane.backoffMs = Math.min(lane.backoffMs * 2, MAX_BACKOFF_MS)
        scheduleLaneReconnect(lane, delay)
      })

      ws.on('error', (err) => {
        lastError = `${lane.name}: ${String(err?.message || err)}`
        logger.error?.(`[agent:${lane.name}] ws error: ${lastError}`)
      })
    } catch (err) {
      lastError = `${lane.name}: ${String(err?.message || err)}`
      logger.error?.(`[agent:${lane.name}] connect failed: ${lastError}`)
      if (stopped) return
      const isAuthRejected = /\b403\b/.test(lastError)
      const jitter = 0.8 + Math.random() * 0.4
      const delay = isAuthRejected ? 30_000 : Math.round(lane.backoffMs * jitter)
      lane.backoffMs = Math.min(lane.backoffMs * 2, MAX_BACKOFF_MS)
      scheduleLaneReconnect(lane, delay)
    }
  }

  for (const name of laneNames) {
    laneMap.set(name, {
      name,
      ws: null,
      state: 'idle',
      attempts: 0,
      backoffMs: INITIAL_BACKOFF_MS,
      lastPongAt: 0,
      lastDrainAt: 0,
      heartbeatTimer: null,
      reconnectTimer: null,
      drainTimer: null,
      highQueue: [],
      highHead: 0,
      bulkQueue: [],
      bulkHead: 0,
      draining: false,
    })
  }

  return {
    start() {
      stopped = false
      for (const lane of laneMap.values()) {
        void connectLane(lane)
      }
    },
    stop() {
      stopped = true
      for (const lane of laneMap.values()) {
        clearLaneTimers(lane)
        clearLaneQueues(lane)
        try { lane.ws?.close(1000, 'shutdown') } catch {}
        lane.ws = null
        lane.state = 'stopped'
      }
      cleanupBridges()
      try { localHttpAgent.destroy() } catch {}
      writeStatus('stopped')
    },
    rotateSecretNow() {
      return requestSecretRotation()
    },
    getSecret() {
      return currentSecret
    },
  }
}

// 仅直接作为独立进程执行时启动 CLI
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const [rawHome, rawPort] = process.argv.slice(2)
  const HOME = (rawHome || process.env.DSH_REMOTE_HOME || '').replace(/^"|"$/g, '')
  const LOCAL_PORT = Number(rawPort || process.env.DSH_REMOTE_LOCAL_PORT || 44691)

  const identityPath = HOME ? join(HOME, 'state', 'gateway-identity.json') : ''
  const hubAccountPath = HOME ? join(HOME, 'state', 'hub-account.json') : ''
  let identity = {}
  if (identityPath) {
    try {
      identity = JSON.parse(readFileSync(identityPath, 'utf8'))
    } catch {}
  }

  const persistRotatedSecret = ({ secret: nextSecret, rotatedAt }) => {
    if (!nextSecret) return
    const patchFile = (filePath) => {
      if (!filePath) return
      try {
        const cur = JSON.parse(readFileSync(filePath, 'utf8'))
        if (!cur || typeof cur !== 'object') return
        cur.secret = nextSecret
        cur.secretRotatedAt = rotatedAt || Date.now()
        const tmp = `${filePath}.${process.pid}.tmp`
        writeFileSync(tmp, `${JSON.stringify(cur, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
        if (process.platform !== 'win32') { try { chmodSync(tmp, 0o600) } catch {} }
        renameSync(tmp, filePath)
      } catch {}
    }
    patchFile(identityPath)
    patchFile(hubAccountPath)
  }

  const gatewayUrl = (process.env.DSH_GATEWAY_URL || identity.gatewayUrl || '').trim()
  const hostId = (process.env.DSH_GATEWAY_HOST_ID || identity.hostId || '').trim()
  const secret = (process.env.DSH_GATEWAY_SECRET || identity.secret || '').trim()
  const statusPath = HOME ? join(HOME, 'state', 'gateway-agent-status.json') : null
  const configPath = HOME ? join(HOME, 'config.json') : null
  let e2eStrict = true
  if (configPath) {
    try {
      const cfg = JSON.parse(readFileSync(configPath, 'utf8'))
      if (typeof cfg?.e2e?.strict === 'boolean') e2eStrict = cfg.e2e.strict
    } catch {}
  }
  if (process.env.DSH_REMOTE_E2E_STRICT !== undefined && process.env.DSH_REMOTE_E2E_STRICT !== '') {
    e2eStrict = process.env.DSH_REMOTE_E2E_STRICT === '1' || process.env.DSH_REMOTE_E2E_STRICT === 'true'
  }

  const allowConnectHtml = process.env.DSH_REMOTE_ALLOW_CONNECT_HTML === '1'
    || process.env.DSH_REMOTE_ALLOW_CONNECT_HTML === 'true'
  const lockE2eStrict = process.env.DSH_REMOTE_LOCK_E2E_STRICT !== '0'
    && process.env.DSH_REMOTE_LOCK_E2E_STRICT !== 'false'

  if (!gatewayUrl || !hostId || !secret) {
    console.error('usage: gateway-agent.mjs <home> [localPort] (missing gateway-identity.json)')
    process.exit(2)
  }

  const agent = createGatewayAgent({
    gatewayUrl,
    hostId,
    secret,
    localPort: LOCAL_PORT,
    e2eStrict,
    allowConnectHtml,
    lockE2eStrict,
    configPath,
    statusPath,
    onSecretRotated: persistRotatedSecret,
  })
  process.on('SIGTERM', () => { agent.stop(); process.exit(0) })
  process.on('SIGINT', () => { agent.stop(); process.exit(0) })
  agent.start()
}
