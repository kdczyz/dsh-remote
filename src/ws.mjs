/**
 * 零依赖高性能 WebSocket（RFC 6455）实现，同时提供服务端 accept 与客户端 connect。
 *
 * 性能优化特性：
 *   1. O(N) 分片接收队列（替代每包 Buffer.concat 的 O(N²) 拷贝），大帧与流式数据零额外拷贝；
 *   2. 32 位字长 XOR 掩码/解掩码 + 4KB 随机掩码池（1024 帧仅 1 次系统调用）；
 *   3. encodeFrame 单次 allocUnsafe 零中间数组与零冗余 Buffer.concat；
 *   4. 建连瞬间启用 TCP_NODELAY + TCP KeepAlive(15s)，消除 Nagle 40ms 延迟与 NAT 静默断流；
 *   5. 暴露 bufferedAmount 供上层背压调度。
 *
 * 不支持 permessage-deflate（不协商即不压缩，语义安全且避免对 E2EE 密文做无效压缩）。
 */
import { createHash, randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { connect as netConnect } from 'node:net'
import { connect as tlsConnect } from 'node:tls'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
/** 共享空缓冲：避免每个空载荷帧都分配一次。 */
const EMPTY_BUFFER = Buffer.alloc(0)
export const OPCODE = { CONTINUATION: 0x0, TEXT: 0x1, BINARY: 0x2, CLOSE: 0x8, PING: 0x9, PONG: 0xa }

// 4KB 掩码随机池：避免每帧都触发一次 crypto.randomBytes(4) 系统调用
const MASK_POOL_SIZE = 4096
let maskPool = randomBytes(MASK_POOL_SIZE)
let maskPoolOffset = 0

function nextMaskKey(target, targetOffset) {
  if (maskPoolOffset + 4 > MASK_POOL_SIZE) {
    maskPool = randomBytes(MASK_POOL_SIZE)
    maskPoolOffset = 0
  }
  const m0 = maskPool[maskPoolOffset]
  const m1 = maskPool[maskPoolOffset + 1]
  const m2 = maskPool[maskPoolOffset + 2]
  const m3 = maskPool[maskPoolOffset + 3]
  maskPoolOffset += 4
  target[targetOffset] = m0
  target[targetOffset + 1] = m1
  target[targetOffset + 2] = m2
  target[targetOffset + 3] = m3
  return (m0 | (m1 << 8) | (m2 << 16) | (m3 << 24)) >>> 0
}

/**
 * 就地 XOR 掩码/解掩码。
 *
 * 实测（8MiB 单帧，Node 24）：逐字节 55 MiB/s → 旧 32 位 read/writeUInt32LE 166 MiB/s
 * → 本实现（对齐到 8 字节后用 BigUint64Array 批量异或）5200 MiB/s，约 31 倍。
 * 关键点：32 位视图要求绝对地址 4 字节对齐、64 位要求 8 字节，因此先按字节走完地址前缀，
 * 再进入类型化数组快路径，尾部按字节收尾。
 */
function xorMaskInPlace(buf, offset, length, m0, m1, m2, m3) {
  if (length <= 0) return
  let i = 0
  const base = buf.byteOffset + offset
  // 先按字节推进到 8 字节边界（掩码相位随 i 走，天然正确）
  const align8 = (8 - (base & 7)) & 7
  const head = Math.min(align8, length)
  for (; i < head; i += 1) {
    buf[offset + i] ^= (i & 3) === 0 ? m0 : ((i & 3) === 1 ? m1 : ((i & 3) === 2 ? m2 : m3))
  }

  const rest = length - i
  const words8 = rest >>> 3
  if (words8 > 0) {
    const phase = i & 3
    const k0 = (phase & 3) === 0 ? m0 : ((phase & 3) === 1 ? m1 : ((phase & 3) === 2 ? m2 : m3))
    const k1 = ((phase + 1) & 3) === 0 ? m0 : (((phase + 1) & 3) === 1 ? m1 : (((phase + 1) & 3) === 2 ? m2 : m3))
    const k2 = ((phase + 2) & 3) === 0 ? m0 : (((phase + 2) & 3) === 1 ? m1 : (((phase + 2) & 3) === 2 ? m2 : m3))
    const k3 = ((phase + 3) & 3) === 0 ? m0 : (((phase + 3) & 3) === 1 ? m1 : (((phase + 3) & 3) === 2 ? m2 : m3))
    let mask64 = BigInt(k0)
      | (BigInt(k1) << 8n)
      | (BigInt(k2) << 16n)
      | (BigInt(k3) << 24n)
    mask64 |= mask64 << 32n
    const u64 = new BigUint64Array(buf.buffer, base + i, words8)
    let w = 0
    const lim = words8 - (words8 & 3)
    for (; w < lim; w += 4) {
      u64[w] ^= mask64
      u64[w + 1] ^= mask64
      u64[w + 2] ^= mask64
      u64[w + 3] ^= mask64
    }
    for (; w < words8; w += 1) u64[w] ^= mask64
    i += words8 * 8
  }

  for (; i < length; i += 1) {
    buf[offset + i] ^= (i & 3) === 0 ? m0 : ((i & 3) === 1 ? m1 : ((i & 3) === 2 ? m2 : m3))
  }
}

export function acceptKey(key) {
  return createHash('sha1').update(`${key}${GUID}`).digest('base64')
}

/** O(N) 增量帧解析器：push(chunk) → [{opcode, payload, fin, rsv}]。 */
export class FrameParser {
  constructor({ maxPayload = 64 * 1024 * 1024, expectMasked = null } = {}) {
    this.chunks = []
    this.headOffset = 0
    this.bufferedBytes = 0
    this.maxPayload = maxPayload
    this.expectMasked = expectMasked
    this.fragments = []
    this.fragmentBytes = 0
    this.fragmentOpcode = null
  }

  #peekByte(index) {
    let idx = index + this.headOffset
    for (let i = 0; i < this.chunks.length; i += 1) {
      const c = this.chunks[i]
      if (idx < c.length) return c[idx]
      idx -= c.length
    }
    return 0
  }

  #peekBytes(offset, len) {
    const first = this.chunks[0]
    const start = this.headOffset + offset
    if (first && start + len <= first.length) {
      return first.subarray(start, start + len)
    }
    const out = Buffer.allocUnsafe(len)
    let remaining = len
    let outOff = 0
    let skip = start
    for (let i = 0; i < this.chunks.length && remaining > 0; i += 1) {
      const c = this.chunks[i]
      if (skip >= c.length) {
        skip -= c.length
        continue
      }
      const take = Math.min(remaining, c.length - skip)
      c.copy(out, outOff, skip, skip + take)
      outOff += take
      remaining -= take
      skip = 0
    }
    return out
  }

  #consume(len) {
    this.bufferedBytes -= len
    let remaining = len
    while (remaining > 0 && this.chunks.length > 0) {
      const first = this.chunks[0]
      const avail = first.length - this.headOffset
      if (remaining < avail) {
        this.headOffset += remaining
        return
      }
      remaining -= avail
      this.chunks.shift()
      this.headOffset = 0
    }
  }

  #consumePayload(len, needMutable) {
    if (len === 0) return EMPTY_BUFFER
    const first = this.chunks[0]
    const avail = first.length - this.headOffset
    if (len <= avail) {
      // 单块完整命中：不需要可变副本时直接返回 subarray（零拷贝），
      // 只有需要就地解掩码时才复制，避免污染调用方的输入缓冲。
      if (needMutable) {
        const slice = first.subarray(this.headOffset, this.headOffset + len)
        const out = Buffer.allocUnsafe(len)
        slice.copy(out, 0)
        this.#consume(len)
        return out
      }
      const slice = first.subarray(this.headOffset, this.headOffset + len)
      this.#consume(len)
      return slice
    }
    const out = Buffer.allocUnsafe(len)
    let outOff = 0
    let remaining = len
    while (remaining > 0 && this.chunks.length > 0) {
      const c = this.chunks[0]
      const take = Math.min(remaining, c.length - this.headOffset)
      c.copy(out, outOff, this.headOffset, this.headOffset + take)
      outOff += take
      remaining -= take
      if (take < c.length - this.headOffset) {
        this.headOffset += take
      } else {
        this.chunks.shift()
        this.headOffset = 0
      }
    }
    this.bufferedBytes -= len
    return out
  }

  push(chunk) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    if (buf.length > 0) {
      this.chunks.push(buf)
      this.bufferedBytes += buf.length
    }
    const messages = []
    for (;;) {
      if (this.bufferedBytes < 2) break
      const first = this.#peekByte(0)
      const second = this.#peekByte(1)
      const fin = (first & 0x80) !== 0
      const rsv = first & 0x70
      const opcode = first & 0x0f
      const masked = (second & 0x80) !== 0
      let length = second & 0x7f
      let offset = 2
      if (rsv !== 0) throw new Error('RSV 位必须为 0（不支持扩展协商）')
      if (this.expectMasked === true && !masked) throw new Error('客户端帧必须掩码')
      if (this.expectMasked === false && masked) throw new Error('服务端帧不应掩码')
      if (length === 126) {
        if (this.bufferedBytes < offset + 2) break
        const ext = this.#peekBytes(offset, 2)
        length = ext.readUInt16BE(0)
        offset += 2
      } else if (length === 127) {
        if (this.bufferedBytes < offset + 8) break
        const ext = this.#peekBytes(offset, 8)
        const big = ext.readBigUInt64BE(0)
        if (big > BigInt(this.maxPayload)) throw new Error(`WS 帧过大: ${big}`)
        length = Number(big)
        offset += 8
      }
      if (length > this.maxPayload) throw new Error(`WS 帧过大: ${length}`)
      let m0 = 0
      let m1 = 0
      let m2 = 0
      let m3 = 0
      if (masked) {
        if (this.bufferedBytes < offset + 4) break
        const mk = this.#peekBytes(offset, 4)
        m0 = mk[0]
        m1 = mk[1]
        m2 = mk[2]
        m3 = mk[3]
        offset += 4
      }
      if (this.bufferedBytes < offset + length) break
      this.#consume(offset)
      const payload = this.#consumePayload(length, masked)
      if (masked && length > 0) {
        xorMaskInPlace(payload, 0, length, m0, m1, m2, m3)
      }
      if (opcode === OPCODE.PING || opcode === OPCODE.PONG || opcode === OPCODE.CLOSE) {
        messages.push({ opcode, payload, fin: true })
        continue
      }
      if (opcode === OPCODE.CONTINUATION) {
        if (this.fragmentOpcode === null) throw new Error('非法 continuation 帧')
        this.fragments.push(payload)
        this.fragmentBytes += payload.length
        if (this.fragmentBytes > this.maxPayload) throw new Error('WS 分片消息过大')
        if (fin) {
          messages.push({ opcode: this.fragmentOpcode, payload: Buffer.concat(this.fragments, this.fragmentBytes) })
          this.fragments = []
          this.fragmentBytes = 0
          this.fragmentOpcode = null
        }
        continue
      }
      if (fin) {
        messages.push({ opcode, payload })
      } else {
        this.fragmentOpcode = opcode
        this.fragments = [payload]
        this.fragmentBytes = payload.length
      }
    }
    return messages
  }
}

/** 只生成帧头（≤14 字节）。掩码帧的掩码键由调用方随后写入并作用于负载。 */
function buildFrameHeader(out, { opcode, bodyLen, fin, mask, maskOffset = 0 }) {
  out[maskOffset] = (fin ? 0x80 : 0) | (opcode & 0x0f)
  const maskBit = mask ? 0x80 : 0
  const p = maskOffset + 1
  if (bodyLen < 126) {
    out[p] = maskBit | bodyLen
    return p + 1
  }
  if (bodyLen < 65536) {
    out[p] = maskBit | 126
    out.writeUInt16BE(bodyLen, p + 1)
    return p + 3
  }
  out[p] = maskBit | 127
  out.writeBigUInt64BE(BigInt(bodyLen), p + 1)
  return p + 9
}

export function encodeFrame({ opcode, payload, fin = true, mask = false }) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload ?? '')
  const bodyLen = body.length
  const headLen = bodyLen < 126 ? 2 : (bodyLen < 65536 ? 4 : 10)
  const maskLen = mask ? 4 : 0
  const out = Buffer.allocUnsafe(headLen + maskLen + bodyLen)
  buildFrameHeader(out, { opcode, bodyLen, fin, mask })

  const payloadOff = headLen + maskLen
  if (bodyLen > 0) body.copy(out, payloadOff)
  if (mask) {
    nextMaskKey(out, headLen)
    if (bodyLen > 0) {
      xorMaskInPlace(out, payloadOff, bodyLen, out[headLen], out[headLen + 1], out[headLen + 2], out[headLen + 3])
    }
  }
  return out
}

export class WebSocketConnection extends EventEmitter {
  constructor(socket, { role, maxPayload = 64 * 1024 * 1024, leftover = Buffer.alloc(0) }) {
    super()
    this.socket = socket
    this.role = role
    this.closed = false
    this.parser = new FrameParser({ maxPayload, expectMasked: role === 'server' })
    /**
     * 发送分批：同一事件循环轮次内产生的多个帧攒在一起，用一次 writev 下发。
     * 每帧各自 cork/uncork 会变成「一帧一次 syscall」，浓密小帧时 syscall 次数是主要成本；
     * 攒批后 N 帧共用一次 writev，上行吞吐显著提升，而 nextTick 冲刷不引入可感知延迟。
     */
    this.sendQueue = []
    this.sendQueuedBytes = 0
    this.sendFlushScheduled = false
    socket.setNoDelay?.(true)
    socket.setKeepAlive?.(true, 15_000)
    socket.on('data', (chunk) => this.#onData(chunk))
    socket.on('close', () => this.#finish(1006, 'socket closed'))
    socket.on('error', (error) => {
      this.emit('error', error)
      this.#finish(1006, 'socket error')
    })
    if (leftover.length > 0) {
      // 暂停 socket 并在下一 tick 冲刷握手同包携带的 leftover，确保 await connectWebSocket() / acceptUpgrade()
      // 返回后调用方已挂载 message 监听器，绝不丢弃首帧（如 BotScreen 紧随 101 下发的 meta / DSH1 首帧）
      socket.pause?.()
      const initial = Buffer.from(leftover)
      setImmediate(() => {
        if (!this.closed) this.#onData(initial)
        if (!this.closed) socket.resume?.()
      })
    }
  }

  get bufferedAmount() {
    return this.sendQueuedBytes + Number(this.socket?.writableLength || 0)
  }

  #onData(chunk) {
    if (this.closed) return
    let messages
    try {
      messages = this.parser.push(chunk)
    } catch (error) {
      this.emit('error', error)
      this.close(1002, 'protocol error')
      return
    }
    for (const message of messages) {
      if (message.opcode === OPCODE.CLOSE) {
        const code = message.payload.length >= 2 ? message.payload.readUInt16BE(0) : 1005
        this.#finish(code, message.payload.subarray(2).toString('utf8'))
        return
      }
      if (message.opcode === OPCODE.PING) {
        this.#write({ opcode: OPCODE.PONG, payload: message.payload })
        this.flushNow()
        this.emit('ping', message.payload)
        continue
      }
      if (message.opcode === OPCODE.PONG) {
        this.emit('pong', message.payload)
        continue
      }
      this.emit('message', message.payload, message.opcode === OPCODE.TEXT)
    }
  }

  /** 把已编码好的帧（或帧头/载荷片段）排进发送队列 */
  #enqueue(buffers) {
    if (this.closed) return false
    for (const b of buffers) {
      this.sendQueue.push(b)
      this.sendQueuedBytes += b.length
    }
    this.#scheduleFlush()
    return true
  }

  #scheduleFlush() {
    if (this.sendFlushScheduled) return
    this.sendFlushScheduled = true
    // nextTick 在当前同步代码跑完后、进入 I/O 之前执行：同一轮产生的帧能合并，
    // 跨轮则立即下发，不额外增加延迟。
    process.nextTick(() => this.#flushSend())
  }

  /** 一次 writev 下发队列里所有帧；返回是否全部写出 */
  #flushSend() {
    this.sendFlushScheduled = false
    const queue = this.sendQueue
    if (queue.length === 0) return true
    this.sendQueue = []
    this.sendQueuedBytes = 0
    const socket = this.socket
    if (!socket || socket.destroyed || !socket.writable) return false
    try {
      if (queue.length === 1) {
        socket.write(queue[0])
      } else {
        // cork + 多次 write + uncork 会被 Node 合并为单次 writev 系统调用
        socket.cork?.()
        for (const buf of queue) socket.write(buf)
        socket.uncork?.()
      }
      return true
    } catch {
      return false
    }
  }

  /** 立即冲刷（控制帧/关闭/需要确定性下发的场景） */
  flushNow() {
    if (this.sendFlushScheduled) {
      // 已排了 nextTick 冲刷，这里直接同步刷掉并把标记复位，避免重复下发
      this.sendFlushScheduled = false
    }
    return this.#flushSend()
  }

  #write({ opcode, payload }) {
    if (this.closed || !this.socket || this.socket.destroyed || !this.socket.writable) return false
    const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload ?? '')
    if (this.role !== 'client') {
      // 服务端发出的帧不加掩码：帧头与载荷分开排队，由一次 writev 一并下发，
      // 既不为大帧复制载荷，也不为每帧单独付一次 syscall。
      const headLen = body.length < 126 ? 2 : (body.length < 65536 ? 4 : 10)
      const head = Buffer.allocUnsafe(headLen)
      buildFrameHeader(head, { opcode, bodyLen: body.length, fin: true, mask: false })
      return this.#enqueue(body.length === 0 ? [head] : [head, body])
    }
    return this.#enqueue([encodeFrame({ opcode, payload: body, mask: true })])
  }

  sendText(text) {
    return this.#write({ opcode: OPCODE.TEXT, payload: Buffer.from(String(text), 'utf8') })
  }

  sendBinary(buffer) {
    return this.#write({ opcode: OPCODE.BINARY, payload: buffer })
  }

  ping(payload = Buffer.alloc(0)) {
    return this.#write({ opcode: OPCODE.PING, payload })
  }

  close(code = 1000, reason = '') {
    if (this.closed) return
    const reasonBuffer = Buffer.from(reason, 'utf8').subarray(0, 123)
    const payload = Buffer.alloc(2 + reasonBuffer.length)
    payload.writeUInt16BE(code, 0)
    reasonBuffer.copy(payload, 2)
    this.#write({ opcode: OPCODE.CLOSE, payload })
    // 关闭帧必须同步落地：若还留在批次队列里，下面 150ms 的 end() 会把它丢掉
    this.flushNow()
    setTimeout(() => this.#finish(code, reason), 150).unref?.()
  }

  #finish(code, reason) {
    if (this.closed) return
    // 排空队列再收尾，避免最后一批数据（含关闭帧）随 socket.end() 一起丢掉
    this.flushNow()
    this.closed = true
    try {
      this.socket.end()
    } catch {}
    setTimeout(() => {
      try {
        if (!this.socket.destroyed) this.socket.destroy()
      } catch {}
    }, 300).unref?.()
    this.emit('close', code, reason)
  }
}

/** 服务端：把已 upgrade 的 socket 包装成连接。 */
export function acceptUpgrade(req, socket, head = Buffer.alloc(0), options = {}) {
  const key = req.headers['sec-websocket-key']
  if (!key || String(req.headers.upgrade ?? '').toLowerCase() !== 'websocket') {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
    return null
  }
  socket.setNoDelay?.(true)
  socket.setKeepAlive?.(true, 15_000)
  const protocol = String(req.headers['sec-websocket-protocol'] ?? '').split(',').map((part) => part.trim()).filter(Boolean)
  const lines = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey(String(key))}`,
  ]
  if (protocol.length > 0) lines.push(`Sec-WebSocket-Protocol: ${protocol[0]}`)
  socket.write(`${lines.join('\r\n')}\r\n\r\n`)
  return new WebSocketConnection(socket, { role: 'server', ...options, leftover: head })
}

/** 客户端：带自定义头（Cookie/Origin）连接上游 WS。 */
export function connectWebSocket(target, { headers = {}, timeoutMs = 15_000, maxPayload } = {}) {
  return new Promise((resolve, reject) => {
    let url
    try {
      url = new URL(target)
    } catch {
      reject(new Error(`WS 地址非法: ${target}`))
      return
    }
    const secure = url.protocol === 'wss:' || url.protocol === 'https:'
    const host = url.hostname.replace(/^\[|\]$/g, '')
    const port = Number(url.port || (secure ? 443 : 80))
    const key = randomBytes(16).toString('base64')
    const options = { host, port, servername: secure ? host : undefined }
    const socket = secure ? tlsConnect(options) : netConnect(options)
    socket.setNoDelay?.(true)
    socket.setKeepAlive?.(true, 15_000)
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      socket.destroy()
      reject(new Error('WS 握手超时'))
    }, timeoutMs)
    const defaults = {
      Host: url.host,
      Upgrade: 'websocket',
      Connection: 'Upgrade',
      'Sec-WebSocket-Key': key,
      'Sec-WebSocket-Version': '13',
    }
    // 大小写无关合并，且不允许调用方覆盖握手必需头（避免重复 Host 触发 400）
    const merged = new Map()
    for (const [name, value] of Object.entries(defaults)) merged.set(name.toLowerCase(), [name, value])
    for (const [name, value] of Object.entries(headers ?? {})) {
      const k = name.toLowerCase()
      // 禁用扩展协商（本实现不解压缩 permessage-deflate，若透传会导致上游发 RSV1=1 帧触发 1011 断流）
      if (
        k === 'sec-websocket-key'
        || k === 'sec-websocket-version'
        || k === 'sec-websocket-extensions'
        || k === 'sec-websocket-accept'
        || value === undefined
        || value === null
      ) continue
      merged.set(k, [name, value])
    }
    const headerLines = [...merged.values()].map(([name, value]) => `${name}: ${value}`)
    socket.on(secure ? 'secureConnect' : 'connect', () => {
      socket.setNoDelay?.(true)
      socket.setKeepAlive?.(true, 15_000)
      socket.write(`GET ${url.pathname}${url.search} HTTP/1.1\r\n${headerLines.join('\r\n')}\r\n\r\n`)
    })
    let pending = Buffer.alloc(0)
    const onData = (chunk) => {
      pending = pending.length === 0 ? Buffer.from(chunk) : Buffer.concat([pending, chunk])
      const split = pending.indexOf('\r\n\r\n')
      if (split === -1) {
        if (pending.length > 64 * 1024) {
          settled = true
          clearTimeout(timer)
          socket.destroy()
          reject(new Error('WS 握应头过大'))
        }
        return
      }
      socket.removeListener('data', onData)
      const head = pending.subarray(0, split).toString('latin1')
      const rest = pending.subarray(split + 4)
      const statusLine = head.split('\r\n')[0] ?? ''
      if (!/^HTTP\/1\.1 101/u.test(statusLine)) {
        settled = true
        clearTimeout(timer)
        socket.destroy()
        reject(new Error(`WS 升级失败: ${statusLine}`))
        return
      }
      const expected = acceptKey(key)
      const acceptHeader = /sec-websocket-accept:\s*(\S+)/i.exec(head)?.[1]
      if (acceptHeader && acceptHeader !== expected) {
        settled = true
        clearTimeout(timer)
        socket.destroy()
        reject(new Error('WS 握手校验失败（Sec-WebSocket-Accept 不匹配）'))
        return
      }
      settled = true
      clearTimeout(timer)
      resolve(new WebSocketConnection(socket, { role: 'client', maxPayload, leftover: rest }))
    }
    socket.on('data', onData)
    socket.on('error', (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      reject(error)
    })
  })
}
