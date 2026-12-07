/**
 * DSH 零知识端到端身份绑定与双向认证加密协议（纯 Node.js 内置 node:crypto，零外部依赖）
 *
 * 安全保证（假设中转服务器完全不可信 / 已被攻破）：
 *   1. 宿主机本地持有持久 Ed25519 身份私钥（0600 落盘，永不上传中转），防止中转冒充宿主机或实施 MITM；
 *   2. 首次配对采用一次性高熵 pairSecret，并通过 URL `#fragment` 带外传递（HTTP 规范保证不发往服务器）；
 *   3. 客户端设备本地生成 Ed25519 密钥对并在宿主机注册白名单，支持单设备吊销，确保仅用户授权设备可连入；
 *   4. 每次连接使用全新 X25519 临时密钥 + 双向 Ed25519 Transcript 签名 + HKDF-SHA256 派生双向 AES-256-GCM 密钥，
 *      具备前向安全（Forward Secrecy）与严格单调序号防重放（Anti-Replay）。
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

const PROTOCOL_DOMAIN = 'dsh-e2ee-v3-mutual'
const DEFAULT_PAIR_TTL_MS = 5 * 60 * 1000
const AES_GCM_TAG_BYTES = 16

function toB64Url(buf) {
  return Buffer.from(buf).toString('base64url')
}

function fromB64Url(str) {
  return Buffer.from(String(str || ''), 'base64url')
}

function sha256(data) {
  return createHash('sha256').update(data).digest()
}

function safeEqualBytes(a, b) {
  const ba = Buffer.isBuffer(a) ? a : Buffer.from(a)
  const bb = Buffer.isBuffer(b) ? b : Buffer.from(b)
  if (ba.length !== bb.length) return false
  return timingSafeEqual(ba, bb)
}

function atomicWriteJson(filePath, obj) {
  if (!filePath) return
  mkdirSync(dirname(filePath), { recursive: true })
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${randomBytes(3).toString('hex')}`
  writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, filePath)
}

export function generateEd25519Identity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const pubDer = publicKey.export({ format: 'der', type: 'spki' })
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' })
  const publicKeyB64 = toB64Url(pubDer)
  const privateKeyB64 = toB64Url(privDer)
  const fingerprint = sha256(pubDer).toString('hex')
  return { publicKeyB64, privateKeyB64, fingerprint }
}

export function generateX25519Ephemeral() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  return {
    publicKey,
    privateKey,
    publicKeyB64: toB64Url(publicKey.export({ format: 'der', type: 'spki' })),
  }
}

function importEd25519Public(publicKeyB64) {
  return createPublicKey({ key: fromB64Url(publicKeyB64), format: 'der', type: 'spki' })
}

function importEd25519Private(privateKeyB64) {
  return createPrivateKey({ key: fromB64Url(privateKeyB64), format: 'der', type: 'pkcs8' })
}

function importX25519Public(publicKeyB64) {
  return createPublicKey({ key: fromB64Url(publicKeyB64), format: 'der', type: 'spki' })
}

export function publicKeyFingerprint(publicKeyB64) {
  return sha256(fromB64Url(publicKeyB64)).toString('hex')
}

export function computeHandshakeTranscript({
  hostId,
  clientId,
  hostPubKeyB64,
  clientPubKeyB64,
  clientEphPubB64,
  hostEphPubB64,
  clientNonceB64,
  hostNonceB64,
}) {
  const parts = [
    PROTOCOL_DOMAIN,
    String(hostId || ''),
    String(clientId || ''),
    String(hostPubKeyB64 || ''),
    String(clientPubKeyB64 || ''),
    String(clientEphPubB64 || ''),
    String(hostEphPubB64 || ''),
    String(clientNonceB64 || ''),
    String(hostNonceB64 || ''),
  ]
  return sha256(Buffer.from(parts.join('|'), 'utf8'))
}

function deriveSessionKeys(sharedSecret, transcript) {
  const c2sKey = Buffer.from(hkdfSync('sha256', sharedSecret, transcript, Buffer.from(`${PROTOCOL_DOMAIN}:c2s`, 'utf8'), 32))
  const s2cKey = Buffer.from(hkdfSync('sha256', sharedSecret, transcript, Buffer.from(`${PROTOCOL_DOMAIN}:s2c`, 'utf8'), 32))
  return { c2sKey, s2cKey }
}

function makeNonce(dirPrefix, seq) {
  const nonce = Buffer.alloc(12)
  nonce.writeUInt32BE(dirPrefix, 0)
  nonce.writeBigUInt64BE(BigInt(seq), 4)
  return nonce
}

/**
 * 双向 AES-256-GCM 密文通道（带方向隔离与严格单调防重放计数器）。
 */
export class E2eeSessionCipher {
  constructor({ role, c2sKey, s2cKey, transcript }) {
    if (role !== 'client' && role !== 'host') throw new Error('invalid_cipher_role')
    this.role = role
    this.sendKey = role === 'client' ? c2sKey : s2cKey
    this.recvKey = role === 'client' ? s2cKey : c2sKey
    this.sendPrefix = role === 'client' ? 0x43325331 : 0x53324331 // 'C2S1' / 'S2C1'
    this.recvPrefix = role === 'client' ? 0x53324331 : 0x43325331
    this.aadBase = Buffer.from(transcript)
    this.sendSeq = 0
    this.expectedRecvSeq = 0
  }

  encrypt(plaintext) {
    const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8')
    const seq = this.sendSeq
    this.sendSeq += 1
    const nonce = makeNonce(this.sendPrefix, seq)
    const cipher = createCipheriv('aes-256-gcm', this.sendKey, nonce)
    cipher.setAAD(this.aadBase)
    const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()])
    const tag = cipher.getAuthTag()
    // 线格式：[u64 seq][16B authTag][ciphertext]
    const out = Buffer.allocUnsafe(8 + AES_GCM_TAG_BYTES + ciphertext.length)
    out.writeBigUInt64BE(BigInt(seq), 0)
    tag.copy(out, 8)
    ciphertext.copy(out, 8 + AES_GCM_TAG_BYTES)
    return out
  }

  decrypt(packet) {
    const buf = Buffer.isBuffer(packet) ? packet : Buffer.from(packet)
    if (buf.length < 8 + AES_GCM_TAG_BYTES) {
      throw new Error('e2ee_packet_too_short')
    }
    const seqBig = buf.readBigUInt64BE(0)
    if (seqBig !== BigInt(this.expectedRecvSeq)) {
      throw new Error('e2ee_replay_or_out_of_order')
    }
    const tag = buf.subarray(8, 8 + AES_GCM_TAG_BYTES)
    const ciphertext = buf.subarray(8 + AES_GCM_TAG_BYTES)
    const nonce = makeNonce(this.recvPrefix, Number(seqBig))
    const decipher = createDecipheriv('aes-256-gcm', this.recvKey, nonce)
    decipher.setAAD(this.aadBase)
    decipher.setAuthTag(tag)
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    this.expectedRecvSeq += 1
    return plain
  }
}

/**
 * 宿主机本地身份与授权设备白名单存储（永不发送至中转服务器）。
 */
export class HostIdentityStore {
  constructor({ filePath = null, hostId = '' } = {}) {
    this.filePath = filePath
    this.hostId = String(hostId || '')
    this.identity = null
    /** @type {Map<string, { clientId: string, clientPubKeyB64: string, fingerprint: string, label: string, pairedAt: number, revoked: boolean }>} */
    this.authorizedClients = new Map()
    /** @type {Map<string, { pairId: string, secretHash: string, expiresAt: number, label: string }>} */
    this.pendingPairings = new Map()
    this.#loadOrInit()
  }

  #loadOrInit() {
    if (this.filePath && existsSync(this.filePath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.filePath, 'utf8'))
        if (parsed?.identity?.publicKeyB64 && parsed?.identity?.privateKeyB64) {
          this.identity = parsed.identity
          if (parsed.hostId && !this.hostId) this.hostId = String(parsed.hostId)
          if (Array.isArray(parsed.authorizedClients)) {
            for (const c of parsed.authorizedClients) {
              if (c?.clientId && c?.clientPubKeyB64) {
                this.authorizedClients.set(c.clientId, { ...c, revoked: Boolean(c.revoked) })
              }
            }
          }
          return
        }
      } catch {}
    }
    this.identity = generateEd25519Identity()
    this.#save()
  }

  #save() {
    if (!this.filePath) return
    atomicWriteJson(this.filePath, {
      version: 1,
      hostId: this.hostId,
      identity: this.identity,
      authorizedClients: [...this.authorizedClients.values()],
      updatedAt: Date.now(),
    })
  }

  getHostPublicKey() {
    return this.identity.publicKeyB64
  }

  getHostFingerprint() {
    return this.identity.fingerprint
  }

  /**
   * 生成一次性带外配对信息与 `#fragment` 链接（敏感信息位于 `#` 之后，浏览器不会发给任何服务器）。
   */
  createPairingBundle({ gatewayUrl, hostId = this.hostId, clientOrigin = '', ttlMs = DEFAULT_PAIR_TTL_MS, label = '' } = {}) {
    const pairId = toB64Url(randomBytes(12))
    const pairSecret = toB64Url(randomBytes(32))
    const secretHash = sha256(Buffer.from(pairSecret, 'utf8')).toString('hex')
    const expiresAt = Date.now() + Math.max(10_000, Number(ttlMs) || DEFAULT_PAIR_TTL_MS)
    this.pendingPairings.set(pairId, { pairId, secretHash, expiresAt, label: String(label || '') })

    const fragmentParams = new URLSearchParams()
    fragmentParams.set('v', '3')
    fragmentParams.set('host', String(hostId || ''))
    if (gatewayUrl) fragmentParams.set('relay', String(gatewayUrl))
    fragmentParams.set('hpk', this.identity.publicKeyB64)
    fragmentParams.set('pid', pairId)
    fragmentParams.set('pair', pairSecret)

    const base = String(clientOrigin || '').replace(/\/+$/, '')
    const pairingUrl = base ? `${base}/#${fragmentParams.toString()}` : `#${fragmentParams.toString()}`
    return {
      pairId,
      pairSecret,
      hostId: String(hostId || ''),
      hostPubKeyB64: this.identity.publicKeyB64,
      hostFingerprint: this.identity.fingerprint,
      expiresAt,
      pairingUrl,
    }
  }

  /**
   * 宿主机校验客户端提交的配对证明，成功后将客户端公钥写入本地授权设备白名单，并立即销毁一次性 pairSecret。
   */
  completePairing({ pairId, clientId, clientPubKeyB64, proofMacB64, label = '' }) {
    const rec = this.pendingPairings.get(String(pairId || ''))
    if (!rec) return { ok: false, error: 'pair_not_found' }
    if (Date.now() > rec.expiresAt) {
      this.pendingPairings.delete(rec.pairId)
      return { ok: false, error: 'pair_expired' }
    }
    if (!clientId || !clientPubKeyB64 || !proofMacB64) {
      return { ok: false, error: 'pair_payload_invalid' }
    }
    // 校验客户端公钥格式合法
    try {
      importEd25519Public(clientPubKeyB64)
    } catch {
      return { ok: false, error: 'invalid_client_pubkey' }
    }
    // 使用 secretHash 作为派生 MAC 校验（避免宿主机内存长期保留明文 pairSecret）
    const expectedMac = createHmac('sha256', Buffer.from(rec.secretHash, 'hex'))
      .update(`${rec.pairId}|${clientId}|${clientPubKeyB64}`)
      .digest()
    const gotMac = fromB64Url(proofMacB64)
    if (!safeEqualBytes(expectedMac, gotMac)) {
      return { ok: false, error: 'pair_secret_mismatch' }
    }
    // 一次性配对令牌立即作废
    this.pendingPairings.delete(rec.pairId)

    const device = {
      clientId: String(clientId),
      clientPubKeyB64: String(clientPubKeyB64),
      fingerprint: publicKeyFingerprint(clientPubKeyB64),
      label: String(label || rec.label || 'authorized-device'),
      pairedAt: Date.now(),
      revoked: false,
    }
    this.authorizedClients.set(device.clientId, device)
    this.#save()
    return { ok: true, device }
  }

  revokeClient(clientId) {
    const rec = this.authorizedClients.get(String(clientId || ''))
    if (!rec) return false
    rec.revoked = true
    this.#save()
    return true
  }

  getAuthorizedClient(clientId) {
    const rec = this.authorizedClients.get(String(clientId || ''))
    if (!rec || rec.revoked) return null
    return rec
  }

  /**
   * 宿主机侧发起握手第 2 步：收到客户端 clientHello 后校验设备白名单并生成签名 hostHello。
   */
  handleClientHello({ hostId = this.hostId, clientId, clientEphPubB64, clientNonceB64 }) {
    const clientRec = this.getAuthorizedClient(clientId)
    if (!clientRec) {
      return { ok: false, error: 'client_not_authorized' }
    }
    let clientEphPub
    try {
      clientEphPub = importX25519Public(clientEphPubB64)
    } catch {
      return { ok: false, error: 'invalid_client_ephemeral_key' }
    }
    const hostEph = generateX25519Ephemeral()
    const hostNonceB64 = toB64Url(randomBytes(24))
    const transcript = computeHandshakeTranscript({
      hostId,
      clientId: clientRec.clientId,
      hostPubKeyB64: this.identity.publicKeyB64,
      clientPubKeyB64: clientRec.clientPubKeyB64,
      clientEphPubB64,
      hostEphPubB64: hostEph.publicKeyB64,
      clientNonceB64,
      hostNonceB64,
    })
    const hostSig = cryptoSign(null, transcript, importEd25519Private(this.identity.privateKeyB64))
    const sharedSecret = diffieHellman({ privateKey: hostEph.privateKey, publicKey: clientEphPub })
    const keys = deriveSessionKeys(sharedSecret, transcript)

    return {
      ok: true,
      hostHello: {
        hostId,
        hostPubKeyB64: this.identity.publicKeyB64,
        hostEphPubB64: hostEph.publicKeyB64,
        hostNonceB64,
        hostSigB64: toB64Url(hostSig),
      },
      pendingSession: {
        clientId: clientRec.clientId,
        clientPubKeyB64: clientRec.clientPubKeyB64,
        transcript,
        keys,
      },
    }
  }

  /**
   * 宿主机侧完成握手第 3 步：验证客户端对完整 transcript 的 Ed25519 签名后激活加密会话。
   */
  finishClientAuth(pendingSession, { clientSigB64 }) {
    if (!pendingSession || !clientSigB64) {
      return { ok: false, error: 'client_auth_missing' }
    }
    // 再次确认设备未被吊销
    const clientRec = this.getAuthorizedClient(pendingSession.clientId)
    if (!clientRec) {
      return { ok: false, error: 'client_revoked' }
    }
    const sigOk = cryptoVerify(
      null,
      pendingSession.transcript,
      importEd25519Public(clientRec.clientPubKeyB64),
      fromB64Url(clientSigB64),
    )
    if (!sigOk) {
      return { ok: false, error: 'client_signature_invalid' }
    }
    return {
      ok: true,
      cipher: new E2eeSessionCipher({
        role: 'host',
        c2sKey: pendingSession.keys.c2sKey,
        s2cKey: pendingSession.keys.s2cKey,
        transcript: pendingSession.transcript,
      }),
    }
  }
}

/**
 * 解析配对二维码 `#fragment`（客户端纯本地解析，不经过服务器）。
 */
export function parsePairingFragment(pairingUrlOrFragment) {
  const raw = String(pairingUrlOrFragment || '')
  const hashIdx = raw.indexOf('#')
  const frag = hashIdx >= 0 ? raw.slice(hashIdx + 1) : raw
  const params = new URLSearchParams(frag)
  return {
    version: params.get('v') || '3',
    hostId: params.get('host') || '',
    gatewayUrl: params.get('relay') || '',
    hostPubKeyB64: params.get('hpk') || '',
    pairId: params.get('pid') || '',
    pairSecret: params.get('pair') || '',
  }
}

/**
 * 客户端设备端身份与 E2EE 握手构造器。
 */
export class ClientDeviceIdentity {
  constructor({ clientId = '', identity = null } = {}) {
    this.clientId = String(clientId || `dev_${toB64Url(randomBytes(9))}`)
    this.identity = identity || generateEd25519Identity()
  }

  buildPairingProof({ pairId, pairSecret, label = '' }) {
    const secretHash = sha256(Buffer.from(String(pairSecret || ''), 'utf8'))
    const proofMac = createHmac('sha256', secretHash)
      .update(`${pairId}|${this.clientId}|${this.identity.publicKeyB64}`)
      .digest()
    return {
      pairId,
      clientId: this.clientId,
      clientPubKeyB64: this.identity.publicKeyB64,
      proofMacB64: toB64Url(proofMac),
      label,
    }
  }

  /**
   * 客户端发起握手第 1 步。
   */
  beginHandshake({ hostId, expectedHostPubKeyB64 }) {
    if (!expectedHostPubKeyB64) throw new Error('expected_host_pubkey_required')
    const clientEph = generateX25519Ephemeral()
    const clientNonceB64 = toB64Url(randomBytes(24))
    return {
      clientHello: {
        hostId: String(hostId || ''),
        clientId: this.clientId,
        clientEphPubB64: clientEph.publicKeyB64,
        clientNonceB64,
      },
      state: {
        hostId: String(hostId || ''),
        expectedHostPubKeyB64: String(expectedHostPubKeyB64),
        clientEph,
        clientNonceB64,
      },
    }
  }

  /**
   * 客户端校验宿主机签名（严格绑定配对时保存的 hostPubKey，防中转冒充或 MITM）并生成客户端签名。
   */
  verifyHostAndFinish(state, hostHello) {
    if (!hostHello?.hostSigB64 || !hostHello?.hostEphPubB64 || !hostHello?.hostNonceB64) {
      return { ok: false, error: 'host_hello_invalid' }
    }
    // 严格核对返回的宿主机公钥与本地配对固定公钥一致
    if (hostHello.hostPubKeyB64 && hostHello.hostPubKeyB64 !== state.expectedHostPubKeyB64) {
      return { ok: false, error: 'host_pubkey_mismatch' }
    }
    let hostEphPub
    try {
      hostEphPub = importX25519Public(hostHello.hostEphPubB64)
    } catch {
      return { ok: false, error: 'invalid_host_ephemeral_key' }
    }

    const transcript = computeHandshakeTranscript({
      hostId: state.hostId,
      clientId: this.clientId,
      hostPubKeyB64: state.expectedHostPubKeyB64,
      clientPubKeyB64: this.identity.publicKeyB64,
      clientEphPubB64: state.clientEph.publicKeyB64,
      hostEphPubB64: hostHello.hostEphPubB64,
      clientNonceB64: state.clientNonceB64,
      hostNonceB64: hostHello.hostNonceB64,
    })

    const hostSigOk = cryptoVerify(
      null,
      transcript,
      importEd25519Public(state.expectedHostPubKeyB64),
      fromB64Url(hostHello.hostSigB64),
    )
    if (!hostSigOk) {
      return { ok: false, error: 'host_signature_invalid' }
    }

    const sharedSecret = diffieHellman({ privateKey: state.clientEph.privateKey, publicKey: hostEphPub })
    const keys = deriveSessionKeys(sharedSecret, transcript)
    const clientSig = cryptoSign(null, transcript, importEd25519Private(this.identity.privateKeyB64))

    return {
      ok: true,
      clientAuth: {
        clientId: this.clientId,
        clientSigB64: toB64Url(clientSig),
      },
      cipher: new E2eeSessionCipher({
        role: 'client',
        c2sKey: keys.c2sKey,
        s2cKey: keys.s2cKey,
        transcript,
      }),
    }
  }
}
