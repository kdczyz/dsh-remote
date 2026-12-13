/**
 * DSH 自建中转枢纽 — 账号注册/登录/找回、Turnstile 校验、邮箱前缀路由分配与实时流量/设备/IP/时长统计。
 */

import {
  createHash,
  createHmac,
  randomBytes,
  randomInt,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

export const RESERVED_SLUGS = new Set([
  'api',
  'auth',
  'admin',
  'login',
  'register',
  'reset',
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
  'plugins',
  'manifest',
  'devices',
  'account',
])

const EMAIL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/
const CODE_TTL_MS = 10 * 60 * 1000
const CODE_COOLDOWN_MS = 60 * 1000
const CODE_MAX_TRIES = 5
const ADMIN_COOKIE_TTL_MS = 24 * 60 * 60 * 1000
const USER_COOKIE_TTL_MS = 30 * 24 * 60 * 60 * 1000
const DEVICE_NAME_RE = /^remote[0-9]{1,3}$/
const DEVICE_KEY_RE = /^[a-zA-Z0-9_-]{8,64}$/
const MAX_HOSTS_PER_ACCOUNT = 10
const DEFAULT_ADMIN_MAX_FAILURES = 5
const MAX_RECENT_IPS = 20
const MAX_SESSION_HISTORY = 40
const MAX_EVENTS = 150

function sanitizeDeviceKey(raw) {
  const s = String(raw || '').trim()
  return DEVICE_KEY_RE.test(s) ? s : ''
}

function sanitizeDeviceLabel(raw) {
  return String(raw || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 40)
}

function sha256Hex(text) {
  return createHash('sha256').update(String(text)).digest('hex')
}

function safeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const ba = Buffer.from(a, 'utf8')
  const bb = Buffer.from(b, 'utf8')
  if (ba.length !== bb.length) return false
  return timingSafeEqual(ba, bb)
}

function atomicWriteJson(filePath, data) {
  if (!filePath) return
  try {
    mkdirSync(dirname(filePath), { recursive: true })
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
    writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 })
    renameSync(tmp, filePath)
  } catch {}
}

export function normalizeEmail(raw) {
  return String(raw || '').trim().toLowerCase()
}

export function isValidEmail(raw) {
  const email = normalizeEmail(raw)
  return email.length >= 5 && email.length <= 160 && EMAIL_RE.test(email)
}

/**
 * 密码策略校验：必须同时包含字母与数字，且长度至少 9 位（>= 9 位）。
 */
export function validateAccountPassword(raw) {
  const pw = typeof raw === 'string' ? raw : ''
  if (pw.length < 9) {
    return { ok: false, error: 'password_too_short', message: '密码长度至少为 9 位' }
  }
  if (pw.length > 128) {
    return { ok: false, error: 'password_too_long', message: '密码长度不能超过 128 位' }
  }
  if (!/[a-zA-Z]/.test(pw) || !/[0-9]/.test(pw)) {
    return { ok: false, error: 'password_weak', message: '密码必须同时包含字母和数字' }
  }
  return { ok: true }
}

/**
 * 将邮箱 `@` 前缀转为 URL 安全的路径 slug（保留字母、数字、`-`、`_`，最长 48 位）。
 */
export function emailPrefixToSlugBase(email) {
  const clean = normalizeEmail(email)
  const localPart = clean.split('@')[0] || 'user'
  let slug = localPart
    .replace(/[^a-z0-9_-]+/gi, '-')
    .replace(/^-+|-+$/g, '')
    .toLowerCase()
  if (slug.length > 48) slug = slug.slice(0, 48).replace(/-+$/g, '')
  if (slug.length < 2) slug = `u-${slug || 'user'}`
  if (RESERVED_SLUGS.has(slug)) slug = `u-${slug}`
  return slug
}

function hashPassword(password) {
  const salt = randomBytes(16).toString('hex')
  const derived = scryptSync(password, salt, 32).toString('hex')
  return { salt, hash: derived }
}

function verifyPassword(password, salt, expectedHash) {
  if (!password || !salt || !expectedHash) return false
  try {
    const derived = scryptSync(String(password), String(salt), 32).toString('hex')
    return safeEqualStr(derived, String(expectedHash))
  } catch {
    return false
  }
}

/** GitHub 用户 ID 必须是纯数字（GitHub 官方永不复用），杜绝以 login 名冒充身份。 */
function isValidGithubId(id) {
  const s = String(id ?? '')
  return /^[1-9][0-9]{0,18}$/.test(s)
}

/** 用 GitHub 公开邮箱/主邮箱构造中转账号邮箱；无公开邮箱时回退到 `<id>@users.noreply.github.com`。 */
function githubIdentityEmail(profile) {
  const explicit = normalizeEmail(profile?.email || '')
  if (isValidEmail(explicit)) return explicit
  const gid = String(profile?.id ?? '')
  if (isValidGithubId(gid)) return normalizeEmail(`${gid}+github@users.noreply.github.com`)
  return ''
}

export async function verifyTurnstileToken({ secret, token, remoteIp, verifier = null }) {
  if (typeof verifier === 'function') {
    return verifier({ secret, token, remoteIp })
  }
  // 未配置 secret（如本地单元测试）时跳过远端校验
  if (!secret) return { ok: true, bypassed: true }
  const cleanToken = String(token || '').trim()
  if (!cleanToken) {
    return { ok: false, error: 'turnstile_required', message: '请先完成 Cloudflare 人机验证' }
  }
  try {
    const body = new URLSearchParams()
    body.set('secret', secret)
    body.set('response', cleanToken)
    if (remoteIp) body.set('remoteip', remoteIp)
    const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: AbortSignal.timeout(10_000),
    })
    const data = await resp.json().catch(() => null)
    if (data?.success) return { ok: true }
    return {
      ok: false,
      error: 'turnstile_failed',
      message: 'Cloudflare 人机验证失败或已过期，请重新验证',
      codes: data?.['error-codes'] || [],
    }
  } catch (err) {
    return {
      ok: false,
      error: 'turnstile_network_error',
      message: `人机验证服务暂不可用：${String(err?.message || err)}`,
    }
  }
}

/**
 * 账号、邮箱验证码、管理员会话与用量统计存储中心。
 */
export class HubAccountStore {
  constructor({
    dataDir = null,
    publicUrl = '',
    randomSlug = false,
    turnstileSitekey = '',
    turnstileSecret = '',
    turnstileVerifier = null,
    adminPassword = '',
    adminMaxFailures = DEFAULT_ADMIN_MAX_FAILURES,
    sessionSecret = '',
    accountTicketSecret = '',
    sendMail = null,
    logger = console,
  } = {}) {
    this.dataDir = dataDir
    this.accountsPath = dataDir ? join(dataDir, 'accounts.json') : null
    this.telemetryPath = dataDir ? join(dataDir, 'telemetry.json') : null
    this.adminBansPath = dataDir ? join(dataDir, 'admin-bans.json') : null
    this.publicUrl = String(publicUrl || '').replace(/\/+$/, '')
    this.randomSlug = Boolean(randomSlug)
    this.turnstileSitekey = String(turnstileSitekey || '').trim()
    this.turnstileSecret = String(turnstileSecret || '').trim()
    this.turnstileVerifier = turnstileVerifier
    this.adminPassword = String(adminPassword || '').trim()
    this.adminMaxFailures = Math.max(1, Number(adminMaxFailures) || DEFAULT_ADMIN_MAX_FAILURES)
    this.sessionSecret = String(sessionSecret || '').trim() || randomBytes(32).toString('hex')
    // 账号票据签名密钥：宿主机插件需持有同一把来验签；未配置时回退到 sessionSecret 派生（单机自测）。
    this.accountTicketSecret = String(accountTicketSecret || '').trim()
      || createHmac('sha256', this.sessionSecret).update('dsh-account-ticket-v1').digest('hex')
    this.sendMail = sendMail
    this.logger = logger

    /** @type {Map<string, object>} email -> userRecord */
    this.usersByEmail = new Map()
    /** @type {Map<string, string>} hostId（含 <account>/remoteN）-> email */
    this.emailBySlug = new Map()
    /** @type {Map<string, string>} account slug -> email */
    this.emailByAccountSlug = new Map()
    /** @type {Map<string, string>} `github:<numericId>` -> email（OAuth 身份到中转账号的绑定索引） */
    this.emailByGithubId = new Map()
    /** @type {Map<string, { email: string, expiresAt: number }>} 一次性 OAuth state（防 CSRF） */
    this.githubStates = new Map()
    /** @type {Map<string, { code: string, purpose: string, expiresAt: number, sentAt: number, tries: number }>} */
    this.codes = new Map()
    /** @type {Map<string, object>} slug -> persisted telemetry record */
    this.telemetryBySlug = new Map()
    /** @type {Array<object>} */
    this.events = []
    /** @type {Map<string, { ip: string, failures: number, bannedAt: number, reason: string }>} */
    this.adminBannedIps = new Map()
    /** @type {Map<string, { count: number, lastFailedAt: number }>} */
    this.adminLoginFailures = new Map()
    this.#lastAdminBansMtime = 0

    this.#flushTimer = null
    this.#load()
  }

  #flushTimer
  #lastAdminBansMtime

  #load() {
    let scrubbedLegacyPlaintext = false
    if (this.accountsPath && existsSync(this.accountsPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.accountsPath, 'utf8'))
        const list = Array.isArray(parsed?.users) ? parsed.users : []
        for (const u of list) {
          if (u && u.email && u.slug) {
            const email = normalizeEmail(u.email)
            const slug = String(u.slug).toLowerCase()
            const rec = { ...u, email, slug }
            // 自动清洗旧版本落盘的明文 agentSecret，仅保留 SHA-256 哈希
            if (typeof rec.agentSecret === 'string' && rec.agentSecret) {
              if (!rec.agentSecretHash) rec.agentSecretHash = sha256Hex(rec.agentSecret)
              delete rec.agentSecret
              scrubbedLegacyPlaintext = true
            }
            // 多主机：兼容旧版单主机记录，自动补全 hosts 数组与设备名（remote1、remote2…）
            if (!Array.isArray(rec.hosts) || rec.hosts.length === 0) {
              scrubbedLegacyPlaintext = true
              rec.hosts = [{
                hostId: `${slug}/remote1`,
                deviceName: 'remote1',
                label: '默认设备',
                deviceKey: '',
                agentSecretHash: rec.agentSecretHash || '',
                createdAt: rec.createdAt || Date.now(),
                updatedAt: rec.updatedAt || rec.createdAt || Date.now(),
                disabled: false,
              }]
            } else {
              let migrated = false
              rec.hosts = rec.hosts
                .filter((h) => h && typeof h.hostId === 'string' && h.hostId)
                .map((h) => {
                  const rawId = String(h.hostId).toLowerCase().replace(/\/+$/, '')
                  const deviceName = DEVICE_NAME_RE.test(String(h.deviceName || ''))
                    ? String(h.deviceName)
                    : (rawId.includes('/') ? rawId.split('/')[1] : 'remote1')
                  const hostId = rawId.includes('/') ? rawId : `${rawId}/${deviceName}`
                  if (hostId !== rawId || !DEVICE_NAME_RE.test(String(h.deviceName || ''))) migrated = true
                  return {
                    hostId,
                    deviceName,
                    label: String(h.label || '设备'),
                    deviceKey: sanitizeDeviceKey(h.deviceKey),
                    agentSecretHash: String(h.agentSecretHash || ''),
                    createdAt: Number(h.createdAt || 0) || Date.now(),
                    updatedAt: Number(h.updatedAt || 0) || Date.now(),
                    disabled: Boolean(h.disabled),
                  }
                })
              if (migrated) scrubbedLegacyPlaintext = true
            }
            this.usersByEmail.set(email, rec)
            this.emailByAccountSlug.set(slug, email)
            // GitHub OAuth 绑定索引：仅信任已验证落盘的 github.id（数字），忽略任何自由文本
            if (rec.github && isValidGithubId(rec.github.id)) {
              this.emailByGithubId.set(`github:${rec.github.id}`, email)
            }
            for (const host of rec.hosts) {
              this.emailBySlug.set(host.hostId, email)
            }
          }
        }
      } catch {}
    }
    if (scrubbedLegacyPlaintext) {
      this.#saveAccounts()
    }

    if (this.telemetryPath && existsSync(this.telemetryPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.telemetryPath, 'utf8'))
        if (parsed?.bySlug && typeof parsed.bySlug === 'object') {
          for (const [slug, rec] of Object.entries(parsed.bySlug)) {
            if (rec && typeof rec === 'object') {
              this.telemetryBySlug.set(slug.toLowerCase(), this.#normalizeTelemetry(rec))
            }
          }
        }
        if (Array.isArray(parsed?.events)) {
          this.events = parsed.events.slice(-MAX_EVENTS)
        }
      } catch {}
    }

    this.#loadAdminBans(true)
  }

  #normalizeIp(ip) {
    const raw = String(ip || '').trim()
    if (!raw) return 'unknown'
    return raw.startsWith('::ffff:') ? raw.slice(7) : raw
  }

  #loadAdminBans(force = false) {
    if (!this.adminBansPath) return
    if (!existsSync(this.adminBansPath)) {
      if (force || this.#lastAdminBansMtime !== 0) {
        this.adminBannedIps.clear()
        this.adminLoginFailures.clear()
        this.#lastAdminBansMtime = 0
      }
      return
    }
    try {
      const mtime = statSync(this.adminBansPath).mtimeMs
      if (!force && mtime === this.#lastAdminBansMtime) return
      this.#lastAdminBansMtime = mtime
      const parsed = JSON.parse(readFileSync(this.adminBansPath, 'utf8'))
      const nextBans = new Map()
      if (parsed?.bans && typeof parsed.bans === 'object') {
        for (const [k, rec] of Object.entries(parsed.bans)) {
          const ip = this.#normalizeIp(rec?.ip || k)
          if (!ip) continue
          nextBans.set(ip, {
            ip,
            failures: Number(rec?.failures || this.adminMaxFailures),
            bannedAt: Number(rec?.bannedAt || Date.now()),
            reason: String(rec?.reason || 'too_many_failed_logins'),
          })
        }
      }
      const nextFailures = new Map()
      if (parsed?.failures && typeof parsed.failures === 'object') {
        for (const [k, rec] of Object.entries(parsed.failures)) {
          const ip = this.#normalizeIp(k)
          const count = Number(rec?.count || 0)
          if (ip && count > 0) {
            nextFailures.set(ip, { count, lastFailedAt: Number(rec?.lastFailedAt || Date.now()) })
          }
        }
      }
      this.adminBannedIps = nextBans
      this.adminLoginFailures = nextFailures
    } catch {}
  }

  #saveAdminBans() {
    if (!this.adminBansPath) return
    const bans = {}
    for (const [ip, rec] of this.adminBannedIps.entries()) bans[ip] = rec
    const failures = {}
    for (const [ip, rec] of this.adminLoginFailures.entries()) failures[ip] = rec
    atomicWriteJson(this.adminBansPath, {
      version: 1,
      maxFailures: this.adminMaxFailures,
      updatedAt: Date.now(),
      bans,
      failures,
    })
    try { this.#lastAdminBansMtime = statSync(this.adminBansPath).mtimeMs } catch {}
  }

  #saveAccounts() {
    if (!this.accountsPath) return
    // 严禁落盘明文 agentSecret，仅保存 SHA-256 哈希
    const users = [...this.usersByEmail.values()].map((u) => {
      const { agentSecret: _omit, ...safe } = u
      return safe
    })
    atomicWriteJson(this.accountsPath, { version: 2, updatedAt: Date.now(), users })
  }

  flushTelemetry() {
    if (this.#flushTimer) {
      clearTimeout(this.#flushTimer)
      this.#flushTimer = null
    }
    if (!this.telemetryPath) return
    const bySlug = {}
    for (const [slug, rec] of this.telemetryBySlug.entries()) {
      bySlug[slug] = rec
    }
    atomicWriteJson(this.telemetryPath, {
      version: 1,
      updatedAt: Date.now(),
      bySlug,
      events: this.events.slice(-MAX_EVENTS),
    })
  }

  #scheduleTelemetryFlush() {
    if (!this.telemetryPath || this.#flushTimer) return
    this.#flushTimer = setTimeout(() => {
      this.#flushTimer = null
      this.flushTelemetry()
    }, 5_000)
    this.#flushTimer.unref?.()
  }

  #normalizeTelemetry(rec = {}) {
    return {
      bytesUp: Number(rec.bytesUp || 0),
      bytesDown: Number(rec.bytesDown || 0),
      requests: Number(rec.requests || 0),
      wsSessionsTotal: Number(rec.wsSessionsTotal || 0),
      onlineMsTotal: Number(rec.onlineMsTotal || 0),
      lastActiveAt: Number(rec.lastActiveAt || 0),
      lastHostIp: String(rec.lastHostIp || ''),
      recentClientIps: Array.isArray(rec.recentClientIps) ? rec.recentClientIps.slice(0, MAX_RECENT_IPS) : [],
      recentHostIps: Array.isArray(rec.recentHostIps) ? rec.recentHostIps.slice(0, MAX_RECENT_IPS) : [],
      sessions: Array.isArray(rec.sessions) ? rec.sessions.slice(-MAX_SESSION_HISTORY) : [],
    }
  }

  #ensureTelemetry(slug) {
    const key = String(slug || '').toLowerCase()
    let rec = this.telemetryBySlug.get(key)
    if (!rec) {
      rec = this.#normalizeTelemetry()
      this.telemetryBySlug.set(key, rec)
    }
    return rec
  }

  #pushIp(list, ip) {
    const clean = String(ip || '').trim()
    if (!clean) return
    const now = Date.now()
    const idx = list.findIndex((item) => item && item.ip === clean)
    if (idx >= 0) {
      const prev = list[idx]
      list.splice(idx, 1)
      list.unshift({ ip: clean, lastSeenAt: now, count: Number(prev.count || 0) + 1 })
    } else {
      list.unshift({ ip: clean, lastSeenAt: now, count: 1 })
    }
    if (list.length > MAX_RECENT_IPS) list.length = MAX_RECENT_IPS
  }

  recordEvent(type, detail = {}) {
    this.events.push({
      ts: Date.now(),
      type,
      ...detail,
    })
    if (this.events.length > MAX_EVENTS) {
      this.events.splice(0, this.events.length - MAX_EVENTS)
    }
    this.#scheduleTelemetryFlush()
  }

  allocateSlug(email) {
    if (this.randomSlug) {
      for (let i = 0; i < 16; i += 1) {
        const candidate = `h${randomBytes(16).toString('hex')}`
        if (!this.emailBySlug.has(candidate) && !RESERVED_SLUGS.has(candidate)) {
          return candidate
        }
      }
    }
    const base = emailPrefixToSlugBase(email)
    if (!this.emailBySlug.has(base) && !RESERVED_SLUGS.has(base)) {
      return base
    }
    for (let i = 2; i <= 9999; i++) {
      const candidate = `${base}-${i}`
      if (!this.emailBySlug.has(candidate) && !RESERVED_SLUGS.has(candidate)) {
        return candidate
      }
    }
    return `u-${randomBytes(4).toString('hex')}`
  }

  buildAssignedUrl(slug, reqOrigin = '') {
    const base = (this.publicUrl || reqOrigin || '').replace(/\/+$/, '')
    return base ? `${base}/${slug}` : `/${slug}`
  }

  getUserBySlug(slug) {
    const key = String(slug || '').toLowerCase()
    const email = this.emailBySlug.get(key) || this.emailByAccountSlug.get(key)
    return email ? this.usersByEmail.get(email) || null : null
  }

  getUserByEmail(email) {
    return this.usersByEmail.get(normalizeEmail(email)) || null
  }

  /**
   * 发送 6 位邮箱验证码（purpose: 'register' | 'reset'）。
   */
  async sendEmailCode({ email: rawEmail, purpose = 'register', remoteIp = '', reqOrigin = '' }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    const cleanPurpose = purpose === 'reset' ? 'reset' : 'register'
    const existing = this.usersByEmail.get(email)
    if (cleanPurpose === 'register' && existing) {
      return { ok: false, status: 409, error: 'email_exists', message: '该邮箱已注册，请直接登录或使用找回密码' }
    }
    if (cleanPurpose === 'reset' && !existing) {
      return { ok: false, status: 404, error: 'email_not_found', message: '该邮箱尚未注册，请先注册账号' }
    }

    const codeKey = `${cleanPurpose}:${email}`
    const prev = this.codes.get(codeKey)
    const now = Date.now()
    if (prev && now - prev.sentAt < CODE_COOLDOWN_MS) {
      const retryAfterSec = Math.ceil((CODE_COOLDOWN_MS - (now - prev.sentAt)) / 1000)
      return {
        ok: false,
        status: 429,
        error: 'code_cooldown',
        retryAfterSec,
        message: `验证码发送过于频繁，请 ${retryAfterSec} 秒后再试`,
      }
    }

    if (typeof this.sendMail !== 'function') {
      return { ok: false, status: 503, error: 'smtp_not_configured', message: '邮件发送服务未配置' }
    }

    const code = String(randomInt(100000, 1000000))
    const publicUrl = this.publicUrl || reqOrigin || ''
    try {
      await this.sendMail({ to: email, code, purpose: cleanPurpose, publicUrl })
    } catch (err) {
      this.logger?.warn?.(`dsh-gateway-hub: send verification email failed to=${email}: ${String(err?.message || err)}`)
      return {
        ok: false,
        status: 502,
        error: 'smtp_send_failed',
        message: '验证码邮件发送失败，请稍后重试',
      }
    }

    this.codes.set(codeKey, {
      code,
      purpose: cleanPurpose,
      expiresAt: now + CODE_TTL_MS,
      sentAt: now,
      tries: 0,
    })
    this.recordEvent('email_code_sent', { email, purpose: cleanPurpose, ip: remoteIp })
    return { ok: true, status: 200, cooldownSec: Math.round(CODE_COOLDOWN_MS / 1000) }
  }

  #consumeEmailCode(email, purpose, inputCode) {
    const codeKey = `${purpose}:${email}`
    const rec = this.codes.get(codeKey)
    const cleanInput = String(inputCode || '').trim()
    if (!rec) {
      return { ok: false, error: 'code_missing', message: '请先获取邮箱验证码' }
    }
    if (Date.now() > rec.expiresAt) {
      this.codes.delete(codeKey)
      return { ok: false, error: 'code_expired', message: '邮箱验证码已过期，请重新获取' }
    }
    if (rec.tries >= CODE_MAX_TRIES) {
      this.codes.delete(codeKey)
      return { ok: false, error: 'code_too_many_tries', message: '验证码错误次数过多，请重新获取' }
    }
    if (!safeEqualStr(cleanInput, rec.code)) {
      rec.tries += 1
      return { ok: false, error: 'code_invalid', message: '邮箱验证码不正确' }
    }
    this.codes.delete(codeKey)
    return { ok: true }
  }

  async register({
    email: rawEmail,
    code,
    password,
    confirmPassword,
    turnstileToken,
    deviceKey = '',
    deviceLabel = '',
    skipTurnstile = false,
    remoteIp = '',
    reqOrigin = '',
  }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    // skipTurnstile 只由服务端 App 专用通道（appKey 校验 + 邮箱验证码）内部传入
    const tsCheck = skipTurnstile
      ? { ok: true, bypassed: true }
      : await verifyTurnstileToken({
        secret: this.turnstileSecret,
        token: turnstileToken,
        remoteIp,
        verifier: this.turnstileVerifier,
      })
    if (!tsCheck.ok) {
      return { ok: false, status: 403, error: tsCheck.error, message: tsCheck.message }
    }
    if (password !== confirmPassword) {
      return { ok: false, status: 400, error: 'password_mismatch', message: '两次输入的密码不一致' }
    }
    const pwCheck = validateAccountPassword(password)
    if (!pwCheck.ok) {
      return { ok: false, status: 400, error: pwCheck.error, message: pwCheck.message }
    }
    if (this.usersByEmail.has(email)) {
      return { ok: false, status: 409, error: 'email_exists', message: '该邮箱已注册，请直接登录' }
    }
    const codeCheck = this.#consumeEmailCode(email, 'register', code)
    if (!codeCheck.ok) {
      return { ok: false, status: 400, error: codeCheck.error, message: codeCheck.message }
    }

    const slug = this.allocateSlug(email)
    const { salt, hash } = hashPassword(password)
    const agentSecret = randomBytes(32).toString('hex')
    const now = Date.now()
    const cleanDeviceKey = sanitizeDeviceKey(deviceKey)
    const cleanDeviceLabel = sanitizeDeviceLabel(deviceLabel)
    const user = {
      email,
      slug,
      passwordSalt: salt,
      passwordHash: hash,
      // 仅落盘哈希，服务端不再留存明文 agentSecret
      agentSecretHash: sha256Hex(agentSecret),
      // 多主机：一个账号可绑定多台宿主机，每台独立 hostId + 独立 agentSecret
      hosts: [{
        hostId: `${slug}/remote1`,
        deviceName: 'remote1',
        label: cleanDeviceLabel || '默认设备',
        deviceKey: cleanDeviceKey,
        agentSecretHash: sha256Hex(agentSecret),
        createdAt: now,
        updatedAt: now,
        disabled: false,
      }],
      agentSecretRotatedAt: now,
      disabled: false,
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
      lastLoginIp: String(remoteIp || ''),
    }
    this.usersByEmail.set(email, user)
    this.emailBySlug.set(slug, email)
    this.#saveAccounts()
    this.#ensureTelemetry(slug)
    this.recordEvent('user_registered', { email, slug, ip: remoteIp })

    return {
      ok: true,
      status: 201,
      user: {
        email: user.email,
        slug: user.slug,
        hostId: user.slug,
        agentSecret,
        agentSecretIssued: true,
        publicUrl: this.buildAssignedUrl(this.#primaryHostId(user), reqOrigin),
        accountUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
        createdAt: user.createdAt,
        primaryHostId: user.slug,
        hosts: this.listHosts(user.email, reqOrigin),
      },
    }
  }

  async login({
    email: rawEmail,
    password,
    turnstileToken,
    rotateAgentSecret = false,
    skipTurnstile = false,
    remoteIp = '',
    reqOrigin = '',
  }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    // skipTurnstile 只由服务端 App 专用通道（appKey 校验 + 速率限制）内部传入；
    // 普通网页登录绝不带此参数，人机验证照旧。
    const tsCheck = skipTurnstile
      ? { ok: true, bypassed: true }
      : await verifyTurnstileToken({
        secret: this.turnstileSecret,
        token: turnstileToken,
        remoteIp,
        verifier: this.turnstileVerifier,
      })
    if (!tsCheck.ok) {
      return { ok: false, status: 403, error: tsCheck.error, message: tsCheck.message }
    }
    const user = this.usersByEmail.get(email)
    if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
      return { ok: false, status: 401, error: 'invalid_credentials', message: '邮箱或密码错误' }
    }
    if (user.disabled) {
      return { ok: false, status: 403, error: 'account_disabled', message: '该账号已被管理员禁用，请联系管理员' }
    }
    const now = Date.now()
    user.lastLoginAt = now
    user.lastLoginIp = String(remoteIp || '')
    let issuedAgentSecret = null
    if (rotateAgentSecret) {
      issuedAgentSecret = randomBytes(32).toString('hex')
      const issuedHash = sha256Hex(issuedAgentSecret)
      user.agentSecretHash = issuedHash
      user.agentSecretRotatedAt = now
      user.updatedAt = now
      // 同步轮换主设备密钥（其余设备可在设备页单独轮换）
      const primary = this.#ensureHosts(user).find((h) => h.deviceName === 'remote1') || user.hosts[0]
      if (primary) {
        primary.agentSecretHash = issuedHash
        primary.updatedAt = now
      }
      this.recordEvent('agent_secret_rotated', { email: user.email, slug: user.slug, ip: remoteIp })
    }
    this.#saveAccounts()
    this.recordEvent('user_login', { email: user.email, slug: user.slug, ip: remoteIp })

    return {
      ok: true,
      status: 200,
      rotated: Boolean(issuedAgentSecret),
      user: {
        email: user.email,
        slug: user.slug,
        hostId: user.slug,
        agentSecret: issuedAgentSecret,
        agentSecretIssued: Boolean(issuedAgentSecret),
        publicUrl: this.buildAssignedUrl(this.#primaryHostId(user), reqOrigin),
        accountUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
        lastLoginAt: user.lastLoginAt,
        primaryHostId: user.slug,
        hosts: this.listHosts(user.email, reqOrigin),
      },
    }
  }

  // ── GitHub OAuth 授权登录 ────────────────────────────────────────────────────

  /**
   * 生成一次性 OAuth state（10 分钟有效、消费即焚），用于 /api/auth/github/start。
   */
  createGithubState({ email = '', purpose = 'login', remoteIp = '', app = false, deviceKey = '', deviceLabel = '', returnUrl = '' } = {}) {
    // 顺手清理过期 state，避免长时间运行时内存膨胀
    const now = Date.now()
    for (const [key, rec] of this.githubStates) {
      if (!rec || rec.expiresAt <= now) this.githubStates.delete(key)
    }
    const state = randomBytes(24).toString('base64url')
    this.githubStates.set(state, {
      email: normalizeEmail(email),
      purpose: purpose === 'bind' ? 'bind' : 'login',
      app: Boolean(app),
      deviceKey: sanitizeDeviceKey(deviceKey),
      deviceLabel: sanitizeDeviceLabel(deviceLabel),
      returnUrl: String(returnUrl || '').slice(0, 1000),
      ip: String(remoteIp || ''),
      expiresAt: now + 10 * 60 * 1000,
    })
    return state
  }

  /** 校验并消费 OAuth state；返回绑定上下文或 null。 */
  consumeGithubState(state) {
    const key = String(state || '')
    const rec = this.githubStates.get(key)
    if (!rec) return null
    this.githubStates.delete(key)
    if (rec.expiresAt <= Date.now()) return null
    return rec
  }

  /**
   * 用已核验的 GitHub 身份登录：命中已绑定 github.id -> 直接登录；
   * 命中 state 中携带的邮箱且为 bind 目的 -> 绑定到该现有账号；
   * 否则按 GitHub 身份新建中转账号（无密码，需后续设置本地中转密码）。
   * github.id 全局唯一，杜绝两个账号争抢同一身份。
   */
  githubLoginOrCreate({
    profile,
    stateRec = null,
    remoteIp = '',
    reqOrigin = '',
  } = {}) {
    const gid = String(profile?.id ?? '')
    if (!isValidGithubId(gid)) {
      return { ok: false, status: 400, error: 'invalid_github_id', message: 'GitHub 身份无效' }
    }
    const bindingKey = `github:${gid}`
    let user = null
    let created = false
    let linked = false

    // 1) 已绑定身份直接登录
    const boundEmail = this.emailByGithubId.get(bindingKey)
    if (boundEmail) user = this.usersByEmail.get(boundEmail) || null

    // 2) 插件/网页主动绑定：把身份挂到 state 指定的现有账号
    if (!user && stateRec?.purpose === 'bind' && stateRec.email) {
      const target = this.usersByEmail.get(stateRec.email)
      if (target) {
        const owner = this.emailByGithubId.get(bindingKey)
        if (owner && owner !== target.email) {
          return { ok: false, status: 409, error: 'github_already_linked', message: '该 GitHub 账号已绑定到其它中转账号' }
        }
        user = target
      }
    }

    // 3) 全新用户：按 GitHub 身份建号
    if (!user) {
      let email = githubIdentityEmail(profile)
      if (this.usersByEmail.has(email)) {
        // 邮箱撞号但身份未绑定：拒绝自动合并，防止邮箱冒充劫持；请用户先密码登录再绑定
        return {
          ok: false,
          status: 409,
          error: 'email_conflict_link_required',
          message: '该邮箱已存在中转账号，请先用原账号登录并绑定 GitHub',
          email,
        }
      }
      const slug = this.allocateSlug(email)
      const agentSecret = randomBytes(32).toString('hex')
      const now = Date.now()
      user = {
        email,
        slug,
        passwordSalt: '',
        passwordHash: '',
        agentSecretHash: sha256Hex(agentSecret),
        hosts: [{
          hostId: `${slug}/remote1`,
          deviceName: 'remote1',
          label: profile?.name || 'GitHub 设备',
          deviceKey: '',
          agentSecretHash: sha256Hex(agentSecret),
          createdAt: now,
          updatedAt: now,
          disabled: false,
        }],
        agentSecretRotatedAt: now,
        disabled: false,
        createdAt: now,
        updatedAt: now,
        lastLoginAt: now,
        lastLoginIp: String(remoteIp || ''),
      }
      this.usersByEmail.set(email, user)
      this.emailByAccountSlug.set(slug, email)
      this.emailBySlug.set(`${slug}/remote1`, email)
      this.#ensureTelemetry(slug)
      created = true
    }

    if (user.disabled) {
      return { ok: false, status: 403, error: 'account_disabled', message: '该账号已被管理员禁用' }
    }

    // 记录/更新 GitHub 绑定（id 不可变，login/name 仅作展示）
    if (!user.github || user.github.id !== gid) {
      user.github = {
        id: gid,
        login: String(profile?.login || '').slice(0, 64),
        name: String(profile?.name || '').slice(0, 120),
        avatarUrl: String(profile?.avatar_url || '').slice(0, 512),
        linkedAt: Date.now(),
      }
      linked = true
    }
    this.emailByGithubId.set(bindingKey, user.email)
    user.lastLoginAt = Date.now()
    user.lastLoginIp = String(remoteIp || '')
    user.updatedAt = Date.now()
    this.#saveAccounts()
    this.recordEvent(created ? 'user_registered_github' : (linked ? 'github_linked' : 'user_login_github'), {
      email: user.email,
      slug: user.slug,
      githubId: gid,
      ip: remoteIp,
    })

    return {
      ok: true,
      status: created ? 201 : 200,
      created,
      linked,
      user: {
        email: user.email,
        slug: user.slug,
        hostId: user.slug,
        agentSecretIssued: false,
        hasPassword: Boolean(user.passwordHash),
        needsPasswordSetup: !user.passwordHash,
        github: { ...user.github },
        publicUrl: this.buildAssignedUrl(this.#primaryHostId(user), reqOrigin),
        accountUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
        primaryHostId: user.slug,
        hosts: this.listHosts(user.email, reqOrigin),
      },
    }
  }

  /**
   * GitHub 新用户首次登录后设置本地中转密码（服务端只存 scrypt 哈希）。
   * 必须携带有效的用户会话，避免被他人抢设密码。
   */
  setGithubUserPassword({ email, password, confirmPassword = '', remoteIp = '' }) {
    const clean = normalizeEmail(email)
    const user = this.usersByEmail.get(clean)
    if (!user) return { ok: false, status: 404, error: 'user_not_found', message: '账号不存在' }
    if (user.passwordHash) {
      return { ok: false, status: 409, error: 'password_already_set', message: '该账号已有中转密码，请使用找回密码流程' }
    }
    if (password !== confirmPassword) {
      return { ok: false, status: 400, error: 'password_mismatch', message: '两次输入的密码不一致' }
    }
    const pwCheck = validateAccountPassword(password)
    if (!pwCheck.ok) return { ok: false, status: 400, error: pwCheck.error, message: pwCheck.message }
    const { salt, hash } = hashPassword(password)
    user.passwordSalt = salt
    user.passwordHash = hash
    user.updatedAt = Date.now()
    this.#saveAccounts()
    this.recordEvent('github_password_set', { email: clean, slug: user.slug, ip: remoteIp })
    return { ok: true, status: 200, user: { email: clean, slug: user.slug, hasPassword: true } }
  }

  async resetPassword({
    email: rawEmail,
    code,
    password,
    confirmPassword,
    turnstileToken,
    rotateAgentSecret = true,
    skipTurnstile = false,
    remoteIp = '',
    reqOrigin = '',
  }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    // skipTurnstile 只由服务端 App 专用通道（appKey 校验 + 邮箱验证码）内部传入
    const tsCheck = skipTurnstile
      ? { ok: true, bypassed: true }
      : await verifyTurnstileToken({
        secret: this.turnstileSecret,
        token: turnstileToken,
        remoteIp,
        verifier: this.turnstileVerifier,
      })
    if (!tsCheck.ok) {
      return { ok: false, status: 403, error: tsCheck.error, message: tsCheck.message }
    }
    if (password !== confirmPassword) {
      return { ok: false, status: 400, error: 'password_mismatch', message: '两次输入的新密码不一致' }
    }
    const pwCheck = validateAccountPassword(password)
    if (!pwCheck.ok) {
      return { ok: false, status: 400, error: pwCheck.error, message: pwCheck.message }
    }
    const user = this.usersByEmail.get(email)
    if (!user) {
      return { ok: false, status: 404, error: 'email_not_found', message: '该邮箱尚未注册' }
    }
    const codeCheck = this.#consumeEmailCode(email, 'reset', code)
    if (!codeCheck.ok) {
      return { ok: false, status: 400, error: codeCheck.error, message: codeCheck.message }
    }

    const now = Date.now()
    const { salt, hash } = hashPassword(password)
    user.passwordSalt = salt
    user.passwordHash = hash
    user.updatedAt = now
    user.lastLoginAt = now
    user.lastLoginIp = String(remoteIp || '')
    let issuedAgentSecret = null
    if (rotateAgentSecret) {
      issuedAgentSecret = randomBytes(32).toString('hex')
      const issuedHash = sha256Hex(issuedAgentSecret)
      user.agentSecretHash = issuedHash
      user.agentSecretRotatedAt = now
      // 轮换主设备密钥；其余设备保持不变（可在设备页单独轮换）
      const primary = this.#ensureHosts(user).find((h) => h.deviceName === 'remote1') || user.hosts[0]
      if (primary) {
        primary.agentSecretHash = issuedHash
        primary.updatedAt = now
      }
      this.recordEvent('agent_secret_rotated', { email: user.email, slug: user.slug, ip: remoteIp })
    }
    this.#saveAccounts()
    this.recordEvent('password_reset', { email: user.email, slug: user.slug, ip: remoteIp })

    return {
      ok: true,
      status: 200,
      rotated: Boolean(issuedAgentSecret),
      user: {
        email: user.email,
        slug: user.slug,
        hostId: user.slug,
        agentSecret: issuedAgentSecret,
        agentSecretIssued: Boolean(issuedAgentSecret),
        publicUrl: this.buildAssignedUrl(this.#primaryHostId(user), reqOrigin),
        accountUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
      },
    }
  }

  /**
   * 校验 Agent 反向连接凭据：强制要求已注册账号、未禁用且 secret 匹配。
   */
  verifyAgentCredentials(hostId, secret) {
    const found = this.findHostByHostId(hostId)
    if (!found) return { ok: false, status: 403, error: 'account_required' }
    const { user, host } = found
    if (user.disabled) return { ok: false, status: 403, error: 'account_disabled' }
    if (host.disabled) return { ok: false, status: 403, error: 'host_disabled' }
    const incomingHash = sha256Hex(secret)
    const matchesCurrent = safeEqualStr(host.agentSecretHash || '', incomingHash)
    const matchesGracePrev = Boolean(
      host.prevAgentSecretHash
      && Date.now() < Number(host.prevAgentSecretExpiresAt || 0)
      && safeEqualStr(host.prevAgentSecretHash, incomingHash),
    )
    if (!matchesCurrent && !matchesGracePrev) {
      return { ok: false, status: 403, error: 'agent_secret_mismatch' }
    }
    return { ok: true, user, host }
  }

  // ── 多主机（设备）管理 ─────────────────────────────────────────────────────

  #ensureHosts(user) {
    if (!Array.isArray(user.hosts) || user.hosts.length === 0) {
      user.hosts = [{
        hostId: `${user.slug}/remote1`,
        deviceName: 'remote1',
        label: '默认设备',
        agentSecretHash: user.agentSecretHash || '',
        createdAt: user.createdAt || Date.now(),
        updatedAt: user.updatedAt || user.createdAt || Date.now(),
        disabled: false,
      }]
    }
    for (const host of user.hosts) {
      const rawId = String(host.hostId || '').toLowerCase()
      if (!host.deviceName || !DEVICE_NAME_RE.test(host.deviceName)) {
        host.deviceName = rawId.includes('/') ? rawId.split('/')[1] : 'remote1'
      }
      if (!rawId.includes('/')) host.hostId = `${rawId}/${host.deviceName}`
    }
    this.emailByAccountSlug.set(user.slug, user.email)
    for (const host of user.hosts) {
      this.emailBySlug.set(host.hostId.toLowerCase(), user.email)
    }
    return user.hosts
  }

  #primaryHostId(user) {
    const hosts = this.#ensureHosts(user)
    const primary = hosts.find((h) => h.deviceName === 'remote1') || hosts[0]
    return primary ? primary.hostId : user.slug
  }

  #publicHost(host, reqOrigin = '') {
    return {
      hostId: host.hostId,
      deviceName: host.deviceName || 'remote1',
      label: host.label || '设备',
      publicUrl: this.buildAssignedUrl(host.hostId, reqOrigin),
      createdAt: Number(host.createdAt || 0),
      updatedAt: Number(host.updatedAt || 0),
      disabled: Boolean(host.disabled),
    }
  }

  listHosts(emailOrSlug, reqOrigin = '') {
    const user = this.getUserByEmail(emailOrSlug) || this.getUserBySlug(emailOrSlug)
    if (!user) return []
    return this.#ensureHosts(user).map((h) => this.#publicHost(h, reqOrigin))
  }

  findHostByHostId(rawHostId) {
    const key = String(rawHostId || '').toLowerCase().replace(/\/+$/, '')
    if (!key) return null
    const lookup = (candidate) => {
      const email = this.emailBySlug.get(candidate)
      if (!email) return null
      const user = this.usersByEmail.get(email)
      if (!user) return null
      const host = this.#ensureHosts(user).find((h) => h.hostId.toLowerCase() === candidate)
      return host ? { user, host } : null
    }
    // 兼容旧版单段地址 /<account>：自动指向该账号的第一台设备 remote1
    return lookup(key) || lookup(`${key}/remote1`)
  }

  createHost({ email: rawEmail, label = '', reqOrigin = '' } = {}) {
    const email = normalizeEmail(rawEmail)
    const user = this.usersByEmail.get(email)
    if (!user) return { ok: false, status: 404, error: 'account_not_found', message: '账号不存在' }
    if (user.disabled) return { ok: false, status: 403, error: 'account_disabled', message: '账号已被禁用' }
    const hosts = this.#ensureHosts(user)
    if (hosts.length >= MAX_HOSTS_PER_ACCOUNT) {
      return { ok: false, status: 409, error: 'too_many_hosts', message: `单个账号最多绑定 ${MAX_HOSTS_PER_ACCOUNT} 台设备` }
    }
    // 设备名固定 remote1、remote2…：既符合 /<account>/remoteN 路径规范，也不会与业务路径冲突
    let deviceName = ''
    for (let n = 1; n <= 999; n += 1) {
      const candidate = `remote${n}`
      const hostId = `${user.slug}/${candidate}`
      if (!this.emailBySlug.has(hostId)) {
        deviceName = candidate
        break
      }
    }
    if (!deviceName) return { ok: false, status: 409, error: 'host_id_exhausted', message: '设备编号已用尽' }
    const hostId = `${user.slug}/${deviceName}`
    const agentSecret = randomBytes(32).toString('hex')
    const now = Date.now()
    const host = {
      hostId,
      deviceName,
      label: sanitizeDeviceLabel(label) || deviceName,
      deviceKey: '',
      agentSecretHash: sha256Hex(agentSecret),
      createdAt: now,
      updatedAt: now,
      disabled: false,
    }
    hosts.push(host)
    user.updatedAt = now
    this.emailBySlug.set(hostId, email)
    this.#saveAccounts()
    this.#ensureTelemetry(hostId)
    this.recordEvent('host_created', { email, hostId })
    return { ok: true, status: 201, host: this.#publicHost(host, reqOrigin), agentSecret }
  }

  /**
   * 宿主机插件登录自动登记设备：
   * - 同 deviceKey 已存在 → 复用该设备条目，仅轮换这一台设备的密钥（不影响同账号其他在线设备）
   * - 若尚未绑定 deviceKey 且仅有一台未认领的离线默认设备 remote1 → 认领 remote1
   * - 否则自动新增 remote2/remote3… 并签发独立 agentSecret，实现一账号多设备免顶号同时在线
   */
  enrollDeviceHost({
    email: rawEmail,
    deviceKey = '',
    deviceLabel = '',
    isHostOnline = null,
    reqOrigin = '',
  } = {}) {
    const email = normalizeEmail(rawEmail)
    const user = this.usersByEmail.get(email)
    if (!user) return { ok: false, status: 404, error: 'account_not_found', message: '账号不存在' }
    if (user.disabled) return { ok: false, status: 403, error: 'account_disabled', message: '账号已被禁用' }

    const hosts = this.#ensureHosts(user)
    const cleanKey = sanitizeDeviceKey(deviceKey)
    const cleanLabel = sanitizeDeviceLabel(deviceLabel)
    const now = Date.now()
    const checkOnline = typeof isHostOnline === 'function' ? isHostOnline : () => false

    // 1) 同 deviceKey 已绑定：直接复用该设备，仅轮换本机密钥
    if (cleanKey) {
      const matched = hosts.find((h) => h.deviceKey && h.deviceKey === cleanKey)
      if (matched) {
        const agentSecret = randomBytes(32).toString('hex')
        matched.agentSecretHash = sha256Hex(agentSecret)
        matched.disabled = false
        matched.updatedAt = now
        if (cleanLabel && (!matched.label || matched.label === '默认设备' || matched.label === matched.deviceName)) {
          matched.label = cleanLabel
        }
        if (matched.deviceName === 'remote1') {
          user.agentSecretHash = matched.agentSecretHash
          user.agentSecretRotatedAt = now
        }
        user.updatedAt = now
        this.#saveAccounts()
        this.recordEvent('host_rebound', { email, hostId: matched.hostId, label: matched.label })
        return {
          ok: true,
          status: 200,
          created: false,
          rotated: true,
          hostId: matched.hostId,
          host: this.#publicHost(matched, reqOrigin),
          agentSecret,
        }
      }
    }

    // 2) 兼容老账号首次升级：仅有 1 台未认领 deviceKey 且当前离线的 remote1 → 认领它
    if (hosts.length === 1 && !hosts[0].deviceKey && !checkOnline(hosts[0].hostId)) {
      const target = hosts[0]
      const agentSecret = randomBytes(32).toString('hex')
      target.deviceKey = cleanKey
      target.agentSecretHash = sha256Hex(agentSecret)
      target.disabled = false
      target.updatedAt = now
      if (cleanLabel && (!target.label || target.label === '默认设备' || target.label === target.deviceName)) {
        target.label = cleanLabel
      }
      if (target.deviceName === 'remote1') {
        user.agentSecretHash = target.agentSecretHash
        user.agentSecretRotatedAt = now
      }
      user.updatedAt = now
      this.#saveAccounts()
      this.recordEvent('host_claimed', { email, hostId: target.hostId, label: target.label })
      return {
        ok: true,
        status: 200,
        created: false,
        rotated: true,
        hostId: target.hostId,
        host: this.#publicHost(target, reqOrigin),
        agentSecret,
      }
    }

    // 3) 已有其他在线或已认领设备：自动分配全新设备位 remote2/remote3…
    if (hosts.length >= MAX_HOSTS_PER_ACCOUNT) {
      return {
        ok: false,
        status: 409,
        error: 'too_many_hosts',
        message: `单个账号最多绑定 ${MAX_HOSTS_PER_ACCOUNT} 台设备，请先在「我的设备」页移除闲置设备`,
      }
    }
    let deviceName = ''
    for (let n = 1; n <= 999; n += 1) {
      const candidate = `remote${n}`
      const hostId = `${user.slug}/${candidate}`
      if (!this.emailBySlug.has(hostId)) {
        deviceName = candidate
        break
      }
    }
    if (!deviceName) return { ok: false, status: 409, error: 'host_id_exhausted', message: '设备编号已用尽' }
    const hostId = `${user.slug}/${deviceName}`
    const agentSecret = randomBytes(32).toString('hex')
    const createdHost = {
      hostId,
      deviceName,
      label: cleanLabel || deviceName,
      deviceKey: cleanKey,
      agentSecretHash: sha256Hex(agentSecret),
      createdAt: now,
      updatedAt: now,
      disabled: false,
    }
    hosts.push(createdHost)
    user.updatedAt = now
    this.emailBySlug.set(hostId, email)
    this.#saveAccounts()
    this.#ensureTelemetry(hostId)
    this.recordEvent('host_enrolled', { email, hostId, label: createdHost.label })
    return {
      ok: true,
      status: 201,
      created: true,
      rotated: false,
      hostId,
      host: this.#publicHost(createdHost, reqOrigin),
      agentSecret,
    }
  }

  renameHost({ email: rawEmail, hostId: rawHostId, label = '' } = {}) {
    const email = normalizeEmail(rawEmail)
    const user = this.usersByEmail.get(email)
    if (!user) return { ok: false, status: 404, error: 'account_not_found', message: '账号不存在' }
    const key = String(rawHostId || '').toLowerCase()
    const host = this.#ensureHosts(user).find((h) => h.hostId.toLowerCase() === key)
    if (!host) return { ok: false, status: 404, error: 'host_not_found', message: '设备不存在' }
    const cleanLabel = sanitizeDeviceLabel(label)
    if (!cleanLabel) return { ok: false, status: 400, error: 'label_required', message: '设备名称不能为空' }
    host.label = cleanLabel
    host.updatedAt = Date.now()
    user.updatedAt = host.updatedAt
    this.#saveAccounts()
    this.recordEvent('host_renamed', { email, hostId: host.hostId, label: cleanLabel })
    return { ok: true, status: 200, host: this.#publicHost(host) }
  }

  revokeHost({ email: rawEmail, hostId: rawHostId } = {}) {
    const email = normalizeEmail(rawEmail)
    const user = this.usersByEmail.get(email)
    if (!user) return { ok: false, status: 404, error: 'account_not_found', message: '账号不存在' }
    const hosts = this.#ensureHosts(user)
    const key = String(rawHostId || '').toLowerCase()
    const idx = hosts.findIndex((h) => h.hostId.toLowerCase() === key)
    if (idx < 0) return { ok: false, status: 404, error: 'host_not_found', message: '设备不存在' }
    if (hosts.length <= 1) {
      return { ok: false, status: 409, error: 'last_host', message: '至少保留一台设备；如需换机请轮换密钥' }
    }
    if (hosts[idx].deviceName === 'remote1' || hosts[idx].hostId === `${user.slug}/remote1`) {
      return { ok: false, status: 409, error: 'primary_host', message: '主设备 remote1 不能移除；如需换机请轮换密钥' }
    }
    hosts.splice(idx, 1)
    if (this.emailBySlug.get(key) === email) this.emailBySlug.delete(key)
    user.updatedAt = Date.now()
    this.#saveAccounts()
    this.recordEvent('host_revoked', { email, hostId: key })
    return { ok: true, status: 200, hostId: key }
  }

  rotateHostSecret({ email: rawEmail, hostId: rawHostId } = {}) {
    const email = normalizeEmail(rawEmail)
    const user = this.usersByEmail.get(email)
    if (!user) return { ok: false, status: 404, error: 'account_not_found', message: '账号不存在' }
    const key = String(rawHostId || '').toLowerCase()
    const host = this.#ensureHosts(user).find((h) => h.hostId.toLowerCase() === key)
    if (!host) return { ok: false, status: 404, error: 'host_not_found', message: '设备不存在' }
    const agentSecret = randomBytes(32).toString('hex')
    const now = Date.now()
    host.agentSecretHash = sha256Hex(agentSecret)
    host.prevAgentSecretHash = ''
    host.prevAgentSecretExpiresAt = 0
    host.updatedAt = now
    if (host.deviceName === 'remote1') {
      user.agentSecretHash = host.agentSecretHash
      user.agentSecretRotatedAt = now
    }
    user.updatedAt = now
    this.#saveAccounts()
    this.recordEvent('host_secret_rotated', { email, hostId: key })
    return { ok: true, status: 200, hostId: key, agentSecret }
  }

  /**
   * 宿主机已认证通道内自动轮换连接密钥（密钥自托管：无人工介入、平滑 2 分钟宽限窗口零断线）。
   */
  rotateHostSecretByHostId(rawHostId, { graceMs = 120_000 } = {}) {
    const found = this.findHostByHostId(rawHostId)
    if (!found) return { ok: false, status: 404, error: 'host_not_found' }
    const { user, host } = found
    if (user.disabled) return { ok: false, status: 403, error: 'account_disabled' }
    if (host.disabled) return { ok: false, status: 403, error: 'host_disabled' }
    const agentSecret = randomBytes(32).toString('hex')
    const now = Date.now()
    const cleanGrace = Math.max(0, Math.min(300_000, Number(graceMs) || 0))
    host.prevAgentSecretHash = cleanGrace > 0 ? (host.agentSecretHash || '') : ''
    host.prevAgentSecretExpiresAt = cleanGrace > 0 ? now + cleanGrace : 0
    host.agentSecretHash = sha256Hex(agentSecret)
    host.secretRotatedAt = now
    host.updatedAt = now
    if (host.deviceName === 'remote1') {
      user.agentSecretHash = host.agentSecretHash
      user.agentSecretRotatedAt = now
    }
    user.updatedAt = now
    this.#saveAccounts()
    this.recordEvent('host_secret_auto_rotated', { email: user.email, hostId: host.hostId })
    return { ok: true, status: 200, hostId: host.hostId, agentSecret, rotatedAt: now }
  }

  // ── 流量、设备、IP、在线时长遥测 ─────────────────────────────────────────────

  recordTraffic(slug, { bytesUp = 0, bytesDown = 0, requests = 0, clientIp = '' } = {}) {
    const rec = this.#ensureTelemetry(slug)
    rec.bytesUp += Math.max(0, Number(bytesUp || 0))
    rec.bytesDown += Math.max(0, Number(bytesDown || 0))
    rec.requests += Math.max(0, Number(requests || 0))
    rec.lastActiveAt = Date.now()
    if (clientIp) this.#pushIp(rec.recentClientIps, clientIp)
    this.#scheduleTelemetryFlush()
  }

  recordAgentConnect(slug, { ip = '', lane = 'default', firstOnline = false } = {}) {
    const rec = this.#ensureTelemetry(slug)
    const now = Date.now()
    rec.lastActiveAt = now
    if (ip) {
      rec.lastHostIp = ip
      this.#pushIp(rec.recentHostIps, ip)
    }
    if (firstOnline) {
      this.recordEvent('host_online', { slug, ip, lane })
    }
    this.#scheduleTelemetryFlush()
  }

  recordAgentDisconnect(slug, { ip = '', startedAt = 0, endedAt = Date.now(), fullyOffline = false } = {}) {
    const rec = this.#ensureTelemetry(slug)
    rec.lastActiveAt = endedAt
    if (fullyOffline && startedAt > 0 && endedAt >= startedAt) {
      const durationMs = endedAt - startedAt
      rec.onlineMsTotal += durationMs
      rec.sessions.push({
        type: 'host',
        ip: ip || rec.lastHostIp || '',
        startedAt,
        endedAt,
        durationMs,
      })
      if (rec.sessions.length > MAX_SESSION_HISTORY) {
        rec.sessions.splice(0, rec.sessions.length - MAX_SESSION_HISTORY)
      }
      this.recordEvent('host_offline', { slug, ip, durationMs })
    }
    this.#scheduleTelemetryFlush()
  }

  recordClientWsSession(slug, { ip = '', startedAt = 0, endedAt = Date.now(), bytesUp = 0, bytesDown = 0 } = {}) {
    const rec = this.#ensureTelemetry(slug)
    rec.wsSessionsTotal += 1
    rec.lastActiveAt = endedAt
    if (ip) this.#pushIp(rec.recentClientIps, ip)
    if (startedAt > 0 && endedAt >= startedAt) {
      rec.sessions.push({
        type: 'client',
        ip,
        startedAt,
        endedAt,
        durationMs: endedAt - startedAt,
        bytesUp,
        bytesDown,
      })
      if (rec.sessions.length > MAX_SESSION_HISTORY) {
        rec.sessions.splice(0, rec.sessions.length - MAX_SESSION_HISTORY)
      }
    }
    this.#scheduleTelemetryFlush()
  }

  // ── 管理员认证、防爆破封禁与管控 ─────────────────────────────────────────────

  isAdminIpBanned(ip) {
    this.#loadAdminBans(false)
    const key = this.#normalizeIp(ip)
    return this.adminBannedIps.get(key) || null
  }

  recordAdminLoginFailure(ip) {
    this.#loadAdminBans(false)
    const key = this.#normalizeIp(ip)
    const existingBan = this.adminBannedIps.get(key)
    if (existingBan) {
      return {
        ip: key,
        failures: existingBan.failures,
        remaining: 0,
        maxFailures: this.adminMaxFailures,
        banned: true,
        ban: existingBan,
      }
    }
    const prev = this.adminLoginFailures.get(key)?.count || 0
    const failures = prev + 1
    const now = Date.now()
    if (failures >= this.adminMaxFailures) {
      this.adminLoginFailures.delete(key)
      const ban = {
        ip: key,
        failures,
        bannedAt: now,
        reason: 'too_many_failed_logins',
      }
      this.adminBannedIps.set(key, ban)
      this.#saveAdminBans()
      this.recordEvent('admin_ip_banned', { ip: key, failures, maxFailures: this.adminMaxFailures })
      this.logger?.warn?.(`dsh-gateway-hub: admin IP banned ip=${key} failures=${failures}`)
      return {
        ip: key,
        failures,
        remaining: 0,
        maxFailures: this.adminMaxFailures,
        banned: true,
        ban,
      }
    }
    this.adminLoginFailures.set(key, { count: failures, lastFailedAt: now })
    this.#saveAdminBans()
    const remaining = Math.max(0, this.adminMaxFailures - failures)
    this.recordEvent('admin_login_failed', { ip: key, failures, remaining })
    return {
      ip: key,
      failures,
      remaining,
      maxFailures: this.adminMaxFailures,
      banned: false,
      ban: null,
    }
  }

  clearAdminLoginFailures(ip) {
    this.#loadAdminBans(false)
    const key = this.#normalizeIp(ip)
    if (this.adminLoginFailures.delete(key)) {
      this.#saveAdminBans()
    }
  }

  listAdminBans() {
    this.#loadAdminBans(false)
    return [...this.adminBannedIps.values()].sort((a, b) => (b.bannedAt || 0) - (a.bannedAt || 0))
  }

  unbanAdminIp(ip) {
    this.#loadAdminBans(false)
    const key = this.#normalizeIp(ip)
    const removedBan = this.adminBannedIps.delete(key)
    const removedFail = this.adminLoginFailures.delete(key)
    if (removedBan || removedFail) {
      this.#saveAdminBans()
      this.recordEvent('admin_ip_unbanned', { ip: key })
    }
    return removedBan
  }

  verifyAdminPassword(input) {
    if (!this.adminPassword) return false
    return safeEqualStr(String(input || ''), this.adminPassword)
  }

  issueAdminCookieToken() {
    const exp = Date.now() + ADMIN_COOKIE_TTL_MS
    const payload = `admin:${exp}`
    const sig = createHmac('sha256', this.sessionSecret).update(payload).digest('hex')
    return `${exp}.${sig}`
  }

  verifyAdminCookieToken(token) {
    if (typeof token !== 'string' || !token.includes('.')) return false
    const [expStr, sig] = token.split('.')
    const exp = Number(expStr)
    if (!Number.isFinite(exp) || exp < Date.now()) return false
    const expected = createHmac('sha256', this.sessionSecret).update(`admin:${expStr}`).digest('hex')
    return safeEqualStr(sig || '', expected)
  }

  /**
   * 用户会话令牌（设备页 / 多主机管理用）：`exp.<email_b64url>.<HMAC>`，HttpOnly Cookie 承载。
   * 只含邮箱与过期时间，不含口令、不含任何设备密钥。
   */
  issueUserCookieToken(email) {
    const clean = normalizeEmail(email)
    const exp = Date.now() + USER_COOKIE_TTL_MS
    const payload = `user:${exp}:${clean}`
    const sig = createHmac('sha256', this.sessionSecret).update(payload).digest('hex')
    return `${exp}.${Buffer.from(clean, 'utf8').toString('base64url')}.${sig}`
  }

  /**
   * 签发账号免密绑定票据（供原生 App 直连账号下设备的 E2EE bind）。
   * ticket = base64url(payload).base64url(HMAC-SHA256(payload))，payload 含 email/hostId/过期时间/随机 nonce。
   * 用 sessionSecret 派生独立域密钥，与会话 Cookie 签名隔离；宿主机插件持有同一把派密钥即可验签。
   */
  issueAccountTicket({ email, hostId, ttlMs = 10 * 60 * 1000 } = {}) {
    const clean = normalizeEmail(email)
    const hid = String(hostId || '').trim().toLowerCase()
    if (!isValidEmail(clean) || !hid) return null
    const exp = Date.now() + Math.max(60_000, Number(ttlMs) || 600_000)
    const nonce = randomBytes(12).toString('base64url')
    const payload = `${clean}|${hid}|${exp}|${nonce}`
    const payloadB64 = Buffer.from(payload, 'utf8').toString('base64url')
    const key = createHmac('sha256', this.accountTicketSecret).update('dsh-account-ticket-v1').digest()
    const sig = createHmac('sha256', key).update(payloadB64).digest('base64url')
    return `${payloadB64}.${sig}`
  }

  /** 校验账号票据签名与归属，返回 {ok,email,hostId}（供服务端自测/管理用）。 */
  verifyAccountTicket(ticket, expectedHostId = '') {
    if (typeof ticket !== 'string') return { ok: false, error: 'invalid_ticket' }
    const parts = ticket.split('.')
    if (parts.length !== 2) return { ok: false, error: 'invalid_ticket' }
    const [payloadB64, sig] = parts
    const key = createHmac('sha256', this.accountTicketSecret).update('dsh-account-ticket-v1').digest()
    const expected = createHmac('sha256', key).update(payloadB64).digest('base64url')
    if (!safeEqualStr(sig, expected)) return { ok: false, error: 'bad_signature' }
    let email = '', hostId = '', exp = 0, nonce = ''
    try {
      const payload = Buffer.from(payloadB64, 'base64url').toString('utf8')
      const bits = payload.split('|')
      email = normalizeEmail(bits[0] || '')
      hostId = String(bits[1] || '').trim().toLowerCase()
      exp = Number(bits[2])
      nonce = bits[3] || ''
    } catch {
      return { ok: false, error: 'invalid_ticket' }
    }
    if (!isValidEmail(email) || !hostId || !Number.isFinite(exp) || exp < Date.now() || !nonce) {
      return { ok: false, error: 'ticket_expired_or_invalid' }
    }
    if (expectedHostId && hostId !== String(expectedHostId).trim().toLowerCase()) {
      return { ok: false, error: 'host_mismatch' }
    }
    const user = this.usersByEmail.get(email)
    if (!user || user.disabled) return { ok: false, error: 'account_disabled' }
    return { ok: true, email, hostId }
  }

  verifyUserCookieToken(token) {
    if (typeof token !== 'string') return ''
    const parts = token.split('.')
    if (parts.length !== 3) return ''
    const [expStr, emailB64, sig] = parts
    const exp = Number(expStr)
    if (!Number.isFinite(exp) || exp < Date.now()) return ''
    let email = ''
    try {
      email = normalizeEmail(Buffer.from(emailB64, 'base64url').toString('utf8'))
    } catch {
      return ''
    }
    const expected = createHmac('sha256', this.sessionSecret).update(`user:${expStr}:${email}`).digest('hex')
    if (!safeEqualStr(sig || '', expected)) return ''
    const user = this.usersByEmail.get(email)
    if (!user || user.disabled) return ''
    return email
  }

  setUserDisabled(slugOrEmail, disabled) {
    const clean = String(slugOrEmail || '').trim().toLowerCase()
    const user = this.usersByEmail.get(clean) || this.getUserBySlug(clean)
    if (!user) return null
    user.disabled = Boolean(disabled)
    user.updatedAt = Date.now()
    this.#saveAccounts()
    this.recordEvent(user.disabled ? 'user_disabled' : 'user_enabled', {
      email: user.email,
      slug: user.slug,
    })
    return user
  }

  buildAdminOverview(roomsMap, reqOrigin = '') {
    const now = Date.now()
    const users = []
    let onlineHosts = 0
    let activeHostDevicesTotal = 0
    let activeClientDevicesTotal = 0
    let totalBytesUp = 0
    let totalBytesDown = 0
    let totalRequests = 0

    const seenSlugs = new Set()

    for (const user of this.usersByEmail.values()) {
      const hosts = this.#ensureHosts(user)
      for (const h of hosts) seenSlugs.add(h.hostId)
      seenSlugs.add(user.slug)
      let userOnline = false
      let userOnlineSince = 0
      let userAgentConns = 0
      let userHostDevices = 0
      let userClientDevices = 0
      let userBytesUp = 0
      let userBytesDown = 0
      let userRequests = 0
      let userLiveOnlineMs = 0
      let userLastActiveAt = 0
      const activeHostIps = new Set()
      const activeClientIps = new Set()
      const recentHostIps = []
      const recentClientIps = []
      const sessions = []
      const hostRows = []

      for (const h of hosts) {
        const room = roomsMap?.get?.(h.hostId) || null
        const tel = this.#ensureTelemetry(h.hostId)
        const liveInfo = room?.getStatsSnapshot?.(now) || {
          online: false,
          agentConns: 0,
          hostDeviceCount: 0,
          clientDeviceCount: 0,
          activeHostIps: [],
          activeClientIps: [],
          liveOnlineMs: 0,
          onlineSince: 0,
        }
        if (liveInfo.online) {
          onlineHosts += 1
          userOnline = true
          if (!userOnlineSince || (liveInfo.onlineSince && liveInfo.onlineSince < userOnlineSince)) {
            userOnlineSince = liveInfo.onlineSince || now
          }
        }
        userAgentConns += liveInfo.agentConns
        userHostDevices += liveInfo.hostDeviceCount
        userClientDevices += liveInfo.clientDeviceCount
        userBytesUp += tel.bytesUp
        userBytesDown += tel.bytesDown
        userRequests += tel.requests
        userLiveOnlineMs += liveInfo.liveOnlineMs
        userLastActiveAt = Math.max(userLastActiveAt, liveInfo.online ? now : (tel.lastActiveAt || 0))
        for (const ip of liveInfo.activeHostIps) activeHostIps.add(ip)
        for (const ip of liveInfo.activeClientIps) activeClientIps.add(ip)
        for (const ip of tel.recentHostIps) recentHostIps.push(ip)
        for (const ip of tel.recentClientIps) recentClientIps.push(ip)
        for (const sess of tel.sessions) sessions.push(sess)
        hostRows.push({
          hostId: h.hostId,
          label: h.label || '设备',
          online: liveInfo.online,
          agentConns: liveInfo.agentConns,
          assignedUrl: this.buildAssignedUrl(h.hostId, reqOrigin),
          lastHostIp: liveInfo.activeHostIps[0] || tel.lastHostIp || '',
          bytesUp: tel.bytesUp,
          bytesDown: tel.bytesDown,
          bytesTotal: tel.bytesUp + tel.bytesDown,
          requests: tel.requests,
          liveOnlineMs: liveInfo.liveOnlineMs,
          onlineMsTotal: tel.onlineMsTotal + liveInfo.liveOnlineMs,
          createdAt: h.createdAt || 0,
        })
      }

      activeHostDevicesTotal += userHostDevices
      activeClientDevicesTotal += userClientDevices
      totalBytesUp += userBytesUp
      totalBytesDown += userBytesDown
      totalRequests += userRequests

      users.push({
        email: user.email,
        slug: user.slug,
        assignedUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        disabled: Boolean(user.disabled),
        createdAt: user.createdAt,
        lastLoginAt: user.lastLoginAt || 0,
        lastLoginIp: user.lastLoginIp || '',
        hostCount: hosts.length,
        hosts: hostRows,
        online: userOnline,
        onlineSince: userOnlineSince,
        agentConns: userAgentConns,
        hostDeviceCount: userHostDevices,
        clientDeviceCount: userClientDevices,
        activeDevicesTotal: userHostDevices + userClientDevices,
        activeHostIps: [...activeHostIps],
        activeClientIps: [...activeClientIps],
        lastHostIp: [...activeHostIps][0] || recentHostIps[0] || '',
        recentHostIps: [...new Set(recentHostIps)].slice(0, MAX_RECENT_IPS),
        recentClientIps: [...new Set(recentClientIps)].slice(0, MAX_RECENT_IPS),
        bytesUp: userBytesUp,
        bytesDown: userBytesDown,
        bytesTotal: userBytesUp + userBytesDown,
        requests: userRequests,
        wsSessionsTotal: sessions.length,
        onlineMsTotal: sessions.reduce((acc, x) => acc + Number(x?.onlineMs || 0), 0) + userLiveOnlineMs,
        liveOnlineMs: userLiveOnlineMs,
        lastActiveAt: userOnline ? now : (userLastActiveAt || user.lastLoginAt || 0),
        sessions: sessions.slice().reverse(),
      })
    }

    // 也统计尚未绑定账号但活跃的房间（例如 requireAccount=false 场景）
    if (roomsMap) {
      for (const [slug, room] of roomsMap.entries()) {
        const key = slug.toLowerCase()
        if (seenSlugs.has(key)) continue
        const liveInfo = room?.getStatsSnapshot?.(now)
        if (!liveInfo || (!liveInfo.online && !this.telemetryBySlug.has(key))) continue
        const tel = this.#ensureTelemetry(key)
        if (liveInfo.online) onlineHosts += 1
        activeHostDevicesTotal += liveInfo.hostDeviceCount
        activeClientDevicesTotal += liveInfo.clientDeviceCount
        totalBytesUp += tel.bytesUp
        totalBytesDown += tel.bytesDown
        totalRequests += tel.requests
        users.push({
          email: '(未绑定账号 / 历史通道)',
          slug,
          assignedUrl: this.buildAssignedUrl(slug, reqOrigin),
          disabled: false,
          createdAt: 0,
          lastLoginAt: 0,
          lastLoginIp: '',
          online: liveInfo.online,
          onlineSince: liveInfo.onlineSince,
          agentConns: liveInfo.agentConns,
          hostDeviceCount: liveInfo.hostDeviceCount,
          clientDeviceCount: liveInfo.clientDeviceCount,
          activeDevicesTotal: liveInfo.hostDeviceCount + liveInfo.clientDeviceCount,
          activeHostIps: liveInfo.activeHostIps,
          activeClientIps: liveInfo.activeClientIps,
          lastHostIp: liveInfo.activeHostIps[0] || tel.lastHostIp || '',
          recentHostIps: tel.recentHostIps,
          recentClientIps: tel.recentClientIps,
          bytesUp: tel.bytesUp,
          bytesDown: tel.bytesDown,
          bytesTotal: tel.bytesUp + tel.bytesDown,
          requests: tel.requests,
          wsSessionsTotal: tel.wsSessionsTotal,
          onlineMsTotal: tel.onlineMsTotal + liveInfo.liveOnlineMs,
          liveOnlineMs: liveInfo.liveOnlineMs,
          lastActiveAt: liveInfo.online ? now : tel.lastActiveAt,
          sessions: tel.sessions.slice().reverse(),
        })
      }
    }

    users.sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1
      return (b.lastActiveAt || 0) - (a.lastActiveAt || 0)
    })

    return {
      generatedAt: now,
      publicUrl: this.publicUrl || reqOrigin || '',
      summary: {
        totalUsers: this.usersByEmail.size,
        onlineHosts,
        activeHostDevices: activeHostDevicesTotal,
        activeClientDevices: activeClientDevicesTotal,
        activeDevicesTotal: activeHostDevicesTotal + activeClientDevicesTotal,
        totalBytesUp,
        totalBytesDown,
        totalBytes: totalBytesUp + totalBytesDown,
        totalRequests,
      },
      users,
      events: this.events.slice(-60).reverse(),
    }
  }
}
