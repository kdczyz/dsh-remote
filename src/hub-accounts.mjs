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
])

const EMAIL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/
const CODE_TTL_MS = 10 * 60 * 1000
const CODE_COOLDOWN_MS = 60 * 1000
const CODE_MAX_TRIES = 5
const ADMIN_COOKIE_TTL_MS = 24 * 60 * 60 * 1000
const DEFAULT_ADMIN_MAX_FAILURES = 5
const MAX_RECENT_IPS = 20
const MAX_SESSION_HISTORY = 40
const MAX_EVENTS = 150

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
    this.sendMail = sendMail
    this.logger = logger

    /** @type {Map<string, object>} email -> userRecord */
    this.usersByEmail = new Map()
    /** @type {Map<string, string>} slug -> email */
    this.emailBySlug = new Map()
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
            this.usersByEmail.set(email, rec)
            this.emailBySlug.set(slug, email)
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
    const email = this.emailBySlug.get(String(slug || '').toLowerCase())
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
    remoteIp = '',
    reqOrigin = '',
  }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    const tsCheck = await verifyTurnstileToken({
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
    const user = {
      email,
      slug,
      passwordSalt: salt,
      passwordHash: hash,
      // 仅落盘哈希，服务端不再留存明文 agentSecret
      agentSecretHash: sha256Hex(agentSecret),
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
        publicUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
        createdAt: user.createdAt,
      },
    }
  }

  async login({
    email: rawEmail,
    password,
    turnstileToken,
    rotateAgentSecret = false,
    remoteIp = '',
    reqOrigin = '',
  }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    const tsCheck = await verifyTurnstileToken({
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
      user.agentSecretHash = sha256Hex(issuedAgentSecret)
      user.agentSecretRotatedAt = now
      user.updatedAt = now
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
        publicUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
        lastLoginAt: user.lastLoginAt,
      },
    }
  }

  async resetPassword({
    email: rawEmail,
    code,
    password,
    confirmPassword,
    turnstileToken,
    rotateAgentSecret = true,
    remoteIp = '',
    reqOrigin = '',
  }) {
    const email = normalizeEmail(rawEmail)
    if (!isValidEmail(email)) {
      return { ok: false, status: 400, error: 'invalid_email', message: '请输入有效的电子邮箱地址' }
    }
    const tsCheck = await verifyTurnstileToken({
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
      user.agentSecretHash = sha256Hex(issuedAgentSecret)
      user.agentSecretRotatedAt = now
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
        publicUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        gatewayUrl: this.publicUrl || reqOrigin || '',
      },
    }
  }

  /**
   * 校验 Agent 反向连接凭据：强制要求已注册账号、未禁用且 secret 匹配。
   */
  verifyAgentCredentials(hostId, secret) {
    const slug = String(hostId || '').toLowerCase()
    const user = this.getUserBySlug(slug)
    if (!user) return { ok: false, status: 403, error: 'account_required' }
    if (user.disabled) return { ok: false, status: 403, error: 'account_disabled' }
    const incomingHash = sha256Hex(secret)
    if (!safeEqualStr(user.agentSecretHash, incomingHash)) {
      return { ok: false, status: 403, error: 'agent_secret_mismatch' }
    }
    return { ok: true, user }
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
      seenSlugs.add(user.slug)
      const room = roomsMap?.get?.(user.slug) || null
      const tel = this.#ensureTelemetry(user.slug)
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
      if (liveInfo.online) onlineHosts += 1
      activeHostDevicesTotal += liveInfo.hostDeviceCount
      activeClientDevicesTotal += liveInfo.clientDeviceCount
      totalBytesUp += tel.bytesUp
      totalBytesDown += tel.bytesDown
      totalRequests += tel.requests

      users.push({
        email: user.email,
        slug: user.slug,
        assignedUrl: this.buildAssignedUrl(user.slug, reqOrigin),
        disabled: Boolean(user.disabled),
        createdAt: user.createdAt,
        lastLoginAt: user.lastLoginAt || 0,
        lastLoginIp: user.lastLoginIp || '',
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
        lastActiveAt: liveInfo.online ? now : (tel.lastActiveAt || user.lastLoginAt || 0),
        sessions: tel.sessions.slice().reverse(),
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
