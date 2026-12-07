/**
 * 零依赖 SMTPS 客户端（支持 smtp.gmail.com:465 TLS + AUTH LOGIN），用于发送邮箱验证码。
 * 仅在服务端运行，所有凭据均通过环境变量注入，绝不落入代码仓库。
 */

import tls from 'node:tls'

function encodeMimeHeader(text) {
  const s = String(text || '')
  if (/^[\x20-\x7e]*$/.test(s)) return s
  return `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`
}

function escapeHtml(text) {
  return String(text || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

/**
 * 通过 SMTPS (Implicit TLS, port 465) 发送一封纯文本/HTML 混合邮件。
 */
export function sendSmtpMail({
  host = 'smtp.gmail.com',
  port = 465,
  user,
  pass,
  fromName = 'DSH 中转网关',
  to,
  subject,
  text,
  html,
  timeoutMs = 15_000,
}) {
  if (!user || !pass) {
    return Promise.reject(new Error('smtp_not_configured'))
  }
  const cleanUser = String(user).trim()
  const cleanPass = String(pass).replace(/\s+/g, '')
  const cleanTo = String(to || '').trim()
  if (!cleanTo || cleanTo.includes('\r') || cleanTo.includes('\n')) {
    return Promise.reject(new Error('invalid_recipient'))
  }

  return new Promise((resolve, reject) => {
    let settled = false
    let socket = null
    let buf = ''
    let waiter = null

    const finish = (err, info) => {
      if (settled) return
      settled = true
      try { socket?.destroy() } catch {}
      if (err) reject(err)
      else resolve(info)
    }

    const timer = setTimeout(() => {
      finish(new Error('smtp_timeout'))
    }, timeoutMs)
    timer.unref?.()

    const clearAndFinish = (err, info) => {
      clearTimeout(timer)
      finish(err, info)
    }

    const readResponse = () => new Promise((res, rej) => {
      const tryParse = () => {
        const lines = buf.split('\r\n')
        // 最后一段可能不完整，留在 buf
        const tail = lines.pop()
        const complete = []
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]
          complete.push(line)
          // 多行响应以 "NNN-" 开头，结束行以 "NNN " 开头
          const m = line.match(/^(\d{3})([ -])(.*)$/)
          if (m && m[2] === ' ') {
            const remaining = lines.slice(i + 1)
            buf = [...remaining, tail].join('\r\n')
            const code = Number(m[1])
            const message = complete.join('\n')
            res({ code, message })
            return true
          }
        }
        return false
      }
      if (tryParse()) return
      waiter = { tryParse, reject: rej }
    })

    const sendCmd = async (line, expectedCodes) => {
      socket.write(`${line}\r\n`)
      const resp = await readResponse()
      if (!expectedCodes.includes(resp.code)) {
        throw new Error(`smtp_error_${resp.code}: ${resp.message}`)
      }
      return resp
    }

    socket = tls.connect({
      host,
      port: Number(port) || 465,
      servername: host,
      rejectUnauthorized: true,
    })

    socket.on('error', (err) => {
      if (waiter) {
        const w = waiter
        waiter = null
        w.reject(err)
      }
      clearAndFinish(err)
    })

    socket.on('close', () => {
      if (!settled) {
        const err = new Error('smtp_connection_closed')
        if (waiter) {
          const w = waiter
          waiter = null
          w.reject(err)
        }
        clearAndFinish(err)
      }
    })

    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8')
      if (waiter) {
        const w = waiter
        if (w.tryParse()) {
          waiter = null
        }
      }
    })

    socket.once('secureConnect', async () => {
      try {
        const greet = await readResponse()
        if (greet.code !== 220) {
          throw new Error(`smtp_greet_${greet.code}: ${greet.message}`)
        }
        await sendCmd('EHLO dsh-gateway-hub', [250])
        await sendCmd('AUTH LOGIN', [334])
        await sendCmd(Buffer.from(cleanUser, 'utf8').toString('base64'), [334])
        await sendCmd(Buffer.from(cleanPass, 'utf8').toString('base64'), [235])
        await sendCmd(`MAIL FROM:<${cleanUser}>`, [250])
        await sendCmd(`RCPT TO:<${cleanTo}>`, [250, 251])
        await sendCmd('DATA', [354])

        const boundary = `----=_DSH_HUB_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`
        const dateStr = new Date().toUTCString()
        const msgId = `<${Date.now()}.${Math.random().toString(36).slice(2, 10)}@dsh-gateway-hub>`
        const fromHeader = `${encodeMimeHeader(fromName)} <${cleanUser}>`
        const subjectHeader = encodeMimeHeader(subject)

        const rawLines = [
          `From: ${fromHeader}`,
          `To: <${cleanTo}>`,
          `Subject: ${subjectHeader}`,
          `Date: ${dateStr}`,
          `Message-ID: ${msgId}`,
          'MIME-Version: 1.0',
          `Content-Type: multipart/alternative; boundary="${boundary}"`,
          '',
          `--${boundary}`,
          'Content-Type: text/plain; charset=UTF-8',
          'Content-Transfer-Encoding: base64',
          '',
          Buffer.from(String(text || ''), 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').trimEnd(),
          '',
          `--${boundary}`,
          'Content-Type: text/html; charset=UTF-8',
          'Content-Transfer-Encoding: base64',
          '',
          Buffer.from(String(html || text || ''), 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').trimEnd(),
          '',
          `--${boundary}--`,
          '',
        ]
        // SMTP dot-stuffing + CRLF 结束符
        const bodyData = `${rawLines.join('\r\n').replace(/\r\n\./g, '\r\n..')}\r\n.`
        const dataResp = await sendCmd(bodyData, [250])
        try { await sendCmd('QUIT', [221, 250]) } catch {}
        clearAndFinish(null, { accepted: true, response: dataResp.message })
      } catch (err) {
        clearAndFinish(err)
      }
    })
  })
}

/** 发送注册或找回密码的 6 位邮箱验证码。 */
export async function sendVerificationEmail(smtpConfig, { to, code, purpose = 'register', publicUrl = '' }) {
  const isReset = purpose === 'reset'
  const actionLabel = isReset ? '找回 / 重置密码' : '账号注册'
  const subject = `[DSH 中转网关] ${actionLabel}验证码：${code}`
  const hostNote = publicUrl ? `服务地址：${publicUrl}\n` : ''
  const text = [
    `您好，您正在 DSH 自建直连中转网关进行${actionLabel}操作。`,
    '',
    `您的 6 位邮箱验证码为：${code}`,
    '验证码 10 分钟内有效，请勿向他人泄露。',
    '',
    hostNote + '如非本人操作，请忽略此邮件。',
  ].join('\n')

  const html = `
<!doctype html>
<html lang="zh-CN">
<body style="margin:0;padding:24px;background:#0b0f17;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#e5e7eb;">
  <div style="max-width:520px;margin:0 auto;background:#131926;border:1px solid #263147;border-radius:16px;padding:28px 26px;">
    <div style="font-size:13px;color:#60a5fa;font-weight:600;letter-spacing:0.04em;margin-bottom:8px;">DSH 自建直连中转网关</div>
    <h2 style="margin:0 0 12px;font-size:20px;color:#f8fafc;">${escapeHtml(actionLabel)}验证码</h2>
    <p style="margin:0 0 18px;font-size:14px;line-height:1.65;color:#cbd5e1;">您好！请在页面中输入以下 6 位数字验证码以完成${escapeHtml(actionLabel)}：</p>
    <div style="margin:18px 0;padding:18px;background:#0b1120;border:1px dashed #3b82f6;border-radius:12px;text-align:center;font-size:32px;font-weight:700;letter-spacing:0.28em;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">
      ${escapeHtml(code)}
    </div>
    <p style="margin:0 0 10px;font-size:13px;color:#94a3b8;line-height:1.6;">
      验证码 <strong style="color:#e2e8f0;">10 分钟</strong> 内有效，单次使用后即刻失效。如非本人操作，请直接忽略此邮件。
    </p>
    ${publicUrl ? `<div style="margin-top:16px;padding-top:14px;border-top:1px solid #1e293b;font-size:12px;color:#64748b;">中转服务地址：${escapeHtml(publicUrl)}</div>` : ''}
  </div>
</body>
</html>`.trim()

  return sendSmtpMail({
    ...smtpConfig,
    to,
    subject,
    text,
    html,
  })
}
