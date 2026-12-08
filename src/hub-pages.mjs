/**
 * DSH 自建中转枢纽 — Web 认证页（注册 / 登录 / 找回密码 + Cloudflare Turnstile）与中转站管理面板页面渲染。
 */

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function safeJsonForScript(obj) {
  return JSON.stringify(obj).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')
}

export function renderAuthPage({
  sitekey = '',
  publicUrl = '',
  embed = false,
  targetOrigin = '',
  randomSlug = false,
  theme = 'dark',
  initialMode = 'login',
  deviceKey = '',
  deviceLabel = '',
  nextPath = '/devices',
} = {}) {
  const isLight = String(theme).toLowerCase() === 'light'
  const mode = ['login', 'register', 'reset'].includes(initialMode) ? initialMode : 'login'
  const safeNext = String(nextPath || '').startsWith('/') && !String(nextPath || '').startsWith('//')
    ? String(nextPath)
    : '/devices'
  const cfg = safeJsonForScript({
    sitekey: String(sitekey || ''),
    publicUrl: String(publicUrl || '').replace(/\/+$/, ''),
    embed: Boolean(embed),
    targetOrigin: String(targetOrigin || ''),
    randomSlug: Boolean(randomSlug),
    theme: isLight ? 'light' : 'dark',
    initialMode: mode,
    deviceKey: String(deviceKey || ''),
    deviceLabel: String(deviceLabel || ''),
    nextPath: safeNext,
  })

  return `<!doctype html>
<html lang="zh-CN" data-theme="${isLight ? 'light' : 'dark'}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>DSH 自建中转网关 · 账号登录与注册</title>
  ${sitekey ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script>' : ''}
  <style>
    :root {
      --bg: #0c1018;
      --card: #131926;
      --card-2: #0f1522;
      --border: #253047;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
      --input-bg: #0b111d;
    }
    html[data-theme="light"] {
      --bg: #f4f6fb;
      --card: #ffffff;
      --card-2: #f8fafc;
      --border: #d8e0ec;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --ok: #16a34a;
      --warn: #d97706;
      --err: #dc2626;
      --input-bg: #ffffff;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background: ${embed ? 'transparent' : 'var(--bg)'};
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
      display: flex;
      align-items: ${embed ? 'flex-start' : 'center'};
      justify-content: center;
      padding: ${embed ? '4px 2px 12px' : '24px 16px'};
    }
    .wrap {
      width: 100%;
      max-width: ${embed ? '100%' : '440px'};
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: ${embed ? '16px 16px 18px' : '24px 24px 26px'};
      box-shadow: ${embed ? 'none' : '0 18px 50px rgba(0,0,0,0.32)'};
    }
    .brand {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 12px;
    }
    .brand-title {
      font-size: 16px;
      font-weight: 700;
      margin: 0;
    }
    .brand-badge {
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 999px;
      background: rgba(59,130,246,0.14);
      color: var(--accent);
      border: 1px solid rgba(59,130,246,0.35);
      white-space: nowrap;
    }
    .sub {
      font-size: 12.5px;
      color: var(--muted);
      line-height: 1.55;
      margin: 0 0 14px;
    }
    .tabs {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 6px;
      padding: 4px;
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 14px;
    }
    .tab {
      border: 0;
      background: transparent;
      color: var(--muted);
      font-size: 13px;
      font-weight: 600;
      padding: 7px 6px;
      border-radius: 7px;
      cursor: pointer;
      transition: all 0.15s;
    }
    .tab.active {
      background: var(--accent);
      color: #fff;
    }
    .field {
      margin-bottom: 11px;
    }
    .field label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 5px;
    }
    .row-inline {
      display: flex;
      gap: 8px;
    }
    input[type="email"], input[type="password"], input[type="text"] {
      width: 100%;
      height: 38px;
      padding: 0 12px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 13.5px;
      outline: none;
      transition: border-color 0.15s;
    }
    input:focus {
      border-color: var(--accent);
    }
    .btn {
      height: 38px;
      padding: 0 14px;
      border-radius: 9px;
      border: 1px solid transparent;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      transition: opacity 0.15s, background 0.15s;
    }
    .btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .btn-primary {
      width: 100%;
      height: 40px;
      background: var(--accent);
      color: #fff;
      margin-top: 6px;
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
    }
    .btn-secondary {
      background: var(--card-2);
      color: var(--text);
      border-color: var(--border);
    }
    .btn-secondary:hover:not(:disabled) {
      border-color: var(--accent);
    }
    .pw-rules {
      display: flex;
      flex-wrap: wrap;
      gap: 6px 12px;
      margin: 6px 0 4px;
      font-size: 11.5px;
      color: var(--muted);
    }
    .pw-rule.ok { color: var(--ok); }
    .pw-rule.bad { color: var(--err); }
    .slug-preview {
      margin: 8px 0 10px;
      padding: 8px 10px;
      border-radius: 8px;
      background: var(--card-2);
      border: 1px dashed var(--border);
      font-size: 12px;
      color: var(--muted);
      word-break: break-all;
    }
    .slug-preview code {
      color: var(--accent);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-weight: 600;
    }
    .ts-box {
      margin: 10px 0 8px;
      min-height: 68px;
      display: flex;
      align-items: center;
      justify-content: center;
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 6px;
    }
    .msg {
      margin-top: 10px;
      padding: 9px 11px;
      border-radius: 9px;
      font-size: 12.5px;
      line-height: 1.5;
      display: none;
    }
    .msg.show { display: block; }
    .msg.err { background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.35); color: #fca5a5; }
    html[data-theme="light"] .msg.err { color: #b91c1c; }
    .msg.ok { background: rgba(34,197,94,0.12); border: 1px solid rgba(34,197,94,0.35); color: #86efac; }
    html[data-theme="light"] .msg.ok { color: #15803d; }
    .hint-box {
      margin-top: 12px;
      padding: 9px 11px;
      border-radius: 9px;
      background: rgba(59,130,246,0.08);
      border: 1px solid rgba(59,130,246,0.22);
      font-size: 12px;
      line-height: 1.55;
      color: var(--muted);
    }
    .success-panel {
      display: none;
      text-align: center;
      padding: 8px 4px;
    }
    .success-panel.show { display: block; }
    .success-url {
      margin: 12px 0;
      padding: 10px 12px;
      border-radius: 9px;
      background: var(--card-2);
      border: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
      color: var(--accent);
      word-break: break-all;
    }
    .hidden { display: none !important; }
    .succ-hosts { margin-top: 12px; display: grid; gap: 8px; }
    .succ-host { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 9px 11px; border: 1px solid var(--border); border-radius: 10px; background: var(--panel-2); }
    .succ-host-id { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--text); }
    .succ-host-label { font-size: 12px; color: var(--muted); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="brand">
      <h1 class="brand-title">通道 2 · 自建直连中转账号</h1>
      <span class="brand-badge">零知识盲中转</span>
    </div>
    <p class="sub">中转账号密码<strong>仅用于中转通道准入</strong>，绝不会同步为 DSH 远程解锁密码。DSH 解锁密钥与设备公钥白名单仅在您的宿主机本地生成并保管，中转服务器无法截获或登录您的 DSH。</p>

    <div id="auth-main">
      <div class="tabs" role="tablist">
        <button type="button" class="tab" data-mode="login">账号登录</button>
        <button type="button" class="tab" data-mode="register">邮箱注册</button>
        <button type="button" class="tab" data-mode="reset">找回密码</button>
      </div>

      <form id="auth-form" novalidate>
        <div class="field">
          <label for="f-email">电子邮箱</label>
          <input id="f-email" type="email" autocomplete="email" placeholder="例如：name@example.com" required>
        </div>

        <div id="code-group" class="field hidden">
          <label for="f-code">邮箱验证码（6 位数字）</label>
          <div class="row-inline">
            <input id="f-code" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="输入收到的 6 位验证码">
            <button id="btn-send-code" type="button" class="btn btn-secondary">发送验证码</button>
          </div>
        </div>

        <div class="field">
          <label id="lbl-password" for="f-password">中转账号密码</label>
          <input id="f-password" type="password" autocomplete="current-password" placeholder="输入中转账号密码（字母+数字，至少9位）" required>
          <div id="pw-rules" class="pw-rules hidden">
            <span id="rule-len" class="pw-rule">○ 至少 9 位</span>
            <span id="rule-mix" class="pw-rule">○ 同时包含字母和数字</span>
            <span id="rule-match" class="pw-rule">○ 两次密码一致</span>
          </div>
        </div>

        <div id="confirm-group" class="field hidden">
          <label for="f-confirm">确认密码</label>
          <input id="f-confirm" type="password" autocomplete="new-password" placeholder="请再次输入密码确认">
        </div>

        <div id="rotate-group" class="field" style="display:none;">
          <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;font-weight:500;line-height:1.45;">
            <input id="f-rotate-secret" type="checkbox" style="margin-top:2px;">
            <span>同时重置并签发全新通道密钥（仅首次绑定或更换宿主机时勾选；旧通道将立即下线）</span>
          </label>
        </div>

        <div id="slug-preview" class="slug-preview hidden">
          注册后专属访问地址预览：<code id="slug-url"></code>
        </div>

        <div id="ts-wrap" class="ts-box ${sitekey ? '' : 'hidden'}">
          <div id="ts-container"></div>
          <span id="ts-loading" style="font-size:12px;color:var(--muted);">正在加载 Cloudflare 人机验证…</span>
        </div>

        <button id="btn-submit" type="submit" class="btn btn-primary">登录并启用通道 2</button>
      </form>

      <div id="msg" class="msg"></div>

      <div class="hint-box">
        • 服务端仅保存通道密钥的 SHA-256 哈希，不保存明文通道密钥。<br>
        • 远程访问 DSH 时，请使用宿主机本地生成的独立解锁密钥 / 扫码设备配对认证（严禁与中转账号复用同一密码）。
      </div>
    </div>

    <div id="success-panel" class="success-panel">
      <div style="font-size:15px;font-weight:700;color:var(--ok);margin-bottom:6px;">✓ 认证成功，正在同步通道 2…</div>
      <div id="succ-email" style="font-size:12.5px;color:var(--muted);"></div>
      <div id="succ-url" class="success-url"></div>
      <div id="succ-note" style="font-size:12px;color:var(--muted);line-height:1.6;">已隔离同步中转路由信息（不包含账号密码）。请在宿主机本机独立管理 DSH 解锁密钥与授权设备。</div>
      <div id="succ-hosts" class="succ-hosts"></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
        <a id="btn-devices" class="btn btn-primary" href="/devices" style="text-decoration:none;display:inline-flex;align-items:center;justify-content:center;">进入我的设备</a>
        <button id="btn-resync" type="button" class="btn btn-secondary">重新同步到插件</button>
      </div>
    </div>
  </div>

  <script>
    const CFG = ${cfg};
    let mode = CFG.initialMode || 'login';
    let tsWidgetId = null;
    let tsToken = '';
    let cooldownTimer = null;
    let cooldownLeft = 0;
    let lastSuccessPayload = null;

    const $ = (id) => document.getElementById(id);
    const tabs = [...document.querySelectorAll('.tab')];
    const fEmail = $('f-email');
    const fCode = $('f-code');
    const fPassword = $('f-password');
    const fConfirm = $('f-confirm');
    const codeGroup = $('code-group');
    const confirmGroup = $('confirm-group');
    const rotateGroup = $('rotate-group');
    const fRotateSecret = $('f-rotate-secret');
    const pwRules = $('pw-rules');
    const slugPreview = $('slug-preview');
    const slugUrl = $('slug-url');
    const lblPassword = $('lbl-password');
    const btnSendCode = $('btn-send-code');
    const btnSubmit = $('btn-submit');
    const msgEl = $('msg');

    function showMsg(text, kind = 'err') {
      msgEl.textContent = text;
      msgEl.className = 'msg show ' + kind;
    }
    function clearMsg() {
      msgEl.textContent = '';
      msgEl.className = 'msg';
    }

    function emailPrefixPreview(email) {
      const clean = String(email || '').trim().toLowerCase();
      const at = clean.indexOf('@');
      const local = (at > 0 ? clean.slice(0, at) : clean)
        .replace(/[^a-z0-9_-]+/gi, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 48);
      return local || '<邮箱前缀>';
    }

    function updateSlugPreview() {
      const origin = CFG.publicUrl || window.location.origin;
      slugUrl.textContent = CFG.randomSlug
        ? (origin + '/h<高熵随机不可枚举ID>')
        : (origin + '/' + emailPrefixPreview(fEmail.value));
    }

    function updatePasswordRules() {
      const pw = fPassword.value || '';
      const cf = fConfirm.value || '';
      const lenOk = pw.length >= 9;
      const mixOk = /[a-zA-Z]/.test(pw) && /[0-9]/.test(pw);
      const matchOk = pw.length > 0 && pw === cf;
      const setRule = (id, ok, label) => {
        const el = $(id);
        el.textContent = (ok ? '✓ ' : '○ ') + label;
        el.className = 'pw-rule ' + (pw.length === 0 ? '' : (ok ? 'ok' : 'bad'));
      };
      setRule('rule-len', lenOk, '至少 9 位');
      setRule('rule-mix', mixOk, '同时包含字母和数字');
      setRule('rule-match', matchOk, '两次密码一致');
      return lenOk && mixOk && matchOk;
    }

    function resetTurnstile() {
      tsToken = '';
      if (CFG.sitekey && window.turnstile && tsWidgetId !== null) {
        try { window.turnstile.reset(tsWidgetId); } catch {}
      }
    }

    function mountTurnstile() {
      if (!CFG.sitekey) return;
      if (!window.turnstile) {
        setTimeout(mountTurnstile, 250);
        return;
      }
      const loading = $('ts-loading');
      if (loading) loading.style.display = 'none';
      if (tsWidgetId !== null) return;
      try {
        tsWidgetId = window.turnstile.render('#ts-container', {
          sitekey: CFG.sitekey,
          theme: CFG.theme === 'light' ? 'light' : 'dark',
          callback(token) { tsToken = token || ''; },
          'expired-callback'() { tsToken = ''; },
          'error-callback'(code) {
            tsToken = '';
            const c = String(code || '');
            if (c === '110200') {
              showMsg('Cloudflare 人机验证失败 (110200)：当前域名 ' + window.location.hostname + ' 尚未添加到 Turnstile 站点密钥允许列表中');
            } else if (c) {
              showMsg('Cloudflare 人机验证加载异常（错误码 ' + c + '），请刷新重试');
            }
          },
        });
      } catch {}
    }

    function setMode(nextMode) {
      mode = nextMode;
      clearMsg();
      tabs.forEach((t) => t.classList.toggle('active', t.dataset.mode === mode));
      const needCode = mode === 'register' || mode === 'reset';
      codeGroup.classList.toggle('hidden', !needCode);
      confirmGroup.classList.toggle('hidden', !needCode);
      rotateGroup.classList.toggle('hidden', mode !== 'login');
      pwRules.classList.toggle('hidden', !needCode);
      slugPreview.classList.toggle('hidden', mode !== 'register');
      if (mode === 'login') {
        lblPassword.textContent = '中转账号密码';
        fPassword.autocomplete = 'current-password';
        btnSubmit.textContent = '登录并启用通道 2';
      } else if (mode === 'register') {
        lblPassword.textContent = '设置中转账号密码（至少 9 位，包含字母和数字）';
        fPassword.autocomplete = 'new-password';
        btnSubmit.textContent = '完成注册并启用通道 2';
      } else {
        lblPassword.textContent = '设置新中转账号密码（至少 9 位，包含字母和数字）';
        fPassword.autocomplete = 'new-password';
        btnSubmit.textContent = '重置密码并轮换通道密钥';
      }
      updateSlugPreview();
      updatePasswordRules();
      resetTurnstile();
      notifyHeight();
    }

    function startCooldown(sec) {
      cooldownLeft = Number(sec) || 60;
      if (cooldownTimer) clearInterval(cooldownTimer);
      const tick = () => {
        if (cooldownLeft <= 0) {
          clearInterval(cooldownTimer);
          cooldownTimer = null;
          btnSendCode.disabled = false;
          btnSendCode.textContent = '发送验证码';
          return;
        }
        btnSendCode.disabled = true;
        btnSendCode.textContent = cooldownLeft + 's 后重发';
        cooldownLeft -= 1;
      };
      tick();
      cooldownTimer = setInterval(tick, 1000);
    }

    function notifyHeight() {
      if (!CFG.embed || !CFG.targetOrigin || !window.parent || window.parent === window) return;
      try {
        window.parent.postMessage({
          type: 'dsh-hub-auth-resize',
          height: document.documentElement.scrollHeight,
        }, CFG.targetOrigin);
      } catch {}
    }

    function renderSuccessHosts(hosts) {
      const box = $('succ-hosts');
      if (!box) return;
      if (!hosts.length) {
        box.innerHTML = '<div class="succ-host-label">还没有绑定设备，进入设备页可新增主机。</div>';
        return;
      }
      box.innerHTML = hosts.map((h) => {
        const url = h.entryUrl || h.publicUrl || ('/' + h.hostId);
        return '<div class="succ-host">'
          + '<div><div class="succ-host-id">' + escHtml(h.hostId) + '</div>'
          + '<div class="succ-host-label">' + escHtml(h.label || '设备') + '</div></div>'
          + '<a class="btn btn-secondary" style="text-decoration:none;height:30px;padding:0 12px;font-size:12px;display:inline-flex;align-items:center;" href="' + escHtml(url) + '">打开</a>'
          + '</div>';
      }).join('');
    }

    function escHtml(str) {
      return String(str == null ? '' : str).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    function emitAuthSuccess(payload, rawPassword) {
      lastSuccessPayload = payload;
      // 独立浏览器访问：将登录密码仅保存在当前标签页 sessionStorage（不落盘、不上报），
      // 跳转到「我的设备」点击任意主机时由宿主机 E2EE shim 自动完成零知识握手配对，无需二次输密码
      if (!CFG.embed) {
        try {
          if (typeof rawPassword === 'string' && rawPassword.length > 0) {
            sessionStorage.setItem('dsh_hub_web_pw_v1', rawPassword);
          }
        } catch {}
        window.location.href = CFG.nextPath || '/devices';
        return;
      }
      $('auth-main').classList.add('hidden');
      $('success-panel').classList.add('show');
      $('succ-email').textContent = '当前账号：' + payload.email + (payload.hostId ? '（本机：' + payload.hostId + '）' : '');
      $('succ-url').textContent = payload.publicUrl;
      renderSuccessHosts(payload.hosts || []);
      $('succ-note').textContent = payload.deviceCreated
        ? '已自动将本机加入账号设备列表并同步账号密码，正在刷新链接与二维码（不影响其他在线设备）。'
        : '已登录中转账号并同步账号密码，正在刷新链接与二维码（不影响其他在线设备）。';
      if (CFG.embed && CFG.targetOrigin && window.parent && window.parent !== window) {
        window.parent.postMessage(payload, CFG.targetOrigin);
      } else {
        $('btn-resync').style.display = 'none';
      }
      notifyHeight();
    }

    $('btn-resync').addEventListener('click', () => {
      if (lastSuccessPayload && CFG.targetOrigin && window.parent && window.parent !== window) {
        window.parent.postMessage(lastSuccessPayload, CFG.targetOrigin);
      }
    });

    tabs.forEach((btn) => btn.addEventListener('click', () => setMode(btn.dataset.mode)));
    fEmail.addEventListener('input', updateSlugPreview);
    fPassword.addEventListener('input', updatePasswordRules);
    fConfirm.addEventListener('input', updatePasswordRules);

    btnSendCode.addEventListener('click', async () => {
      clearMsg();
      const email = fEmail.value.trim();
      if (!email || !email.includes('@')) {
        showMsg('请先输入有效的电子邮箱地址');
        return;
      }
      btnSendCode.disabled = true;
      btnSendCode.textContent = '发送中…';
      try {
        const res = await fetch('/api/auth/send-code', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email, purpose: mode === 'reset' ? 'reset' : 'register' }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.ok) {
          btnSendCode.disabled = false;
          btnSendCode.textContent = '发送验证码';
          if (data.retryAfterSec) startCooldown(data.retryAfterSec);
          showMsg(data.message || data.error || '发送验证码失败');
          return;
        }
        startCooldown(data.cooldownSec || 60);
        showMsg('验证码已发送至 ' + email + '（10 分钟内有效，如未收到请检查垃圾邮件箱）', 'ok');
      } catch (err) {
        btnSendCode.disabled = false;
        btnSendCode.textContent = '发送验证码';
        showMsg('网络请求失败：' + String(err && err.message || err));
      }
    });

    $('auth-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      clearMsg();
      const email = fEmail.value.trim();
      const password = fPassword.value;
      const confirmPassword = fConfirm.value;
      const code = fCode.value.trim();

      if (!email || !email.includes('@')) {
        showMsg('请输入有效的电子邮箱地址');
        return;
      }
      if (mode !== 'login') {
        if (!code || code.length < 6) {
          showMsg('请输入 6 位邮箱验证码');
          return;
        }
        if (password.length < 9) {
          showMsg('密码长度至少为 9 位');
          return;
        }
        if (!/[a-zA-Z]/.test(password) || !/[0-9]/.test(password)) {
          showMsg('密码必须同时包含字母和数字');
          return;
        }
        if (password !== confirmPassword) {
          showMsg('两次输入的密码不一致');
          return;
        }
      } else if (!password) {
        showMsg('请输入登录密码');
        return;
      }
      if (CFG.sitekey && !tsToken) {
        showMsg('请先完成 Cloudflare 人机验证');
        return;
      }

      const endpoint = mode === 'register'
        ? '/api/auth/register'
        : (mode === 'reset' ? '/api/auth/reset-password' : '/api/auth/login');
      const enrollPayload = CFG.embed
        ? { registerDevice: true, deviceKey: CFG.deviceKey || '', deviceLabel: CFG.deviceLabel || '' }
        : {};
      const body = mode === 'login'
        ? { email, password, turnstileToken: tsToken, ...enrollPayload }
        : { email, code, password, confirmPassword, turnstileToken: tsToken, ...enrollPayload };

      btnSubmit.disabled = true;
      const prevText = btnSubmit.textContent;
      btnSubmit.textContent = '提交中…';
      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.ok || !data.user) {
          resetTurnstile();
          showMsg(data.message || data.error || '操作失败，请重试');
          return;
        }
        // 插件内嵌模式仅通过受限 targetOrigin 的本地 postMessage 将账号密码同步给本机宿主机（中转服务器永不落盘明文密码）
        emitAuthSuccess({
          type: 'dsh-hub-auth-success',
          email: data.user.email,
          slug: data.user.slug,
          hostId: data.user.hostId,
          deviceLabel: data.user.deviceLabel || '',
          deviceCreated: Boolean(data.user.deviceCreated),
          agentSecret: data.user.agentSecret || null,
          agentSecretIssued: Boolean(data.user.agentSecretIssued),
          ...(CFG.embed && password ? { password } : {}),
          publicUrl: data.user.publicUrl,
          accountUrl: data.user.accountUrl || null,
          hosts: Array.isArray(data.user.hosts) ? data.user.hosts : [],
          gatewayUrl: data.user.gatewayUrl || CFG.publicUrl || window.location.origin,
        }, password);
      } catch (err) {
        resetTurnstile();
        showMsg('请求失败：' + String(err && err.message || err));
      } finally {
        btnSubmit.disabled = false;
        btnSubmit.textContent = prevText;
      }
    });

    setMode(mode);
    mountTurnstile();
    if (window.ResizeObserver) {
      new ResizeObserver(notifyHeight).observe(document.body);
    }
  </script>
</body>
</html>`
}

export function renderAdminPage({ publicUrl = '', authenticated = false } = {}) {
  const cfg = safeJsonForScript({
    publicUrl: String(publicUrl || '').replace(/\/+$/, ''),
    authenticated: Boolean(authenticated),
  })

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>DSH 自建中转站 · 管理面板</title>
  <style>
    :root {
      --bg: #0b101b;
      --panel: #131b2b;
      --panel-2: #0f1624;
      --border: #24314a;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #3b82f6;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    }
    .login-shell {
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
    }
    .login-card {
      width: 100%;
      max-width: 390px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 26px;
      box-shadow: 0 20px 55px rgba(0,0,0,0.4);
    }
    .login-card h1 { margin: 0 0 8px; font-size: 19px; }
    .login-card p { margin: 0 0 18px; font-size: 13px; color: var(--muted); line-height: 1.55; }
    input[type="password"], input[type="search"] {
      width: 100%;
      height: 40px;
      padding: 0 12px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--panel-2);
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    input:focus { border-color: var(--accent); }
    .btn {
      height: 36px;
      padding: 0 13px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel-2);
      color: var(--text);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #fff;
    }
    .btn-danger {
      background: rgba(239,68,68,0.12);
      border-color: rgba(239,68,68,0.4);
      color: #fca5a5;
    }
    .btn-ok {
      background: rgba(34,197,94,0.12);
      border-color: rgba(34,197,94,0.4);
      color: #86efac;
    }
    .btn-sm { height: 28px; padding: 0 9px; font-size: 11.5px; }
    .app {
      max-width: 1420px;
      margin: 0 auto;
      padding: 20px 20px 44px;
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 18px;
    }
    .topbar-left h1 { margin: 0 0 4px; font-size: 20px; }
    .topbar-left .meta { font-size: 12.5px; color: var(--muted); }
    .topbar-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .kpis {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }
    .kpi {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 16px;
    }
    .kpi-label { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
    .kpi-val { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }
    .kpi-sub { font-size: 11.5px; color: var(--muted); margin-top: 4px; }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 12px;
    }
    .toolbar input[type="search"] { max-width: 340px; height: 36px; font-size: 13px; }
    .chips { display: flex; gap: 6px; }
    .chip {
      height: 32px;
      padding: 0 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--muted);
      font-size: 12px;
      cursor: pointer;
    }
    .chip.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 13px;
      overflow: hidden;
      margin-bottom: 18px;
    }
    .card-hd {
      padding: 13px 16px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-weight: 700;
      font-size: 14px;
    }
    .table-wrap { overflow-x: auto; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    th, td {
      padding: 11px 12px;
      text-align: left;
      border-bottom: 1px solid rgba(36,49,74,0.7);
      vertical-align: top;
    }
    th {
      color: var(--muted);
      font-weight: 600;
      background: var(--panel-2);
      white-space: nowrap;
    }
    tr:hover td { background: rgba(59,130,246,0.04); }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
    }
    .badge-on { background: rgba(34,197,94,0.14); color: #86efac; border: 1px solid rgba(34,197,94,0.35); }
    .badge-off { background: rgba(148,163,184,0.12); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.28); }
    .badge-ban { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.38); }
    .muted { color: var(--muted); }
    .small { font-size: 11.5px; }
    .ip-tag {
      display: inline-block;
      margin: 2px 4px 2px 0;
      padding: 1px 6px;
      border-radius: 5px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      font-size: 11px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .actions { display: flex; flex-wrap: wrap; gap: 5px; }
    .events {
      max-height: 290px;
      overflow-y: auto;
      padding: 10px 14px;
      font-size: 12px;
    }
    .ev-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      padding: 6px 0;
      border-bottom: 1px dashed rgba(36,49,74,0.65);
    }
    .ev-row:last-child { border-bottom: 0; }
    .modal-bg {
      position: fixed;
      inset: 0;
      background: rgba(0,0,0,0.65);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 16px;
      z-index: 99;
    }
    .modal-bg.show { display: flex; }
    .modal {
      width: 100%;
      max-width: 760px;
      max-height: 86vh;
      overflow: auto;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px 20px;
    }
    .hidden { display: none !important; }
    a.link { color: #60a5fa; text-decoration: none; }
    a.link:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <div id="login-view" class="login-shell ${authenticated ? 'hidden' : ''}">
    <form id="admin-login-form" class="login-card">
      <h1>DSH 中转站管理面板</h1>
      <p>请输入管理员密码查看用户流量记录、在线设备数、连接 IP 与使用时长统计。</p>
      <input id="admin-pw" type="password" placeholder="管理员密码" autocomplete="current-password" required>
      <button type="submit" class="btn btn-primary" style="width:100%;height:40px;margin-top:12px;">登录管理面板</button>
      <div id="login-err" style="color:#fca5a5;font-size:12.5px;margin-top:10px;display:none;"></div>
    </form>
  </div>

  <div id="app-view" class="app ${authenticated ? '' : 'hidden'}">
    <div class="topbar">
      <div class="topbar-left">
        <h1>DSH 自建中转站管理面板</h1>
        <div class="meta">服务地址：<span class="mono">${escapeHtml(publicUrl || '')}</span> · 最近刷新：<span id="last-sync">-</span></div>
      </div>
      <div class="topbar-actions">
        <a class="btn" href="/auth" target="_blank" style="display:inline-flex;align-items:center;text-decoration:none;">用户注册/登录页</a>
        <button id="btn-auto" type="button" class="btn btn-ok">自动刷新：开 (5s)</button>
        <button id="btn-refresh" type="button" class="btn">立即刷新</button>
        <button id="btn-logout" type="button" class="btn btn-danger">退出登录</button>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">注册用户数</div><div id="k-users" class="kpi-val">0</div><div class="kpi-sub">独立邮箱账号</div></div>
      <div class="kpi"><div class="kpi-label">当前在线主机</div><div id="k-hosts" class="kpi-val">0</div><div class="kpi-sub">已连入中转网关的 DSH 主机</div></div>
      <div class="kpi"><div class="kpi-label">当前连接设备总数</div><div id="k-devices" class="kpi-val">0</div><div id="k-devices-sub" class="kpi-sub">主机 0 · 客户端 0</div></div>
      <div class="kpi"><div class="kpi-label">累计转发流量</div><div id="k-bytes" class="kpi-val">0 B</div><div id="k-bytes-sub" class="kpi-sub">上行 0 B · 下行 0 B</div></div>
      <div class="kpi"><div class="kpi-label">累计转发请求</div><div id="k-reqs" class="kpi-val">0</div><div class="kpi-sub">HTTP / SSE 请求总计</div></div>
    </div>

    <div class="toolbar">
      <input id="q" type="search" placeholder="搜索邮箱、前缀路径、主机/客户端 IP…">
      <div class="chips">
        <button type="button" class="chip active" data-filter="all">全部用户</button>
        <button type="button" class="chip" data-filter="online">仅看在线</button>
        <button type="button" class="chip" data-filter="disabled">已禁用</button>
      </div>
    </div>

    <div class="card">
      <div class="card-hd">
        <span>用户列表与流量 / 设备 / IP / 使用时间监控</span>
        <span id="table-count" class="muted small">0 位用户</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>账号与分配地址</th>
              <th>状态</th>
              <th>连接设备数</th>
              <th>流量使用记录</th>
              <th>连接 IP 地址</th>
              <th>使用时间记录</th>
              <th>管理操作</th>
            </tr>
          </thead>
          <tbody id="user-tbody">
            <tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">加载中…</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-hd">
        <span>最近认证与连接事件日志</span>
        <span class="muted small">最新 60 条</span>
      </div>
      <div id="events-box" class="events"></div>
    </div>
  </div>

  <div id="detail-modal" class="modal-bg">
    <div class="modal">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <strong id="modal-title" style="font-size:15px;">用户连接详情</strong>
        <button id="modal-close" type="button" class="btn btn-sm">关闭</button>
      </div>
      <div id="modal-body"></div>
    </div>
  </div>

  <script>
    const CFG = ${cfg};
    let overview = null;
    let filterMode = 'all';
    let autoRefresh = true;
    let timer = null;

    const $ = (id) => document.getElementById(id);
    const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

    function fmtBytes(n) {
      n = Number(n || 0);
      if (n < 1024) return n + ' B';
      const units = ['KB', 'MB', 'GB', 'TB'];
      let i = -1;
      while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
      return n.toFixed(n >= 100 ? 0 : (n >= 10 ? 1 : 2)) + ' ' + units[i];
    }

    function fmtDuration(ms) {
      ms = Math.max(0, Number(ms || 0));
      const sec = Math.floor(ms / 1000);
      if (sec < 60) return sec + ' 秒';
      const min = Math.floor(sec / 60);
      if (min < 60) return min + ' 分 ' + (sec % 60) + ' 秒';
      const hr = Math.floor(min / 60);
      if (hr < 24) return hr + ' 小时 ' + (min % 60) + ' 分';
      const day = Math.floor(hr / 24);
      return day + ' 天 ' + (hr % 24) + ' 小时';
    }

    function fmtTime(ts) {
      if (!ts) return '-';
      const d = new Date(ts);
      const pad = (x) => String(x).padStart(2, '0');
      return d.getFullYear() + '-' + pad(d.getMonth()+1) + '-' + pad(d.getDate())
        + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }

    function renderUsers() {
      if (!overview) return;
      const q = ($('q').value || '').trim().toLowerCase();
      const rows = (overview.users || []).filter((u) => {
        if (filterMode === 'online' && !u.online) return false;
        if (filterMode === 'disabled' && !u.disabled) return false;
        if (!q) return true;
        const hay = [
          u.email, u.slug, u.assignedUrl, u.lastHostIp, u.lastLoginIp,
          ...(u.activeHostIps || []), ...(u.activeClientIps || []),
          ...(u.recentClientIps || []).map((x) => x.ip),
        ].join(' ').toLowerCase();
        return hay.includes(q);
      });
      $('table-count').textContent = rows.length + ' / ' + (overview.users || []).length + ' 位用户';
      const tbody = $('user-tbody');
      if (rows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">暂无匹配的用户记录</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map((u) => {
        const statusBadge = u.disabled
          ? '<span class="badge badge-ban">已禁用</span>'
          : (u.online ? '<span class="badge badge-on">● 在线</span>' : '<span class="badge badge-off">离线</span>');
        const hostIps = (u.activeHostIps && u.activeHostIps.length ? u.activeHostIps : (u.lastHostIp ? [u.lastHostIp] : []));
        const clientIps = (u.activeClientIps && u.activeClientIps.length ? u.activeClientIps : (u.recentClientIps || []).slice(0, 3).map((x) => x.ip));
        const ipHtml = [
          hostIps.length ? '<div><span class="muted small">主机：</span>' + hostIps.map((ip) => '<span class="ip-tag">' + esc(ip) + '</span>').join('') + '</div>' : '',
          clientIps.length ? '<div><span class="muted small">客户端：</span>' + clientIps.map((ip) => '<span class="ip-tag">' + esc(ip) + '</span>').join('') + '</div>' : '',
          (!hostIps.length && !clientIps.length && u.lastLoginIp) ? '<div class="muted small">登录 IP：<span class="ip-tag">' + esc(u.lastLoginIp) + '</span></div>' : '',
        ].join('') || '<span class="muted">-</span>';

        const canManage = !String(u.email || '').startsWith('(');
        return '<tr>'
          + '<td><div style="font-weight:600;">' + esc(u.email) + '</div>'
          + '<div class="small mono"><a class="link" href="' + esc(u.assignedUrl) + '" target="_blank">' + esc(u.assignedUrl) + '</a></div>'
          + (u.createdAt ? '<div class="muted small">注册于 ' + esc(fmtTime(u.createdAt)) + '</div>' : '')
          + '</td>'
          + '<td>' + statusBadge + '</td>'
          + '<td><div><strong>' + u.activeDevicesTotal + '</strong> 台活跃</div>'
          + '<div class="muted small">主机 ' + u.hostDeviceCount + '（通道 ' + u.agentConns + '）</div>'
          + '<div class="muted small">客户端 WS ' + u.clientDeviceCount + '</div></td>'
          + '<td><div><strong>' + fmtBytes(u.bytesTotal) + '</strong></div>'
          + '<div class="muted small">↑ ' + fmtBytes(u.bytesUp) + ' / ↓ ' + fmtBytes(u.bytesDown) + '</div>'
          + '<div class="muted small">请求 ' + u.requests + ' · WS会话 ' + u.wsSessionsTotal + '</div></td>'
          + '<td>' + ipHtml + '</td>'
          + '<td><div>累计：<strong>' + fmtDuration(u.onlineMsTotal) + '</strong></div>'
          + (u.online ? '<div class="small" style="color:#86efac;">本次：' + fmtDuration(u.liveOnlineMs) + '</div>' : '')
          + '<div class="muted small">最近活跃：' + fmtTime(u.lastActiveAt) + '</div></td>'
          + '<td><div class="actions">'
          + '<button class="btn btn-sm" onclick="openDetail(\\'' + esc(u.slug) + '\\')">详情</button>'
          + (u.online ? '<button class="btn btn-sm btn-danger" onclick="kickUser(\\'' + esc(u.slug) + '\\')">踢下线</button>' : '')
          + (canManage ? '<button class="btn btn-sm ' + (u.disabled ? 'btn-ok' : 'btn-danger') + '" onclick="toggleUser(\\'' + esc(u.slug) + '\\',' + (!u.disabled) + ')">' + (u.disabled ? '启用' : '禁用') + '</button>' : '')
          + '</div></td>'
          + '</tr>';
      }).join('');
    }

    function renderEvents() {
      const box = $('events-box');
      const list = overview?.events || [];
      if (!list.length) {
        box.innerHTML = '<div class="muted">暂无事件记录</div>';
        return;
      }
      const labels = {
        user_registered: '新用户注册',
        user_login: '用户登录',
        password_reset: '找回重置密码',
        agent_secret_rotated: '轮换通道密钥',
        email_code_sent: '发送邮箱验证码',
        host_online: '主机上线',
        host_offline: '主机下线',
        user_disabled: '管理员禁用账号',
        user_enabled: '管理员启用账号',
        admin_kick: '管理员踢下线',
      };
      box.innerHTML = list.map((ev) => {
        const extra = [
          ev.email ? '邮箱=' + ev.email : '',
          ev.slug ? '路径=/' + ev.slug : '',
          ev.ip ? 'IP=' + ev.ip : '',
          ev.durationMs ? '时长=' + fmtDuration(ev.durationMs) : '',
        ].filter(Boolean).join(' · ');
        return '<div class="ev-row"><span class="muted mono">' + esc(fmtTime(ev.ts)) + '</span>'
          + '<span style="font-weight:600;color:#93c5fd;">' + esc(labels[ev.type] || ev.type) + '</span>'
          + '<span>' + esc(extra) + '</span></div>';
      }).join('');
    }

    window.openDetail = function(slug) {
      const u = (overview?.users || []).find((x) => x.slug === slug);
      if (!u) return;
      $('modal-title').textContent = u.email + '（/' + u.slug + '）使用明细';
      const hostIps = (u.recentHostIps || []).map((x) => '<span class="ip-tag">' + esc(x.ip) + ' (' + x.count + '次 · ' + esc(fmtTime(x.lastSeenAt)) + ')</span>').join('') || '<span class="muted">无</span>';
      const clientIps = (u.recentClientIps || []).map((x) => '<span class="ip-tag">' + esc(x.ip) + ' (' + x.count + '次 · ' + esc(fmtTime(x.lastSeenAt)) + ')</span>').join('') || '<span class="muted">无</span>';
      const sessRows = (u.sessions || []).map((s) =>
        '<tr><td>' + (s.type === 'host' ? '主机通道' : '客户端WS') + '</td>'
        + '<td class="mono">' + esc(s.ip || '-') + '</td>'
        + '<td class="mono">' + esc(fmtTime(s.startedAt)) + '</td>'
        + '<td class="mono">' + esc(fmtTime(s.endedAt)) + '</td>'
        + '<td>' + fmtDuration(s.durationMs) + '</td></tr>'
      ).join('') || '<tr><td colspan="5" class="muted" style="text-align:center;">暂无历史会话记录</td></tr>';
      $('modal-body').innerHTML =
        '<div style="margin-bottom:12px;"><strong>历史主机 IP：</strong><div style="margin-top:6px;">' + hostIps + '</div></div>'
        + '<div style="margin-bottom:14px;"><strong>历史客户端 IP：</strong><div style="margin-top:6px;">' + clientIps + '</div></div>'
        + '<div><strong>使用时间与会话历史（最近 40 条）：</strong>'
        + '<table style="margin-top:8px;"><thead><tr><th>类型</th><th>IP</th><th>开始时间</th><th>结束时间</th><th>时长</th></tr></thead><tbody>' + sessRows + '</tbody></table></div>';
      $('detail-modal').classList.add('show');
    };

    window.toggleUser = async function(slug, disabled) {
      if (!confirm((disabled ? '确认禁用账号 /' : '确认启用账号 /') + slug + ' 吗？')) return;
      await fetch('/api/admin/user/toggle', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ slug, disabled }),
      });
      await fetchOverview();
    };

    window.kickUser = async function(slug) {
      if (!confirm('确认强制断开 /' + slug + ' 的所有当前连接吗？')) return;
      await fetch('/api/admin/user/kick', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ slug }),
      });
      await fetchOverview();
    };

    async function fetchOverview() {
      try {
        const res = await fetch('/api/admin/overview', { cache: 'no-store' });
        if (res.status === 401) {
          $('app-view').classList.add('hidden');
          $('login-view').classList.remove('hidden');
          stopAuto();
          return;
        }
        const data = await res.json();
        if (!res.ok) return;
        overview = data;
        const s = data.summary || {};
        $('k-users').textContent = s.totalUsers ?? 0;
        $('k-hosts').textContent = s.onlineHosts ?? 0;
        $('k-devices').textContent = s.activeDevicesTotal ?? 0;
        $('k-devices-sub').textContent = '主机 ' + (s.activeHostDevices ?? 0) + ' · 客户端 ' + (s.activeClientDevices ?? 0);
        $('k-bytes').textContent = fmtBytes(s.totalBytes ?? 0);
        $('k-bytes-sub').textContent = '上行 ' + fmtBytes(s.totalBytesUp ?? 0) + ' · 下行 ' + fmtBytes(s.totalBytesDown ?? 0);
        $('k-reqs').textContent = s.totalRequests ?? 0;
        $('last-sync').textContent = fmtTime(data.generatedAt);
        renderUsers();
        renderEvents();
      } catch {}
    }

    function startAuto() {
      stopAuto();
      if (!autoRefresh) return;
      timer = setInterval(fetchOverview, 5000);
    }
    function stopAuto() {
      if (timer) { clearInterval(timer); timer = null; }
    }

    $('admin-login-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const errEl = $('login-err');
      errEl.style.display = 'none';
      const password = $('admin-pw').value;
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        errEl.textContent = data.message || '管理员密码错误';
        errEl.style.display = 'block';
        return;
      }
      $('admin-pw').value = '';
      $('login-view').classList.add('hidden');
      $('app-view').classList.remove('hidden');
      await fetchOverview();
      startAuto();
    });

    $('btn-logout').addEventListener('click', async () => {
      await fetch('/api/admin/logout', { method: 'POST' });
      stopAuto();
      $('app-view').classList.add('hidden');
      $('login-view').classList.remove('hidden');
    });
    $('btn-refresh').addEventListener('click', fetchOverview);
    $('btn-auto').addEventListener('click', () => {
      autoRefresh = !autoRefresh;
      const b = $('btn-auto');
      b.textContent = autoRefresh ? '自动刷新：开 (5s)' : '自动刷新：关';
      b.className = 'btn ' + (autoRefresh ? 'btn-ok' : '');
      if (autoRefresh) startAuto(); else stopAuto();
    });
    $('q').addEventListener('input', renderUsers);
    document.querySelectorAll('.chip').forEach((c) => c.addEventListener('click', () => {
      filterMode = c.dataset.filter;
      document.querySelectorAll('.chip').forEach((x) => x.classList.toggle('active', x === c));
      renderUsers();
    }));
    $('modal-close').addEventListener('click', () => $('detail-modal').classList.remove('show'));
    $('detail-modal').addEventListener('click', (ev) => {
      if (ev.target === $('detail-modal')) $('detail-modal').classList.remove('show');
    });

    if (CFG.authenticated) {
      fetchOverview();
      startAuto();
    }
  </script>
</body>
</html>`
}

/**
 * 我的设备（多主机）页面：登录后列出该账号下所有宿主机，点击即可跳转到对应设备的网页登录入口。
 * 页面本身不含任何密钥；新增 / 轮换设备时下发的一次性 agentSecret 只在当次响应中出现。
 */
export function renderDevicesPage({ email = '', accountSlug = '', hosts = [], publicUrl = '', randomSlug = false } = {}) {
  const cfg = safeJsonForScript({
    email: String(email || ''),
    accountSlug: String(accountSlug || ''),
    hosts: Array.isArray(hosts) ? hosts : [],
    publicUrl: String(publicUrl || '').replace(/\/+$/, ''),
    randomSlug: Boolean(randomSlug),
  })

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>我的设备 · QuayRemote</title>
<style>
  :root {
    --bg: #0b101b; --panel: #131b2b; --panel-2: #0f1624; --border: #24314a;
    --text: #f1f5f9; --muted: #94a3b8; --accent: #3b82f6; --ok: #34d399; --warn: #fbbf24; --danger: #f87171;
  }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; background: radial-gradient(1200px 600px at 50% -10%, #16233b 0%, var(--bg) 55%); color: var(--text); font-family: system-ui, -apple-system, "Segoe UI", "Noto Sans SC", sans-serif; padding: 28px 16px 48px; }
  .wrap { width: 100%; max-width: 880px; margin: 0 auto; }
  .topbar { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; flex-wrap: wrap; margin-bottom: 6px; }
  h1 { font-size: 19px; margin: 0 0 6px; letter-spacing: .2px; }
  .brand-badge { display: inline-block; font-size: 11px; padding: 3px 8px; border-radius: 999px; border: 1px solid #1e3a8a; color: #93c5fd; background: #0f1d33; vertical-align: middle; margin-left: 8px; }
  .sub { color: var(--muted); font-size: 13px; line-height: 1.7; margin: 0 0 18px; }
  .who { font-size: 12.5px; color: var(--muted); }
  .summary { display: flex; gap: 10px; flex-wrap: wrap; margin: 0 0 16px; }
  .kpi { flex: 1 1 150px; border: 1px solid var(--border); background: var(--panel); border-radius: 12px; padding: 12px 14px; }
  .kpi-num { font-size: 22px; font-weight: 700; }
  .kpi-label { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 0 0 14px; }
  input[type="text"] { height: 36px; padding: 0 12px; border-radius: 9px; border: 1px solid var(--border); background: var(--panel-2); color: var(--text); font-size: 13px; outline: none; min-width: 200px; }
  input[type="text"]:focus { border-color: #3b82f6; }
  .btn { height: 36px; padding: 0 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--panel-2); color: var(--text); font-size: 13px; cursor: pointer; }
  .btn:hover { border-color: #3b82f6; }
  .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  .btn-ghost { background: transparent; }
  .btn-danger { color: var(--danger); border-color: #7f1d1d; }
  .grid { display: grid; gap: 10px; }
  .host { border: 1px solid var(--border); background: var(--panel); border-radius: 14px; padding: 14px; display: grid; gap: 10px; }
  .host-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .dot { width: 8px; height: 8px; border-radius: 999px; background: #475569; box-shadow: 0 0 0 3px rgba(71,85,105,.18); }
  .dot.online { background: var(--ok); box-shadow: 0 0 0 3px rgba(52,211,153,.18); }
  .host-label { font-size: 14px; font-weight: 600; }
  .host-id { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--muted); }
  .state { font-size: 12px; color: var(--muted); margin-left: auto; }
  .state.online { color: var(--ok); }
  .host-url { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #93c5fd; word-break: break-all; }
  .host-actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .host-actions a.btn { text-decoration: none; display: inline-flex; align-items: center; }
  .msg { margin-top: 14px; font-size: 12.5px; line-height: 1.6; color: var(--warn); min-height: 18px; }
  .secret { margin-top: 14px; border: 1px solid #1e3a8a; background: #0f1d33; border-radius: 12px; padding: 14px; display: none; }
  .secret.show { display: block; }
  .secret-title { font-size: 13px; font-weight: 700; color: #93c5fd; margin-bottom: 6px; }
  .secret code { display: block; margin: 8px 0; padding: 10px; border-radius: 8px; background: #0b1220; border: 1px solid #1e3a8a; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; color: #e2e8f0; }
  .secret p { margin: 0; font-size: 12px; color: var(--muted); line-height: 1.65; }
  .empty { border: 1px dashed var(--border); border-radius: 14px; padding: 22px; text-align: center; color: var(--muted); font-size: 13px; }
  .foot { margin-top: 22px; font-size: 12px; color: var(--muted); line-height: 1.7; }
  a { color: #93c5fd; }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div>
      <h1>我的设备<span class="brand-badge">多主机隧道</span></h1>
      <div class="who">当前账号：<span id="who">—</span></div>
    </div>
    <button id="btn-logout" class="btn btn-ghost" type="button">退出登录</button>
  </div>
  <p class="sub">同一账号可同时远控多台设备。在任意电脑的 DSH 插件「持久连接」中登录本账号，系统会自动把该设备加入此列表（互不顶号）；网页登录后点「进入远控」自动完成端到端加密解锁，无需二次输入密码。</p>

  <div class="summary">
    <div class="kpi"><div class="kpi-num" id="kpi-total">0</div><div class="kpi-label">已绑定设备</div></div>
    <div class="kpi"><div class="kpi-num" id="kpi-online">0</div><div class="kpi-label">当前在线</div></div>
    <div class="kpi"><div class="kpi-num" id="kpi-slug" style="font-size:14px;word-break:break-all;">—</div><div class="kpi-label">账号路径</div></div>
  </div>

  <div class="toolbar">
    <input id="new-label" type="text" maxlength="40" placeholder="新设备名称，例如：客厅主机">
    <button id="btn-create" class="btn btn-primary" type="button">新增设备</button>
    <button id="btn-refresh" class="btn" type="button">刷新状态</button>
  </div>

  <div id="grid" class="grid"></div>

  <div id="secret-box" class="secret">
    <div class="secret-title">一次性通道密钥（只显示这一次）</div>
    <code id="secret-value"></code>
    <p>请立刻填入宿主机 Agent 的 <strong>DSH_GATEWAY_SECRET</strong>。服务端只保存 SHA-256 哈希，关闭本提示后无法再次查看；泄露后请立即在对应设备上轮换。</p>
    <div style="margin-top:10px;"><button id="btn-copy-secret" class="btn" type="button">复制密钥</button></div>
  </div>

  <div id="msg" class="msg"></div>

  <div class="foot">
    宿主机启动示例：<br>
    <code>DSH_GATEWAY_URL=${publicUrl || 'https://quaybot.cc.cd'} DSH_GATEWAY_HOST_ID=&lt;设备 ID&gt; DSH_GATEWAY_SECRET=&lt;通道密钥&gt; node src/gateway-agent.mjs &lt;home&gt; &lt;localPort&gt;</code><br>
    账号密码与 DSH 解锁密钥完全隔离；中转服务器无法读取任何业务明文。
  </div>
</div>

<script>
  const CFG = ${cfg};
  let hosts = Array.isArray(CFG.hosts) ? CFG.hosts.slice() : [];
  let busy = false;

  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function setMsg(text, tone) {
    const el = $('msg');
    el.textContent = text || '';
    el.style.color = tone === 'ok' ? 'var(--ok)' : (tone === 'err' ? 'var(--danger)' : 'var(--warn)');
  }

  function render() {
    $('who').textContent = CFG.email || '—';
    $('kpi-total').textContent = String(hosts.length);
    $('kpi-online').textContent = String(hosts.filter((h) => h.online).length);
    $('kpi-slug').textContent = CFG.accountSlug ? ('/' + CFG.accountSlug) : (CFG.publicUrl ? CFG.publicUrl.replace(/^https?:\\/\\//, '') : '—');

    const grid = $('grid');
    if (!hosts.length) {
      grid.innerHTML = '<div class="empty">还没有绑定设备。填写名称后点「新增设备」，把一次性密钥填进宿主机 Agent 即可上线。</div>';
      return;
    }
    grid.innerHTML = hosts.map((h) => {
      const url = h.entryUrl || h.publicUrl || ('/' + h.hostId);
      return '<div class="host">'
        + '<div class="host-head">'
        + '<span class="dot ' + (h.online ? 'online' : '') + '"></span>'
        + '<span class="host-label">' + esc(h.label || '设备') + '</span>'
        + '<span class="host-id">' + esc(h.hostId) + '</span>'
        + '<span class="state ' + (h.online ? 'online' : '') + '">' + (h.online ? '在线' : '离线') + '</span>'
        + '</div>'
        + '<div class="host-url">' + esc(url) + '</div>'
        + '<div class="host-actions">'
        + '<a class="btn btn-primary" href="' + esc(url) + '">进入远控</a>'
        + '<button class="btn" type="button" data-act="copy" data-url="' + esc(url) + '">复制链接</button>'
        + '<button class="btn" type="button" data-act="rename" data-host="' + esc(h.hostId) + '" data-label="' + esc(h.label || '') + '">改名</button>'
        + '<button class="btn" type="button" data-act="rotate" data-host="' + esc(h.hostId) + '">轮换密钥</button>'
        + '<button class="btn btn-danger" type="button" data-act="revoke" data-host="' + esc(h.hostId) + '">移除</button>'
        + '</div>'
        + '</div>';
    }).join('');
  }

  async function api(path, options) {
    const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, options || {}));
    let data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok || data.ok === false) {
      const err = new Error(data.message || data.error || ('HTTP ' + res.status));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function refresh(silent) {
    if (busy) return;
    busy = true;
    try {
      const data = await api('/api/account/hosts');
      hosts = data.hosts || [];
      render();
      if (!silent) setMsg('');
    } catch (err) {
      if (err.status === 401) { window.location.href = '/auth?next=/devices'; return; }
      if (!silent) setMsg('刷新失败：' + err.message, 'err');
    } finally {
      busy = false;
    }
  }

  function showSecret(hostId, secret) {
    $('secret-value').textContent = 'DSH_GATEWAY_HOST_ID=' + hostId + '\\nDSH_GATEWAY_SECRET=' + secret;
    $('secret-box').classList.add('show');
    $('secret-box').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  async function createHost() {
    const label = ($('new-label').value || '').trim();
    const btn = $('btn-create');
    btn.disabled = true;
    btn.textContent = '创建中…';
    try {
      const data = await api('/api/account/hosts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ label }),
      });
      $('new-label').value = '';
      showSecret(data.host.hostId, data.agentSecret);
      setMsg('设备已创建，请把一次性密钥填入宿主机 Agent。', 'ok');
      await refresh(true);
    } catch (err) {
      setMsg('新增失败：' + err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '新增设备';
    }
  }

  async function rotateHost(hostId) {
    if (!window.confirm('轮换后旧密钥立即失效，该设备需要重新配置。继续？')) return;
    try {
      const data = await api('/api/account/hosts/rotate', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ hostId }),
      });
      showSecret(data.hostId, data.agentSecret);
      setMsg('已轮换密钥，旧连接已断开。', 'ok');
      await refresh(true);
    } catch (err) {
      setMsg('轮换失败：' + err.message, 'err');
    }
  }

  async function renameHost(hostId, currentLabel) {
    const nextLabel = window.prompt('请输入新的设备名称（最多 40 字）：', currentLabel || '');
    if (nextLabel === null) return;
    const clean = nextLabel.trim();
    if (!clean) {
      setMsg('设备名称不能为空。', 'err');
      return;
    }
    try {
      await api('/api/account/hosts/rename', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ hostId, label: clean }),
      });
      setMsg('设备名称已更新。', 'ok');
      await refresh(true);
    } catch (err) {
      setMsg('改名失败：' + err.message, 'err');
    }
  }

  async function revokeHost(hostId) {
    if (!window.confirm('移除后该设备无法再通过本账号接入。继续？')) return;
    try {
      await api('/api/account/hosts/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ hostId }),
      });
      setMsg('设备已移除。', 'ok');
      await refresh(true);
    } catch (err) {
      setMsg('移除失败：' + err.message, 'err');
    }
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      setMsg('已复制到剪贴板。', 'ok');
    } catch (err) {
      setMsg('复制失败，请手动选择文本。', 'err');
    }
  }

  $('btn-create').addEventListener('click', createHost);
  $('btn-refresh').addEventListener('click', () => refresh(false));
  $('btn-copy-secret').addEventListener('click', () => copyText($('secret-value').textContent));
  $('btn-logout').addEventListener('click', async () => {
    try { sessionStorage.removeItem('dsh_hub_web_pw_v1'); } catch (e) {}
    try { await api('/api/account/logout', { method: 'POST' }); } catch (e) {}
    window.location.href = '/auth';
  });
  $('grid').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    if (act === 'copy') copyText(btn.dataset.url);
    else if (act === 'rename') renameHost(btn.dataset.host, btn.dataset.label);
    else if (act === 'rotate') rotateHost(btn.dataset.host);
    else if (act === 'revoke') revokeHost(btn.dataset.host);
  });

  render();
  refresh(true);
  setInterval(() => refresh(true), 5000);
</script>
</body>
</html>`
}


/**
 * 设备入口落地页：浏览器直接打开 /<账号>/remoteN 时展示。
 * 严格零知识模式下宿主机不会下发明文解锁页，因此这里只给出状态、连接地址与客户端指引，不含任何密钥。
 */
export function renderDeviceEntryPage({
  hostId = '',
  label = '设备',
  accountSlug = '',
  online = false,
  publicUrl = '',
  clientUrl = '',
  gatewayUrl = '',
} = {}) {
  const cfg = safeJsonForScript({
    hostId: String(hostId || ''),
    label: String(label || '设备'),
    accountSlug: String(accountSlug || ''),
    online: Boolean(online),
    publicUrl: String(publicUrl || ''),
    clientUrl: String(clientUrl || ''),
    gatewayUrl: String(gatewayUrl || ''),
  })

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${String(label || '设备')} · QuayRemote</title>
<style>
  :root { --bg:#0b101b; --panel:#131b2b; --panel-2:#0f1624; --border:#24314a; --text:#f1f5f9; --muted:#94a3b8; --accent:#3b82f6; --ok:#34d399; --warn:#fbbf24; }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; background: radial-gradient(1200px 600px at 50% -10%, #16233b 0%, var(--bg) 55%); color:var(--text); font-family: system-ui,-apple-system,"Segoe UI","Noto Sans SC",sans-serif; display:grid; place-items:center; padding:24px; }
  .card { width:100%; max-width:520px; background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:22px; }
  .head { display:flex; align-items:center; gap:10px; margin-bottom:6px; }
  .dot { width:9px; height:9px; border-radius:999px; background:#475569; }
  .dot.online { background:var(--ok); box-shadow:0 0 0 3px rgba(52,211,153,.18); }
  h1 { font-size:18px; margin:0; }
  .id { font-family: ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--muted); margin:2px 0 14px; word-break:break-all; }
  p { color:var(--muted); font-size:13px; line-height:1.7; margin:0 0 12px; }
  .url { font-family: ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#93c5fd; background:var(--panel-2); border:1px solid var(--border); border-radius:9px; padding:10px; word-break:break-all; }
  .actions { display:flex; gap:8px; flex-wrap:wrap; margin-top:14px; }
  .btn { height:38px; padding:0 14px; border-radius:9px; border:1px solid var(--border); background:var(--panel-2); color:var(--text); font-size:13px; cursor:pointer; text-decoration:none; display:inline-flex; align-items:center; }
  .btn:hover { border-color:var(--accent); }
  .btn-primary { background:var(--accent); border-color:var(--accent); color:#fff; font-weight:600; }
  .note { margin-top:14px; font-size:12px; color:var(--warn); line-height:1.65; }
  .back { margin-top:16px; font-size:12px; }
  a { color:#93c5fd; }
</style>
</head>
<body>
  <div class="card">
    <div class="head">
      <span class="dot ${online ? 'online' : ''}" id="dot"></span>
      <h1 id="label">${label}</h1>
    </div>
    <div class="id" id="host">${hostId}</div>
    <p id="state">${online ? '设备在线，正在等待客户端建立端到端加密通道。' : '设备当前离线；请先在宿主机上启动 DSH 与中转 Agent。'}</p>
    <div class="url" id="url">${publicUrl}</div>
    <div class="actions">
      <a id="open-client" class="btn btn-primary" href="${clientUrl || publicUrl}" style="${clientUrl ? '' : 'display:none;'}">用 DSH 客户端打开</a>
      <button id="copy" class="btn" type="button">复制连接地址</button>
      <a class="btn" href="/devices">我的设备</a>
    </div>
    <div class="note">严格零知识模式已开启：中转不会下发任何明文解锁页，浏览器无法直接登录 DSH。请用支持 E2EE v2 的 DSH 客户端打开上面的地址（客户端会在本地完成密钥绑定）。</div>
    <div class="back"><a href="/auth">切换账号</a></div>
  </div>
  <script>
    const CFG = ${cfg};
    const $ = (id) => document.getElementById(id);
    $('copy').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(CFG.publicUrl || CFG.hostId);
        $('copy').textContent = '已复制';
      } catch (e) {
        $('copy').textContent = '复制失败';
      }
    });
    if (CFG.clientUrl) {
      $('open-client').setAttribute('href', CFG.clientUrl);
      $('open-client').style.display = 'inline-flex';
    }
  </script>
</body>
</html>`
}
