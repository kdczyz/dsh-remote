/**
 * 插件内嵌登录页（/auth）—— 与 App 通道同一套账号体系
 *
 * 背景：网关曾把浏览器页面整条移除，只保留 `/api/auth/app-*`（App 凭据通道），
 * 于是插件 iframe 打开 `/auth` 只能拿到 `{"error":"missing_host"}`，持久连接永远登不上。
 * 这一页把登录 / 注册 / 找回密码做回浏览器侧，直接复用 app-* 接口：
 *   - 页面拿到的 `appGate` 是服务端按「密钥 + 客户端 IP」派生的短票据（不含 DSH_APP_LOGIN_KEY）；
 *   - 登录成功后把 hostId / agentSecret / publicUrl 通过 postMessage 交给插件。
 *
 * 参数：?embed=1&theme=dark|light&parentOrigin=...&deviceKey=...&deviceLabel=...
 */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]))
}

export function renderPluginAuthPage({
  embed = false,
  theme = 'dark',
  parentOrigin = '',
  deviceKey = '',
  deviceLabel = '',
  publicOrigin = '',
  appGate = '',
  allowRegister = true,
} = {}) {
  const cfg = {
    embed: Boolean(embed),
    theme: theme === 'light' ? 'light' : 'dark',
    parentOrigin: String(parentOrigin || ''),
    deviceKey: String(deviceKey || ''),
    deviceLabel: String(deviceLabel || ''),
    publicOrigin: String(publicOrigin || ''),
    appGate: String(appGate || ''),
    allowRegister: Boolean(allowRegister),
  }
  return `<!doctype html>
<html lang="zh-CN" data-theme="${cfg.theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DSH 中继账号 · 登录 / 注册</title>
<style>
  :root[data-theme="dark"]{--bg:#0b101b;--card:#131b2b;--card2:#0f1624;--border:#24314a;--text:#f1f5f9;--muted:#94a3b8;--accent:#3b82f6;--ok:#22c55e;--err:#ef4444}
  :root[data-theme="light"]{--bg:#f6f8fc;--card:#fff;--card2:#f2f5fa;--border:#dbe3ef;--text:#0f172a;--muted:#5b6a83;--accent:#2563eb;--ok:#15803d;--err:#dc2626}
  *{box-sizing:border-box}
  html,body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif}
  body{padding:12px}
  .wrap{max-width:520px;margin:0 auto}
  .card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px}
  h1{margin:0 0 6px;font-size:16px}
  p.sub{margin:0 0 12px;font-size:12.5px;color:var(--muted);line-height:1.6}
  .tabs{display:flex;gap:6px;margin-bottom:12px}
  .tab{flex:1;height:32px;border-radius:9px;border:1px solid var(--border);background:var(--card2);color:var(--text);font-size:12.5px;font-weight:600;cursor:pointer}
  .tab[data-active="true"]{background:var(--accent);border-color:var(--accent);color:#fff}
  label{display:block;font-size:12px;color:var(--muted);margin:9px 0 5px}
  input{width:100%;height:36px;padding:0 10px;border-radius:9px;border:1px solid var(--border);background:var(--card2);color:var(--text);font-size:13px;outline:none}
  input:focus{border-color:var(--accent)}
  .row{display:flex;gap:6px}
  .row input{flex:1;min-width:0}
  button.primary{width:100%;height:36px;margin-top:12px;border-radius:9px;border:1px solid var(--accent);background:var(--accent);color:#fff;font-size:13px;font-weight:700;cursor:pointer}
  button.primary:disabled{opacity:.6;cursor:default}
  button.ghost{height:36px;padding:0 10px;border-radius:9px;border:1px solid var(--border);background:var(--card2);color:var(--text);font-size:12.5px;font-weight:600;cursor:pointer;white-space:nowrap}
  .msg{margin-top:10px;font-size:12.5px;display:none;line-height:1.6}
  .msg.err{color:var(--err)}
  .msg.ok{color:var(--ok)}
  code{background:rgba(127,127,127,.16);padding:1px 5px;border-radius:5px;font-size:11.5px;word-break:break-all}
  .hidden{display:none!important}
  .foot{margin-top:10px;font-size:11.5px;color:var(--muted);text-align:center;line-height:1.6}
  .dev{border:1px solid var(--border);background:var(--card2);border-radius:10px;padding:10px;margin-top:8px;font-size:12px;line-height:1.7}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>DSH 中继账号</h1>
    <p class="sub">登录后为这台机器绑定固定隧道地址；业务流量走端到端加密，中继只搬运密文。</p>

    <div id="form-view">
      <div class="tabs">
        <button class="tab" id="tab-login" type="button" data-active="true">登录</button>
        <button class="tab" id="tab-register" type="button" ${cfg.allowRegister ? '' : 'disabled'}>注册</button>
        <button class="tab" id="tab-reset" type="button">找回密码</button>
      </div>
      <form id="auth-form">
        <label for="email">邮箱</label>
        <input id="email" type="email" placeholder="you@example.com" autocomplete="username" required>
        <div id="code-row" class="hidden">
          <label for="code">邮箱验证码</label>
          <div class="row">
            <input id="code" type="text" inputmode="numeric" placeholder="6 位验证码" autocomplete="one-time-code">
            <button class="ghost" id="send-code" type="button">获取验证码</button>
          </div>
        </div>
        <label for="password">密码</label>
        <input id="password" type="password" placeholder="至少 8 位" autocomplete="current-password" required>
        <div id="confirm-row" class="hidden">
          <label for="confirm">确认密码</label>
          <input id="confirm" type="password" placeholder="再次输入密码" autocomplete="new-password">
        </div>
        <button class="primary" id="submit" type="submit">登录并授权本机</button>
      </form>
      <div class="msg" id="msg"></div>
    </div>

    <div id="done-view" class="hidden">
      <div class="row" style="align-items:center;justify-content:space-between">
        <div>
          <h1 style="margin-bottom:2px">已授权</h1>
          <div style="font-size:12px;color:var(--muted)" id="done-email"></div>
        </div>
        <button class="ghost" id="logout" type="button">重新登录</button>
      </div>
      <div class="dev" id="done-device"></div>
      <div class="foot" id="done-hint"></div>
    </div>
  </div>
  <div class="foot" id="origin-foot"></div>
</div>
<script>
(function () {
  var CFG = ${JSON.stringify(cfg)};
  var $ = function (id) { return document.getElementById(id); };
  var state = { mode: 'login' };
  var elMsg = $('msg');

  function post(msg) {
    if (!CFG.embed || !window.parent || window.parent === window) return;
    try { window.parent.postMessage(msg, CFG.parentOrigin || '*'); } catch (e) {}
  }
  function reportHeight() {
    if (!CFG.embed) return;
    post({ type: 'dsh-hub-auth-resize', height: Math.ceil(document.documentElement.scrollHeight || 0) });
  }
  function say(text, kind) {
    elMsg.textContent = text || '';
    elMsg.className = 'msg' + (kind ? ' ' + kind : '');
    elMsg.style.display = text ? 'block' : 'none';
    reportHeight();
  }
  function api(path, options) {
    var opts = options || {};
    var headers = {};
    if (CFG.appGate) headers['x-quaybot-app-gate'] = CFG.appGate;
    if (opts.body) headers['content-type'] = 'application/json';
    return fetch(path, {
      method: opts.method || (opts.body ? 'POST' : 'GET'),
      headers: headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      credentials: 'same-origin',
      cache: 'no-store',
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (body) {
        if (!res.ok || body.ok === false) {
          var err = new Error(body.message || body.error || ('HTTP ' + res.status));
          err.body = body;
          throw err;
        }
        return body;
      });
    });
  }

  function setMode(mode) {
    state.mode = mode;
    $('tab-login').dataset.active = mode === 'login' ? 'true' : 'false';
    $('tab-register').dataset.active = mode === 'register' ? 'true' : 'false';
    $('tab-reset').dataset.active = mode === 'reset' ? 'true' : 'false';
    $('submit').textContent = mode === 'login' ? '登录并授权本机' : (mode === 'register' ? '注册并授权本机' : '重置密码并授权本机');
    $('code-row').classList.toggle('hidden', mode === 'login');
    $('confirm-row').classList.toggle('hidden', mode === 'login');
    $('password').autocomplete = mode === 'login' ? 'current-password' : 'new-password';
    say('');
  }

  function publicUrlOf(hostId) {
    var origin = CFG.publicOrigin || location.origin;
    return String(origin).replace(/\/+$/, '') + '/' + hostId;
  }

  function done(user) {
    var hostId = user && (user.hostId || user.slug);
    var secret = user && (user.agentSecret || user.secret);
    if (!hostId || !secret) {
      say('登录成功，但服务端没有下发节点密钥；请在管理面板为该账号绑定一台设备后重试。', 'err');
      return;
    }
    var publicUrl = user.publicUrl || publicUrlOf(hostId);
    $('form-view').classList.add('hidden');
    $('done-view').classList.remove('hidden');
    $('done-email').textContent = user.email || '';
    $('done-device').innerHTML = '节点：<code>' + hostId + '</code><br>固定地址：<code>' + publicUrl +
      '</code><br>设备：' + (user.deviceLabel || CFG.deviceLabel || '本机');
    $('done-hint').textContent = CFG.embed ? '正在把凭据交回插件…' : '把固定地址发到手机，输入本机连接密码即可进入。';
    post({
      type: 'dsh-hub-auth-success',
      email: user.email,
      hostId: hostId,
      slug: user.slug || hostId,
      agentSecret: secret,
      gatewayUrl: CFG.publicOrigin || location.origin,
      publicUrl: publicUrl,
      deviceLabel: user.deviceLabel || CFG.deviceLabel || '',
    });
    say('已授权 ' + hostId, 'ok');
    reportHeight();
  }

  function submit() {
    var email = $('email').value.trim();
    var password = $('password').value;
    var code = $('code').value.trim();
    var confirm = $('confirm').value;
    if (!email || email.indexOf('@') < 0) { say('请填写有效邮箱', 'err'); return }
    if (!password || password.length < 8) { say('密码至少 8 位', 'err'); return }
    if (state.mode !== 'login' && !code) { say('请填写邮箱验证码', 'err'); return }
    if (state.mode !== 'login' && confirm && confirm !== password) { say('两次输入的密码不一致', 'err'); return }

    var btn = $('submit');
    btn.disabled = true;
    say('正在处理…');
    var body = { email: email, password: password, deviceKey: CFG.deviceKey, deviceLabel: CFG.deviceLabel, registerDevice: true };
    var path = '/api/auth/app-login';
    if (state.mode === 'register') { path = '/api/auth/app-register'; body.code = code; body.confirmPassword = confirm || password }
    if (state.mode === 'reset') { path = '/api/auth/app-reset-password'; body.code = code; body.confirmPassword = confirm || password }
    api(path, { body: body })
      .then(function (res) {
        var user = (res && (res.user || res)) || {};
        if (!user.email) user.email = email;
        return done(user);
      })
      .catch(function (err) {
        say(err.message || '登录失败', 'err');
        if (err.body && err.body.error === 'app_login_disabled') {
          say('服务端未开启插件登录通道（DSH_APP_LOGIN_KEY），请联系管理员。', 'err');
        }
      })
      .then(function () { btn.disabled = false; });
  }

  $('auth-form').addEventListener('submit', function (ev) { ev.preventDefault(); submit(); });
  $('tab-login').addEventListener('click', function () { setMode('login'); });
  $('tab-register').addEventListener('click', function () { if (CFG.allowRegister) setMode('register'); });
  $('tab-reset').addEventListener('click', function () { setMode('reset'); });
  $('logout').addEventListener('click', function () {
    api('/api/auth/logout', { method: 'POST', body: {} }).catch(function () {});
    $('done-view').classList.add('hidden');
    $('form-view').classList.remove('hidden');
    say('');
    reportHeight();
  });
  $('send-code').addEventListener('click', function () {
    var email = $('email').value.trim();
    if (!email || email.indexOf('@') < 0) { say('先填写邮箱再获取验证码', 'err'); return }
    var purpose = state.mode === 'reset' ? 'reset' : 'register';
    $('send-code').disabled = true;
    api('/api/auth/app-send-code', { body: { email: email, purpose: purpose } })
      .then(function () { say('验证码已发送，请查收邮件', 'ok'); })
      .catch(function (err) { say(err.message || '验证码发送失败', 'err'); })
      .then(function () { setTimeout(function () { $('send-code').disabled = false }, 3000); });
  });

  setMode('login');
  reportHeight();
  if (CFG.embed) {
    window.addEventListener('resize', reportHeight);
    setTimeout(reportHeight, 150);
    setTimeout(reportHeight, 700);
  }
  $('origin-foot').textContent = (CFG.publicOrigin || location.origin) + ' · 账号存储在自建中继';
})();
</script>
</body>
</html>`
}

export function renderPluginAuthError(message = '登录页暂不可用', status = 500) {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>登录页不可用</title></head>
<body style="font-family:-apple-system,sans-serif;padding:22px;background:#0b101b;color:#f1f5f9">
<h1 style="font-size:15px">登录页加载失败（HTTP ${esc(status)}）</h1>
<p style="font-size:13px;color:#94a3b8;line-height:1.7">${esc(message)}</p>
</body></html>`
}
