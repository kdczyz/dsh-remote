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
