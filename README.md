# QuayRemote — DSH 自建直连中转网关服务器

零外部 npm 依赖（纯 Node.js >= 20 内置模块）的自托管中转枢纽，与 DSH 插件远程模块（通道 2）及 E2EE v3 端到端加密协议 100% 兼容。

## 目录结构

```text
quayremote/
├── src/
│   ├── gateway-server.mjs     # 中转枢纽主入口（HTTP/SSE/WebSocket 盲转发、双泳道热备、账号与管理路由、可信反代校验、CORS）
│   ├── hub-accounts.mjs       # 邮箱注册/登录/找回、密码策略(至少9位+字母数字)、仅存 agentSecret 哈希与轮换、高熵随机路径、遥测
│   ├── hub-smtp.mjs           # 零依赖 SMTPS 客户端（支持 smtp.gmail.com:465 TLS + AUTH LOGIN 发送验证码）
│   ├── hub-pages.mjs          # 零知识账号认证页（/auth，隔离密码且受限 postMessage + CSP）与独立管理面板（/admin）
│   ├── ws.mjs                 # 零依赖 RFC 6455 WebSocket 服务端/客户端实现
│   ├── gateway-agent.mjs      # 宿主机端反向连接客户端（rt / bulk 双泳道 + 本地严格白名单防火墙 + 不可信中转头标记）
│   └── e2ee-identity.mjs      # 零依赖 E2EE 双向身份认证与加密协议（Ed25519 主机固定 + 客户端白名单 + X25519 + AES-256-GCM）
├── workers/
│   ├── gateway-worker.js      # Cloudflare Workers + Durable Objects 版本（通道 1 对等实现）
│   └── wrangler.toml.example  # Cloudflare Workers 部署配置模板
├── deploy/
│   ├── nginx-quayremote.conf.example  # Nginx HTTPS + WebSocket 反向代理配置模板
│   └── quayremote.service.example     # systemd 用户常驻服务模板
├── test/
│   └── hub.test.mjs           # 端到端自动化测试
├── .env.example               # 环境变量模板（所有密钥均通过环境变量注入，勿提交真实密钥）
└── package.json
```

## 核心特性

1. **零知识密码隔离与账号准入**：
   - 中转账号密码**仅用于中转准入**，彻底与 DSH 远程解锁密钥解耦，`/auth` 绝不回传明文密码，并启用严格 `CSP frame-ancestors` 与白名单 `postMessage` 源限制。
   - `accounts.json` **永不落盘明文 `agentSecret`**（仅存 SHA-256 哈希，自动清洗历史明文），支持 `POST /api/auth/rotate-secret` 一键轮换并踢掉旧通道。
   - 支持高熵不可枚举路径（`DSH_GATEWAY_RANDOM_SLUG=1`）与纯盲中转模式（`DSH_BLIND_RELAY_ONLY=1` + `DSH_CORS_ALLOWED_ORIGINS` 对接独立静态前端）。
2. **宿主机本地零知识防火墙 + 双向公钥认证**：
   - `gateway-agent.mjs` 在宿主机本地强制执行严格白名单（仅放行 `/__dsh/health`、`/__dsh/v3/*`、`/__dsh/e2e` 与 WS `/__dsh/ws`），严格模式下自动剥离明文 `Cookie`/`Authorization` 并注入 `X-DSH-Untrusted-Relay: 1`，即使中转服务器作恶也无法绕过拦截探测本机端口。
   - `e2ee-identity.mjs` 提供零依赖 `Ed25519` 宿主机公钥绑定 + `#fragment` 离线一次性配对 + 客户端设备白名单双向认证 + `X25519` + `AES-256-GCM`（带单调防重放），防止中转冒充宿主机或未授权第三方连入。
3. **中转站管理面板（`/admin`）**：
   - 实时监控注册用户数、在线主机/客户端连接设备数、上行/下行/总流量、请求数、主机与客户端 IP 地址、累计/本次在线时长与会话历史，支持搜索筛选、踢下线及禁用/启用账号。

## 快速运行

```bash
# 1. 运行内置测试（无需 npm install）
npm test

# 2. 复制并填写环境变量（务必 chmod 600）
cp .env.example .env
chmod 600 .env
# 编辑 .env 填入 SMTP、Turnstile 与管理员密码

# 3. 启动中转服务器
set -a && source .env && set +a
npm start
```

## 关键路由

| 路径 | 说明 |
| --- | --- |
| `GET /ping` / `GET /healthz` | 健康检查（返回 `200 ok`） |
| `GET /auth` | 用户登录 / 邮箱注册 / 找回密码页面（支持 `?embed=1` 内嵌插件） |
| `GET /admin` | 中转站管理面板（管理员密码保护） |
| `WS /agent/<slug>` | 宿主机 Agent 反向注册通道（需 `X-Agent-Secret` 与已注册账号） |
| `ALL /<slug>/*` | 用户专属远程访问入口（自动下发路由 Cookie） |
