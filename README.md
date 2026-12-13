# dsh-remote — 面向 bot 客户端的零知识直连中转网关

![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![零依赖](https://img.shields.io/badge/dependencies-0-brightgreen)
![E2EE](https://img.shields.io/badge/E2EE-AES--256--GCM-blueviolet)
![页面访问](https://img.shields.io/badge/page%20access-plugin%20%2Fauth%20only-orange)
![盲中转](https://img.shields.io/badge/blind%20relay-ENABLED-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

**一句话**：public-bot / dsh-bot 等 bot 客户端通过 App 凭据登录本网关，即可连上内网那台机器上的 DSH；网关只做盲转发，即使被完全攻破、数据库被拖走，也拿不到任何可直接登录 DSH 的凭据。

纯 Node.js（>= 20）内置模块实现，零外部 npm 依赖，与 DSH 插件远程模块（通道 2）及 **E2EE v3 端到端加密协议**（`dsh-e2ee-v3-mutual`）100% 兼容。生产默认开启**纯盲中转**：网关连一个字节的明文前端都不透传，只搬运密文帧。加密覆盖范围、服务器可见/不可见边界、谁能访问谁的 DSH，见 [§16 加密程度与信任边界](#16-加密程度与信任边界)。

## 目录

- [1. 它解决什么问题](#1-它解决什么问题)
- [2. bot 接入流程](#2-bot-接入流程)
- [2.4 在线验证结果](#24-在线验证结果2026-12-12)
- [3. 隐私保护：七条设计承诺](#3-隐私保护七条设计承诺)
- [4. 数据声明：服务器端可读与不可读](#4-数据声明服务器端可读与不可读)
- [5. 加密技术](#5-加密技术)
- [6. 为什么服务器截不到登录信息](#6-为什么服务器截不到登录信息)
- [7. 宿主机本地零知识防火墙](#7-宿主机本地零知识防火墙)
- [8. 管理面板（独立端口，公网 IP 直连）](#8-管理面板独立端口公网-ip-直连)
- [9. 快速开始](#9-快速开始)
- [10. 环境变量](#10-环境变量)
- [11. 关键路由](#11-关键路由)
- [12. 目录结构](#12-目录结构)
- [13. 测试](#13-测试)
- [14. 部署](#14-部署)
  - [14.1 传输性能调优清单](#141-传输性能调优清单)
  - [14.2 应用层已做的传输优化](#142-应用层已做的传输优化)
- [15. 安全边界：本设计不承诺什么](#15-安全边界本设计不承诺什么)
- [16. 加密程度与信任边界](#16-加密程度与信任边界)
- [17. 开源许可](#17-开源许可)

---

## 1. 它解决什么问题

家里 / 公司内网的机器跑着 DSH，没有公网 IP，也不想开端口。dsh-remote 在中间放一台有域名的公网小服务器，只做**搬运**，不做**解密**：

```text
┌──────────────────┐   TLS 1.2/1.3   ┌───────────────────┐   WSS 出站   ┌─────────────────────┐
│  bot 客户端       │ ──────────────▶ │  dsh-remote 网关   │ ◀────────── │ 宿主机 Agent         │
│ (public-bot /     │ ◀────────────── │  （盲转发，不解密） │ ──────────▶ │ （本地白名单防火墙）  │
│  dsh-bot)         │  AES-256-GCM    └───────────────────┘  rt / bulk   └──────────┬──────────┘
└──────────────────┘                                                             │ 127.0.0.1
                        密文端到端：网关只看到帧长度与时间                          ▼
                                                                              本机 DSH 服务
```

三个角色，三套互不相同的密钥：

| 角色 | 持有 | 中转服务器是否知道 |
| --- | --- | --- |
| bot 客户端 | 设备 Ed25519 私钥、宿主机公钥指纹、App 凭据、DSH 解锁凭据 | 不知道 |
| dsh-remote 网关 | 账号 scrypt 哈希、每台设备 agentSecret 的 SHA-256、设备清单、路由与流量统计 | —— |
| 宿主机 Agent | 宿主机 Ed25519 私钥、授权设备公钥白名单 | 不知道 |

---

## 2. bot 接入流程

### 2.1 凭据通道（App 凭据）

bot 用**共享密钥请求头 `X-QuayBot-App-Key`** 完成通道准入（不依赖任何人机验证页面），服务端配置 `DSH_APP_LOGIN_KEY` 后启用：

```http
POST /api/auth/app-send-code   # 发邮箱验证码（purpose=register/reset）
POST /api/auth/app-register    # 邮箱+验证码+密码注册
POST /api/auth/app-login       # 邮箱+密码登录，回传 hostId / agentSecret / hosts
POST /api/auth/app-reset-password
POST /api/auth/app-rotate-secret
```

- 所有 app-* 接口都必须带 `X-QuayBot-App-Key`，密钥错误 `401 invalid_app_key`；未配置 `DSH_APP_LOGIN_KEY` 时全部 `404 app_login_disabled`。
- 登录失败按 (IP, 账号) 限速，连续失败锁定 15 分钟。
- 注册 / 登录带 `registerDevice: true` 时自动登记设备（同账号多机分配 `remote1/remote2…`），一次性下发 `agentSecret`（服务端只存 SHA-256 哈希）。
- 账号密码只用于中转通道准入，与 DSH 解锁凭据彻底隔离。

### 2.2 一个账号，多台主机

设备路径固定为 `/<账号>/remoteN`：

```text
账号 1206047395（slug 1206047395）
├── remote1  默认设备
├── remote2  客厅主机
└── remote3  办公室主机
```

- `remote1` 是主设备，不能移除，只能轮换密钥；`remote2…remote999` 可增删。
- 旧版单段地址 `/<账号>` 继续指向 `remote1`。
- `remoteN` 形态避免与 `/__dsh/*`、`/api/*` 等业务路径歧义。

设备 JSON 管理接口（需会话 Cookie）：`GET/POST /api/account/hosts`、`POST /api/account/hosts/rename|revoke|rotate`。

### 2.3 Agent 反向连接与业务数据面

宿主机侧启动 Agent（本机不需任何入站端口）：

```bash
DSH_GATEWAY_URL=https://quaybot.cc.cd \
DSH_GATEWAY_HOST_ID=<账号>/remote2 \
DSH_GATEWAY_SECRET=<一次性 agentSecret> \
DSH_REMOTE_E2E_STRICT=1 \
node src/gateway-agent.mjs "$HOME/.dsh" 44691
```

- `WS /agent/<账号>/remoteN`：Agent 反向注册（`X-Agent-Secret` + `rt`/`bulk` 双泳道热备）。
- 业务请求走 `ALL /<账号>/remoteN/*`，网关剥掉 host 前缀后盲转发给对应 Agent。
- `/botmode/api/*`、`/api/remote.mux`、`/__dsh/*` 等 bot 接口**全部由宿主机插件/Agent 实现**，网关只透传密文帧。
- 账号被禁用 `403 account_disabled`，设备离线 `502 agent_disconnected`，不排队不缓存。

## 2.4 在线验证结果（2026-12-12）

quaybot.cc.cd 生产环境复核：

| 探测项 | 结果 |
| --- | --- |
| 业务端口页面路径（`/`、`/devices` 等） | `404 JSON`，无 HTML |
| 插件内嵌登录页 `GET /auth` | `200` HTML（`no-store`）；`?embed=1` 且 `parentOrigin` 不在白名单时 `403` |
| 网页版账号接口（`send-code` / `register` / `login` 等） | `404`，仅保留 app-* 通道 |
| bot 凭据通道 `/api/auth/app-check`（带 key） | `200 {"ok":true,"enabled":true}` |
| E2EE 探活 `/<slug>/remoteN/__dsh/health` | `200` |
| 明文路径 `/api/*`、`/botmode/api/*`、`*.html` | `403`（纯盲中转边缘拒绝） |

> 结论：网关只服务 bot 客户端。远程访问 DSH 必须使用 public-bot / dsh-bot，走 App 凭据 + E2EE 密文通道。

---

## 3. 隐私保护：七条设计承诺

1. **密码只做准入，不做身份。** 中转账号密码与 DSH 远程解锁密钥彻底解耦。
2. **不可逆存储。** 账号口令只存 `scrypt`；`agentSecret` 只存 SHA-256 哈希，明文只在签发的那一次响应出现。
3. **明文不落盘、不进日志。** 日志只记 host/slug/lane/连接事件/错误码。
4. **端到端加密，中转只搬箱子。** 业务数据用 X25519 + AES-256-GCM 加密，网关看到的是密文帧。
5. **信任边界在宿主机。** Agent 本地 Default-Deny 白名单，不假设中转诚实。
6. **可轮换、可吊销、可踢下线。** 一键轮换密钥并断开旧连接；单设备吊销；管理员可禁用账号或强制踢线。
7. **最小可见。** 管理接口只有连接元数据，没有内容、凭据或 DSH 会话。

---

## 4. 数据声明：服务器端「可读」与「不可读」

### 4.1 可读（设计上必须处理）

| 数据 | 形态 | 用途 |
| --- | --- | --- |
| 邮箱地址 | 明文 | 账号标识、验证码投递、登录 |
| 账号 slug / hostId | 明文 | 路由到对应宿主机房间 |
| 账号口令 | scrypt（16B 盐 + 32B 派生） | 登录校验，不可逆 |
| `agentSecret` | SHA-256 哈希 | 校验 Agent 反向注册 |
| App 凭据 | `DSH_APP_LOGIN_KEY`（环境变量，不入库） | bot 通道准入 |
| 路由 Cookie | `dsh-auth-gw-host`（HttpOnly/SameSite=Lax/Secure） | 记住当前通道，只含 hostId |
| 会话 Cookie | `dsh_hub_user` = `exp.<email_b64>.<HMAC>`，12h | JSON 账号接口鉴权 |
| 设备清单 | `hosts[]`（hostId/deviceName/label/secretHash/时间戳） | 多主机路由 |
| 管理会话 | HMAC 签名令牌 | 管理 JSON 接口鉴权 |
| 连接元数据 | IP、时长、上下行字节、请求数、WS 会话数 | 容量规划、排障、治理 |

### 4.2 不可读（设计上拿不到）

| 数据 | 为什么拿不到 |
| --- | --- |
| DSH 远程解锁密钥 / 口令 | 只在 bot 与宿主机之间的 E2EE 密文里 |
| DSH 会话 Cookie / 业务报文正文 | 严格模式 AES-256-GCM 密文；Agent 剥离明文 Cookie/Authorization |
| 宿主机 Ed25519 私钥 | 只在本机 0600 落盘，从不上传 |
| 客户端设备 Ed25519 私钥 | 只在用户设备本地生成保存 |
| 一次性配对 `pairSecret` | 走 URL `#fragment`，服务器收不到；宿主机只存哈希 |
| X25519 会话密钥 | 每次连接现场协商，连接结束即失效 |
| 授权设备白名单 / 吊销状态 | 只写宿主机本地文件 |

### 4.3 边界条件

- **元数据仍可见**：中转知道某账号几点、从哪个 IP、传了多少字节。
- **非严格模式会退化**：不开 strict / 盲中转时明文会经过网关内存（不落盘不记日志）。生产应开严格模式。

---

## 5. 加密技术

| 层次 | 算法 / 机制 |
| --- | --- |
| 传输层 | TLS 1.2/1.3（Nginx 终结），WSS |
| 账号口令 | scrypt（16B 盐 + 32B 派生）+ timingSafeEqual |
| 通道密钥 | SHA-256（agentSecret 单向哈希） |
| 宿主机 / 设备身份 | Ed25519 |
| 密钥协商 | X25519 ECDH（前向安全） |
| 密钥派生 | HKDF-SHA256（以握手 transcript 为 salt，c2s/s2c 方向隔离） |
| 数据加密 | AES-256-GCM（12B nonce = 方向前缀 + 单调序号，AAD = transcript） |
| 防重放 | u64 严格单调序号 |
| 双向认证 | 双端 Ed25519 签名 transcript |
| 配对 | 一次性 pairSecret（32B）+ HMAC-SHA256，5 分钟 TTL |
| 本地存储 | 0600 + 原子 rename |

握手摘要（E2EE v3）：

```text
client → host : clientHello { hostId, clientId, clientEphPub, clientNonce }
host   → client: hostHello   { hostPubKey, hostEphPub, hostNonce, Sig_ed25519(transcript) }
client → host : clientAuth   { clientId, Sig_ed25519(transcript) }
transcript = SHA256("dsh-e2ee-v3-mutual" | hostId | clientId | hostPub | clientPub |
                    clientEphPub | hostEphPub | clientNonce | hostNonce)
session    = HKDF-SHA256(X25519_shared, transcript, "…:c2s" / "…:s2c")
frame      = [u64 seq][16B GCM tag][ciphertext]
```

---

## 6. 为什么服务器截不到登录信息

三道独立门，缺一不可：

| 门 | 在哪裁决 | 需要什么 | 中转能否代为通过 |
| --- | --- | --- | --- |
| ① 通道准入 | 网关 | App 凭据 + 账号密码 | 能验证，但拿不到下一道门的钥匙 |
| ② 设备身份 | 宿主机 | 该设备 Ed25519 私钥 | 不能，私钥不出设备 |
| ③ DSH 解锁 | 宿主机 / DSH | DSH 解锁凭据（密文内） | 不能，无会话密钥 |

攻击路径逐条推演：拿到账号库只能离线爆破通道口令，拿不到 DSH 解锁密钥；拿到 `hosts.json` 因 SHA-256 不可反推无法伪造 Agent；完整数据库 + 流量只有密文帧；替换宿主机公钥会被客户端固定指纹比对拒绝；重放密文帧会被单调序号拒绝；知道 slug 也会被宿主机白名单拒绝；直连 Agent 注入明文会被本地 Default-Deny 拒绝。

**结论**：要登录某用户的 DSH，必须同时具备 ①通道准入 ②已授权设备私钥 ③DSH 解锁凭据，三者分散在服务器、bot 设备、宿主机三处，单点失陷无法凑齐。

---

## 7. 宿主机本地零知识防火墙

- **严格模式**：只放行 `/__dsh/health|handshake|pair|challenge|bind|v3/*|e2e` 与 `/__dsh/ws`；拒绝 `/api/*`、`/botmode/api/*`、`/gw/*`、`/__dsh/connect` 及任何带 `token/password/secret/auth` 查询参数的请求。
- **纯盲中转**（`DSH_BLIND_RELAY_ONLY=1`）：一个字节明文前端都不透传。
- **凭据剥离**：严格模式删除 `Cookie` / `Authorization`。
- **头注入防护**：剥离一切 `x-dsh-local-*` / `x-dsh-via-gateway` 等保留头，由 Agent 重写。
- **出站连接**：Agent 主动发起 `wss`（rt/bulk 双泳道），本机不需入站端口。

```bash
npm test   # 含恶意中转攻击模拟、E2EE 穿透盲中转
```

---

## 8. 管理面板（独立端口，公网 IP 直连）

管理面板**不使用中转域名**，走独立端口、公网 IP 直接访问：

```text
http://<服务器公网IP>:44693/admin
```

- 环境变量 `DSH_ADMIN_HOST=0.0.0.0`、`DSH_ADMIN_PORT=44693`（默认 44693）。
- 与主服务端口（44692 / 对外 443）完全隔离；主服务端口访问 `/admin`、`/api/admin/*` 一律 `404`。
- 该端口提供**管理面板 HTML**（`/admin`）与 **JSON 接口**（`/api/admin/*`），管理员密码 + 连续失败封 IP。
- 安全建议：仅允许自己的 IP 访问该端口（云安全组 / 防火墙白名单）；如需公网加密，可在此端口前置 TLS 反代。

**能看到**：注册用户数、在线主机数、上行/下行/总流量、请求数、主机与客户端 IP、在线时长、账号启停、强制踢下线、IP 封禁管理。

**看不到**：任何密码、`agentSecret` 明文、DSH 解锁凭据、业务报文内容、Cookie。

---

## 9. 快速开始

```bash
npm test                       # 内置测试（无需 npm install）
cp .env.example .env && chmod 600 .env
# 填 DSH_APP_LOGIN_KEY / SMTP / 会话密钥 / 管理员密码
set -a && source .env && set +a
npm start
```

宿主机侧（另一台机器）：见 §2.3。

---

## 10. 环境变量

| 变量 | 默认 / 建议 | 说明 |
| --- | --- | --- |
| `DSH_GATEWAY_HOST` / `PORT` | `127.0.0.1` / `44692` | 业务入口，建议只监听本机由 Nginx 反代 |
| `DSH_GATEWAY_DATA_DIR` | `~/.dsh-gateway-hub` | 账号库、遥测、主机绑定表（0600） |
| `DSH_GATEWAY_PUBLIC_URL` | 空 | 对外域名，用于生成专属入口链接 |
| `DSH_GATEWAY_REQUIRE_ACCOUNT` | `1` | 强制账号准入 |
| `DSH_GATEWAY_RANDOM_SLUG` | `0`（模板建议 `1`） | 高熵不可枚举路径 |
| `DSH_BLIND_RELAY_ONLY` | `0`（模板建议 `1`） | 纯盲中转：不透传任何明文 |
| `DSH_TRUSTED_PROXIES` | `127.0.0.1,::1` | 仅信任这些来源的 `X-Real-IP` / `X-Forwarded-For` |
| `DSH_CORS_ALLOWED_ORIGINS` | 空 | 允许跨域直连密文通道的客户端域 |
| `DSH_AUTH_EMBED_ALLOWED_ORIGINS` | 空 | 插件内嵌登录页额外信任的父页面来源（同源与 publicUrl 同源自动放行） |
| `DSH_SMTP_HOST/PORT/USER/PASS` | Gmail SMTPS `465` | 邮箱验证码投递 |
| `DSH_APP_LOGIN_KEY` | —— | bot 凭据通道共享密钥（必填，否则 bot 无法登录） |
| `DSH_APP_LOGIN_MAX_FAILURES` | `5` | 同一 IP+账号连续失败锁定阈值 |
| `DSH_ADMIN_HOST/PORT` | `0.0.0.0` / `44693` | 管理面板独立端口（公网 IP + 端口访问，不走中转域名） |
| `DSH_ADMIN_MAX_FAILURES` | `5` | 管理员密码连续错误封禁阈值 |
| `DSH_ADMIN_PASSWORD` | —— | 管理接口口令 |
| `DSH_HUB_SESSION_SECRET` | —— | 会话令牌签名密钥（64 hex） |

> 已废弃变量（`DSH_TURNSTILE_*`、`DSH_GITHUB_*`、`DSH_AUTH_ALLOWED_ORIGINS`、`DSH_GATEWAY_CLIENT_URL`）不再使用。

---

## 11. 关键路由

| 路径 | 说明 |
| --- | --- |
| `GET /ping` `GET /healthz` | 健康检查，返回 `200 ok`（只用于存活状态，不代表延迟样本） |
| `GET /api/latency` | 公共中转延迟探测；不要求账号或 App Key；按客户端 IP 限流，绕过 Agent/DO 业务路由 |
| `GET /auth` | 插件内嵌登录页（登录 / 注册 / 找回）；`?embed=1&parentOrigin=` 仅接受同源、`DSH_GATEWAY_PUBLIC_URL` 同源或白名单来源，其余 `403` |
| `GET /api/auth/github/start`、`GET /auth/github/callback`、`POST /api/auth/github/plugin-ticket` | GitHub 授权登录与插件绑定票据（`state` 一次性） |
| `POST /api/auth/app-check` | bot 凭据通道开关探测（带 `X-QuayBot-App-Key`） |
| `POST /api/auth/app-send-code` | 发邮箱验证码（替代网页 Turnstile） |
| `POST /api/auth/app-register` | 注册（支持 `registerDevice` 自动登记） |
| `POST /api/auth/app-login` | 登录，回传 `hosts` / `agentSecret` |
| `POST /api/auth/app-reset-password` | 找回 / 重置密码 |
| `POST /api/auth/app-rotate-secret` | 轮换通道密钥 |
| `POST /api/auth/app-ticket` | 会话 Cookie 换设备绑定票据（GET，按名下 hostId） |
| `GET/POST /api/account/hosts` | 设备 JSON 管理（列表 / 新增） |
| `POST /api/account/hosts/rename\|revoke\|rotate` | 改名 / 移除 / 轮换设备 |
| `POST /api/account/logout` | 退出会话 |
| `POST /api/admin/login\|logout`、`GET /api/admin/overview\|bans` 等 | 管理 JSON 接口（独立端口） |
| `WS /agent/<账号>/remoteN` | Agent 反向注册（`X-Agent-Secret` + 双泳道） |
| `ALL /<账号>/remoteN/*` | 设备专属远程入口（盲转发到宿主机） |
| `POST /<账号>/remoteN/__dsh/e2e` | E2EE v3 密文业务通道 |
| `WS /<账号>/remoteN/__dsh/ws` | 密文全双工通道 |
| `POST /<账号>/remoteN/__dsh/v3/pair\|challenge\|bind` | 设备配对与绑定 |
| `GET /<账号>/remoteN/__dsh/health` | 宿主机在线探活 |

### 延迟探测 API 对接

正式接口：

```text
GET https://quaybot.cc.cd/api/latency
```

无需账号、Cookie 或 App Key。Cloudflare Worker、自托管 Node 网关都使用相同路径。

成功响应（HTTP 200）：

```json
{
  "ok": true,
  "serverTime": "2026-12-13T18:20:00.000Z",
  "requestId": "7a30e174-5a78-4c17-b017-0d247f7f30b1"
}
```

响应头含 `Cache-Control: no-store, no-cache, must-revalidate`、`X-Request-Id`、`Timing-Allow-Origin: *`；CORS 允许跨域 GET/OPTIONS。每 IP 令牌桶容量 20、每秒补充 1 个 token；超限返回 HTTP 429、`Retry-After` 和 `{"ok":false,"error":"rate_limited","retryAfterSec":1}`。请求体保持为空；接口在网关边缘直接响应，不经过 Agent 或 Durable Object。

**RTT 计算**：客户端记录发出请求前与收到完整响应后的单调时钟差：

```text
rttMs = monotonicNowAfterResponse - monotonicNowBeforeRequest
```

例如 JavaScript 使用 `performance.now()`；原生客户端使用 `SystemClock.elapsedRealtimeNanos()` / `mach_continuous_time` 等单调时钟。`serverTime` 是诊断用墙钟时间戳，**不要用它与客户端墙钟相减作为 RTT**，因为两台机器时钟可能不同步。商用展示建议连续测 3–5 次，报告中位数，并单独记录 HTTP 状态码、错误率和采样时间。

curl 快速验证：

```bash
curl -i https://quaybot.cc.cd/api/latency
```

常见响应：`200` 成功，`405` 方法错误（仅 GET/OPTIONS），`429` 该客户端 IP 超出速率限制。`/ping` 与 `/healthz` 仍是存活探测，不替代此延迟接口。

**只保留一页**：`/auth` 是唯一的浏览器页面，仅供 DSH 插件 iframe 内嵌完成账号登录（登录成功后用 `postMessage` 把 `hostId` / `agentSecret` 交给插件，`targetOrigin` 必须是可核验来源）。独立站点页面 `/`、`/login`、`/register`、`/reset`、`/devices`、`/account` 与 `/api/auth/send-code|register|login|reset-password|rotate-secret` 均已移除；管理面板 HTML 只在独立管理端口开放。

> `/botmode/api/*` 与 `/api/remote.mux` 不是网关自身路由——它们经网关盲转发到宿主机上的 DSH 插件 / Agent，由后者实现。

---

## 12. 目录结构

```text
dsh-remote/
├── src/
│   ├── gateway-server.mjs     # 中转枢纽：HTTP/SSE/WS 盲转发、双泳道、App 账号 API、管理 JSON 接口、可信反代、CORS
│   ├── hub-accounts.mjs       # 注册/登录/找回、密码策略、scrypt、agentSecret 哈希与轮换、遥测
│   ├── hub-smtp.mjs           # 零依赖 SMTPS 客户端
│   ├── ws.mjs                 # 零依赖 RFC 6455 WebSocket 服务端/客户端
│   ├── gateway-agent.mjs      # 宿主机反向连接客户端（rt/bulk 双泳道 + 本地白名单防火墙）
│   └── e2ee-identity.mjs      # E2EE v3：Ed25519 + X25519 + HKDF + AES-256-GCM + 配对与吊销
├── workers/
│   ├── gateway-worker.js      # Cloudflare Workers + Durable Objects 对等实现（通道 1）
│   └── wrangler.toml.example
├── deploy/
│   ├── nginx-dsh-remote.conf.example  # HTTPS + WebSocket 反代
│   └── dsh-remote.service.example     # systemd 用户常驻服务
├── test/hub.test.mjs          # 端到端测试（含恶意中转攻击模拟）
├── .env.example               # 环境变量模板
└── package.json
```

---

## 13. 测试

```bash
npm test
```

覆盖：账号注册/找回与密码策略、App 凭据通道与限速、Worker 路由与严格边缘隔离、无明文 agentSecret 落盘与密钥轮换踢线、恶意中转攻击模拟、E2EE 穿透盲中转（防窃听/防 MITM/防重放/设备吊销）、多主机与自动登记、高性能传输层、会话 Cookie 透传，以及传输加速回归（掩码在任意 buffer 偏移下的字节级正确性、分块聚合不丢尾块、SSE 逐事件下发不被聚合卡住）。

---

## 14. 部署

```bash
sudo cp deploy/nginx-dsh-remote.conf.example /etc/nginx/conf.d/dsh-remote.conf
# 填证书路径与域名后
sudo nginx -t && sudo systemctl reload nginx

mkdir -p ~/.config/systemd/user
cp deploy/dsh-remote.service.example ~/.config/systemd/user/dsh-remote.service
systemctl --user daemon-reload && systemctl --user enable --now dsh-remote
```

### 14.1 传输性能调优清单

网关本身已经做了应用层优化（见 §14.2）。部署环境还需配套以下几项，否则应用层收益会被内核/反代吃掉。

**① Nginx（已写入 `deploy/nginx-dsh-remote.conf.example`）**

| 项 | 值 | 原因 |
| --- | --- | --- |
| `ssl_buffer_size` | `16k` | 只在 server 级可设（不能按 location 分）。4k 时每 4k 一个 TLS 记录，大流量下 CPU 与协议开销高；16k 减少 4 倍记录数。纯交互小包场景可回退 4k |
| `ssl_session_cache` | `shared:DSHSSL:20m` | Agent 断线重连、bot 冷启动省掉完整握手 RTT |
| `proxy_buffering` | `off` | SSE / 大文件分块必须逐块直达 |
| `proxy_request_buffering` | `off` | 上行大文件不落 Nginx 临时盘，直接进后端流式通道 |
| `keepalive`（upstream） | `128` | 复用后端连接，避免每请求一次 TCP 握手 |
| `tcp_nodelay` + `tcp_nopush` | `on` / `on` | 小包低延迟 + 大包合并发送 |
| `location ~ /__dsh/ws$` | 独立块 | 画面流/文件收发走全链路禁缓冲 |

**② systemd（已写入 `deploy/dsh-remote.service.example`）**

| 项 | 值 | 原因 |
| --- | --- | --- |
| `NODE_OPTIONS=--max-semi-space-size=64` | 64 MB | 中转全程是短命 Buffer，新生代够大才不会在大文件传输中触发整堆 GC |
| `UV_THREADPOOL_SIZE` | `8` | TLS/文件/本机上游连接并发 |
| `LimitNOFILE` | `65535` | 每连接占一个 fd，高并发下默认 1024 会成为硬顶 |
| `LimitMEMLOCK` | `infinity` | 允许后续调大 socket 缓冲而不被 RLIMIT 限制 |

**③ 内核（可选，按流量规模决定）**

```bash
# 大文件/画面流为主时提高 socket 缓冲上限（16MB）
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216
sudo sysctl -w net.ipv4.tcp_rmem="4096 87380 16777216"
sudo sysctl -w net.ipv4.tcp_wmem="4096 65536 16777216"
# 跨境高延迟链路启用 BBR，对丢包更耐受
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
```

持久化写入 `/etc/sysctl.d/99-dsh-remote.conf`。

### 14.2 应用层已做的传输优化

| 优化 | 文件 | 效果 |
| --- | --- | --- |
| WebSocket 掩码改为 8 字节对齐 + `BigUint64Array` 批量异或 | `src/ws.mjs` | 单帧掩码 166 → 5200+ MiB/s（约 31×） |
| 解析器真正零拷贝（不需要可变副本时返回 subarray） | `src/ws.mjs` | 省一次全量复制 |
| 服务端发帧头/载荷分离写 + `cork` 合并 | `src/ws.mjs` | 不为大帧复制载荷，N 帧共用一次 writev |
| 发送批处理（nextTick 攒批，`close()` 强制同步冲刷） | `src/ws.mjs` | 降低 syscall 次数，且不丢关闭帧 |
| origin 数据块聚合后再封隧道帧 | `src/gateway-agent.mjs` | 帧数下降，固定开销不再被放大 |
| 成帧与数据写入合并为一次分配一次拷贝 | `src/gateway-agent.mjs` | 省掉原 `concat` + `encodeBinFrame` 的双重复制 |
| 上行流式转发（不整包 `Buffer.concat`） | `src/gateway-agent.mjs` | 内存峰值 = O(1MiB) 而非 O(文件大小) |
| 本机 write 合并到 1MiB | `src/gateway-agent.mjs` | loopback 大块写入吞吐更高 |
| 上行流式分块（仅 v2 Agent；v1 使用兼容分帧） | `src/gateway-server.mjs` | 网关不整读 body；v1 大请求保持原 req-start/chunk/end 协议 |
| 上行信用窗口与背压 | `src/gateway-server.mjs` + `src/gateway-agent.mjs` | 每请求最多约 1MiB 未确认数据；本机 HTTP 写入 drain 后返还信用，网关暂停/恢复源请求 |

本机 127.0.0.1 基准（`node bench/relay-bench.mjs`，8 MiB，含直连对照组）：

```text
下 行  59 MiB/s → 131–163 MiB/s   （约 2.5×）
上 行 209 MiB/s → 198–213 MiB/s   （持平，但内存峰值 O(文件大小) → O(1MiB)）
小包    P50 1.55ms 持平，并发 200 包 ≈ 580–640 rps
```

> 基准脚本内建"直连 origin"对照组，用于判断瓶颈是否真的在中转层。中转下行约为直连的 20%，剩余差距主要是 `WS 帧 → 本机 HTTP` 这两次上下文切换的固有成本。

---

## 15. 安全边界：本设计不承诺什么

- 不承诺匿名：中转必然知道连接 IP、时间与流量规模。
- 不保护已被攻破的宿主机：E2EE 管传输，不管本机提权。
- 盲中转模式（`DSH_BLIND_RELAY_ONLY=1`，生产强制）把网关严格限制为只放行 E2EE 端点：明文前端与明文业务接口都不透传。这是刻意收紧的安全边界，不是功能缺失。
- 中转密码与 DSH 解锁密码必须不同（见 §6）。

---

## 16. 加密程度与信任边界

本章说明**实际实现了什么**、**服务器端能读到什么**、**谁能访问谁的 DSH**。所有结论来自代码实现（非承诺），生产实测见本章末尾。

### 16.1 全程加密清单：哪些内容被加密

| 内容 | 是否端到端加密 | 密钥 / 机制 |
| --- | --- | --- |
| DSH 远程解锁密码 / 口令 | ✅ 全程密文 | 包在 E2EE 会话内，网关没有会话密钥 |
| 聊天消息、群聊派发（`/botmode/api/*` 的 `room.send`、`bot.dispatch` 等） | ✅ 全程密文 | AES-256-GCM 帧，经 `/__dsh/e2e` 或 `/api/remote.mux` 透传 |
| 会话历史 / transcript、会话归档 / 删除命令 | ✅ 全程密文 | 同上；聊天内容与记忆（MEMORY.md）在宿主机侧分离 |
| 业务请求与响应正文（含 DSH 业务 API 返回） | ✅ 全程密文 | AES-256-GCM，网关只看到帧长度和时间 |
| DSH 会话 Cookie / `Authorization` | ✅ 被剥离后加密 | Agent 在宿主机侧删除明文认证头，只保留无密钥含义的 `dshr_sid` 路由 ID |
| 虚拟屏画面流 / 全双工数据 | ✅ 全程密文 | `/__dsh/ws` 密文通道 |
| 文件上传 / 产物收发正文 | ✅ 随业务帧加密 | 走同一条密文通道 |
| 前端页面 HTML / JS（解锁页壳） | ✅ 盲中转下不经过网关 | `DSH_BLIND_RELAY_ONLY=1` 时网关只放行 E2EE 端点，明文前端一个字节都不透传 |
| 一次性配对密钥 `pairSecret` | ✅ 不走服务器 | 放在 URL `#fragment`，按 URL 片段规范不发给服务器 |
| 宿主机 Ed25519 私钥、设备 Ed25519 私钥 | ✅ 永不上传 | 分别 0600 存宿主机、存用户设备，协议里只出现公钥和签名 |
| X25519 会话密钥 | ✅ 仅内存、前向安全 | 每次连接现场协商，连接结束即失效 |

**密码学链路**（`src/e2ee-identity.mjs`）：

```text
宿主机持久 Ed25519 身份（0600，永不上传）+ 客户端设备 Ed25519（白名单注册，可单吊销）
   ↓ 每次连接全新 X25519 临时密钥对（前向安全）
双向 Ed25519 签名 transcript → HKDF-SHA256 派生 c2s/s2c 两把方向隔离的 AES-256-GCM 密钥
   ↓
帧 = [u64 单调序号][16B GCM tag][密文]，nonce = 方向前缀+序号，AAD = transcript
   ↓
序号不连续立即断链（e2ee_replay_or_out_of_order）；公钥指纹固定，换公钥做 MITM 被拒
```

网关**不参与握手、不持有会话密钥**，只搬运密文字节——这是架构事实，不依赖管理员是否"承诺不看"。

### 16.2 服务器端可见 / 不可见

遥测代码（`recordTraffic` / `recordAgent*` / `buildAdminOverview`）实际记录的字段：

| 服务器能看到（元数据） | 服务器看不到（内容） |
| --- | --- |
| 邮箱、slug / hostId、设备名 / 标签 | DSH 解锁密码 / 口令 |
| 宿主机 IP、客户端 IP、在线时长 | 聊天消息、会话归档、任何业务请求/响应正文 |
| 上下行字节数、请求数、WS 会话数 | DSH 会话 Cookie / `Authorization` |
| 登录 / 注册 / 密钥轮换等事件类型 | 一次性配对密钥、`X25519` / AES 会话密钥 |
| 账号禁用状态、管理员封禁记录 | Ed25519 私钥、设备白名单、吊销状态 |

**即使服务器被换成恶意版本、整机被控，管理员也只能改这张元数据表和密文帧，拿不到任何可解密的材料。** 因为解密所需的一切都在两端本地。

### 16.3 谁能访问谁的 DSH

三道彼此独立的门，缺一不可：

| 门 | 在哪裁决 | 需要什么 | 中转能否代为通过 |
| --- | --- | --- | --- |
| ① 通道准入 | 网关 | App 凭据 `X-QuayBot-App-Key` + 账号密码（只存 scrypt 哈希） | 能验证，但拿不到下一道门的钥匙 |
| ② 设备身份 | **宿主机** | 该设备 Ed25519 私钥（对应白名单公钥） | 不能，私钥不出设备 |
| ③ DSH 解锁 | **宿主机 / DSH 本身** | DSH 解锁凭据（在密文内） | 不能，无会话密钥 |

- **别人进不来**：即使知道别人的 slug，也过不了 ②设备白名单 和 ③DSH 解锁；设备可单台吊销，立即失效。
- **管理员截不到登录信息**：DSH 解锁凭据在密文内；中转密码只存 scrypt 哈希，与 DSH 解锁密码刻意分离。
- **管理员截不到聊天数据**：内容是 AES-256-GCM 密文；但元数据（谁、何时、哪个 IP、多少字节）仍可见——这是任何中转架构的物理下限，本设计不宣称匿名。
- **最后一道防线在宿主机 Agent**：它不信任网关——Default-Deny 白名单、剥离明文 Cookie/Authorization、剥离伪造的 `x-dsh-local-*` 头、重写 `x-dsh-via-gateway=1` / `x-dsh-untrusted-relay=1`。**即使网关被替换为恶意版本，非 E2EE 请求也在宿主机本地被拒**（`npm test` 的"恶意中转攻击模拟"专门覆盖此场景）。

### 16.4 结论

| 问题 | 结论 |
| --- | --- |
| 端对端加密还在吗？ | ✅ 在，X25519 + HKDF + AES-256-GCM + 双向 Ed25519，完整实现 |
| 服务器能读用户数据吗？ | ❌ 内容读不到；仅可见元数据（IP / 时长 / 流量 / 事件） |
| 加密覆盖聊天请求数据吗？ | ✅ 聊天、解锁凭据、会话历史、业务正文、画面流全部密文 |
| 只有用户能访问自己的 DSH 吗？ | ✅ 三道门分散在服务器 / 用户设备 / 宿主机，单点失陷无法凑齐 |
| 别人和服务器管理员能截取登录信息吗？ | ❌ 登录凭据在密文内，服务器无密钥 |
| 前端页面是否经过网关？ | ❌ 生产强制纯盲中转，明文前端一个字节都不透传 |

### 16.5 生产实测（2026-12-12）

在 quaybot.cc.cd 线上开启 `DSH_BLIND_RELAY_ONLY=1` + `DSH_GATEWAY_RANDOM_SLUG=1` 并重启后验证：

- 所有页面与网页登录接口 → `404`
- 明文 / 业务路径（`/api/*`、`/botmode/api/*`、`/__dsh/connect`、`*.html`）→ 边缘 `403`，一个字节都不转发
- E2EE 端点 `/__dsh/health` → `200`；bot 凭据通道 `app-check` → `enabled:true`
- 宿主机 Agent 以 `e2e=strict` 经 `rt`/`bulk` 双泳道自动重连成功

---

## 17. 开源许可

本项目以 **MIT License** 开源，版权归 kdczyz 所有，全文见 [LICENSE](LICENSE)。

- 允许商用、修改、再发布与私有化部署，保留版权声明与许可声明即可。
- 仓库内不含任何生产密钥：`DSH_APP_LOGIN_KEY`、`DSH_ADMIN_PASSWORD`、`DSH_HUB_SESSION_SECRET`、SMTP 密码全部通过环境变量注入（`.env.example` 只有占位符）。
- 安全问题请不要公开提 issue，先私下联系维护者，修好后再一起披露。
