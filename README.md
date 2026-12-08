# QuayRemote — DSH 自建直连中转网关

**一句话**：用户从任意浏览器打开 <https://quaybot.cc.cd/>，登录自己的中转账号，就能访问自己那台机器上的 DSH；而中转服务器即使被完全攻破、数据库被整库拖走，也拿不到任何可以直接登录 DSH 的凭据。

纯 Node.js（>= 20）内置模块实现，零外部 npm 依赖，与 DSH 插件远程模块（通道 2）及 **E2EE v3 端到端加密协议**（`dsh-e2ee-v3-mutual`）100% 兼容。

---

## 1. 它解决什么问题

家里 / 公司内网的机器跑着 DSH，没有公网 IP，也不想在路由器上开端口。QuayRemote 在中间放一台有域名的公网小服务器，只做**搬运**，不做**解密**：

```text
┌──────────────────┐   TLS 1.2/1.3   ┌───────────────────┐   WSS 出站   ┌─────────────────────┐
│  浏览器（E2EE 端）│ ──────────────▶ │  QuayRemote 网关   │ ◀────────── │ 宿主机 Agent         │
│                  │ ◀────────────── │  （盲转发，不解密） │ ──────────▶ │ （本地白名单防火墙）  │
└──────────────────┘  AES-256-GCM    └───────────────────┘  rt / bulk   └──────────┬──────────┘
         ▲                                                                          │ 127.0.0.1
         │            密文端到端：网关只看到帧长度与时间                              ▼
         └─────────────────────────────────────────────────────────────  本机 DSH 服务
```

三个角色，三套互不相同的密钥：

| 角色 | 持有 | 中转服务器是否知道 |
| --- | --- | --- |
| 浏览器客户端 | 设备 Ed25519 私钥、宿主机公钥指纹、DSH 解锁凭据 | 不知道 |
| QuayRemote 网关 | 账号 scrypt 哈希、每台设备 agentSecret 的 SHA-256、设备清单、路由与流量统计 | —— |
| 宿主机 Agent | 宿主机 Ed25519 私钥、授权设备公钥白名单 | 不知道 |

---

## 2. 统一入口：在浏览器里直接登录并访问自己的 DSH

**只要宿主机在线，用户不需要装任何客户端、不需要 VPN、不需要端口映射，打开网关域名就能完成"登录 → 准入 → 解锁 → 进入 DSH"的闭环。**

1. 浏览器访问 <https://quaybot.cc.cd/>（未登录看落地页，已登录直接跳 `/devices`）。
2. 在 `/auth` 用邮箱 + 密码登录（注册、找回密码同页；可接 Cloudflare Turnstile 人机验证）。
3. 登录成功即返回该账号第一台设备的入口 `https://quaybot.cc.cd/<账号>/remote1`，并进入 **「我的设备」**（`/devices`）：列出该账号下所有已启用主机，带在线/离线状态、专属入口与操作按钮。
4. **点任意一台设备**即跳转到它的网页登录入口 `https://quaybot.cc.cd/<账号>/remoteN`：宿主机在线时，浏览器里的 E2EE 客户端与宿主机完成双向握手，解锁后直接进入该设备的 DSH。
5. **设备离线时**：入口返回 `503 {"error":"agent_offline"}`，不暴露内网信息，也不缓存或排队请求。

### 2.1 一个账号，多台主机（隧道转发）

同一账号可以绑定多台宿主机（默认上限 10 台，`MAX_HOSTS_PER_ACCOUNT`），每台设备拥有**独立 hostId 与独立通道密钥**，互不影响：

设备路径固定为 **`/<账号>/remoteN`**，与用户看到的入口一致：

```text
账号 1206047395@qq.com（账号路径 1206047395）
├── remote1  默认设备   → https://quaybot.cc.cd/1206047395/remote1
├── remote2  客厅主机   → https://quaybot.cc.cd/1206047395/remote2
└── remote3  办公室主机 → https://quaybot.cc.cd/1206047395/remote3
```

- `remote1` 是主设备，**不能移除**，只能轮换密钥；`remote2…remote999` 可自由增删。
- 旧版单段地址 `https://quaybot.cc.cd/1206047395` 继续可用，自动指向 `remote1`（已配置的旧 Agent 无需改动）。
- 设备名限定 `remoteN` 形态，避免与 `/__dsh/*`、`/api/*` 等业务路径产生歧义。

> 登录响应里的 `publicUrl` 就是主设备入口（`/<账号>/remote1`），`accountUrl` 是账号级入口（`/<账号>`，等同于 `remote1` 的别名）。

| 操作 | 入口 | 说明 |
| --- | --- | --- |
| 查看设备 | `/devices` 或 `GET /api/account/hosts` | 返回在线状态、agentConns、`/<账号>/remoteN` 专属 URL |
| 新增设备 | 设备页「新增设备」/ `POST /api/account/hosts` | 返回**一次性** `agentSecret`，服务端只存哈希 |
| 轮换密钥 | 设备页「轮换密钥」/ `POST /api/account/hosts/rotate` | 旧密钥立即失效，在线旧连接被踢断 |
| 移除设备 | 设备页「移除」/ `POST /api/account/hosts/revoke` | 至少保留一台；移除后该 hostId 立即失效 |
| 退出登录 | 设备页「退出登录」/ `POST /api/account/logout` | 清除 HttpOnly 会话 Cookie |

新增设备后，在对应宿主机上启动 Agent：

```bash
DSH_GATEWAY_URL=https://quaybot.cc.cd \
DSH_GATEWAY_HOST_ID=<账号>/remote2 \
DSH_GATEWAY_SECRET=<一次性 agentSecret> \
DSH_REMOTE_E2E_STRICT=1 \
node src/gateway-agent.mjs "$HOME/.dsh" 44691
```

设备页只持有会话 Cookie，**不持有任何设备密钥**；一次性密钥只在新增 / 轮换的当次响应里出现。

> **浏览器入口（E2EE 前端壳）**：默认「打开设备」跳到 `https://quaybot.cc.cd/<hostId>`，宿主机在线时返回它自己的**零知识解锁页**——该页加载 `/__dsh/shim.js`，在浏览器里完成 ECDH P-256 + AES-256-GCM 的端到端绑定（支持 `#k=<一次性密钥>` 免密绑定），绑定后整个 DSH 前端的业务请求都走 `/__dsh/e2e` 密文帧，中转只看到密文。设备离线时网关回退到内置落地页（状态 + 复制链接），若配置了 `DSH_GATEWAY_CLIENT_URL` 则给出「用 DSH 客户端打开」按钮。

> **密钥轮换只在设备页**：`/auth` 登录不再提供「同时重置通道密钥」选项，普通登录绝不会轮换密钥——否则宿主机 Agent 会拿着旧密钥被无声踢下线。需要换密钥请到 `/devices` 对单台设备操作，拿到一次性新密钥后填进宿主机 `DSH_GATEWAY_SECRET` 并重启 Agent。

登录后浏览器看到什么，完全由宿主机的在线状态决定：

| 宿主机状态 | 浏览器行为 | 网关返回 |
| --- | --- | --- |
| 在线（Agent 已连上 `rt`/`bulk`） | 直接进入 E2EE 握手，解锁后进入 DSH | 正常密文通道 |
| 离线 | 提示通道不可用，不排队、不缓存、不暴露内网地址 | `503 {"error":"agent_offline"}` |
| 账号被禁用 | 拒绝建立通道 | `403 {"error":"account_disabled"}` |
| 设备未授权 / 已吊销 | 握手在第 2、3 步被宿主机拒绝 | `client_not_authorized` / `client_revoked` |

登录页本身也是零知识的：账号密码**只用于中转通道准入**，`/auth` 页面在成功后只回传 `email / slug / hostId / publicUrl` 与签发时的 `agentSecret`，**绝不含明文密码**，`postMessage` 只发给白名单来源，并启用严格 `CSP frame-ancestors`。

> 盲中转模式（`DSH_BLIND_RELAY_ONLY=1`）下，网关可以完全不下发任何前端 HTML/JS：页面壳由独立静态域承载（用 `DSH_CORS_ALLOWED_ORIGINS` 加白），但**账号登录仍然发生在本网关的 `/auth`**，入口体验不变。

---

## 3. 隐私保护：七条设计承诺

1. **密码只做准入，不做身份。** 中转账号密码与 DSH 远程解锁密钥彻底解耦，两套凭据从不共用、从不同路传输。
2. **不可逆存储。** 账号口令只存 `scrypt` 派生值；`agentSecret` 只存 SHA-256 哈希，明文只在签发的那一次响应里出现。
3. **明文不落盘、不进日志。** 服务端日志只记录 `host/slug/lane/连接事件/错误码`，不打印请求头、请求体、Cookie 或任何凭据。
4. **端到端加密，中转只搬箱子。** 业务数据在浏览器与宿主机之间用 X25519 + AES-256-GCM 加密，网关看到的是密文帧。
5. **信任边界在宿主机，不在服务器。** Agent 在本地执行 Default-Deny 白名单，**不假设中转是诚实的**；即使服务器被换成恶意版本，也进不了本机。
6. **可轮换、可吊销、可踢下线。** 一键轮换通道密钥并断开旧连接；单设备吊销；管理员可禁用账号或强制踢线。
7. **最小可见。** 管理面板只有连接元数据（谁在线、从哪个 IP、用了多少流量、多久），没有内容、没有凭据、没有 DSH 会话。

---

## 4. 数据声明：服务器端「可读」与「不可读」

这是本项目最重要的一张表。**能读的写清楚用途，读不到的写清楚原因**，不做模糊表述。

### 4.1 服务器端可读（设计上必须处理）

| 数据 | 形态 | 用途 | 说明 |
| --- | --- | --- | --- |
| 邮箱地址 | 明文 | 账号标识、验证码投递、登录 | 注册必填 |
| 账号 slug / hostId | 明文 | 路由到对应宿主机房间 | 可由邮箱派生，也可高熵随机 |
| 账号口令 | `scrypt`（16B 随机盐 + 32B 派生） | 登录校验 | 不可逆，无法还原明文 |
| `agentSecret` | SHA-256 哈希 | 校验 Agent 反向注册 | 明文只在注册 / 轮换响应中出现一次 |
| 路由绑定表 | `hostId → secretHash`（`0600`） | 无账号模式下的主机绑定 | 只有哈希 |
| 邮箱验证码 | 明文（内存，10 分钟 TTL，5 次尝试上限，60 秒重发冷却） | 注册 / 找回 | 校验通过即删除 |
| 路由 Cookie | `HttpOnly; SameSite=Lax; Secure` 的 `dsh-auth-gw-host` | 记住当前通道 | 只含 hostId，不含凭据 |
| 用户会话 Cookie | `dsh_hub_user` = `exp.<email_b64>.<HMAC-SHA256>`，12 小时 | 设备页与多主机管理鉴权 | 只含邮箱与过期时间，不含口令与设备密钥 |
| 设备清单 | `hosts[]`（hostId=`账号/remoteN`、deviceName、label、agentSecretHash、时间戳） | 多主机路由与设备页 | 每台设备独立密钥哈希 |
| 管理会话 | `HMAC-SHA256(admin:exp)` 签名令牌 | 管理面板鉴权 | 无服务端会话表 |
| 连接元数据 | IP、在线时长、上行/下行字节、请求数、WS 会话数 | 容量规划、排障、滥用治理 | 汇总统计，不含内容 |
| 明文 HTTP 报文 | 仅**非严格模式**下可见路径、头、正文 | 兼容旧版明文解锁页 | 严格 / 盲中转模式下不存在 |

### 4.2 服务器端不可读（设计上拿不到）

| 数据 | 为什么拿不到 |
| --- | --- |
| DSH 远程解锁密钥 / 口令 | 只在浏览器与宿主机之间传输，包在 E2EE 密文里；中转没有会话密钥 |
| DSH 会话 Cookie / 业务请求与响应正文 | 严格模式为 AES-256-GCM 密文；Agent 还会主动剥离明文 `Cookie` 与 `Authorization` |
| 宿主机 Ed25519 私钥 | 只在宿主机本地 `0600` 落盘，**从不上传**，协议里只出现公钥与签名 |
| 客户端设备 Ed25519 私钥 | 只在用户设备本地生成与保存 |
| 一次性配对 `pairSecret` | 放在 URL `#fragment`（浏览器规范保证不发给服务器）；宿主机只存其 SHA-256，用完即销毁 |
| X25519 会话密钥 | 每次连接现场协商，只存在于两端内存，连接结束即失效 |
| 授权设备白名单 | 只写在宿主机本地文件，中转无副本 |
| 设备指纹与吊销状态 | 同上，宿主机本地裁决 |

### 4.3 边界条件（必须说清楚）

- **元数据仍然可见**：即使全链路加密，中转仍知道"某账号在几点、从哪个 IP、传了大约多少字节"。这是任何中转架构的物理下限，不宣称匿名。
- **非严格模式会退化**：不开启 `strict` / 盲中转时，明文 HTTP 路径、头、正文会经过网关内存（不落盘、不记日志，但技术上可见）。生产环境应开启严格模式。
- **解锁页由宿主机提供、经中转转发**：这与 DSH 官方远程行为一致；页面内的 E2EE 绑定保证业务数据密文化，但页面 HTML 本身可被恶意中转替换，追求更强保证时请用支持 `#k=` PSK 固定或原生客户端（Android App）访问。
- **宿主机自身被攻破不在保护范围**：E2EE 保护的是"传输与中转"，不是"已经被拿到 root 的那台机器"。

---

## 5. 采用的加密技术

| 层次 | 算法 / 机制 | 关键参数与作用 |
| --- | --- | --- |
| 传输层 | TLS 1.2 / 1.3 | Nginx 终结，`HIGH:!aNULL:!MD5`；WebSocket 走 `wss` |
| 账号口令 | `scrypt` | 16 字节随机盐，32 字节派生，`timingSafeEqual` 比对 |
| 通道密钥 | `SHA-256` | `agentSecret` 单向哈希，服务端不可反推 |
| 宿主机身份 | `Ed25519` | 持久身份密钥，公钥指纹由客户端本地固定，防中转冒充 |
| 设备身份 | `Ed25519` | 每台设备独立密钥，注册进宿主机白名单，可单设备吊销 |
| 密钥协商 | `X25519` ECDH | 每次连接全新临时密钥对，提供**前向安全** |
| 密钥派生 | `HKDF-SHA256` | 以握手 transcript 为 salt，分别派生 `c2s` / `s2c` 双向密钥（方向隔离） |
| 数据加密 | `AES-256-GCM` | 12B nonce = 方向前缀 + 单调序号；16B 认证标签；AAD = 握手 transcript |
| 防重放 | `u64` 严格单调序号 | 序号不连续立即断链（`e2ee_replay_or_out_of_order`） |
| 双向认证 | 双端 Ed25519 签名 transcript | 任一端签名不匹配即握手失败 |
| 配对 | 一次性 `pairSecret`（32B）+ `HMAC-SHA256` 证明 | 5 分钟 TTL，一次性使用，走 `#fragment` 带外 |
| 会话令牌 | `HMAC-SHA256` 签名 + 过期时间 | 无服务端会话表，防篡改 |
| 本地存储 | `0600` + 原子 `rename` 写入 | 密钥与账号库不接受同组用户读取 |
| 全链路比对 | `crypto.timingSafeEqual` | 口令、哈希、MAC、令牌一律常量时间比较 |

**握手摘要（E2EE v3）**：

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

## 6. 为什么服务器截不到登录信息 —— 为什么不会「人人可登录」

这是被问得最多的问题。答案不是"我们保证不看"，而是**架构上没有可看的明文，也没有可用的凭据**。

### 6.1 三道彼此独立的门，缺一不可

| 门 | 在哪裁决 | 需要什么 | 中转能否代为通过 |
| --- | --- | --- | --- |
| ① 通道准入 | 网关 | 中转账号密码 → `agentSecret` | 能验证，但拿不到下一道门的钥匙 |
| ② 设备身份 | **宿主机** | 该设备 Ed25519 私钥（对应白名单公钥） | 不能，私钥不出设备 |
| ③ DSH 解锁 | **宿主机 / DSH 本身** | DSH 解锁凭据（在密文内） | 不能，无会话密钥 |

### 6.2 攻击路径逐条推演

| 攻击者拿到什么 | 能做什么 | 结果 |
| --- | --- | --- |
| `accounts.json`（邮箱、scrypt 哈希、slug、agentSecret 哈希） | 尝试离线爆破账号口令 | 拿不到 DSH 解锁密钥；即使爆破成功也只是拿到通道准入 |
| `hosts.json`（hostId → secretHash） | 伪造 Agent 注册 | 需要 `agentSecret` 原像，SHA-256 不可反推 |
| 完整数据库 + 进程内存 + 全量流量 | 解密业务数据 | 严格 / 盲中转模式下只有密文帧；X25519 临时密钥只存在于两端内存 |
| 用自己的公钥替换宿主机公钥（MITM） | 冒充宿主机 | 客户端本地固定 `hpk` 比对失败 → `host_pubkey_mismatch` |
| 录制并重放合法密文帧 | 重放登录 / 操作 | 单调序号校验失败 → `e2ee_replay_or_out_of_order` |
| 拿到别人的 slug，直接访问 `/<slug>/` | 蹭通道 | 宿主机白名单无此设备 → `client_not_authorized` |
| 绕过网关，直接向 Agent 注入明文 HTTP | 探测本机端口 / 读 DSH 明文接口 | Agent 本地 Default-Deny → `403 e2e_strict_agent_blocked` |
| 让本机 DSH 误以为请求来自 `127.0.0.1` | 免密登录 | Agent 注入 `X-DSH-Via-Gateway: 1`、`X-DSH-Untrusted-Relay: 1`，DSH 不再按本机免密处理 |
| 窃取浏览器 Cookie | 劫持会话 | 严格模式下 Agent 直接删除 `Cookie` / `Authorization`；路由 Cookie 仅含 hostId 且 `HttpOnly` |
| 用被吊销的旧设备 | 继续接入 | 宿主机在握手第 3 步复核白名单 → `client_revoked` |
| 管理员想看用户 DSH 内容 | —— | 面板只有 IP / 流量 / 时长 / 会话数，无内容、无凭据 |

**结论**：要"登录某个用户的 DSH"，攻击者必须同时具备 ①该账号的通道准入 ②该用户某台已授权设备的私钥 ③DSH 解锁凭据。这三样分散在**服务器、用户设备、宿主机**三个互不信任的位置，任何单点失陷（包括中转服务器整机被控）都无法凑齐。所以"拖了中转库就能人人登录"在架构上不成立。

### 6.3 唯一能击穿这套设计的情况（如实说明）

**用户在网关账号和 DSH 解锁处使用同一个密码**，且中转被拖库、该口令又被离线爆破或撞库命中。此时攻击者虽然仍过不了设备白名单，但用户在其他地方的同类凭据会连带暴露。

因此产品在三个层面强制解耦：登录页文案明确"仅用于中转通道准入"、`/auth` 成功后**绝不回传明文密码**、插件侧只接收 `slug / publicUrl / agentSecret`。**运维与用户须知：中转密码与 DSH 解锁密码必须是两个不同的强口令。**

---

## 7. 宿主机本地零知识防火墙

网关的拦截只是"第一道礼貌"，真正的边界在本机 Agent 里（`gateway-agent.mjs`）：

- **严格模式 = 明文业务接口拒绝清单**（与宿主机策略一致）：拒绝 `/api/*`、`/botmode/api/*`、`/gw/*`、`/__dsh/connect`（含 `?password=`）以及任何带 `token/password/secret/auth` 查询参数的请求；HTML 与静态资源放行，让浏览器加载宿主机自己的零知识解锁页。业务数据只能走 `/__dsh/e2e` / `/__dsh/ws` 密文帧。
- **纯盲中转模式**（`DSH_BLIND_RELAY_ONLY=1`）仍然只放行 E2EE 端点（`/__dsh/health`、`/__dsh/handshake`、`/__dsh/pair`、`/__dsh/challenge`、`/__dsh/bind`、`/__dsh/v3/*`、`/__dsh/e2e`），一个字节明文前端都不透传。
- **v2 与 v3 并存**：老客户端的 `handshake → bind → e2e` 与 v3 的 `pair → challenge → bind → e2e` 都在白名单内，避免升级网关后旧客户端断连；带 `?password=` / `?token=` 的明文链接一律拒绝。
- **WS 白名单**：只允许 `/__dsh/ws` 密文通道。
- **凭据剥离**：严格模式下删除 `Cookie` 与 `Authorization`，避免被不可信中转注入或窃听。
- **头注入防护**：剥离一切 `x-dsh-local-*`、`x-dsh-via-gateway`、`x-dsh-untrusted-relay`、`x-dsh-e2e-enforced` 等可能伪造本地信任边界的保留头，再由 Agent 重新写入。
- **拒绝可疑请求**：路径穿越、空字节、`?token=` / `?password=` / `?secret=` / `?auth=` 一律拒绝。
- **出站连接**：Agent 主动向网关发起 `wss`（`rt` / `bulk` 双泳道热备），本机**不需要任何入站端口**。

```bash
# 攻击模拟测试（含"恶意中转直连 Agent"场景）
npm test
# ✔ 恶意中转服务器攻击模拟：绕过服务端拦截直接向 Agent 注入非 E2EE 请求，验证宿主机本地白名单强制拦截
# ✔ 端到端双向公钥认证与 AES-256-GCM 穿透盲中转：防中转窃听、防冒充宿主机(MITM)、防未授权登录、防重放与设备吊销
```

---

## 8. 管理面板（`/admin`）能看到什么

独立端口（默认 `127.0.0.1:44693`）与 443 业务入口物理隔离，管理员密码 + 连续失败封 IP。

**能看到**：注册用户数、在线主机数、在线客户端设备数、上行/下行/总流量、请求数、主机与客户端 IP、累计/本次在线时长、会话历史、账号启停、强制踢下线；多主机账号会按设备逐台展示在线状态、流量与入口 URL。

**看不到**：任何密码、任何 `agentSecret` 明文、任何 DSH 解锁凭据、任何业务报文内容、任何 Cookie。

---

## 9. 快速开始

```bash
# 1. 运行内置测试（无需 npm install）
npm test

# 2. 复制并填写环境变量（务必 chmod 600）
cp .env.example .env
chmod 600 .env
# 编辑 .env 填入 SMTP、Turnstile、管理员密码与会话密钥

# 3. 启动中转服务器
set -a && source .env && set +a
npm start
```

宿主机侧（另一台机器，DSH 所在的机器）：

```bash
# 参数：<home> 为 DSH 数据目录，[localPort] 为本机 DSH 监听端口
# 也可把 gatewayUrl / hostId / secret 写进 <home>/state/gateway-identity.json
DSH_GATEWAY_URL=https://quaybot.cc.cd \
DSH_GATEWAY_HOST_ID=<你的 slug> \
DSH_GATEWAY_SECRET=<注册或轮换时下发的 agentSecret> \
DSH_REMOTE_E2E_STRICT=1 \
node src/gateway-agent.mjs "$HOME/.dsh" 44691
```

---

## 10. 环境变量

| 变量 | 默认 / 建议 | 说明 |
| --- | --- | --- |
| `DSH_GATEWAY_HOST` / `DSH_GATEWAY_PORT` | `127.0.0.1` / `44692` | 业务入口，建议只监听本机由 Nginx 反代 |
| `DSH_GATEWAY_DATA_DIR` | `~/.dsh-gateway-hub` | 账号库、遥测、主机绑定表（`0600`） |
| `DSH_GATEWAY_PUBLIC_URL` | 空 | 对外域名，用于生成专属入口链接 |
| `DSH_GATEWAY_CLIENT_URL` | 空 | 设备页「打开设备」的跳转模板，支持 `{hostId}`；留空默认 `https://<publicUrl>/<hostId>` |
| `DSH_GATEWAY_REQUIRE_ACCOUNT` | `1` | 强制账号准入 |
| `DSH_GATEWAY_RANDOM_SLUG` | `0`（模板建议 `1`） | 高熵不可枚举路径 |
| `DSH_BLIND_RELAY_ONLY` | `0`（模板建议 `1`） | 纯盲中转：不透传任何明文接口或前端页面 |
| `DSH_TRUSTED_PROXIES` | `127.0.0.1,::1` | 仅信任这些来源的 `X-Real-IP` / `X-Forwarded-For` |
| `DSH_AUTH_ALLOWED_ORIGINS` | 空（仅本机） | 允许内嵌 `/auth?embed=1` 的来源 |
| `DSH_CORS_ALLOWED_ORIGINS` | 空 | 允许跨域直连密文通道的独立静态客户端域 |
| `DSH_SMTP_HOST/PORT/USER/PASS` | Gmail SMTPS `465` | 邮箱验证码投递（应用专用密码） |
| `DSH_TURNSTILE_SITEKEY/SECRET` | 空 | Cloudflare Turnstile 人机验证 |
| `DSH_ADMIN_HOST/PORT` | `127.0.0.1` / `44693` | 管理面板独立端口 |
| `DSH_ADMIN_MAX_FAILURES` | `5` | 管理员密码连续错误封禁阈值 |
| `DSH_ADMIN_PASSWORD` | —— | 管理面板口令 |
| `DSH_HUB_SESSION_SECRET` | —— | 会话令牌签名密钥（64 hex） |

---

## 11. 关键路由

| 路径 | 说明 |
| --- | --- |
| `GET /` | 入口落地页（引导至 `/auth`） |
| `GET /ping` `GET /healthz` | 健康检查，返回 `200 ok` |
| `GET /auth` | 登录 / 注册 / 找回密码（支持 `?embed=1` 内嵌插件） |
| `GET /devices` | 我的设备（多主机列表，点击跳转对应设备入口） |
| `GET/POST /api/account/hosts` | 列出 / 新增设备（新增返回一次性 `agentSecret`） |
| `POST /api/account/hosts/rotate` `/revoke` | 轮换单台设备密钥 / 移除设备 |
| `POST /api/account/logout` | 退出账号会话 |
| `POST /api/auth/send-code` `/register` `/login` `/reset-password` `/rotate-secret` | 账号接口 |
| `GET /admin` | 管理面板（独立端口） |
| `WS /agent/<账号>/remoteN` | 宿主机 Agent 反向注册（`X-Agent-Secret` + 双泳道；`/agent/<账号>` 兼容旧版） |
| `ALL /<账号>/remoteN/*` | 设备专属远程入口（`/<账号>` 为 `remote1` 的旧版别名） |
| `POST /<账号>/remoteN/__dsh/e2e` | E2EE v3 密文业务通道 |
| `WS /<账号>/remoteN/__dsh/ws` | 密文全双工通道（含虚拟屏画面流） |
| `POST /<账号>/remoteN/__dsh/v3/pair` `/challenge` `/bind` | 设备配对与绑定 |
| `GET /<账号>/remoteN/__dsh/health` | 宿主机在线探活 |

---

## 12. 目录结构

```text
quayremote/
├── src/
│   ├── gateway-server.mjs     # 中转枢纽：HTTP/SSE/WS 盲转发、双泳道热备、账号与管理路由、可信反代校验、CORS
│   ├── hub-accounts.mjs       # 注册/登录/找回、密码策略(≥9位含字母数字)、scrypt、agentSecret 仅存哈希与轮换、遥测
│   ├── hub-smtp.mjs           # 零依赖 SMTPS 客户端（smtp.gmail.com:465 + AUTH LOGIN）
│   ├── hub-pages.mjs          # 零知识认证页（/auth）、我的设备页（/devices，多主机）与独立管理面板（/admin）
│   ├── ws.mjs                 # 零依赖 RFC 6455 WebSocket 服务端/客户端
│   ├── gateway-agent.mjs      # 宿主机反向连接客户端（rt/bulk 双泳道 + 本地白名单防火墙 + 不可信中转头标记）
│   └── e2ee-identity.mjs      # E2EE v3：Ed25519 身份 + X25519 + HKDF + AES-256-GCM + 配对与吊销
├── workers/
│   ├── gateway-worker.js      # Cloudflare Workers + Durable Objects 对等实现（通道 1）
│   └── wrangler.toml.example
├── deploy/
│   ├── nginx-quayremote.conf.example  # HTTPS + WebSocket 反代（业务 443 / 管理 8443 隔离）
│   └── quayremote.service.example     # systemd 用户常驻服务
├── test/
│   └── hub.test.mjs           # 端到端测试（含恶意中转攻击模拟）
├── .env.example               # 环境变量模板（所有密钥走环境变量，勿提交真实值）
└── package.json
```

---

## 13. 测试

```bash
npm test
```

覆盖 6 组用例，全部通过：

1. 账号注册/找回、密码策略、Turnstile、双泳道转发与管理面板
2. Cloudflare Workers 版路由解析与严格零知识边缘隔离
3. 零知识加固：无明文 `agentSecret` 落盘、密钥轮换踢线、密码隔离、CSP/postMessage/CORS/可信反代校验
4. **恶意中转模拟**：绕过服务端拦截直连 Agent 注入非 E2EE 请求，宿主机本地白名单强制拦截
5. **E2EE 穿透盲中转**：防窃听、防冒充宿主机（MITM）、防未授权登录、防重放、设备吊销
6. **多主机账号**：登录后设备列表、独立 hostId/密钥、点击跳转入口、密钥轮换与设备吊销

---

## 14. 部署

```bash
# 业务入口 443 → 127.0.0.1:44692；管理入口 8443 → 127.0.0.1:44693
sudo cp deploy/nginx-quayremote.conf.example /etc/nginx/conf.d/quayremote.conf
# 填入证书路径与域名后
sudo nginx -t && sudo systemctl reload nginx

# 常驻服务
mkdir -p ~/.config/systemd/user
cp deploy/quayremote.service.example ~/.config/systemd/user/quayremote.service
systemctl --user daemon-reload && systemctl --user enable --now quayremote
```

---

## 15. 安全边界：这套设计**不**承诺什么

- 不承诺匿名：中转必然知道连接来源 IP、时间与流量规模。
- 不承诺隐藏"有账号存在"这一事实：注册需要邮箱。
- 不保护已被攻破的宿主机：E2EE 管传输，不管本机提权。
- 不防用户自己复用密码（见 §6.3），只能通过文案与接口设计降低概率。
- 非严格模式（`strict` 关闭且未开盲中转）会让明文 HTTP 经过网关内存，仅建议用于兼容旧版解锁页。

---

## 16. FAQ

**Q：网关管理员能不能看到我的 DSH 密码？**
不能。DSH 解锁凭据只在浏览器与宿主机之间的 E2EE 密文里传输，网关没有会话密钥；严格模式下 Agent 还会主动删除明文 `Cookie` 与 `Authorization`。

**Q：服务器数据库被拖走会怎样？**
攻击者拿到邮箱、scrypt 哈希、slug、`agentSecret` 的 SHA-256 和流量统计。这些都不足以登录任何人的 DSH：缺设备私钥、缺 DSH 解锁凭据，且宿主机本地白名单会拒绝未授权设备。

**Q：别人知道我的 `/<slug>` 链接，能直接进我的 DSH 吗？**
不能。slug 只决定"路由到哪台宿主机"，进门还要过设备身份与 DSH 解锁两道门；再叠加 `DSH_GATEWAY_RANDOM_SLUG=1` 的高熵路径，连枚举都做不到。

**Q：中转服务器被换成恶意版本呢？**
宿主机 Agent 不信任中转：本地 Default-Deny 白名单、剥离凭据、重写不可信标记，非 E2EE 请求一律 `403 e2e_strict_agent_blocked`（测试用例 4 覆盖此场景）。

**Q：我换了电脑 / 手机丢了怎么办？**
在宿主机本地吊销该设备公钥即可立即失效；怀疑通道密钥泄露时，登录 `/auth` 勾选轮换，旧 `agentSecret` 立刻作废并踢掉在线旧通道。

**Q：一个账号能绑定几台设备？**
默认 10 台（`remote1…`），每台有独立通道密钥。登录后在 `/devices` 新增、轮换、移除，点任意一台即跳到 `https://quaybot.cc.cd/<账号>/remoteN`；`remote1` 是主设备，不可移除，只能轮换。

**Q：为什么登录后还要再输一次 DSH 的解锁凭据？**
因为那是两套凭据。中转账号负责"能不能用这条通道"，DSH 解锁负责"能不能进这台机器"。刻意分开，正是为了服务器被攻破时用户仍然安全。
