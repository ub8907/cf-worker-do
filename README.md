# cf-worker-do

基于 **Cloudflare Workers + Durable Objects (DO)** 构建的模块化边缘网络服务，全链路运行在单个 `WorkerDO` 实例内，支持持久化 WebSocket 长连接、节点订阅生成、TCP/DNS 转发以及 **TG Web 单 WebSocket 全多路复用通道**。

---

## 核心特性

- **单 DO 实例一跳直达**：Worker 入口仅将 `/health` 在边缘直接响应（0 次 DO 调用），其余 HTTP 与 WebSocket 请求一跳直达单个 `WorkerDO`，无分片与跨 DO RPC 开销。
- **WebSocket 持久长连接**：在 `WorkerDO` 内维护长连接与内存会话状态，减少重复建连请求。
- **TG Web 单 WS 多路复用**：整个 TG Web 会话仅建立 1 条 `/api/v1/ws` WebSocket，通过帧头 `sid` 并发复用多路 DC 与媒体流，各自独立窗口流控与关闭。
- **内置管理面板与订阅输出**：提供登录面板、节点订阅 Base64 输出与自定义优选域名列表（`CFIP`）。

---

## 目录结构

```text
├── wrangler.toml              # Cloudflare Worker 与 Durable Object (EDGE_DO) 配置
├── package.json               # 构建与部署脚本
└── src/
    ├── index.js               # Worker 入口（/health 边缘响应 + 1 跳转发至 WorkerDO）
    ├── config/                # 环境变量、常量与默认优选域名列表 (cfip.js)
    ├── core/                  # 二进制/编解码工具、哈希加密、地址解析与 Socket 封装
    ├── durable/               # WorkerDO 统一运行时（状态加载、会话租约与路由分发）
    ├── tunnel/                # 隧道协议头解析、Mux 解复用 (mux.js) 及 TCP / DNS / S5 / HTTP 中继转发
    ├── telegram/              # TG Web 帧编解码、AES-CTR 流加密、令牌鉴权与多路会话
    ├── services/              # 节点链接生成、Base64 订阅组装与中继地址持久化
    ├── pages/                 # 登录页、管理面板页与 TG Web 桥接页 (单 WS 多路复用)
    ├── routes/                # 健康检查、会话签发、WebSocket 升级与订阅路由
    └── types/                 # Cloudflare Workers 类型声明
```

---

## 快速部署

### 1. 安装依赖

```bash
npm install
```

### 2. 本地调试

```bash
npm run dev
```

### 3. 构建与发布到 Cloudflare Workers

项目已配置 `wrangler.toml` 中的 Durable Object 绑定（`EDGE_DO -> WorkerDO`）与 SQLite 迁移（`[[migrations]]`）：

```bash
npm run build
npm run deploy
```

> 部署完成后，建议在 Cloudflare Dashboard 的 **Worker -> Settings -> Bindings** 确认存在 `EDGE_DO -> WorkerDO` 绑定，否则请求会退回普通 Worker 兜底模式运行。

### 4. 类型检查

```bash
npm run lint
```

---

## 环境变量说明

可在 `wrangler.toml` 的 `[vars]` 或 Cloudflare Dashboard / `wrangler secret put` 中配置（均为可选）：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `UUID` | `f0ebd662-288e-42cd-b679-87c4b4f587e4` | 通行 UUID，同时作为默认订阅路径与 TG 密钥来源 |
| `PASSWORD` | `123456` | 根路径管理面板登录密码（建议部署后务必修改） |
| `SUB_PATH` | `link`（等价于使用 `UUID`） | 自定义订阅路径，建议改为随机复杂字符串防扫描 |
| `CFIP` | 内置优选列表 | 自定义优选域名/IP（支持逗号或换行分隔，`host:port#备注`） |
| `DISABLE_TROJAN` | `false` | 设为 `true` 时在订阅与隧道入口中关闭该协议 |
| `DISABLE_ECH` | `true` | 设为 `false` 时在订阅链接中附加 ECH 参数 |
| `ECH` | `cloudflare-ech.com+https://dns.alidns.com/dns-query` | 自定义 ECH 配置来源 |
| `SECRET` | 默认同 `UUID` | TG Web 通道专用密钥（32 位 hex 或带 `dd/ee/ef` 前缀） |
| `DO_NAME` | `main` | Durable Object 实例名称 |

---

## 接口说明

- `GET /`：管理面板登录页（带 `?password=...` 进入面板）；带有效 `?bridge=` 签名时返回 TG Web 桥接页。
- `GET /?ed=2560`（`Upgrade: websocket`）：节点 WebSocket 隧道入口（支持 `Sec-WebSocket-Protocol` 携带 early data 首包）。
- `GET /<SUB_PATH>`：输出 Base64 编码节点订阅（未设置 `SUB_PATH` 时为 `/<UUID>`）。
- `POST` / `DELETE` `/api/v1/session`：TG Web 会话握手签发与注销。
- `GET /api/v1/ws`（`Upgrade: websocket`）：TG Web 多路复用 WebSocket 通道（全会话共用 1 条连接）。
- `GET /health`：边缘健康检查，返回 `{"ok":true}`。

### 客户端注意事项

- **v2rayN / 节点客户端 Mux 多路复用**：已在独立模块 `src/tunnel/mux.js` 中补充实现 Xray `cmd=3`（`v1.mux.cool`）服务端解复用（支持 TCP 与 DNS 53 分流、帧分片/粘包重组及中继回退）。注意该能力属于**新增协议解析（原版 `_worker.js` 不包含）**，在客户端开启 Mux 后需实际配合 v2rayN 实测验证；如遇异常可暂时在客户端关闭 Mux。
- **TG Web 通道**：支持 Web 桥接协议的客户端通过面板生成的分享链接直接连接 Worker 域名；由于不经过 `CFIP` 优选域名，需保证本地网络可直连 Worker 域名。

---

## Cloudflare WAF 防扫描建议

在 Cloudflare **Security -> WAF -> Custom rules** 中使用白名单拦截规则（Action 选 **Block**），可直接由边缘节点拦截未授权路径与扫描器，避免消耗 Worker / DO 请求额度：

**仅保留节点隧道与订阅（推荐最简规则）：**

```text
not (
  (http.request.uri.path eq "/" and http.request.method eq "GET" and any(http.request.headers["upgrade"][*] eq "websocket"))
  or
  (http.request.uri.path eq "/你的SUB_PATH" and http.request.method eq "GET")
)
```

**如需同时保留 TG Web 通道：**

```text
not (
  (http.request.uri.path eq "/" and http.request.method eq "GET" and any(http.request.headers["upgrade"][*] eq "websocket"))
  or
  (http.request.uri.path eq "/你的SUB_PATH" and http.request.method eq "GET")
  or
  (http.request.uri.path eq "/" and http.request.method eq "GET" and starts_with(http.request.uri.query, "bridge="))
  or
  (http.request.uri.path eq "/api/v1/session" and http.request.method in {"POST" "DELETE"})
  or
  (http.request.uri.path eq "/api/v1/ws" and http.request.method eq "GET" and any(http.request.headers["upgrade"][*] eq "websocket"))
)
```
