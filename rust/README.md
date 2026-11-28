# Cloudflare Workers + Durable Objects（Rust / WebAssembly 版）完整安装、构建与部署指南

本目录（`rust/`）是将原 JavaScript 版本完整移植到 **Rust（`workers-rs 0.9.0` + `wasm32-unknown-unknown`）** 的高性能服务端实现，在保持全部协议、路由、安全校验和配置兼容的基础上，消除异步加密开销并降低内存波动。

---

## 一、架构与目录结构

```text
rust/
├── Cargo.toml                  # Rust Crate 配置与加密/异步依赖
├── wrangler.toml               # Cloudflare Workers & WorkerDO 部署配置
├── README.md                   # 本文档
└── src/
    ├── lib.rs                  # Worker 入口（/health 边缘直出 + EDGE_DO 转发）与 9 项单元测试
    ├── config/                 # 默认常量、CFIP 解析、环境变量解析
    ├── core/                   # 地址解析、恒定时间比较（ct_eq）、SHA-224/256、HMAC
    ├── durable/worker_do.rs    # WorkerDO 实例（持久 relayIP + 内存会话租约 + 长连接复用）
    ├── pages/                  # 登录页、控制面板、TG Web 桥接页（含随机 CSP Nonce）
    ├── routes/                 # /health、/api/v1/session、/api/v1/ws、订阅与 WebSocket 路由
    ├── services/               # 节点链接生成、DO Storage 持久化 relayIP、Base64 订阅
    ├── telegram/               # 纯 Rust 同步 AES-256-CTR、MTProto 分帧、令牌签名、单 WS 多路复用
    └── tunnel/                 # VLS (cmd=1/2/3 Mux)、TRO、S5/HTTP 回落转发、Port 53 DNS 转发
```

### 核心性能优势

1. **纯 Rust 同步 `AES-256-CTR` 流加解密**：使用 `aes` + `ctr` crate 在 WASM 线性内存中同步完成字节流加解密，取代 JS 每包一次 `crypto.subtle` `Promise` 跨边界调用。
2. **零 GC 停顿的多路复用引擎**：`MuxHandler`（支持 Xray `cmd=3` / `v1.mux.cool` 与 XUDP）和 `PktBuffer`（支持 `0xef`/`0xee` MTProto 包帧）基于连续字节切片解析，大幅减少高频小包分配。
3. **单跳 Durable Object 运行时**：除 `/health` 直接在边缘节点响应（0 次 DO 请求）外，所有 HTTP 与长连接 WebSocket（VLS/TRO/Mux 以及 TG Web 全会话单条 WS `laneId=0`）均在一跳内由 `WorkerDO` 承载。

---

## 二、全新 Linux 环境安装教程

以下步骤适用于一台刚重装或初始化的 Linux 服务器 / WSL2 / 本地 Ubuntu 虚拟机。

### 1. 安装系统构建工具与 OpenSSL 开发库

`worker-build` 在编译安装期间需要 C 工具链、链接器与 OpenSSL 头文件（供 `openssl-sys` 探测）。

#### Ubuntu / Debian（推荐）

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev curl git ca-certificates
```

#### CentOS / RHEL / Rocky Linux / AlmaLinux

```bash
sudo dnf groupinstall -y "Development Tools"
sudo dnf install -y pkgconfig openssl-devel curl git ca-certificates
```

#### Alpine Linux

```bash
apk add --no-cache build-base pkgconfig openssl-dev curl git ca-certificates
```

---

### 2. 安装 Node.js（20 LTS 或 22 LTS）

Cloudflare 官方部署工具 `wrangler` 基于 Node.js 运行。

```bash
# Ubuntu / Debian 使用 NodeSource 安装 Node.js 22 LTS
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs

# 验证版本（建议 Node >= 20，npm >= 10）
node -v
npm -v
```

> 如果使用 `nvm` 或 `fnm` 管理 Node.js，请确保交互终端与脚本均可访问 `node` 和 `npx`。

---

### 3. 安装 Rust 工具链并添加 WASM 目标

```bash
# 使用官方 rustup 安装最新稳定版 Rust（默认确认输入 1）
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# 加载 Cargo 环境变量到当前 Shell
source "$HOME/.cargo/env"

# 添加 Cloudflare Workers 所需的 WebAssembly 编译目标
rustup target add wasm32-unknown-unknown

# 验证环境
rustc --version
cargo --version
rustup target list --installed
```

> 预期输出应包含 `wasm32-unknown-unknown`。

---

### 4. 安装 `worker-build` 与 `wrangler`

`worker-build` 负责把 Rust 编译出的 `.wasm` 打包为 Cloudflare Workers 可直接加载的 `build/worker/shim.mjs` 入口与胶水代码。

```bash
# 安装 worker-build（需已安装上述 pkg-config 与 libssl-dev）
cargo install worker-build

# 全局安装 wrangler（也可以部署时使用 npx wrangler）
npm install -g wrangler

# 验证版本
worker-build --version
wrangler --version
```

---

## 三、本地测试与 WASM 构建

进入项目的 `rust/` 目录操作：

```bash
cd rust
```

### 1. 运行本地原生单元测试

在宿主 Linux（`x86_64` / `aarch64`）上验证加密、分帧、令牌校验、VLS/TRO 头部解析、Mux `cmd=3` 编解码与订阅生成逻辑：

```bash
cargo test
```

预期全部 9 项测试通过（`test result: ok. 9 passed; 0 failed`）。

### 2. 检查与编译 `wasm32-unknown-unknown`

单独验证 Rust -> WASM 编译（不打包胶水 JS）：

```bash
# 快速语法与类型检查
cargo check --target wasm32-unknown-unknown

# 编译 Release 优化版 WASM（开启 LTO 与符号裁剪，产物体积约 1.4 MB）
cargo build --target wasm32-unknown-unknown --release
```

生成产物路径：`target/wasm32-unknown-unknown/release/cf_worker_do.wasm`。

### 3. 生成 Cloudflare Workers 可部署产物

执行 `worker-build --release`（也是 `wrangler.toml` 中 `[build]` 自动调用的命令）：

```bash
worker-build --release
```

构建完成后，会在 `rust/build/worker/` 下生成 `shim.mjs` 与编译优化后的 `.wasm` 文件（已被 `.gitignore` 忽略，无需提交到 Git）。

---

## 四、部署到 Cloudflare Workers（完整教程）

### 第一步：登录 Cloudflare 账号

```bash
wrangler login
```

终端会输出一个授权 URL：
- **本地桌面环境**：会自动打开浏览器，点击 **Allow** 完成 OAuth 授权。
- **无图形界面远程 Linux 服务器（SSH）**：复制终端打印的 `https://dash.cloudflare.com/oauth2/auth?...` 到本地电脑浏览器打开并授权；若回调 `localhost:8976` 无法连通服务器，也可改用 API Token 环境变量方式：

```bash
# 无浏览器环境使用 API Token（Cloudflare 控制台 -> My Profile -> API Tokens -> Edit Cloudflare Workers 模板）
export CLOUDFLARE_API_TOKEN="你的_API_TOKEN"
export CLOUDFLARE_ACCOUNT_ID="你的_ACCOUNT_ID"

# 验证身份
wrangler whoami
```

---

### 第二步：检查 `rust/wrangler.toml` 配置

查看当前 `rust/wrangler.toml`：

```toml
name = "cf-worker-do"
main = "build/worker/shim.mjs"
compatibility_date = "2025-01-01"

[build]
command = "worker-build --release"

[durable_objects]
bindings = [
  { name = "EDGE_DO", class_name = "WorkerDO" }
]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["WorkerDO"]
```

#### 配置要点说明

1. **`name`**：Worker 服务名称（默认 `cf-worker-do`，对应 `https://cf-worker-do.<你的子域>.workers.dev`）。如要覆盖已有 Worker，请将其改成你在 Cloudflare 上相同的 Worker 名称。
2. **`[[migrations]]`**：
   - **全新部署**：保持 `tag = "v1"` 与 `new_sqlite_classes = ["WorkerDO"]` 即可（Cloudflare Workers Free 免费套餐同样支持 SQLite-backed Durable Objects）。
   - **覆盖原 JS 版同一个 Worker（已存在 `v1` 迁移）**：因为原版已经使用过 `tag = "v1"` 创建 `WorkerDO`，覆盖部署时通常保持相同的 `name`、`EDGE_DO`、`WorkerDO` 与 `migrations` 即可直接平滑升级代码，无需新增迁移；若之前使用过非 SQLite 的 `new_classes`，请勿随意更改为 `new_sqlite_classes`（保持与原 `wrangler.toml` 一致）。

---

### 第三步：配置环境变量与密钥（强烈推荐修改默认值）

**安全建议**：`UUID`、`PASSWORD`、`SECRET` 属于访问凭证，请使用 `wrangler secret put`（加密存储，不入代码库），不要明文写进 Git。

在 `rust/` 目录下依次设置：

```bash
# 1. 设置主 UUID（可使用 uuidgen 生成，需同步更新客户端配置）
wrangler secret put UUID

# 2. 设置控制面板与 TRO 登录密码（默认 123456，务必修改！）
wrangler secret put PASSWORD

# 3. 可选：独立 TG Web 桥接密钥（32位 hex，留空则自动复用 UUID）
# wrangler secret put SECRET
```

非敏感配置可在 `rust/wrangler.toml` 的 `[vars]` 下取消注释并按需修改，或在 Cloudflare Dashboard -> Workers -> Settings -> Variables 中设置：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `UUID` | 内置示例 UUID | VLS 主识别 ID / 默认订阅路径 |
| `PASSWORD` | `123456` | 面板登录密码与 TRO 凭证 |
| `SECRET` | 复用 `UUID` | TG Web 桥接认证密钥 |
| `SUB_PATH` | `link`（解析为 `UUID`） | 自定义订阅路径 |
| `DO_NAME` | `main` | 单一 Durable Object 实例名称 |
| `CFIP` | 内置优选列表 | 自定义订阅优选域名/IP（逗号分隔） |
| `DISABLE_ECH` | `true` | 是否关闭订阅链接中的 ECH 参数 |
| `ECH` | `cloudflare-ech.com+...` | ECH 查询参数 |

> 若在运行时需要临时修改中继地址（`relayIP`），可访问 `/<relay_key>=<新地址>`，会自动持久化写入 `WorkerDO` Storage，重启不丢失。

---

### 第四步：执行一键编译与部署

在 `rust/` 目录运行：

```bash
cd rust
wrangler deploy
```

`wrangler` 会自动：
1. 调用 `worker-build --release` 编译 Rust 代码并打包 WASM；
2. 上传 `shim.mjs` 与 `.wasm` 到 Cloudflare；
3. 注册 `EDGE_DO` (`WorkerDO`) Durable Object；
4. 输出线上访问地址（例如 `https://cf-worker-do.xxx.workers.dev`）。

> 建议同时在 Cloudflare Dashboard 为该 Worker 绑定你自己的 **自定义域名（Custom Domain）**，避免 `.workers.dev` 在部分地区网络受限。

---

### 可选：通过 Cloudflare Git 集成自动构建部署

如果希望每次 `git push` 后由 Cloudflare 云端自动构建：

1. Cloudflare Dashboard -> **Workers & Pages** -> 连接 Git 仓库；
2. 将 **Root directory** 设置为 `rust`；
3. 将 **Build command** 设置为：
   ```bash
   cargo install -q worker-build && npx wrangler deploy
   ```
   （如构建镜像已预装 `rustup`，请确保在构建前运行 `rustup target add wasm32-unknown-unknown`）；
4. 将环境变量与 Secret 添加到 Dashboard 设置中。

---

## 五、部署后验证与运维排查

### 1. 基础可用性验证

```bash
# 1. 验证 Edge 0-DO 健康检查接口（应返回 {"ok":true}）
curl -s https://你的域名/health

# 2. 验证面板首页（应返回 200 登录页 HTML）
curl -I https://你的域名/
```

### 2. 实时日志追踪

```bash
cd rust
wrangler tail
```

当客户端建立 VLS/Mux、TRO 或 TG Web 连接时，可以在日志中观察请求路径与 WebSocket 状态。

### 3. 常见报错与解决

| 报错现象 | 原因 | 解决方法 |
| --- | --- | --- |
| `cargo install worker-build` 报错 `Could not find directory of OpenSSL installation` | 系统缺少 `pkg-config` 或 `libssl-dev` | Ubuntu/Debian 执行 `sudo apt install -y pkg-config libssl-dev` 后重试 |
| `error[E0463]: can't find crate for 'core'` / 缺少 target | 未安装 WASM 编译目标 | 执行 `rustup target add wasm32-unknown-unknown` |
| `wrangler deploy` 报 Durable Object 类变更错误 | 覆盖原有 JS Worker 时 `migrations` 不匹配 | 核对原 Worker 的 `wrangler.toml`，确保 `class_name = "WorkerDO"` 与迁移标签一致 |
| `wasm32-unknown-unknown` 编译报 `worker-build` 找不到 | `$HOME/.cargo/bin` 未加入 `PATH` | 执行 `source "$HOME/.cargo/env"` 并写入 `~/.bashrc` |
| Cloudflare 面板提示 `script exceeded size limit` | 使用了 debug 模式或未开启 release 优化 | 确认 `wrangler.toml` 的构建命令为 `worker-build --release` 且 `Cargo.toml` 保留了 `opt-level = 3` 与 `lto = true` |

---

## 六、独立原生版本编译教程（Linux / Windows，无需部署到 Cloudflare）

如果不想部署到 Cloudflare Workers，而是希望在 **VPS、本地 Linux 服务器或 Windows 电脑** 直接作为独立后台服务运行，请使用 `rust/standalone/` 目录的纯原生 Rust 版本（内置 `tokio` + `hyper` + `rustls`，不依赖 `worker-build` 与 OpenSSL）。

### 1. 编译 Linux 版本

```bash
# 仅需基础 C 编译工具与 Rust，无需 libssl-dev
cd rust/standalone
cargo test
cargo build --release
# 产物：rust/standalone/target/release/cf-edge-standalone

# 如需全静态单文件二进制（推荐用于 Alpine / 跨发行版复制）：
rustup target add x86_64-unknown-linux-musl
cargo build --target x86_64-unknown-linux-musl --release
```

### 2. 编译 Windows 版本（`.exe`）

- **在 Windows 本机（MSVC）编译**：安装 Visual Studio Build Tools（C++ 桌面开发）与 `rustup-init.exe`，在 PowerShell 执行：
  ```powershell
  cd rust\standalone
  cargo build --release
  # 产物：rust\standalone\target\release\cf-edge-standalone.exe
  ```
- **在 Linux 上交叉编译 Windows `.exe`**：
  ```bash
  sudo apt install -y mingw-w64
  rustup target add x86_64-pc-windows-gnu
  cd rust/standalone
  cargo build --target x86_64-pc-windows-gnu --release
  # 产物：rust/standalone/target/x86_64-pc-windows-gnu/release/cf-edge-standalone.exe
  ```

### 3. 启动示例

```bash
./cf-edge-standalone --listen 0.0.0.0:8080 --uuid "你的UUID" --password "你的密码"
```

更多完整参数、环境变量与反向网关 TLS 部署说明，请参见 `rust/standalone/README.md`。

