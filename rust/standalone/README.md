# 独立原生版本（Linux / Windows，无需部署到 Cloudflare）编译与运行教程

本目录（`rust/standalone/`）是完全脱离 Cloudflare Workers / WASM 运行时的**原生 Rust 可执行程序**，基于 `tokio` + `hyper` + `tokio-tungstenite`（`rustls` 纯 Rust TLS）实现，直接编译为 **Linux ELF 二进制** 或 **Windows `.exe`**，可直接在任意 VPS、本地 Linux、Windows 电脑或 Docker 容器中运行。

---

## 一、功能特性

- 单一原生可执行文件，无需 Node.js、无需 Wrangler、无需 Cloudflare 账号。
- 纯 Rust TLS（`rustls` + `webpki-roots`），**不依赖 OpenSSL C 开发库**，支持静态编译与跨平台交叉编译。
- 完整支持：
  - VLS（TCP `cmd=1` / UDP Port 53 DNS `cmd=2` / Xray `cmd=3` `v1.mux.cool` 多路复用与 XUDP）
  - TRO 协议与 S5 / HTTP / Direct 回落转发
  - Telegram Web（`/?bridge=...` 桥接页 + `/api/v1/session` + `/api/v1/ws` 单 WS 多路复用 + 同步 `AES-256-CTR`）
  - 登录面板、Base64 订阅输出、`/health` 健康检查与 `--state-file` 本地持久化 `relayIP`

---

## 二、Linux 版本编译教程（在本机直接运行）

### 1. 安装基础编译环境与 Rust

#### Ubuntu / Debian
```bash
sudo apt update && sudo apt install -y build-essential curl git ca-certificates
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

#### CentOS / RHEL / Rocky Linux / AlmaLinux
```bash
sudo dnf groupinstall -y "Development Tools"
sudo dnf install -y curl git ca-certificates
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

> 说明：独立版本不依赖 `pkg-config` 或 `libssl-dev`。

### 2. 编译标准 Linux 动态链接版本

```bash
cd rust/standalone
cargo test
cargo build --release
```

编译产物路径：
`rust/standalone/target/release/cf-edge-standalone`

### 3. 编译全静态单文件 Linux 版本（推荐，兼容任意 Linux 发行版 / Alpine）

```bash
# Ubuntu/Debian 安装 musl-tools
sudo apt install -y musl-tools

# 添加 musl 编译目标
rustup target add x86_64-unknown-linux-musl

# 编译零动态库依赖静态二进制
cd rust/standalone
cargo build --target x86_64-unknown-linux-musl --release
```

静态产物路径（可直接 `scp` 到任意 `x86_64` Linux 服务器运行）：
`rust/standalone/target/x86_64-unknown-linux-musl/release/cf-edge-standalone`

---

## 三、Windows 版本编译教程（生成 `.exe`）

支持两种方式生成 Windows 64 位 `.exe`：

### 方式 A：直接在 Windows 10 / 11 本机编译（MSVC，推荐）

1. 安装 **Visual Studio Build Tools**（勾选 **使用 C++ 的桌面开发** / MSVC v143 + Windows SDK）；
2. 下载并运行官方 **rustup-init.exe**（https://rustup.rs/），默认回车安装；
3. 打开 **PowerShell** 或 **CMD**：
   ```powershell
   cd rust\standalone
   cargo test
   cargo build --release
   ```
4. 生成可执行文件：
   `rust\standalone\target\release\cf-edge-standalone.exe`

### 方式 B：在 Linux 上交叉编译出 Windows `.exe`（无需 Windows 环境）

1. 安装 MinGW-w64 交叉编译器：
   ```bash
   # Ubuntu / Debian
   sudo apt update && sudo apt install -y mingw-w64
   ```
2. 添加 Windows GNU 目标并编译：
   ```bash
   rustup target add x86_64-pc-windows-gnu
   cd rust/standalone
   cargo build --target x86_64-pc-windows-gnu --release
   ```
3. 生成可执行文件：
   `rust/standalone/target/x86_64-pc-windows-gnu/release/cf-edge-standalone.exe`

---

## 四、运行方法与命令行参数

### Linux 启动示例

```bash
./cf-edge-standalone \
  --listen 0.0.0.0:8080 \
  --uuid "f0ebd662-288e-42cd-b679-87c4b4f587e4" \
  --password "你的强密码" \
  --state-file ./relay_state.txt
```

### Windows PowerShell 启动示例

```powershell
.\cf-edge-standalone.exe `
  --listen 0.0.0.0:8080 `
  --uuid "f0ebd662-288e-42cd-b679-87c4b4f587e4" `
  --password "你的强密码" `
  --state-file .\relay_state.txt
```

### 常用参数与环境变量

| CLI 参数 | 对应环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--listen` | `LISTEN` / `PORT` | `0.0.0.0:8080` | 监听地址与端口 |
| `--uuid` | `UUID` | 内置示例 UUID | 主识别 ID |
| `--password` | `PASSWORD` | `123456` | 控制面板与 TRO 密码（强烈建议修改） |
| `--sub-path` | `SUB_PATH` | 同 `UUID` | 订阅访问路径 |
| `--secret` | `SECRET` | 同 `UUID` | TG Web 桥接认证密钥 |
| `--relay-ip` | 环境变量中继键值 | 默认内置中继 | 自定义回落中继地址（支持 S5/HTTP/直连） |
| `--state-file` | — | 无 | 本地持久化保存运行期更新的 `relayIP` |

### 生产环境建议搭配网关启用 HTTPS / WSS

独立程序默认监听 HTTP/WS 明文端口（例如 `127.0.0.1:8080`），在公网使用时建议前方配合 **Caddy** 或 **Nginx** 自动申请并终止 TLS 证书，并将 HTTPS 与 WebSocket（`Upgrade` / `Connection`）流量转发到 `127.0.0.1:8080`。
