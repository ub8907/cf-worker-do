# Standalone 原生 Rust 版编译与运行指南（Linux / Windows）

`rust/standalone/` 是脱离 Cloudflare Workers / Durable Objects 运行时的**纯原生独立服务端**，基于 `tokio` + `hyper 1` + `tokio-tungstenite` + `rustls`（`ring` 纯 Rust 密码学后端）构建，编译后为单个原生可执行文件（Linux 二进制或 Windows `.exe`），可直接运行在 VPS、物理机、Docker 容器或本地电脑上。

---

## 一、核心特性与目录结构

- **零 Cloudflare / OpenSSL 依赖**：无需 `wrangler`、`worker-build` 或 `libssl-dev`，可直接交叉编译和静态打包。
- **全协议与功能对齐**：
  - VLS WebSocket（支持 `cmd=1` TCP、`cmd=2` Port 53 UDP DNS 转发、`cmd=3` `v1.mux.cool` 多路复用及 XUDP）
  - TRO WebSocket（SHA-224 密码校验）
  - TG Web 单 WS 复用桥接（`/` 桥接页 + `/api/v1/session` + `/api/v1/ws` + 纯 Rust 同步 `AES-256-CTR` + `0xef`/`0xee` MTProto 帧引擎）
  - 控制面板与 Base64 订阅生成（`/` 登录与面板、`<SUB_PATH>` 订阅输出）
  - 直连出站（不内置第三方中继 / 备用回落地址）

```text
rust/standalone/
├── Cargo.toml             # 独立工程配置（Release 默认开启 opt-level=3 / LTO / strip）
├── README.md              # 本文档
├── service.sh             # Linux 一键启动/停止/重启/状态/日志管理脚本
├── service.bat            # Windows 一键启动/停止/重启/状态/日志批处理脚本
└── src/
    ├── main.rs            # HTTP/1.1 + WebSocket 服务端、守护进程命令（start/stop/restart/status）与测试
    ├── logger.rs          # 实时控制台日志与日志开关（off / info / debug）
    ├── config.rs          # 默认常量、环境变量与命令行覆盖解析
    ├── crypto.rs          # SHA-224/256、HMAC、恒定时间比较、同步 AES-256-CTR
    ├── parser.rs          # Base64 Early-Data/UUID/十六进制与主机校验工具
    ├── tunnel.rs          # VLS/TRO/Mux TCP 直连出站与 Port 53 DNS 转发
    ├── telegram.rs        # TG Web 会话租约、令牌签名与单 WS 数据面转发
    ├── subscription.rs    # Base64 节点订阅构造
    └── pages.rs           # 登录页、控制面板与 TG Web 桥接页面（含 CSP Nonce）
```

---

## 二、Linux 环境编译教程

### 1. 安装基础编译工具与 Rust

只需安装基础 C 链接器（无需安装 `pkg-config` 或 `libssl-dev`）：

```bash
# Ubuntu / Debian
sudo apt update && sudo apt install -y build-essential curl git

# CentOS / RHEL / Rocky Linux / AlmaLinux
sudo dnf groupinstall -y "Development Tools" && sudo dnf install -y curl git

# Alpine Linux
apk add --no-cache build-base curl git
```

安装 Rust 工具链（如已安装可跳过）：

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

### 2. 测试与常规构建（动态链接 glibc）

```bash
cd rust/standalone

# 运行内置单元测试（验证订阅生成、VLS Mux 与 TRO 头部解析）
cargo test

# 编译 Release 可执行文件
cargo build --release
```

编译产物位于：`rust/standalone/target/release/cf-edge-standalone`

### 3. 全静态单文件构建（推荐跨发行版分发 / Alpine 使用）

使用 `musl` 目标可生成不依赖宿主 `glibc` 版本的静态单文件二进制，复制到任意同架构 Linux 机器即可直接运行：

```bash
# x86_64 静态构建
rustup target add x86_64-unknown-linux-musl
cd rust/standalone
cargo build --target x86_64-unknown-linux-musl --release
# 产物：target/x86_64-unknown-linux-musl/release/cf-edge-standalone

# 如需 ARM64（aarch64）静态构建（需系统有对应的 musl/gcc 交叉链接器）
rustup target add aarch64-unknown-linux-musl
cargo build --target aarch64-unknown-linux-musl --release
```

---

## 三、Windows 版本编译教程（生成 `.exe`）

### 方式一：在 Windows 本机原生编译（MSVC）

1. 安装 **Visual Studio Build Tools**（勾选 **使用 C++ 的桌面开发**，包含 MSVC 编译器与 Windows SDK）。
2. 下载并运行 `rustup-init.exe` 安装 Rust（默认 `x86_64-pc-windows-msvc` 工具链）。
3. 打开 **PowerShell** 或 **命令提示符**：

```powershell
cd rust\standalone
cargo test
cargo build --release
```

编译产物位于：`rust\standalone\target\release\cf-edge-standalone.exe`

### 方式二：在 Linux 上交叉编译 Windows `.exe`

适合在 Ubuntu / Debian 服务器上直接打包 Windows 可执行文件：

```bash
# 1. 安装 MinGW-w64 交叉编译链
sudo apt update && sudo apt install -y mingw-w64

# 2. 添加 Rust Windows GNU 编译目标
rustup target add x86_64-pc-windows-gnu

# 3. 执行交叉编译
cd rust/standalone
cargo build --target x86_64-pc-windows-gnu --release
```

编译产物位于：`rust/standalone/target/x86_64-pc-windows-gnu/release/cf-edge-standalone.exe`

---

## 四、运行参数与环境变量

### 1. 启动命令示例

**Linux：**
```bash
./cf-edge-standalone \
  --listen 0.0.0.0:8080 \
  --domain "your.domain.com" \
  --uuid "f0ebd662-288e-42cd-b679-87c4b4f587e4" \
  --password "你的强密码"
```

**Windows PowerShell：**
```powershell
.\cf-edge-standalone.exe `
  --listen 0.0.0.0:8080 `
  --uuid "f0ebd662-288e-42cd-b679-87c4b4f587e4" `
  --password "你的强密码"
```

### 2. 后台启动 / 停止 / 状态命令（防 SSH 或命令窗口关闭中断）

程序内置进程脱离与信号免疫机制，**不依赖 `tmux` / `screen`**：
- **Linux / macOS**：`start` 使用独立进程组（`process_group(0)`）创建子进程，重定向标准输入输出到日志文件，并显式忽略 `SIGHUP` 挂断信号；**断开 SSH 或关闭终端窗口后服务继续在后台运行**。
- **Windows**：`start` 使用 `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW` 创建无窗口分离进程；**关闭 cmd / PowerShell / Windows Terminal 窗口后服务继续在后台运行**，且不残留黑框。

**直接使用二进制命令：**

```bash
# Linux 后台启动 / 查看状态 / 重启 / 停止
./cf-edge-standalone start --listen 0.0.0.0:8080 --password "你的强密码"
./cf-edge-standalone status
./cf-edge-standalone restart --listen 0.0.0.0:8080 --password "你的强密码"
./cf-edge-standalone stop
```

```powershell
# Windows 后台启动 / 查看状态 / 重启 / 停止
.\cf-edge-standalone.exe start --listen 0.0.0.0:8080 --password "你的强密码"
.\cf-edge-standalone.exe status
.\cf-edge-standalone.exe restart --listen 0.0.0.0:8080 --password "你的强密码"
.\cf-edge-standalone.exe stop
```

**也可使用附带的管理脚本（自动查找同目录或 `target/release` 中的可执行文件）：**

```bash
chmod +x service.sh
./service.sh start --listen 0.0.0.0:8080 --password "你的强密码"
./service.sh status
./service.sh logs
./service.sh stop
```

```cmd
service.bat start --listen 0.0.0.0:8080 --password "你的强密码"
service.bat status
service.bat logs
service.bat stop
```

> 提示：若使用 `systemd` 或 Docker 托管，直接运行 `./cf-edge-standalone --listen ...` 或 `./cf-edge-standalone run --listen ...` 即可保持前台运行。

### 3. 子命令与命令行选项一览

| 子命令 | 说明 |
| --- | --- |
| `run`（默认） | 前台运行（不带子命令直接传参时等同于 `run`，适合 `systemd` / Docker） |
| `start` | 脱离终端在后台持续运行，记录 PID 与日志，防 SSH / 命令行窗口关闭退出 |
| `stop` | 向后台进程发送优雅停止信号（超时后强制结束）并清理 PID 文件 |
| `restart` | 先执行 `stop`，再以新参数执行 `start` |
| `status` | 检查后台进程存活状态与 PID |

| 参数 | 对应环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--listen <ADDR:PORT>` | `LISTEN` / `PORT` | `0.0.0.0:8080` | 监听地址与端口（若仅设置 `PORT=3000` 则监听 `0.0.0.0:3000`） |
| `--domain <HOST>` | `DOMAIN` / `CUSTOM_DOMAIN` | 自动识别请求 `Host` | 指定固定域名（用于订阅链接、控制面板与 TG Web 桥接校验，即使经由反代/IP 访问也可生效） |
| `--uuid <UUID>` | `UUID` | 内置示例 UUID | VLS 主认证 UUID 与默认订阅路径 |
| `--password <PASS>` | `PASSWORD` / `PASSWD` | `123456` | 登录面板密码与 TRO 认证凭证 |
| `--sub-path <PATH>` | `SUB_PATH` | `link`（解析为 `UUID`） | 自定义订阅路径前缀 |
| `--secret <HEX>` | `SECRET` | 复用 `UUID` | TG Web 桥接 HMAC/密钥派生凭证 |
| `--log <MODE>` | `LOG` / `LOG_LEVEL` | `on`（`info`） | 实时日志开关：`off`（关闭）/ `on`、`info`（标准）/ `debug`（详细） |
| `--no-log`, `--quiet` | — | — | 快捷关闭所有运行时控制台日志（等同 `--log off`） |
| `--debug`, `-v` | — | — | 快捷开启详细调试日志（等同 `--log debug`） |
| `--pid-file <FILE>` | `PID_FILE` | `./cf-edge-standalone.pid` | 后台模式 PID 文件路径 |
| `--log-file <FILE>` | `LOG_FILE` | `./cf-edge-standalone.log` | 后台模式标准输出/错误日志文件路径 |
| `-h`, `--help` | — | — | 打印帮助信息 |

**额外环境变量：**
- `CFIP`：自定义订阅输出的优选地址列表（逗号分隔，如 `ip.sb:443#US,1.1.1.1:443#CF`）。
- `DISABLE_ECH`（默认 `true`）与 `ECH`：控制订阅链接是否附带 ECH 查询参数。

---

## 五、后台托管与 TLS 反向网关建议

`cf-edge-standalone` 本身监听纯 HTTP / WS 明文端口。不同场景下的访问能力如下：

1. **直接 `IP:端口` 访问**：
   - VLS / TRO / Mux WebSocket（客户端关闭 TLS、使用 `ws` 明文模式）可直接连接 `IP:端口`。
   - `/health`、控制面板 `http://IP:端口/` 与订阅路径 `http://IP:端口/<UUID>` 可直接访问（注意：若直接以 `IP:端口` 打开控制面板，浏览器显示的 `https://` 链接需按需手动改为 `http://` 与明文端口）。
2. **推荐通过 Caddy / Nginx 绑定域名并启用 HTTPS（TLS）**：
   - TG Web 桥接页在浏览器侧依赖 `WebCrypto` 与同源 `wss://` 安全上下文，**必须通过不带端口的标准 HTTPS 域名（443 端口）访问**；
   - 若使用 Nginx 反向网关转发到本程序，务必透传原始 `Host` 请求头以及 WebSocket 所需的 `Upgrade` / `Connection: upgrade` 请求头（HTTP/1.1），同时不要全局注入 `X-Frame-Options: DENY/SAMEORIGIN`（以免拦截 TG Web 桥接页嵌入），否则 `/api/v1/ws` 握手、iframe 加载或主机 HMAC 校验会失败；
   - 可使用 `./cf-edge-standalone --debug` 前台运行，或在 `start` 后通过 `tail -f cf-edge-standalone.log` / `./service.sh logs` 实时查看 `[TG]` 日志，定位 `Bridge gate`、`Origin`、`/api/v1/ws`、`MTProto head` 或上游 `kws*.web.telegram.org` 连接错误；
   - 客户端若需开启 `wss` + TLS 节点连接，也需由前置网关（Caddy / Nginx / Cloudflare）终结 TLS 并转发到本地 `127.0.0.1:8080`。

### systemd 后台服务示例（Linux）

创建 `/etc/systemd/system/cf-edge.service`：

```ini
[Unit]
Description=CF Edge Standalone Rust Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/cf-edge
ExecStart=/opt/cf-edge/cf-edge-standalone --listen 127.0.0.1:8080 --uuid "你的UUID" --password "你的密码"
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

启用并启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cf-edge
sudo systemctl status cf-edge
```

---

## 六、验证与常见排查

```bash
# 1. 本地健康检查（应返回 {"ok":true}）
curl -s http://127.0.0.1:8080/health

# 2. 检查登录页状态码（应返回 HTTP/1.1 200 OK）
curl -I http://127.0.0.1:8080/
```

- **Windows 交叉编译报 `x86_64-w64-mingw32-gcc: not found`**：确认已执行 `sudo apt install -y mingw-w64`。
- **Linux 复制可执行文件到另一台服务器后提示 `GLIBC_2.xx not found`**：改用 `x86_64-unknown-linux-musl` 全静态目标重新编译。
- **外部无法连接 `IP:端口`**：确认启动参数使用 `--listen 0.0.0.0:8080`（而非 `127.0.0.1`），并检查云厂商安全组与系统防火墙（`ufw` / `firewalld` / Windows Defender 防火墙）放行对应端口。
