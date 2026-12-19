<div align="center">
  <h1>Prism</h1>
  <p><strong>基于 C++23 与 Boost.Asio 的单端口多协议异步代理服务端</strong></p>
  <p>
    TCP · UDP · QUIC · 多路复用 · 可选纯回环管理 API
  </p>
</div>

---

## 一句话看懂 Prism 是什么

**Prism 是一个代理服务端程序**（不是手机/电脑上的客户端软件）。你可以把它运行在自己的电脑或服务器上，然后用 `curl`、Mihomo / Clash 等客户端连接它。

它的特点很简单：

- **一个端口多种协议**：同一个端口可以同时接待 TCP、UDP、QUIC 等多种代理协议，自动识别、无需为每个协议开一堆端口。
- **高性能低占用**：基于 C++23 协程、内存池与异步日志，兼顾吞吐量与低延迟。
- **内置安全边界**：支持每 IP 限流与认证失败封禁、出站私网保护、环境变量密钥注入（`SecretRef`），以及默认关闭、强认证保护的纯回环 HTTP 管理 API。
- **纯 C++ 单个可执行程序**：只需一个二进制文件和一份 JSON 配置即可运行，无额外运行时依赖。

## 支持哪些协议与传输方式？

| 类别 | 支持项 | 大白话说明 |
| --- | --- | --- |
| TCP 代理 | HTTP/1.1、SOCKS5、VLESS、Trojan、VMess、Shadowsocks 2022、AnyTLS、TrustTunnel | 客户端最常用的代理协议 |
| QUIC 代理 | Hysteria2、TUIC（ALPN `h3`，支持同端口按 SNI 分流） | 基于 UDP/QUIC 的高速代理协议 |
| UDP 关联 | SOCKS5、VLESS、Trojan、VMess、Shadowsocks 2022 | 用于 DNS、语音、游戏等 UDP 流量转发 |
| 传输承载（Carrier） | Native TLS、Reality、ShadowTLS、Restls、WebSocket、XHTTP、Gun（gRPC） | 套在代理协议外层的加密或传输包装 |
| 多路复用（Mux） | Smux、Yamux、H2Mux（支持 `Auto` 自动协商） | 把多条连接复用到一条底层连接里 |

> **新手注意**：上表是 Prism **内置支持**的能力，不代表启动后会自动把所有协议全部打开。实际开放哪些端口和协议，完全由你的 JSON 配置文件决定。客户端配置语法可参考 [Mihomo 官方文档](https://wiki.metacubex.one/config/)，详细启用方式见 [协议支持说明](Docs/Tutorial/Protocols.md)。

---

## 新手零基础上手教程（一步一步跟着做）

下面带你从零开始：**准备工具 → 编译程序 → 启动本机示例 → 验证代理可用 → 改成自己的配置**。整个过程只在本机（`127.0.0.1`）运行，不会对外网暴露端口，可以放心跟着试。

### 第 0 步：检查编译环境

编译 Prism 需要 **C++23 编译器**、**CMake 3.23+**、**NASM**（BoringSSL 汇编依赖）以及**联网环境**（首次配置会自动下载依赖库）。

- **Linux（Ubuntu / Debian 示例）**：

  ```bash
  sudo apt-get update
  sudo apt-get install -y build-essential cmake g++-14 nasm git
  ```

- **Windows**：
  推荐使用 [MSYS2](https://www.msys2.org/) 的 **UCRT64** 环境安装工具链：

  ```bash
  pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-make mingw-w64-ucrt-x86_64-nasm
  ```

  同时安装 [CMake](https://cmake.org/download/)，并将 MSYS2 的 `ucrt64\bin` 与 CMake 的 `bin` 加入系统 `PATH`。

装好后，打开终端运行下面两条命令确认都能正常输出版本号：

```bash
cmake --version
g++ --version
```

### 第 1 步：编译出 Prism 程序

在仓库根目录打开终端执行以下命令。

**Linux：**

```bash
# 1. 生成构建配置（首次运行会自动下载依赖，请耐心等待）
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++-14

# 2. 开始编译 Prism 主程序
cmake --build build --config Release --target Prism -j
```

**Windows（PowerShell）：**

```powershell
# 1. 生成构建配置（首次运行会自动下载依赖，请耐心等待）
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release

# 2. 开始编译 Prism 主程序
cmake --build build --config Release --target Prism -j
```

编译完成后（终端没有 `error:` 报错），你会得到可执行文件：

- **Windows**：`build/src/Prism.exe`
- **Linux**：`build/src/Prism`

> 构建系统同时会把一份默认配置 [Prism.json](Include/Prism/Application/Configuration/Prism.json) 复制到 `build/src/Prism.json`。

### 第 2 步：启动本机示例（SOCKS5）

仓库自带了一份最简单的练习配置：[Docs/Tutorial/Examples/Socks5.json](Docs/Tutorial/Examples/Socks5.json)。它只在本机 `127.0.0.1:1080` 开放一个 SOCKS5 代理，测试账号是 `local`，演示密码是 `change-me`。

**Windows（PowerShell）：**

```powershell
.\build\src\Prism.exe .\Docs\Tutorial\Examples\Socks5.json
```

**Linux：**

```bash
./build/src/Prism ./Docs/Tutorial/Examples/Socks5.json
```

> **命令行小贴士**：
> - 第一个参数直接写配置文件路径，**不要加 `--config`**（Prism 没有 `--config` 开关）。
> - 如果什么参数都不传，程序会自动读取可执行文件同目录下的 `Prism.json`。

当你看到终端打印出类似下面这一行时，就说明 **Prism 启动成功了**：

```text
PrismReady (Gen:1) {Tcp:1080}
```

**请保持这个窗口不要关闭**（Prism 正在前台运行）。日志会同时写入当前目录下的 `logs/prism.log`。以后想安全关闭它，在这个窗口按 `Ctrl+C` 即可。

### 第 3 步：发起第一个测试请求，确认代理已经跑通

**新开第二个终端窗口**（不要关掉刚才运行 Prism 的窗口），用 `curl` 通过刚刚启动的 `127.0.0.1:1080` 访问一次 `https://example.com/`：

**Windows（PowerShell）：**

```powershell
curl.exe --proxy socks5h://127.0.0.1:1080 `
  --proxy-user "local:change-me" `
  --head --fail --show-error https://example.com/
```

**Linux：**

```bash
curl --proxy socks5h://127.0.0.1:1080 \
  --proxy-user 'local:change-me' \
  --head --fail --show-error https://example.com/
```

参数是什么意思？

- `--proxy socks5h://127.0.0.1:1080`：告诉 `curl` 走本机 `1080` 端口的 SOCKS5 代理；字母 `h` 表示连域名解析也交给代理服务端做。
- `--proxy-user "local:change-me"`：对应示例配置里的用户名 `local` 和密码 `change-me`。
- `--head`：只获取网页响应头，用来快速测连通性。

如果终端返回类似 `HTTP/1.1 200 OK` 或 `HTTP/2 200` 的响应头，恭喜你，**你的 Prism 已经完全跑通了！**

---

## 看懂配置文件：改成你自己的端口、密码和部署方式

打开 [Docs/Tutorial/Examples/Socks5.json](Docs/Tutorial/Examples/Socks5.json)，虽然有 100 多行，但新手只需要先搞懂 **4 个核心区域**，就像开一家门禁大楼：

1. **`Listeners`（门牌号与端口）**：决定 Prism 在哪个 IP 和端口等连接。示例里是 `127.0.0.1` 和 `1080`。
2. **`Protocols`（协议定义）**：声明你要用哪种代理协议（例如 `Builtin: "socks5"`）。
3. **`ProtocolBindings`（把协议绑到入口上）**：把 `Protocols` 里定义的协议正式打开（支持 TCP 还是 UDP、是否套 TLS/承载）。**只写 `Protocols` 不写 `ProtocolBindings` 不会生效！**
4. **`Accounts`（门禁卡 / 账号密码）**：哪些用户名和密码可以连进来。

> **编辑 JSON 的 3 条保命原则**：
> 1. JSON 里**不能写注释**（不能写 `//` 或 `/* */`）。
> 2. 列表或对象最后一项后面**不能多写逗号**。
> 3. `Routes` 字段当前必须保持空数组 `[]`，填写内容会被启动检查拒绝。

### 场景 A：修改监听端口

把 `Listeners.Tcp[0].Port` 从 `1080` 改成你想要的端口（例如 `2080`），重启 Prism 后，客户端也要同步改成 `:2080`。

### 场景 B：正式部署时，绝不要把密码明文写进 JSON

演示密码 `change-me` **只允许本机 `127.0.0.1` 测试使用**；如果你把监听地址改成公网 IP 或 `0.0.0.0`，Prism 会自动拒绝弱口令并拒绝启动。

正确做法是使用 **`SecretRef`（环境变量引用）**：

1. 在配置文件的 `Accounts` 里，清空 `Credential`，填一个自定义引用名（例如 `operator`）：

   ```json
   {
     "Id": "alice",
     "GroupId": "local-users",
     "SecretRef": "operator",
     "Credential": ""
   }
   ```

2. 启动 Prism 前，在**同一个终端**（或 systemd 服务环境文件）里设置名为 `PRISM_SECRET_<大写引用名>` 的环境变量：

   **Windows（PowerShell）：**

   ```powershell
   $env:PRISM_SECRET_OPERATOR = "换成你的强密码"
   .\build\src\Prism.exe .\你的配置.json
   ```

   **Linux：**

   ```bash
   export PRISM_SECRET_OPERATOR='换成你的强密码'
   ./build/src/Prism ./你的配置.json
   ```

   > 注意：在别的终端窗口里设置环境变量，正在运行的 Prism 是看不到的；必须和启动命令在同一个进程环境中。

更多配置细节（多协议同端口、TLS 证书、Reality、Hysteria2/TUIC、客户端互操作等）请继续阅读 [配置说明](Docs/Tutorial/Config.md) 与 [协议支持说明](Docs/Tutorial/Protocols.md)。

---

## 进阶可选：开启本机管理 API（Operations）

如果你希望通过 HTTP JSON 接口实时查看流量、连接数、工作线程状态，或者在线热重载配置，可以开启可选的 **Operations 管理 API**。

为了最高安全性，Prism 的管理 API 遵守以下铁律：

- **默认关闭**（`Operations.Enabled: false`）。
- **只允许监听本机回环地址**（`127.0.0.1`、`localhost`、`::1`），绝不能直接暴露给公网。
- **Fail-Closed（默认拒绝）**：开启后必须配置管理员密码哈希（`PasswordHash`）或环境变量引用（`PasswordSecretRef`），**不能写明文密码**，否则拒绝启动。
- **全接口强认证 + 防爆破**：除登录接口外，所有接口均需携带 `Authorization: Bearer <令牌>`；连续输错密码会触发单 IP 指数退避封禁与全局锁定。

### 3 步快速体验管理 API

**第 1 步：生成管理员密码的 `scrypt` 哈希**（至少 12 位强密码）

```powershell
# Windows PowerShell（交互终端会提示输入密码且不回显；也可通过 $env:PRISM_ADMIN_PASSWORD 传入）
.\build\src\Prism.exe --hash-admin-password
```

```bash
# Linux（交互终端会提示输入密码且不回显；也可通过 PRISM_ADMIN_PASSWORD 环境变量或管道传入）
./build/src/Prism --hash-admin-password
```

终端会输出一串形如 `scrypt$32768$8$1$<salt_hex>$<hash_hex>` 的安全哈希文本。

**第 2 步：把它填进配置文件并重启 Prism**

在配置 JSON 的 `Operations` 段落中，把 `Enabled` 改为 `true`，把生成的哈希填到 `Auth.PasswordHash`（修改 `Operations.*` 后必须重启 Prism 才会生效）：

```json
"Operations": {
  "Enabled": true,
  "Endpoint": "127.0.0.1:9090",
  "Timeout": 1000,
  "MaxConnections": 32,
  "Auth": {
    "PasswordHash": "scrypt$32768$8$1$<替换成你生成的哈希>",
    "PasswordSecretRef": "",
    "SessionIdleSeconds": 900,
    "SessionMaxSeconds": 28800,
    "MaxActiveSessions": 8,
    "MaxAuthFailures": 5,
    "AuthBanSeconds": 60,
    "GlobalLockThreshold": 20,
    "GlobalLockSeconds": 300
  }
}
```

**第 3 步：登录换取令牌，查询运行总览**

```powershell
# 1. 登录获取一次性会话令牌
$Login = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:9090/Operations/Auth/Login" `
  -ContentType "application/json" `
  -Body '{"password":"你的管理员密码"}'

# 2. 用令牌查询运行总览
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Overview" `
  -Headers @{ Authorization = "Bearer $($Login.session_token)" }
```

完整接口参数、数据结构与防攻击机制见 [管理 API 指南](Docs/Tutorial/Operations.md) 与 [管理 API 详细参考（全部 36 个端点）](Docs/Tutorial/OperationsApi.md)。

---

## 小白翻车自查清单（常见问题）

| 遇到什么情况？ | 最常见原因 | 怎么解决？ |
| --- | --- | --- |
| 启动后立刻退出，没有看到 `PrismReady` | 配置文件 JSON 语法写错、端口被其他软件占用、或证书路径不存在 | 往上看终端里的**第一条报错**，里面会直接标出出错的字段路径；或换一个空闲端口重试 |
| 本机 `curl` 通了，但手机或另一台电脑连不上 | `Listeners` 里写的还是 `127.0.0.1`（只认本机自己），或服务器防火墙没放行端口 | 改用服务器实际网卡地址，换掉演示密码 `change-me`（改用 `SecretRef`），并检查防火墙规则 |
| 改完 JSON 保存了，为什么代理行为没变化？ | Prism 不会自动监视磁盘文件变化 | 简单方式是按 `Ctrl+C` 停止后重新启动；需要不停机更新请参考热重载说明（`Operations.*` 变动必须重启） |
| 开了 `Operations` 但启动失败 | 没配置 `PasswordHash` / `PasswordSecretRef`，同时填了两个，或 `Endpoint` 写了非回环 IP | 确认 `Endpoint` 是 `127.0.0.1:<端口>`，且在 `PasswordHash` 与 `PasswordSecretRef` 间严格二选一 |
| 调管理接口全部返回 `401` 或 `429` | 没先调 `/Operations/Auth/Login` 拿 Token，或连续输错密码触发了 IP 退避封禁 / 全局锁定 | 先登录获取 `session_token` 放进 `Authorization: Bearer <token>`；若返回 `429`，按 `Retry-After` 响应头等待后再试 |

更多排查步骤请查看 [故障排查](Docs/Tutorial/Debug.md) 与 [常见问题](Docs/Tutorial/Faq.md)。

---

## 文档导航

| 新手与运维指南 | 架构、测试与开发规范 |
| --- | --- |
| [文档总索引](Docs/Index.md) | [架构与模块职责](Docs/Design.md) |
| [快速开始（完整版）](Docs/Tutorial/Start.md) | [构建与测试](Docs/Testing.md) |
| [配置详解](Docs/Tutorial/Config.md) | [异步所有权模型](Docs/Standards/Ownership.md) |
| [协议支持与客户端互操作](Docs/Tutorial/Protocols.md) | [C++ 编码规范](Docs/Standards/Coding.md) |
| [管理 API 指南](Docs/Tutorial/Operations.md) · [API 详细参考](Docs/Tutorial/OperationsApi.md) | [源码导读](Docs/Prism/Guide.md) |
| [部署指南（Linux systemd / Windows）](Docs/Tutorial/Deployment.md) | [开发入口与技能检查](Docs/Prism/Readme.md) |
| [故障排查](Docs/Tutorial/Debug.md) · [常见问题](Docs/Tutorial/Faq.md) | [仓库执行规范](Docs/Standards/Execute.md) |

## 许可证

基于 [MIT](LICENSE) 协议开源。
