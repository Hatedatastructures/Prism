<div align="center">
  <h1>Prism</h1>
  <p><strong>基于 C++23 与 Boost.Asio 的单端口多协议异步代理服务端</strong></p>
  <p>
    TCP · UDP · QUIC · 多路复用 · 可选管理 API 与 Web 控制台
  </p>
</div>

## 核心特性

- **单端口全协议汇聚**：同一监听端口同时承载 TCP、UDP 与多 QUIC 服务，基于密码学优先规则自动识别协议，支持多层承载递归剥离。
- **丰富的承载与多路复用**：内置多种 TLS 伪装与 HTTP 承载，并支持 `Smux`、`Yamux`、`H2Mux` 的 `Auto` 自动协商。
- **高性能异步架构**：C++23 协程驱动，结合内存池、同步快路径转发与后台延迟格式化日志，兼顾吞吐与低延迟。
- **运维与安全边界**：支持配置热重载、优雅排空（Drain）、账户额度租约，以及独立可选的 HTTP Operations API 与 Web 控制台。

## 协议支持

| 类别 | 支持项 |
| --- | --- |
| TCP 代理 | HTTP/1.1、SOCKS5、VLESS、Trojan、VMess、Shadowsocks 2022、AnyTLS、TrustTunnel |
| QUIC 代理 | Hysteria2、TUIC（ALPN `h3`，支持同端口按 SNI 分流） |
| UDP 关联 | SOCKS5、VLESS、Trojan、VMess、Shadowsocks 2022 |
| 传输承载 | Native TLS、Reality、ShadowTLS、Restls、WebSocket、XHTTP、Gun（gRPC） |
| 多路复用 | Smux、Yamux、H2Mux |

> 实际开放的协议取决于配置中的 listener 与 `ProtocolBindings`（当前 `Routes` 须保持为空）。客户端语法可参考 [Mihomo 官方文档](https://wiki.metacubex.one/config/)，详细启用方式见 [协议支持说明](Docs/Tutorial/Protocols.md)。

## 快速开始

需要 C++23 编译器（Linux GCC 13+ / Windows MinGW）与 CMake 3.23+，首次配置将通过 FetchContent 拉取依赖。

### 1. 构建

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target Prism -j
```

产物位于 `build/src/Prism`（Windows 为 `build/src/Prism.exe`）。

### 2. 启动示例（回环 SOCKS5）

```bash
# Linux
./build/src/Prism ./Docs/Tutorial/Examples/Socks5.json

# Windows PowerShell
.\build\src\Prism.exe .\Docs\Tutorial\Examples\Socks5.json
```

看到 `PrismReady` 即表示监听就绪。

### 3. 发起测试请求

```bash
curl --proxy socks5h://local:change-me@127.0.0.1:1080 -I https://example.com/
```

> 示例凭据 `local:change-me` 仅允许配合回环地址验证；生产部署请改用 `SecretRef` 注入凭据，详见 [配置说明](Docs/Tutorial/Config.md)。

### 可选：构建 Web 控制台

Web 控制台为独立目标，默认不参与 `Prism` 构建（需要 Node.js / npm）：

```bash
npm ci --prefix Web
cmake --build build --config Release --target PrismWeb -j
```

构建结果输出至 `build/Web/`，在配置中设置 `Operations.WebDirectory` 即可启用，详见 [管理 API 与 Web 控制台](Docs/Tutorial/Operations.md) 与 [Web/README.md](Web/README.md)。

## 文档导航

| 使用指南 | 开发与规范 |
| --- | --- |
| [文档总索引](Docs/Index.md) | [架构与模块职责](Docs/Design.md) |
| [快速开始](Docs/Tutorial/Start.md) | [构建与测试](Docs/Testing.md) |
| [配置说明](Docs/Tutorial/Config.md) | [异步所有权模型](Docs/Standards/Ownership.md) |
| [协议支持](Docs/Tutorial/Protocols.md) | [C++ 编码规范](Docs/Standards/Coding.md) |
| [部署指南](Docs/Tutorial/Deployment.md) · [故障排查](Docs/Tutorial/Debug.md) · [常见问题](Docs/Tutorial/Faq.md) | [源码导读](Docs/Prism/Guide.md) |

## 许可证

基于 [MIT](LICENSE) 协议开源。
