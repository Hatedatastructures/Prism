# 常见问题

## Prism 从哪里读取配置？

程序第一个位置参数是配置文件路径；不传参数时读取可执行文件同目录的 `Prism.json`。没有 `--config` 选项。可从[`Socks5.json`](Examples/Socks5.json)开始。

如果不确定程序实际读取了哪一份文件，启动时显式传入绝对路径，并保留这条启动命令用于排查。

## `change-me` 可以用于部署吗？

不可以。它是仅供回环 listener 使用的示例凭据。部署时用 `SecretRef` 从进程环境或安全存储提供真实凭据，并按[部署说明](Deployment.md)检查监听范围。

## 为什么配置了 UDP listener，客户端仍不能使用 UDP？

UDP 是否可用还取决于协议是否支持、协议实例选项和 binding 的 `UdpEnabled`。默认 SOCKS5 示例只启用 TCP。见[协议支持说明](Protocols.md)。

## `Routes` 可以配置自定义路由吗？

当前不可以。字段保留在配置模型中，但启动时的配置检查会拒绝非空 `Routes`。

## 配置列出一个协议，是否代表客户端一定能连接？

不代表。协议实例必须由对应 binding 启用，传输、承载和客户端参数也必须匹配。源码存在、配置可解析和真实客户端互操作是不同的证据层。当前入口与限制见[协议支持说明](Protocols.md)。

## 为什么有 Listener 还要配置 ProtocolBinding？

Listener 只负责在端口接收网络连接；ProtocolBinding 决定把连接交给哪个协议实例处理，以及是否启用 TCP、UDP、承载或 mux。协议实例、binding 和账户之间的关系见[协议支持说明](Protocols.md)。

## Hysteria2 / TUIC 应使用什么 ALPN？

当前 QUIC binding 使用 HTTP/3 ALPN `h3`。还需配置 QUIC listener、协议的 `Quic` 选项和 `UdpEnabled: true` 的 binding；参考[协议支持说明](Protocols.md)及仓库的互操作 fixture。

## 为什么开启 Operations 后启动失败或接口全部返回 401？

`Operations` 采用 Fail-Closed（默认拒绝）认证模型：启用 `Operations.Enabled: true` 时，`Operations.Endpoint` 强制仅允许回环地址（`127.0.0.1`、`localhost`、`::1`），且必须在 `Operations.Auth.PasswordHash`（RFC 7914 `scrypt` 哈希，可通过 `Prism --hash-admin-password` 生成）与 `Operations.Auth.PasswordSecretRef`（环境变量 `PRISM_SECRET_<REF>`，最少 12 字符且拒绝内联 `Secrets` map）之间二选一，严禁明文密码，否则启动直接失败。除 `POST /Operations/Auth/Login` 外，所有 `/Operations/*` 端点均需携带 `Authorization: Bearer <64-hex-session-token>`。详见[管理 API](Operations.md)。

## 编辑配置文件后，运行中的 Prism 会自动更新吗？

不会自动监视文件变化。示例配置里的 `HotReload` 默认关闭；仅编辑 JSON 不会改变已运行进程的配置。初学者修改设置后应先停掉服务，再用新配置重新启动。显式热重载则需要满足对应的服务端配置和管理操作条件；此外，所有 `Operations.*` 与 `Operations.Auth.*` 字段均不支持热重载，修改后必须重启进程。

## `127.0.0.1` 可以给另一台电脑连接吗？

不可以。`127.0.0.1` 总是表示当前设备自身。远程客户端需要连接运行 Prism 的主机地址，并且服务端 listener、操作系统防火墙和网络路由都允许访问。对外开放前先更换演示凭据并确认认证配置。

## CTest 全部通过是否表示已兼容 Mihomo/Clash？

不表示。CTest 只说明本次实际执行的用例通过。Mihomo/Clash 互操作是单独的手动 runner；需核对它的 PowerShell、构建产物和输出目录限制，见[构建与测试](../Testing.md)。
