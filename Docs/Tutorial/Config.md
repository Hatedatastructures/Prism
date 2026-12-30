# 配置

可直接从[`Examples/Socks5.json`](Examples/Socks5.json)开始。它是一份完整的本机 SOCKS5 TCP 示例：监听 `127.0.0.1:1080`，用户名为 `local`，演示密码为 `change-me`，UDP、QUIC 和 Operations 管理 API 均关闭。演示密码只允许用于回环 listener；部署前应换成 `SecretRef` 并检查监听地址。

## 先看懂配置的几块内容

可以把代理配置想成几个相互连接的部分：

- **Listener（监听入口）**：服务在哪个 IP 地址和端口等待客户端连接，例如 `127.0.0.1:1080`。`127.0.0.1` 只允许本机访问。
- **Protocol（协议实例）**：说明 Prism 要处理哪一种代理协议，例如 SOCKS5。
- **ProtocolBinding（协议绑定）**：把某个协议实例接到一个或多个传输入口上，并明确是否启用 TCP、UDP、承载或 mux。只写协议实例还不会自动开放入口。
- **Account（账户）**：客户端登录时使用的用户名和凭据。示例里账户 `Id` 是 `local`，所以 curl 的用户名也必须是 `local`。

最小示例的关系可以读成：`Listeners.Tcp` 打开 `127.0.0.1:1080` → `ProtocolBindings` 的 `binding-socks5` 引用 `protocol-socks5` 并启用 TCP → `Accounts` 提供用户名和密码。后面的字段表会逐项解释这些区域。

## 配置文件位置

程序第一个位置参数是配置文件路径；不传参数时，读取可执行文件同目录下的 `Prism.json`。构建 `Prism` 会将仓库默认配置复制到可执行文件目录。命令行没有 `--config` 选项。

完整的当前默认配置见 [`Prism.json`](../../Include/Prism/Application/Configuration/Prism.json)。默认配置和上述最小示例只启用 SOCKS5 TCP，不代表其他协议也已配置。

## 主要字段

| 区域 | 用途 | 初学者需要记住 |
| --- | --- | --- |
| `Runtime` | worker 数量、session 超时、IPv6 开关、出站安全策略、每 IP 防护与内存池分段增长参数。 | `Prism.json` 默认 `MaxConnections: 4096`、`EnableIpv6: true`、`AllowPrivateOutbound: false`、`MaxConnectionsPerIp: 1024`、`MaxAdmissionsPerIpPerSecond: 500`、`IngressBurstPerIp: 1000`、`AuthFailureThreshold: 30`、`AuthBanSeconds: 60`；限流/并发/阈值类参数填 `0` 表示不限，而 `AuthBanSeconds` 有效范围为 `1..86400`（不接受 `0`）。生产公网部署建议保留非零上限并禁止私网/回环/元数据出站。Process 创建一个 `BytePool` 并共享给所有 Worker，`LimitBytes` 是整个 Runtime 池的总上限。 |
| `Listeners` | TCP、UDP、QUIC 的监听地址和端口。 | 至少配置一个 TCP listener，最多 64 个；UDP 和 QUIC 各最多一个。多个 TCP listener 必须使用 `Configured` 识别，并为每个入口选择唯一协议候选；它们共用 `Runtime.MaxConnections` 与 `IngressGuard` 限流守卫。 |
| `NativeTls` | 服务端原生 TLS 证书、私钥、最低协议版本与 ECH 配置。 | 默认 `MinVersion` 为 `"TLS1.2"`，可选 `"TLS1.3"`；强制禁用 SSLv2/SSLv3/TLS 1.0/TLS 1.1 与 TLS 压缩。 |
| `Builtins` | 可选的内建协议/承载白名单过滤表。 | 留空数组 `[]` 表示启用全部已编译内建组件；非空时只允许加载清单中列出的内建名称。 |
| `Protocols` | 声明要使用的协议实例和内建类型。 | 例如 `Builtin: "socks5"` 表示 SOCKS5 实例；还要由 `ProtocolBindings` 启用它。 |
| `Carriers` | 配置 Native TLS、Reality、ShadowTLS 等承载及证书、密钥和识别条件。 | 只有选择相应承载的 binding 才会使用它。Reality 在认证失败且配置了 `HandshakeTarget` 时会向伪装目标透传原始握手（受 `AllowPrivateOutbound` 约束）。 |
| `ProtocolBindings` | 通过 `ProtocolId` 连接协议实例，并设置 TCP/UDP、可选 carrier、mux 和识别规则。 | `ProtocolId` 必须与 `Protocols[].Id` 完全一致；未被 binding 使用的协议不会接入 listener。 |
| `AccountGroups`、`Accounts` | 配置账户分组、用户名、凭据及配额/限速/周期策略（`Policy`）。 | 示例账户 `Id` 同时作为 SOCKS5 用户名。组和账户均可通过 `Policy` 配置最大连接数、流数、速率、流量上限及计费周期（`day`/`week`/`month`/`none`）。`Credential` 与 `Credentials` map 在非回环 listener 上禁止使用内置示例弱口令；生产环境应使用 `SecretRef`。 |
| `Secrets` | 可选的本地内联秘密键值表（`SecretRef` 回退源）。 | 仅适用于本机测试或受控文件权限场景；`Operations.Auth.PasswordSecretRef` 和 `POST /Operations/Reload` 均禁止内联 `Secrets`，生产部署应改用 `PRISM_SECRET_*` 环境变量。 |
| `Routes` | 预留的路由配置区域。 | 当前必须保持空数组；非空数组会被启动校验拒绝。 |
| `Dns` | 配置上游域名解析服务器。 | `AllowPrivateOutbound: false` 时会自动为 DNS 注入私有、回环与云元数据黑名单网段，并按 RFC 6890 统一过滤非公网 IPv4/IPv6 地址。 |
| `Logging`、`Trace`、`Statistics` | 控制日志、请求关联信息和统计采样。 | 相对日志目录按进程的工作目录解析，不一定相对配置文件目录；`Logging.Directory` 和 `Logging.FileName` 变更需重启进程生效。 |
| `Operations` | 可选的纯回环 HTTP 管理 API 及其认证与防爆破参数。 | 默认关闭（`Prism.json` 中 `Enabled: false`）。仅允许回环地址（`127.0.0.1`、`localhost`、`::1`）；启用时必须在 `Auth.PasswordHash`（RFC 7914 `scrypt`）与 `Auth.PasswordSecretRef`（`PRISM_SECRET_<REF>`）之间二选一，严禁明文密码，否则启动按 Fail-Closed 失败。 |
| `HotReload`、`Shutdown`、`Storage` | 控制配置发布确认、停机期限和持久化数据目录。 | `HotReload.Enabled` 默认为 `true`；修改磁盘上的 JSON 不会自动让运行中的进程重新读取，需通过管理 API 触发重载。`Storage.HistoryMaxBytes` 控制内存历史统计窗口预算，`Storage.Directory` 指定 SQLite 账本目录。 |

运行时的 `WorkerCount`、`MaxConnections`、每 IP 并发/速率/突发/认证失败封禁参数、`BytePool.{InitialBytes,GrowthBytes,LimitBytes}`，以及任何 `Listeners.{Tcp,Udp,Quic}`、`Operations.*`、`Operations.Auth.*`、`Logging.{Directory,FileName}`、`Storage.{Directory,HistoryMaxBytes}`、`Statistics.Enabled` 与 `Protocols.Quic.Engine` 字段均在启动时装配；修改这些字段执行热重载时会返回 `RestartRequired`，必须重启进程才会生效。`Runtime.AllowPrivateOutbound` 和 `NativeTls.MinVersion` 随候选代次装配。

`BytePool` 的租约在使用结束后立即归还，可由后续请求复用。应用每 500 毫秒执行一次维护调度，持续空闲约 5–10 秒的整段存储可逐批释放；每次最多释放 32 段、通常不超过 2 MiB，单段本身大于 2 MiB 时则一次释放该段。仍有租约的分段会保留，其他空闲分段仍可回收；之后有新请求时再按配置增长。池容量指标不包含 worker 的 PMR 缓存、其他库分配和操作系统内存，因此池容量下降不保证进程工作集同步等额下降。

JSON 中 `true`/`false` 是开关，端口和超时是数字，字符串要用双引号，`[]` 表示空列表，`null` 表示未设置。不要在 JSON 值后面添加注释；需要改配置时，优先编辑完整示例里的字段，保留逗号和括号结构。

### 常见的两种修改

**修改端口**：把 `Listeners.Tcp[0].Port` 从 `1080` 改成新端口；发起请求时也要把 curl 地址中的 `:1080` 改成同一个端口。端口在服务器和客户端两边不一致时，客户端会连错位置。

**按协议隔离 TCP 入口**：可以在 `Listeners.Tcp` 中为不同协议配置不同端口，并在每个入口的 `Recognition` 中设置 `Mode: "Configured"` 与对应的 `ConfiguredCandidate`。`ConfiguredCandidate: -1` 仅在该配置只有一个候选时自动选择；候选不唯一时应明确指定 ID。多个 TCP listener 共用同一会话注册表与连接总上限，且 `Timeout` 必须一致。启动就绪行中的 `tcp_ports` 会列出所有 TCP 端口。

原配置中的顶层 `Recognition` 应移入对应的 `Listeners.Tcp[]` 项。管理 API 从进程读回的配置也使用 listener 所属的字段。修改 `Storage.Directory` 或 `Storage.HistoryMaxBytes` 后，需要重启 Prism 才会重新打开持久化账本。

**修改 SOCKS5 登录信息**：把账户对象的 `Id` 改为要使用的用户名；本机演示时也可以把 `Credential` 改成自己的临时密码。随后 curl 的 `--proxy-user` 必须使用同一组用户名和密码。不要把这种直接写入 JSON 的方式用于生产凭据。

协议类型、承载和可用传输组合见[协议支持说明](Protocols.md)。启动阶段会校验实例与 binding 的引用、能力和组合；错误信息中的字段路径用于定位配置位置。

## 内存与域名解析

`Runtime.BytePool` 以 64 KiB 为块，启动时只建立管理信息。首个租约触发 `InitialBytes`，容量不足时按 `GrowthBytes` 增长，`LimitBytes` 约束字节池。进程还需要网络、统计、TLS 和代码映像等内存。短连接负载可从 256 KiB 初始段、512 KiB 增长段开始测量。较小分段能更早释放空闲空间，持续大流量下要同时核对分配频率和吞吐。

应用对多个 `Dns.Servers` 并发查询，采用首个通过报文校验且含地址的响应，取消并等待其余查询退出。仍按 `AllowPrivateOutbound` 过滤解析结果。指定单个上游时直接查询该服务器，未指定时使用系统解析。

## 生产凭据

不要把生产密码写入配置文件。`SecretRef` 是秘密的**名称/引用**，不是秘密本身；Prism 会通过启动时的环境变量解析它。将账户从示例的：

```json
{
  "Id": "local",
  "GroupId": "local-users",
  "SecretRef": "",
  "Credential": "change-me"
}
```

改为引用：

```json
{
  "Id": "local",
  "GroupId": "local-users",
  "SecretRef": "operator",
  "Credential": ""
}
```

程序从启动进程的环境变量 `PRISM_SECRET_OPERATOR` 读取该值。Windows PowerShell 启动示例：

```powershell
$env:PRISM_SECRET_OPERATOR = '<从安全存储注入的值>'
& '.\build\src\Prism.exe' '.\path\to\Prism.json'
```

上面第一行只设置当前 PowerShell 窗口的环境变量；必须从同一个窗口启动 Prism。若 Prism 已经在运行，在另一个窗口设置变量不会改变现有进程读到的值。部署到 systemd 或 Windows 服务时，应在服务管理器的进程环境中设置变量，而不是只在交互式终端里设置。

Linux shell：

```bash
export PRISM_SECRET_OPERATOR='<从安全存储注入的值>'
./build/src/Prism ./path/to/Prism.json
```

变量名规则是 `PRISM_SECRET_` 加上 SecretRef 的大写字母数字形式；其他字符替换为下划线。例如 `service/key` 对应 `PRISM_SECRET_SERVICE_KEY`。环境变量必须存在于 Prism 进程的环境中；在另一个终端设置变量不会更新已运行的服务。不要把真实值提交到仓库、写进命令历史或输出到日志。

启动时若报错 `SecretRef cannot be resolved`，先检查配置里 `SecretRef` 的拼写，再检查环境变量名是否按上述规则转换，以及该变量是否真的传给了 Prism 进程。检查时只确认变量“存在”，不要打印它的内容。

管理 API 的 `Operations.Auth` 同样严禁在 JSON 中存放明文密码：启用 `Operations.Enabled: true` 时，必须在 `Auth.PasswordHash`（通过 `Prism --hash-admin-password` 生成的 `scrypt$<N>$<r>$<p>$<salt_hex>$<hash_hex>`）与 `Auth.PasswordSecretRef`（环境变量 `PRISM_SECRET_<REF>`，最少 12 字符、拒绝内置示例弱口令且不允许内联 `Secrets` map）之间二选一。`GET /Operations/Configuration` 仅返回省略 `Auth.PasswordHash` 的公开脱敏视图（保留 `PasswordSecretRef` 及非敏感会话 TTL、限流与锁定参数，以保持与 `POST /Operations/Reload` 严格配置解析的往返兼容），绝不输出哈希值。详情见[管理 API](Operations.md)。

## 限制和路径

- 非空 `Routes` 暂不支持。启动错误若指向 `Routes`，请改为空数组；不能通过填写 `Match`/`Target` 启用路由。
- `UdpEnabled: true` 只有在存在 UDP listener、协议实现支持 UDP 且实例/binding 均启用时才生效。
- QUIC 协议需要配置 QUIC listener、`Protocols[].Quic` 凭据选项和 `UdpEnabled: true` 的协议 binding；当前接入使用 ALPN `h3`。
- `Protocols[].Quic.HandshakeTimeoutMs` 和 `IdleTimeoutMs` 分别限制握手时间与连接空闲时间，默认 5000 和 30000 毫秒，均须大于零。空闲期限会与客户端的 QUIC 传输参数协商；长期不发送数据的连接可能到期关闭，可按需要调整并配置客户端保活。热重载后的新值用于新建连接，已建立的连接沿用原有期限。
- 证书和密钥路径应指向部署主机上的实际文件，并确保 Prism 进程可读。
- `Operations.Endpoint` 强制仅允许回环地址（`127.0.0.1`、`localhost`、`::1`），且所有 `Operations.*` 和 `Operations.Auth.*` 字段均需重启进程生效。

本页描述当前配置结构，不代表配置中列出的所有功能组合都已通过第三方客户端互操作。需要核对当前 Mihomo 测试模板时，见[协议支持说明](Protocols.md)和[构建与测试](../Testing.md)。
