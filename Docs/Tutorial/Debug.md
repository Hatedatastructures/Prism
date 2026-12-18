# 故障排查

先记录启动命令、实际配置路径和首条错误。Prism 的配置错误通常包含字段路径；优先按该路径检查 JSON 中对应的字段，不要把旧版本配置字段直接复制到当前配置。

## 先判断问题发生在哪一步

| 看到的现象 | 说明 | 接下来做什么 |
| --- | --- | --- |
| 程序启动后很快退出，没有 `PrismReady` | 配置解析、启动校验、文件权限或端口绑定可能失败。 | 从控制台输出最上方的第一条错误开始；确认启动时使用的配置路径。 |
| 出现 `PrismReady`，但客户端连不上 | Prism 的启动阶段完成了，但这不证明客户端地址、协议、认证和目标网络都正确。 | 先检查 TCP 端口和监听地址，再检查客户端协议及账号。 |
| 客户端连上，但请求目标失败 | 代理握手可能已成功，问题也可能在 DNS、上游网络或目标站点。 | 用已知可访问的目标重试，并结合 Prism 日志区分 DNS、拨号和目标响应。 |
| 管理 API 拒绝启动或返回 401/403/429 | Fail-Closed 凭据未配置/格式错误、Host/Origin 校验失败或触发防爆破锁定。 | 检查 `Operations.Auth` 配置、回环 `Host` 头与限流锁定状态。 |

每次只改一个因素并重试，例如先确认端口，再检查账号密码。这样能判断是哪一步改变了结果。

## 服务没有启动或 listener 不可用

1. 显式传入配置文件，确认不是误读可执行文件旁另一份 `Prism.json`：

   ```powershell
   & '.\build\src\Prism.exe' '.\path\to\Prism.json'
   ```

   ```bash
   ./build/src/Prism ./path/to/Prism.json
   ```

2. 检查 `Listeners.Tcp[0].Address` 是否属于当前主机、端口是否已被占用。用 `127.0.0.1` 只能从本机连接。
3. Windows 可查看端口监听者：

   ```powershell
   Get-NetTCPConnection -LocalPort 1080 -State Listen -ErrorAction SilentlyContinue |
     Select-Object LocalAddress, LocalPort, OwningProcess
   ```

   Linux 可查看监听 socket：

   ```bash
   ss -ltnp 'sport = :1080'
   ```

   如果端口被占用，命令会显示占用端口的进程 ID（PID）。先确认它属于哪个程序，再选择关闭该程序或为 Prism 配置另一个空闲端口；不要直接结束不认识的进程。

4. 若错误指出 listener 冲突或配置字段不合法，先修正配置；不要用扩大监听地址或增加 timeout 来掩盖错误。

## 配置被拒绝

- 检查错误中的 JSON 字段路径、字段类型、重复 ID 和被引用的 ID。
- `Protocols` 声明实例后，还需要由 `ProtocolBindings` 引用；确认每个 `ProtocolId`、可选的 `CarrierId` 都存在。
- TCP listener 最多配置 64 个，UDP 和 QUIC listener 各最多 1 个；同一 QUIC listener 支持通过不同 `ServerName` 共存多个 QUIC 协议。
- `Routes` 必须保持空数组。当前非空 `Routes` 会被启动 service validation 拒绝。
- 启用 TLS/QUIC 时确认证书、私钥和协议专属配置齐全，并指向主机上可读的文件。
- 启用 `Operations.Enabled: true` 时，`Operations.Endpoint` 必须为回环地址（`127.0.0.1`、`localhost`、`::1`），且 `Operations.Auth.PasswordHash` 与 `Operations.Auth.PasswordSecretRef` 必须二选一；两者皆空、同时填写、`scrypt` 参数不合规（需满足 `N >= 16384`、`r >= 8`、`p >= 1`、内存上限 ≤ 128 MiB、16–64 字节 salt、32 字节密钥）、`PasswordSecretRef` 引用内联 `Secrets` map 或口令不足 12 位/命中弱口令均会导致启动按 Fail-Closed 拒绝。

## 连接重置和出站拒绝

- Windows 的 `system:10054` 表示对端重置连接。先区分会话日志和进程停机结果。Mux 空闲时在新帧开始前遇到零字节复位，会记录原生原因。半帧结束或仍有流活动时保留警告。检查停机时应确认进程退出码、监听端口和资源排空结果。
- `DialFailed` 或 `MuxChildDialFailed` 带有 `OutboundPolicyDenied` 时，核对实际出站目标和 Prism 上游 DNS 的响应。ShadowTLS 和 Restls 的握手目标也受同一出站策略约束。若 DNS 将公网域名解析到 `198.18.0.0/15`，检查本机 TUN、DNS 接管和客户端的 fake-ip 配置。可在 Mihomo 使用 `redir-host`，保持服务端私网限制。
- Windows 任务管理器的私有工作集、进程总工作集和私有提交量代表不同指标。对比时固定 worker、协议、管理 API 和采样配置，并分别记录启动空载、负载峰值和最后一个会话关闭后的回落值。

## SOCKS5 认证失败

在[`快速开始`](Start.md)的示例中，客户端用户名为 `local`，本机演示密码为 `change-me`。更换为 `SecretRef` 后，确认变量在启动 Prism 的同一进程环境里存在，但不要输出变量值：

PowerShell：

```powershell
if ([string]::IsNullOrEmpty($env:PRISM_SECRET_OPERATOR)) { 'missing' } else { 'set' }
```

Linux shell：

```bash
test -n "${PRISM_SECRET_OPERATOR:-}" && echo set || echo missing
```

SecretRef 到环境变量名的规则见[配置说明](Config.md)。在另一个终端设置变量不会更新已运行的服务；修改服务环境后需要由服务管理器重新启动进程。

还要检查客户端是否把用户名和密码放在正确字段中，以及账户 `Id` 与客户端用户名是否一致。不要把“TCP 端口可连接”当成“认证已通过”；它们是不同检查步骤。

## Prism 已启动，但代理请求失败

用 `curl` 的 SOCKS5 示例把失败层次分开检查：本机端口可连接、代理认证成功、DNS 解析成功、目标连接成功，最后是上游 TLS/HTTP 响应。`socks5h://` 让代理端解析目标主机名；外部目标不可达时，先换成本机网络允许访问的目标再判断 Prism 的 listener。

检查 Console 输出和配置中的 `Logging.Directory` / `Logging.FileName`。使用相对日志目录时，它相对于进程工作目录解析；systemd 部署见[部署说明](Deployment.md)。

默认 `Info` 日志会用 `[PrismReady]` 记录启动后的代次、工作线程与监听摘要，用 `[PrismReload]` 记录新旧配置代次，用 `[PrismDrained]` 记录成功的停机排空结果。

如果客户端不在运行 Prism 的同一台机器上，`127.0.0.1` 会指向客户端自己的设备。此时应连接 Prism 主机的实际可达地址，同时确保 Prism listener 绑定到该地址或可接收连接的网卡，并检查主机防火墙和中间网络策略。

## 管理 API 启动失败或认证被拒

`Operations` 仅提供纯回环 HTTP 管理 API，并采用 Fail-Closed 认证与纵深防御。按以下顺序排查：

1. **启动按 Fail-Closed 拒绝**：检查 `Operations.Endpoint` 是否为回环地址（`127.0.0.1`、`localhost`、`::1`），以及 `Auth.PasswordHash` 与 `Auth.PasswordSecretRef` 是否严格二选一。使用 `PasswordHash` 时确认其为标准 RFC 7914 `scrypt$<N>$<r>$<p>$<salt_hex>$<hash_hex>`（可用 `Prism --hash-admin-password` 生成）；使用 `PasswordSecretRef` 时确认环境变量 `PRISM_SECRET_<REF>` 已注入同一进程环境、不少于 12 个字符、非弱口令且未写在配置内联 `Secrets` map 中。
2. **返回 `401 Unauthorized`**：除 `POST /Operations/Auth/Login` 外，所有 `/Operations/*` 端点（含 `GET /Operations/Metadata`、`GET /Operations/Overview`、`GET /Operations/Configuration`）均要求 `Authorization: Bearer <64-hex-session-token>`。先以严格 JSON `{"password":"..."}`（上限 2 KiB）登录获取令牌；若会话空闲过期（`SessionIdleSeconds`）、达到最大存活时长（`SessionMaxSeconds`）、客户端 IP 前缀变化或被 `POST /Operations/Auth/Logout` / `RevokeAll` 吊销，需重新登录。
3. **返回 `403` 或 Host/Origin/重放校验失败**：核对请求中的 `Host` 头是否精确匹配监听回环 IP 字面量，以及（若发送）`Origin` 头是否为匹配的回环来源。运维变更类 `POST` 命令还必须携带匹配当前进程代次的 `X-Prism-Incarnation`（调用 `POST /Operations/UsageAdjustments` 时还须携带 `Idempotency-Key`）。
4. **返回 `429 Too Many Requests`**：连续登录失败或无效 Bearer 探测会触发单 IP 渐进式指数退避封禁（`MaxAuthFailures`、`AuthBanSeconds`）或全局锁定（`GlobalLockThreshold`、`GlobalLockSeconds`），按响应头 `Retry-After` 等待后再重试，并从安全审计事件流排查异常来源。
5. **配置修改未生效**：所有 `Operations.*` 与 `Operations.Auth.*` 字段均不支持热重载，修改后必须重启 `Prism` 进程才会生效。

## CTest 通过，但真实客户端仍失败

CTest 只覆盖本次实际构建并运行的注册用例。确认服务、配置和客户端模板版本匹配；协议互操作需单独运行 Mihomo/Clash runner，并记录客户端版本、配置、返回内容和 Prism 日志。命令及 runner 的平台和目录限制见[构建与测试](../Testing.md)。
