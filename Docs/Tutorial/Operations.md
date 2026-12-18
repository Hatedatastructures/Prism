# 管理 API

`Operations` 是供管理员查询和操作运行中 Prism 实例的独立纯回环 HTTP 管理 API，不承载普通代理流量。全部 36 个端点的详细请求/响应结构、容量限额与错误码见 [管理 API 详细参考](OperationsApi.md)。

可以这样区分两个入口：

- **代理入口**（例如 SOCKS5 的 `127.0.0.1:1080`）：接收代理客户端的网络请求。
- **管理 API 入口**（示例为 `127.0.0.1:9090`）：强制仅监听回环地址（`127.0.0.1`、`localhost`、`::1`），接收经过认证的运维查询与控制请求。

## 启用管理 API（Fail-Closed 认证）

1. 生成管理员口令的 RFC 7914 `scrypt` 哈希（或准备通过环境变量注入的 `PasswordSecretRef`）：

   ```powershell
   & '.\build\src\Prism.exe' --hash-admin-password
   ```

   输出为标准格式的 `scrypt` 哈希串：`scrypt$<N>$<r>$<p>$<salt_hex>$<hash_hex>`。

2. 在 Prism 配置中启用 `Operations` 并配置认证参数：

   ```json
   "Operations": {
     "Enabled": true,
     "Endpoint": "127.0.0.1:9090",
     "Timeout": 1000,
     "MaxConnections": 32,
     "Auth": {
       "PasswordHash": "scrypt$16384$8$1$<salt_hex>$<hash_hex>",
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

   **Fail-Closed（默认拒绝）配置约束**：

   - `Operations.Enabled` 默认为 `false`。
   - JSON 中严禁明文管理员密码（不存在明文字段；`PasswordSecretRef` 同样拒绝内联 `Secrets` map 中的条目）。
   - 当 `Operations.Enabled` 为 `true` 时，必须在 `Auth.PasswordHash` 与 `Auth.PasswordSecretRef` 之间**二选一且仅配置一个**；两者均为空或同时填写时，启动阶段按 Fail-Closed 直接失败。
   - `Auth.PasswordHash` 使用标准 RFC 7914 `scrypt` 格式 `scrypt$<N>$<r>$<p>$<salt_hex>$<hash_hex>`，强制校验：`N >= 16384`、`r >= 8`、`p >= 1`、内存占用上限不超过 128 MiB、16–64 字节 salt、32 字节派生密钥。
   - `Auth.PasswordSecretRef` 通过 `SecretResolver` 从进程环境变量 `PRISM_SECRET_<REF>` 解析口令（最少 12 个字符，拒绝内置示例弱口令）；启动时立即使用新鲜随机 salt 在内存中派生 `scrypt` 验证器，并清零原始口令内存。
   - `GET /Operations/Configuration` 返回的公开脱敏视图会省略 `Auth.PasswordHash`（与 `Accounts` 省略 `Credential` 一致，不额外引入非 schema 字段，以保持与 `POST /Operations/Reload` 严格配置解析的往返兼容），保留 `PasswordSecretRef` 及会话 TTL、限流与锁定等非敏感参数。
   - 所有 `Operations.*` 和 `Operations.Auth.*` 字段均**不支持热重载**，修改后必须重启 `Prism` 进程生效。

## 认证端点与安全防护

### 全端点默认拒绝（Universal Auth）

除登录端点外，**每一个** `/Operations/*` 端点（包括 `GET /Operations/Metadata`、`GET /Operations/Overview`、`GET /Operations/Configuration` 等只读端点）均要求携带有效的 Bearer 会话令牌：`Authorization: Bearer <64-hex-session-token>`。

| 端点 | 是否免认证 | 说明 |
| --- | --- | --- |
| `POST /Operations/Auth/Login` | 是（唯一免令牌端点） | 严格接受 `{"password":"..."}` JSON（请求体上限 2 KiB），在 KDF 并发门控下执行 `scrypt` 校验（防止内存 DoS）。成功后返回 256-bit CSPRNG `session_token`（服务端仅存其 SHA-256 摘要并绑定对端 IP 前缀）、`session_id`、`expires_in`、`idle_timeout`、实例身份及 `capabilities`。 |
| `GET /Operations/Auth/Session` | 否 | 返回当前已认证会话的元数据及剩余空闲/绝对 TTL。 |
| `POST /Operations/Auth/Logout` | 否 | 立即吊销当前会话令牌。 |
| `POST /Operations/Auth/RevokeAll` | 否 | 立即吊销所有活跃管理员会话。 |

### 内建纵深防御

- **严格回环与 Host/Origin 校验**：`Operations.Endpoint` 仅接受回环地址（`127.0.0.1`、`localhost`、`::1`）。每个请求都要求 `Host` 头与监听回环 IP 字面量精确匹配；若携带 `Origin` 头，也必须匹配对应的回环来源。
- **单 IP 指数退避封禁与全局防爆破锁**：按来源 IP 累计认证失败并执行渐进式指数退避封禁（`MaxAuthFailures`、`AuthBanSeconds`，重复违规逐次加长封禁），叠加全局暴力破解锁定（`GlobalLockThreshold`、`GlobalLockSeconds`），触发时返回 `429 Too Many Requests` 和 `Retry-After` 响应头。
- **无效令牌探测封禁**：携带无效或过期 Bearer 令牌的探测请求同样会送入 `IngressGuard` 参与 IP 封禁。
- **写操作防重放与幂等**：所有运维变更类 `POST` 命令必须携带与当前运行进程代次匹配的 `X-Prism-Incarnation`（防止跨重启重放）；涉及账本入账的 `POST /Operations/UsageAdjustments` 还必须携带 `Idempotency-Key` 保证幂等。
- **强制安全响应头**：所有管理 API 响应统一包含 `Cache-Control: no-store`、`Pragma: no-cache`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`。
- **无敏感信息安全审计**：登录成功/失败、触发锁定、无效令牌、登出和全部吊销事件都会记录到事件流中，但绝不会在日志或审计事件中输出密码或令牌。

## 统计口径与历史查询

- **能力通告与查询边界**：所有管理查询与变更端点均须先通过 `POST /Operations/Auth/Login` 获取 Bearer 会话令牌；认证后按登录响应或 `GET /Operations/Metadata` 返回的 `capabilities` 判定当前实例开放的能力。搜索只匹配公开的资源标识、名称和监听地址，活动 TCP Session 只按精确编号查询。
- **历史查询接口**：同时启用 Operations 和 Statistics 后，可按进程、工作线程、账户、用户组、端口和协议类型查询历史。`GET /Operations/History` 接收 `scope`、`key`、`metric`、`from`、`to`、`max_points`（进程的键为 `process`）。时间采用带三位毫秒与 `Z` 后缀的 UTC 字符串，左闭右开（含起点、不含终点），单次查询最多 30 天和 1,200 点。`GET /Operations/HistoryBatch` 接收同类资源的 `key0` 到 `key5`，每项最多 180 点，分别返回流量与准入延迟。
- **窗口分档与淘汰**：内存窗口按 1 秒、10 秒、1 分钟和 15 分钟分档，上限分别为 15 分钟、24 小时、7 天和 30 天。进程、线程、入口和协议类型共用实际采样时段，空闲时只保存一份时长与采样质量；账户、用户组和延迟仅保存有记录的时段。各档容量有限，高基数时按时段整组淘汰最老数据；重启或发布新代次后当前资源的历史重新开始。统计采样独立于客户端轮询，短连接结束后仍计入累计流量和最近最多 60 秒的完成统计（取消与正常结束不计入错误）。
- **端口与协议口径**：TCP 监听逐条上报运行状态并按监听序号统计已登记会话（含仍在排空的会话）；UDP 和 QUIC 各自只在第一条配置上报告运行状态。UDP 计原生数据报入口当前发布的关联（含仍在排空的旧代次绑定），通过 SOCKS5 控制连接协商的数据报归属对应 TCP 入口。协议快照和历史按内建协议类型归集（例如 `ss2022` 归入 `shadowsocks`），配置 ID 保持独立；只使用流的 Hysteria2 或 TUIC 连接关闭时不会为未使用的 datagram 通道多计完成。识别准入耗时按当前代次已识别的协议类型以直方图桶下界统计，DNS 解析和 TCP 建连耗时仅按进程和工作线程统计。
- **工作线程调度与占用**：每个 Worker 对应一条驱动事件循环的工作线程，由 Prism 在进程内分配 Worker 编号（管理接口不暴露操作系统线程 ID）。多 TCP 端口错开起始线程并综合接纳状态与当前负载轮转分发；连接选定线程后持续在该线程处理。线程 CPU 占用按单逻辑核 0–100% 依连续周期或 CPU 时间差计算，排空中的线程仍可能占用 CPU。队列遇满后可能重试，拒绝计数单独统计队列关闭、线程不可用和代次不符。
- **账户与额度账本**：账户的活跃根连接数按账户租约统计（与 TCP 会话总数口径不同），累计传输量与当期额度分开计数。不限额期间的传输只计入流量统计，账本仅记录启用流量额度时的用量；有限额度按块预约，可用余额已扣除在途预约。`GET /Operations/AccountUsage` 按 `account_key` 和 `cycle=current` 读取当前周期；`POST /Operations/UsageAdjustments` 可追加本周期额度或释放异常占额，须携带有效 `Authorization: Bearer` 令牌、`X-Prism-Incarnation` 与 `Idempotency-Key`，并核对账户、代次、周期起点、修订号、调整类型、正字节数和原因。重复提交相同幂等键与相同参数不会重复入账；遇版本冲突时应重新读取账本核对，切勿盲目重发。

## 排查与网络边界

### 常见问题排查

1. 检查 `Prism` 是否正常启动，配置中的 `Operations.Enabled` 是否为 `true`，且 `Auth.PasswordHash` 与 `Auth.PasswordSecretRef` 已严格二选一配置（未违反 Fail-Closed 校验）。
2. 检查 `Operations.Endpoint` 是否为回环地址（`127.0.0.1`、`localhost`、`::1`）且端口未被其他程序占用；请求中的 `Host` 头必须精确匹配监听回环 IP 字面量。
3. 若调用返回 `401`、`403` 或 `429`，确认已完成 `POST /Operations/Auth/Login` 并携带 `Authorization: Bearer` 令牌，运维变更类 `POST` 已携带匹配的 `X-Prism-Incarnation`（调用 `POST /Operations/UsageAdjustments` 时还须携带 `Idempotency-Key`），并检查是否因连续失败触发了 IP 退避封禁或全局锁定。
4. 修改任何 `Operations.*` 或 `Operations.Auth.*` 字段后，必须重启 `Prism` 进程才会生效。

### 网络边界

`Operations.Endpoint` 在服务端强制限定为回环地址（`127.0.0.1`、`localhost`、`::1`），并叠加精确 `Host` IP 字面量与回环 `Origin` 校验，不允许直接绑定公网网卡。

需要远程运维时，应由部署者通过 SSH 端口转发、VPN 或受控边界内的独立反向代理（提供 TLS 终止与来源访问控制）访问本机管理 API。不要将管理 API 直接暴露到互联网，也不要绕过 `Host`/`Origin` 与会话认证机制。
