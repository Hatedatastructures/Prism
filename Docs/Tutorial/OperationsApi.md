# Prism Operations 管理 API 参考文档

> **权威接口参考**：本文档严格对照 `Include/Prism/Application/Admin/` 与 `Src/Prism/Application/Admin/` 当前源码编写，完整覆盖 **全部 36 个 HTTP/1.1 管理端点**（认证与元数据 5 个、运行监控 3 个、配置代次 3 个、实时目录与检索 9 个、明细/追踪/事件/历史/账本 9 个、运维控制命令 7 个），提供每个端点的请求约束、字段级类型与可空性定义、完整 JSON 报文示例、`curl` 与 PowerShell 调用示例及全量错误码字典。

- **基础地址（Base URL）**：`http://<Operations.Endpoint>`（默认 `http://127.0.0.1:9090`，仅允许回环地址 `127.0.0.1` / `localhost` / `::1`）
- **API 版本**：`"2"`（在登录、会话与元数据响应的 `api_version` 字段返回）
- **传输协议**：纯 `HTTP/1.1`、`Content-Type: application/json`、短连接（`Connection: close`）
- **认证模型**：Fail-Closed 默认拒绝；除 `POST /Operations/Auth/Login` 外，全部 35 个端点强制要求 `Authorization: Bearer <64位小写十六进制令牌>`
- **开启方式与配置说明**：见 [管理 API 使用指南](Operations.md) 与 [配置说明](Config.md)

---

## 目录导航

- [1. 5 分钟快速上手（完整调用链）](#1-5-分钟快速上手完整调用链)
- [2. 协议规范与全局约定](#2-协议规范与全局约定)
- [3. 认证、安全校验流水线与防攻击机制](#3-认证安全校验流水线与防攻击机制)
- [4. 响应信封、状态映射与全量错误码字典](#4-响应信封状态映射与全量错误码字典)
- [5. 认证与实例元数据（5 个端点）](#5-认证与实例元数据5-个端点)
  - [5.1 `POST /Operations/Auth/Login`](#51-post-operationsauthlogin)
  - [5.2 `GET /Operations/Auth/Session`](#52-get-operationsauthsession)
  - [5.3 `POST /Operations/Auth/Logout`](#53-post-operationsauthlogout)
  - [5.4 `POST /Operations/Auth/RevokeAll`](#54-post-operationsauthrevokeall)
  - [5.5 `GET /Operations/Metadata`](#55-get-operationsmetadata)
- [6. 运行总览、健康与核心指标（3 个端点）](#6-运行总览健康与核心指标3-个端点)
  - [6.1 `GET /Operations/Overview`](#61-get-operationsoverview)
  - [6.2 `GET /Operations/Health`](#62-get-operationshealth)
  - [6.3 `GET /Operations/Metrics`](#63-get-operationsmetrics)
- [7. 配置与运行代次（3 个端点）](#7-配置与运行代次3-个端点)
  - [7.1 `GET /Operations/Configuration`](#71-get-operationsconfiguration)
  - [7.2 `GET /Operations/Generations`](#72-get-operationsgenerations)
  - [7.3 `GET /Operations/Processes/{process_id}/Generations/{generation_id}`](#73-get-operationsprocessesprocess_idgenerationsgeneration_id)
- [8. 实时资源目录与检索（9 个端点）](#8-实时资源目录与检索9-个端点)
  - [8.1 `GET /Operations/Ingresses`](#81-get-operationsingresses)
  - [8.2 `GET /Operations/Groups`](#82-get-operationsgroups)
  - [8.3 `GET /Operations/Protocols`](#83-get-operationsprotocols)
  - [8.4 `GET /Operations/Workers`](#84-get-operationsworkers)
  - [8.5 `GET /Operations/Accounts`](#85-get-operationsaccounts)
  - [8.6 `GET /Operations/Sessions`](#86-get-operationssessions)
  - [8.7 `GET /Operations/Operations`](#87-get-operationsoperations)
  - [8.8 `GET /Operations/Operations/{operation_id}`](#88-get-operationsoperationsoperation_id)
  - [8.9 `GET /Operations/Search`](#89-get-operationssearch)
- [9. 子流、任务、追踪、事件、历史与账本（9 个端点）](#9-子流任务追踪事件历史与账本9-个端点)
  - [9.1 `GET /Operations/Processes/{process_id}/Sessions/{session_id}/Streams`](#91-get-operationsprocessesprocess_idsessionssession_idstreams)
  - [9.2 `GET /Operations/Processes/{process_id}/Sessions/{session_id}/Streams/{stream_id}`](#92-get-operationsprocessesprocess_idsessionssession_idstreamsstream_id)
  - [9.3 `GET /Operations/Processes/{process_id}/Workers/{worker_id}/Sessions/{session_id}/Tasks`](#93-get-operationsprocessesprocess_idworkersworker_idsessionssession_idtasks)
  - [9.4 `GET /Operations/Processes/{process_id}/Workers/{worker_id}/Sessions/{session_id}/Tasks/{task_id}`](#94-get-operationsprocessesprocess_idworkersworker_idsessionssession_idtaskstask_id)
  - [9.5 `GET /Operations/Processes/{process_id}/Sessions/{session_id}/Trace`](#95-get-operationsprocessesprocess_idsessionssession_idtrace)
  - [9.6 `GET /Operations/Events`](#96-get-operationsevents)
  - [9.7 `GET /Operations/History`](#97-get-operationshistory)
  - [9.8 `GET /Operations/HistoryBatch`](#98-get-operationshistorybatch)
  - [9.9 `GET /Operations/AccountUsage`](#99-get-operationsaccountusage)
- [10. 运维控制命令（7 个端点）](#10-运维控制命令7-个端点)
  - [10.1 `POST /Operations/Reload`](#101-post-operationsreload)
  - [10.2 `POST /Operations/Drain`](#102-post-operationsdrain)
  - [10.3 `POST /Operations/UsageAdjustments`](#103-post-operationsusageadjustments)
  - [10.4 `POST /Operations/Accounts/{account_id}/Revoke`](#104-post-operationsaccountsaccount_idrevoke)
  - [10.5 `POST /Operations/Processes/{process_id}/Sessions/{session_id}/Cancel`](#105-post-operationsprocessesprocess_idsessionssession_idcancel)
  - [10.6 `POST /Operations/Processes/{process_id}/Sessions/{session_id}/Streams/{stream_id}/Reset`](#106-post-operationsprocessesprocess_idsessionssession_idstreamsstream_idreset)
  - [10.7 `POST /Operations/Processes/{process_id}/Workers/{worker_id}/Sessions/{session_id}/Tasks/{task_id}/Cancel`](#107-post-operationsprocessesprocess_idworkersworker_idsessionssession_idtaskstask_idcancel)
- [11. 公共数据模型（Schemas）与枚举字典](#11-公共数据模型schemas与枚举字典)

---

## 1. 5 分钟快速上手（完整调用链）

典型外部管理客户端（CLI、监控脚本、独立 BFF 控制台）的完整交互流程为：**登录拿令牌与进程代次 → 调用只读查询 → 携带防重放头执行控制命令 → 注销令牌**。

### 1.1 Linux / macOS（`curl` + `jq`）

```bash
BASE="http://127.0.0.1:9090"

# 1. 登录获取一次性会话令牌与进程代次（仅登录响应返回 session_token）
LOGIN_JSON=$(curl -sS -X POST "$BASE/Operations/Auth/Login" \
  -H "Content-Type: application/json" \
  -d '{"password":"YourStrongAdminPassword!2026"}')

TOKEN=$(printf '%s' "$LOGIN_JSON" | jq -r '.session_token')
INCARNATION=$(printf '%s' "$LOGIN_JSON" | jq -r '.process_incarnation')

# 2. 查询运行总览
curl -sS "$BASE/Operations/Overview" \
  -H "Authorization: Bearer $TOKEN" | jq '.value.health'

# 3. 拉取当前脱敏配置，并用 validate_only 演练热重载（不修改运行状态）
CFG_RESP=$(curl -sS "$BASE/Operations/Configuration" -H "Authorization: Bearer $TOKEN")
RELOAD_BODY=$(printf '%s' "$CFG_RESP" | jq -c '{
  mode: "validate_only",
  base_generation: .value.generation,
  configuration: .value.configuration
}')

curl -sS -X POST "$BASE/Operations/Reload" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION" \
  -H "Content-Type: application/json" \
  -d "$RELOAD_BODY" | jq .

# 4. 退出登录，立即吊销当前令牌
curl -sS -X POST "$BASE/Operations/Auth/Logout" \
  -H "Authorization: Bearer $TOKEN" | jq .
```

### 1.2 Windows PowerShell

```powershell
$Base = 'http://127.0.0.1:9090'

# 1. 登录获取一次性会话令牌与进程代次
$Login = Invoke-RestMethod -Method Post -Uri "$Base/Operations/Auth/Login" `
  -ContentType 'application/json' `
  -Body '{"password":"YourStrongAdminPassword!2026"}'

$Token = $Login.session_token
$Incarnation = $Login.process_incarnation
$AuthHeader = @{ Authorization = "Bearer $Token" }

# 2. 查询运行总览
(Invoke-RestMethod -Uri "$Base/Operations/Overview" -Headers $AuthHeader).value.health

# 3. 校验当前配置热重载兼容性
$Cfg = (Invoke-RestMethod -Uri "$Base/Operations/Configuration" -Headers $AuthHeader).value
$ReloadBody = @{
  mode            = 'validate_only'
  base_generation = $Cfg.generation
  configuration   = $Cfg.configuration
} | ConvertTo-Json -Depth 20 -Compress

Invoke-RestMethod -Method Post -Uri "$Base/Operations/Reload" `
  -Headers @{ Authorization = "Bearer $Token"; 'X-Prism-Incarnation' = $Incarnation } `
  -ContentType 'application/json' `
  -Body $ReloadBody

# 4. 退出登录
Invoke-RestMethod -Method Post -Uri "$Base/Operations/Auth/Logout" -Headers $AuthHeader
```

---

## 2. 协议规范与全局约定

### 2.1 HTTP/1.1 传输与严格解析边界

管理服务由 `Src/Prism/Application/Admin/Routes/RequestParser.cpp` 与 `Src/Prism/Application/Admin/Routes/Target.cpp` 执行零容错严格解析：

| 规则 | 具体行为 | 违规响应 |
| --- | --- | --- |
| HTTP 版本 | 仅接受 `HTTP/1.1`（拒绝 `HTTP/1.0`、`HTTP/2`） | `400 bad_request` |
| HTTP 方法 | 仅接受 `GET` 与 `POST`（其他方法在解析阶段直接拒绝） | `400 bad_request` |
| 连接复用 | 不支持 Keep-Alive；每次响应均带 `Connection: close`，写完后关闭 TCP 连接 | — |
| 分块传输 | 禁止携带 `Transfer-Encoding` 请求头（即便值为 `identity`） | `400 bad_request` |
| 精确字节长度 | 实际接收字节数必须严格等于 `HeaderEnd + Content-Length`，多 1 字节即拒收 | `400 bad_request` |
| 重复请求头 | `Host`、`Origin`、`Authorization`、`Content-Length`、`Content-Type`、`Idempotency-Key`、`X-Prism-Incarnation`、`X-Correlation-Id` / `Correlation-Id` 均禁止重复或空值 | `400 bad_request` |
| 允许请求体的路由 | **仅允许以下 3 个路由携带非空正文**：`POST /Operations/Auth/Login`、`POST /Operations/Reload`、`POST /Operations/UsageAdjustments`。其余所有 `GET` / `POST` 路由若 `Content-Length > 0` 一律拒收 | `400 bad_request` |
| `Content-Type` 约束 | 携带非空正文时，`Content-Type` 必须为 `application/json` 或 `application/json; charset=utf-8`（大小写不敏感） | `400 bad_request` |
| URL 路径规范 | 必须以 `/` 开头，禁止空路径段（如 `//`）、禁止末尾斜杠 `/`、路径段最多 10 段 | `400 bad_target` |
| URL 查询参数规范 | 禁止空 `?` 后缀、禁止无 `=` 或空值（`?k=`）、禁止重复参数键、单次请求最多 16 个查询参数 | `400 bad_target` |
| 文本解码规范 | `History`、`HistoryBatch`、`AccountUsage`、`Search` 的文本查询参数支持 `%XX` URL 解码与 `+` 转空格，禁止解码出 ASCII 控制字符（`< 0x20` 或 `0x7F`） | `400 bad_*` |

### 2.2 硬性容量与超时限额

源码依据：`Include/Prism/Application/Admin/Http/Limits.hpp`、`Include/Prism/Application/OperationsConfig.hpp`、`Src/Prism/Application/Admin/Routes/Reload.cpp`

| 限额项 | 硬性上限 | 超限 HTTP 响应 |
| --- | --- | --- |
| 请求读取超时（`Operations.Timeout`） | 默认 `1000 ms`（配置可调） | 主动关闭连接 |
| 最大并发 HTTP 连接（`Operations.MaxConnections`） | 默认 `32`（同时作为 `IngressGuard` 单 IP 并发上限） | TCP 层直接关闭 |
| 请求头总字节上限（`MaxRequestHeaderBytes`） | `16,384 B`（16 KiB） | `413 request_too_large` |
| 请求行 / 单条请求头行上限（`MaxRequestLineBytes`） | `2,048 B` | `413 request_too_large` |
| 请求头最大条数（`MaxHeaderCount`） | `32` 条 | `400 bad_request` |
| `POST /Operations/Auth/Login` 请求体上限 | `2,048 B`（2 KiB） | `413 request_too_large` |
| `POST /Operations/UsageAdjustments` 请求体上限 | HTTP 层 `8,192 B`（8 KiB）；业务解析器 `4,096 B`（4 KiB） | `413 request_too_large` / `400 bad_usage_adjustment` |
| `POST /Operations/Reload` 请求体上限 | `73,728 B`（72 KiB，含外层信封与最大 64 KiB 配置） | `413 request_too_large` |
| 单请求头 + 正文总上限（`MaxRequestBytes`） | `90,112 B`（88 KiB） | `413 request_too_large` |
| 全局在途请求共享字节预算（`MaxInFlightRequestBytes`） | `720,896 B`（704 KiB = `8 × MaxRequestBytes`） | `503 request_budget_exhausted` |
| JSON 响应体上限（`MaxResponseBytes`） | `2,097,152 B`（2 MiB） | `500 response_too_large` |
| `GET /Operations/Configuration` 配置快照上限 | `65,536 B`（64 KiB） | `503 configuration_snapshot_limit` |
| 命令结果问题列表 / 需重启字段列表上限 | 各最多 `64` 项 | `500 response_too_large` |

### 2.3 数据类型与编码约定

| 逻辑类型 | Wire 表示 | 说明与示例 |
| --- | --- | --- |
| `uint64` ID / 字节数 / 计数 / 游标 / 延迟 | **十进制字符串**（`string (uint64)`） | 如 `"0"`、`"1048576"`。防止 JavaScript / Python / Go JSON 解码器在 IEEE-754 53-bit 浮点下丢失 64 位精度 |
| 有符号整数偏移 | **十进制字符串**（`string (int64)`） | 如 `utc_offset_minutes: "480"` 或 `"-300"` |
| TTL / 计数 / 退避秒数 / OS 错误值 | **JSON 数字**（`number`） | 仅以下字段使用无引号 JSON 数字：`expires_in`、`idle_timeout`、`idle_expires_in`、`revoked_count`、`retry_after`、`failure.native_value` |
| UTC 时间戳 | **24 字符 ISO-8601 字符串**（`string (UTC)`） | 严格格式 `YYYY-MM-DDTHH:MM:SS.sssZ`（毫秒精度，UTC 时区），例如 `"2026-12-18T15:00:00.000Z"`；未发生的可选时间返回 `null` |
| 布尔值（JSON 响应） | `boolean` | `true` / `false` |
| 布尔值（Query 参数） | `string` | 接受 `true`、`1` 表示真；`false`、`0` 表示假；其余值返回 `400` |
| 不可用指标 vs 条件省略字段 | `null` vs **省略键** | 明确区分两种语义：<br>• **显式 `null`**：字段恒存在，仅当底层未采集、无样本或无上限时返回 `null`（如 `traffic: null`、`p50_ms: null`、`limit_bytes: null`）<br>• **条件省略**：键在无值时根本不出现在 JSON 对象中（如 `Accounts[].group_id`、`Operations[].worker`、`CommandResult.failure`） |

### 2.4 分页机制

#### 标准整数游标分页

适用于 `Ingresses`、`Groups`、`Protocols`、`Workers`、`Accounts`、`Sessions`、`Operations`、`Streams`、`Tasks`、`Events`。

- **查询参数**：
  - `cursor`（可选，`uint64`，默认 `0`）：起始游标，`0` 表示从头读取。
  - `limit`（可选，`uint64`，默认 `50`）：期望返回条数；服务端在业务层自动钳制至最大 **`256`**（不会因超过 256 报错，但 `limit` 必须为合法无符号整数）。
- **响应分页字段**：
  - `items`：当前页元素数组。
  - `next_cursor`（`string (uint64)`）：下一页请求应传入的 `cursor` 值。
  - `has_more`（`boolean`）：为 `true` 时表示仍有后续数据。
- **拉取全量标准循环**：初始 `cursor=0` → 若 `has_more == true` 则令 `cursor = next_cursor` 继续请求，直至 `has_more == false`。

#### 多 Worker 复合游标分页（仅 `GET /Operations/Processes/{pid}/Sessions/{sid}/Trace`）

- 追踪 Span 分散在各 Worker 本地环中，游标格式为 `0` 或逗号分隔的 `<worker_id>:<sequence>` 列表，例如 `1:100,2:45`（`worker_id > 0`，同一 `worker_id` 不可重复）。
- 下次翻页直接将响应中的 `value.next_cursor` 原样传入 `cursor` 参数即可。

### 2.5 请求关联追踪（Correlation ID）

所有统一查询与命令端点（不含 5 个认证/元数据端点）均支持客户端自定义追踪 ID，优先级从高到低：

1. HTTP 请求头 `X-Correlation-Id: <正整数>` 或 `Correlation-Id: <正整数>`（两者互斥，不可同时发送）
2. URL 查询参数 `?correlation=<正整数>`
3. 若均未提供，服务端通过原子计数器自动分配非零递增 `uint64`

传入 `0` 或非无符号整数时返回 `400 {"correlation":"0","error":"bad_correlation"}`。响应信封的 `correlation` 字段始终原样回传该值。

### 2.6 全局响应安全头

`Src/Prism/Application/Admin/Routes/Json/Http.cpp` 对**每一个响应**（含成功与错误）强制附带以下头部：

```http
Content-Type: application/json
Connection: close
Cache-Control: no-store
Pragma: no-cache
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
```

- `401` 响应额外附带：`WWW-Authenticate: Bearer realm="PrismOperations"`
- `429` 与 `503 auth_busy` 响应额外附带：`Retry-After: <秒>`（最小 `1`）

---

## 3. 认证、安全校验流水线与防攻击机制

### 3.1 Fail-Closed 凭据配置

当 `Operations.Enabled` 为 `true` 时，启动校验（`Src/Prism/Application/Configuration/Validation/AdminAuth.hpp`）强制要求：

1. `Operations.Endpoint` 必须是回环地址（`127.0.0.1`、`localhost`、`::1`）。
2. `Operations.Auth.PasswordHash` 与 `Operations.Auth.PasswordSecretRef` **必须严格二选一**（全空或同时配置均拒绝启动）。
3. `PasswordHash` 须符合 RFC 7914 `scrypt$<N>$<r>$<p>$<salt_hex>$<hash_hex>`：`N` 为 2 的幂且 `16384 <= N <= 1048576`、`8 <= r <= 32`、`1 <= p <= 8`、内存成本 ≤ `128 MiB`、`salt` 为 `16..64` 字节、`hash` 为 `32` 字节。
4. `PasswordSecretRef` 仅从进程环境变量 `PRISM_SECRET_<REF>` 解析（**禁止**写在配置内联 `Secrets` map 中）；解析值可为标准 `scrypt$...` 哈希或 `12..1024` 字节非弱口令（启动时即刻用随机盐派生为内存 `scrypt` 校验器并擦除明文）。
5. 所有 `Operations.*` 与 `Operations.Auth.*` 字段不可热重载，修改后必须重启 Prism。

### 3.2 服务端请求安全校验流水线

每个 HTTP 请求在 `Src/Prism/Application/Admin/Detail/HttpRoute.hpp` 严格按以下顺序执行校验，任一层失败即立刻短路返回：

```text
TCP Accept
  ├─► [L0] MaxConnections & IngressGuard（单 IP 并发/速率/失败封禁）──► 超限/封禁：TCP 层直接断开
  ├─► [L1] 全局在途请求字节预算（704 KiB）────────────────────────────► 耗尽：503 request_budget_exhausted
  ├─► [L2] HTTP/1.1 严格解析（行长/头数/正文路由白名单/精确长度）─────► 异常：400 bad_request / 413 request_too_large
  ├─► [L3] 服务就绪门控（Bootstrap & SessionStore 已装配）────────────► 未就绪：503 auth_unavailable
  ├─► [L4] 精确 Host 校验 + 可选 Origin 校验（防 DNS Rebinding/CSRF）─► 失配：403 forbidden
  │        • Host 必须精确等于监听回环 IP 字面量（如 127.0.0.1:9090 或 [::1]:9090）
  │        • 若携带 Origin，必须精确等于 http://<Host>
  ├─► [L5] 登录入口分支：POST /Operations/Auth/Login
  │        • KDF 并发单槽锁 ──────────────────────────────────────────► 繁忙：503 auth_busy + Retry-After: 1
  │        • IP 退避/封禁 & 全局锁检查 ───────────────────────────────► 限流：429 rate_limited + Retry-After
  │        • 恒定时间 scrypt 密码验证 ────────────────────────────────► 失败：401 unauthorized（计入退避与审计）
  ├─► [L6] 全端点 Bearer 鉴权（其余 35 个端点）
  │        • 提取 64 位小写十六进制 Bearer 令牌 → SHA-256 → 恒定时间比对 + 源 IP 绑定检查
  │        • 失败：记录 IngressGuard 失败 + 写入安全审计事件 ─────────► 401 unauthorized
  ├─► [L7] 内置已认证路由：Auth/Session、Auth/Logout、Auth/RevokeAll、Metadata
  ├─► [L8] 运维写操作防重放（全部 7 个运维 POST 命令）
  │        • 恒定时间比对 X-Prism-Incarnation（32 位小写十六进制）────► 失配：409 incarnation_mismatch
  └─► [L9] URL 路由、参数、正文严格解析与业务执行 ────────────────────► 200 / 202 / 4xx / 5xx
```

### 3.3 会话生命周期与安全边界

- **令牌存储**：256 位密码学随机原始令牌仅在 `POST /Operations/Auth/Login` 响应体返回一次；服务端内存中仅保存其 **SHA-256 摘要**（绝不存明文令牌）。
- **源 IP 绑定**：令牌与登录时的归一化源 IP 前缀绑定，换源 IP 使用同一令牌将直接返回 `401`。
- **双超时机制**：
  - `SessionIdleSeconds`（默认 `900s`，范围 `60..86400`）：每次鉴权成功自动刷新 `LastUsedAt`；超时未活跃自动失效。
  - `SessionMaxSeconds`（默认 `28800s`，范围 `SessionIdleSeconds..86400`）：绝对生存上限，到期必须重新登录。
- **有界槽位与 LRU 淘汰**：最多同时保持 `MaxActiveSessions`（默认 `8`，范围 `1..64`）个活跃会话；新登录满槽时优先清理已过期槽位，否则淘汰最久未用会话并擦除其摘要。
- **进程重启失效**：会话纯内存保存，进程重启后全部旧令牌自动作废，同时生成全新的 16 字节随机 `process_incarnation`。

### 3.4 防暴力破解与抗 DoS 参数

| 防护层 | 默认参数 | 行为说明 | 客户端处理建议 |
| --- | --- | --- | --- |
| TCP 准入守卫（`IngressGuard`） | 并发 `MaxConnections`（32），速率 `20 req/s`，突发 `40`，失败达 `MaxAuthFailures` 封禁 `AuthBanSeconds` | 防止连接洪泛与高速扫令牌 | 复用短延迟退避，避免无界并发轮询 |
| KDF 并发单槽门控 | 同时最多 `1` 次 `scrypt` 校验 | 防止并发登录打满 CPU 与 32 MiB/次内存 | 收到 `503 auth_busy` 时等待 `Retry-After`（1s）后重试 |
| 单 IP 软退避 | 失败第 `1 .. (MaxAuthFailures - 1)` 次 | 指数退避：`1s, 2s, 4s, 8s, 16s, 30s`（上限 30s） | 遵守 `429` 响应头 `Retry-After`，禁止提前重试 |
| 单 IP 指数硬封禁 | 连续失败达 `MaxAuthFailures`（默认 `5`）次 | 封禁 `AuthBanSeconds * 2^(strikes - 1)`（默认 `60s, 120s, 240s ...`，上限 `86400s` = 24h）；最多追踪 `4096` 个独立源前缀 | 核对密码并等待封禁结束；登录成功后清零该 IP 失败与封禁计数 |
| 全局防爆破锁 | `GlobalLockSeconds`（默认 `300s`）窗口内累计失败达 `GlobalLockThreshold`（默认 `20`）次 | 锁定所有来源登录 `GlobalLockSeconds` 秒，并写入安全审计事件 | 排查异常请求源，等待全局锁自动解除 |

### 3.5 请求头适用范围对照

| 端点分类 | 数量 | `Host` / 可选 `Origin` | `Authorization: Bearer` | `X-Prism-Incarnation` | `Idempotency-Key` | `Content-Type: application/json` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `POST /Operations/Auth/Login` | 1 | 必填 | 不需要 | 不需要 | 不允许 | 必填 |
| `GET /Operations/Auth/Session`、`GET /Operations/Metadata` | 2 | 必填 | **必填** | 不需要 | 不允许 | 不需要（禁正文） |
| `POST /Operations/Auth/Logout`、`POST /Operations/Auth/RevokeAll` | 2 | 必填 | **必填** | 不需要 | 不允许 | 不需要（禁正文） |
| 全部只读查询 `GET /Operations/*` | 24 | 必填 | **必填** | 不需要 | 不允许 | 不需要（禁正文） |
| `POST /Operations/Reload` | 1 | 必填 | **必填** | **必填** | 不需要 | **必填** |
| `POST /Operations/UsageAdjustments` | 1 | 必填 | **必填** | **必填** | **必填** | **必填** |
| 其余 5 个控制 `POST`（`Drain`/`Revoke`/`Cancel`/`Reset`） | 5 | 必填 | **必填** | **必填** | 不需要 | 不需要（禁正文） |

---

## 4. 响应信封、状态映射与全量错误码字典

### 4.1 四类 JSON 响应信封

#### 1）认证与元数据平铺对象（无外层信封）

仅用于第 5 章的 5 个端点，直接返回业务 JSON 对象。

#### 2）统一查询响应信封（第 6–9 章全部 23 个查询端点，不含 `GET /Operations/Operations/{oid}`）

```json
{
  "correlation": "1",
  "status": "ok",
  "value": {},
  "message": "",
  "failure": null
}
```

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `correlation` | `string (uint64)` | 否 | 请求关联 ID（客户端传入或服务端自动递增） |
| `status` | `string` | 否 | 查询状态枚举：`ok` \| `invalid` \| `not_found` \| `failed` \| `unavailable` |
| `value` | `object \| null` | 是 | 查询成功时为端点数据结构；非 `ok` 时通常为 `null` |
| `message` | `string` | 否 | 补充机器/可读状态说明，正常为空字符串 `""` |
| `failure` | `FailureObject \| null` | 是 | 底层故障详情，无故障时为 `null`（见 [11.11 FailureObject](#1111-failureobject)） |

**`QueryStatus` → HTTP 状态码映射**：

| `status` | HTTP 状态码 | 典型含义 |
| --- | :---: | --- |
| `ok` | `200 OK` | 查询成功 |
| `invalid` | `400 Bad Request` | 语义参数无效 |
| `not_found` | `404 Not Found` | 目标资源/代次/账本不存在 |
| `failed` | `500 Internal Server Error` | 内部查询执行失败 |
| `unavailable` | `503 Service Unavailable` | 所需统计/存储/快照子系统未启用或暂不可用 |

#### 3）统一命令响应信封（第 10 章全部 7 个控制端点 + `GET /Operations/Operations/{oid}`）

```json
{
  "correlation": "12",
  "status": "accepted",
  "operation": "5",
  "generation": "1",
  "worker": "0",
  "account": "0",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": []
}
```

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `correlation` | `string (uint64)` | 必含 | 请求关联 ID |
| `status` | `string` | 必含 | 命令执行状态（见下表） |
| `operation` | `string (uint64)` | 必含 | 异步/已记录的操作 ID，`"0"` 表示未生成持久化操作记录；非零时可轮询 `GET /Operations/Operations/{operation}` |
| `generation` | `string (uint64)` | 必含 | 关联或生效后的配置代次 ID（无则 `"0"`） |
| `worker` | `string (uint64)` | 必含 | 关联工作线程 ID（无则 `"0"`） |
| `account` | `string (uint64)` | 必含 | 关联代理账户 ID（无则 `"0"`） |
| `session` | `string (uint64)` | 必含 | 关联代理会话 ID（无则 `"0"`） |
| `stream` | `string (uint64)` | 必含 | 关联多路复用子流 ID（无则 `"0"`） |
| `task` | `string (uint64)` | 必含 | 关联异步任务 ID（无则 `"0"`） |
| `message` | `string` | 必含 | 结果说明或拒绝原因文本 |
| `configuration_issues` | `ConfigurationIssue[]` | 必含 | 配置校验错误清单（仅 `Reload` 校验失败时非空，其余为空数组 `[]`） |
| `restart_required_fields` | `string[]` | 必含 | 需重启才生效的字段清单（仅 `Reload` 命中重启策略时非空，其余为空数组 `[]`） |
| `process` | `string (uint64)` | **非零时输出** | 关联进程 ID |
| `parent_task` | `string (uint64)` | **非零时输出** | 关联父任务 ID |
| `failure` | `FailureObject` | **失败时输出** | 底层结构化错误对象（成功时省略该键） |

**`CommandStatus` → HTTP 状态码映射**：

| `status` | HTTP 状态码 | 典型含义 |
| --- | :---: | --- |
| `completed` | `200 OK` | 命令已同步执行完成 |
| `accepted` | `202 Accepted` | 命令已异步受理，请用 `operation` 轮询 `GET /Operations/Operations/{operation}` |
| `rejected` | `400 Bad Request` | 命令参数或配置内容被业务校验拒绝 |
| `invalid` | `400 Bad Request` | 操作 ID 不存在或请求语义无效 |
| `conflict` | `409 Conflict` | 乐观锁冲突（如 `base_generation` 过期、账本 `revision` 过期、重复幂等键参数不一致） |
| `blocked` | `409 Conflict` | 目标状态不允许当前操作（如已处于排空/停止态、已有并发命令在途） |
| `restart_required` | `409 Conflict` | 候选配置修改了不可热重载的字段，见 `restart_required_fields` |
| `failed` | `500 Internal Server Error` | 命令执行中途失败，见 `failure` |
| `unavailable` | `503 Service Unavailable` | 相关子系统不可用（如热重载或账本未启用） |
| `timed_out` | `504 Gateway Timeout` | 命令等待超时 |

#### 4）协议/安全错误响应信封

当请求在进入业务 handler 前被传输层、鉴权层或路由层拒绝时返回：

```json
{ "correlation": "0", "error": "incarnation_mismatch" }
```

特例：

- `401` 认证失败固定返回：`{"error":"unauthorized"}`（不带 `correlation`）
- `429` 限流/封禁固定返回：`{"error":"rate_limited","retry_after":60}`（`retry_after` 为 JSON 数字秒数）

### 4.2 全量 HTTP Error Code 字典

| HTTP 状态码 | `error` 码 | 触发层 | 精确原因 | 客户端处理建议 |
| :---: | --- | --- | --- | --- |
| `400` | `bad_request` | 解析层 | 非 HTTP/1.1、非 GET/POST、重复头、`Transfer-Encoding`、多余字节、非白名单路由带正文、非法 `Content-Type` | 检查 HTTP 客户端构造与请求头 |
| `400` | `invalid_login_payload` | 认证层 | 登录 JSON 语法错误、缺少 `password`、密码为空或含未知顶层键 | 仅发送 `{"password":"..."}` |
| `400` | `bad_target` | 路由层 | 路径不以 `/` 开头、含空段/末尾 `/`、超过 10 段、空 `?`、重复 query 键、空 query 值或超过 16 个 query 参数 | 规范化 URL 路径与查询串 |
| `400` | `bad_correlation` | 路由层 | `X-Correlation-Id` / `Correlation-Id` / `correlation` 为 `0` 或非无符号 64 位整数 | 传入正整数或省略由服务端分配 |
| `400` | `bad_query` | 路由层 | 查询路由出现未知 query 参数，或 `Events` 的 `include_details` 非法 | 移除未知参数并对照本端点参数表 |
| `400` | `bad_page` | 路由层 | `cursor` 或 `limit` 非合法无符号整数 | 传入非负整数 |
| `400` | `bad_id` | 路由层 | `Workers` / `Accounts` / `Sessions` 的 `id` 非合法无符号整数 | 传入非负整数 |
| `400` | `bad_generation_id` | 路由层 | `Generations` 的 `?id=` 非合法无符号整数 | 传入非负整数 |
| `400` | `bad_generation_scope` | 路由层 | `Processes/{pid}/Generations/{gid}` 中 `pid` 或 `gid` 非正整数 | 传入正整数路径参数 |
| `400` | `parent_identity_required` | 路由层 | 直接请求了 `GET /Operations/Streams` 或 `GET /Operations/Tasks` | 改用带父作用域的完整路径 |
| `400` | `bad_stream_scope` | 路由层 | Streams 查询或 Reset 缺少/非法 `pid`/`sid`/`stid`/`generation`/`worker`/`parent_task`/`task` | 核对全部必填路径与查询参数 |
| `400` | `bad_task_scope` | 路由层 | Tasks 查询或 Cancel 缺少/非法 `pid`/`wid`/`sid`/`tid`/`generation`/`stream`/`parent_task` | 核对全部必填路径与查询参数 |
| `400` | `bad_trace_query` | 路由层 | `Trace` 出现未知参数、非法路径 ID、非法 `limit` 或复合 `cursor` 格式错误/重复 `worker_id` | 传 `0` 或上次返回的 `next_cursor` |
| `400` | `bad_process_id` / `bad_worker_id` / `bad_account_id` / `bad_session_id` | 路由层 | `Events` 对应过滤参数为 `0` 或非无符号整数 | 传入正整数或省略该过滤参数 |
| `400` | `bad_severity` | 路由层 | `Events` 的 `severity` 不在 `debug`/`info`/`warning`/`error` 中 | 修正枚举值（全小写） |
| `400` | `bad_history_query` | 路由层 | `History`/`HistoryBatch` 参数越界（时间非 24 位 UTC、`from >= to`、跨度 > 30 天、`key` 空或 > 256 B、`key0..key5` 跳号、`HistoryBatch` `max_points > 180` 等） | 逐项核对第 9.7 / 9.8 节约束 |
| `400` | `bad_usage_query` | 路由层 | `AccountUsage` 缺 `account_key`、超 256 字节、`cycle != current` 或含未知参数 | 固定传 `cycle=current` 与有效 `account_key` |
| `400` | `bad_search` | 路由层 | `Search` 缺 `q`、超 256 字节、`limit` 不在 `1..20` 或含未知参数 | 检查 `q` 与 `limit` |
| `400` | `bad_operation_id` | 路由层 | `Operations/{oid}` 中 `oid` 非正整数 | 传入正整数操作 ID |
| `400` | `bad_command` | 路由层 | `Reload` 携带 query 参数或 JSON 信封不合规；`Drain` 传入废弃 `stop_accepting` 或非法 `worker`/`force` | 对照第 10.1 / 10.2 节修正请求 |
| `400` | `bad_usage_adjustment` | 路由层 | `UsageAdjustments` 缺少/非法 `Idempotency-Key`（须 16..96 位 `[0-9a-zA-Z_-]`），或正文超过 4096 B / 缺少或重复或未知字段 / 字段值非法 | 对照第 10.3 节严格构造 7 个字符串字段与幂等头 |
| `400` | `bad_account_id` | 路由层 | `Accounts/{aid}/Revoke` 中 `aid` 非正整数或 `close_sessions` 非布尔 | 传入正整数 `aid` |
| `400` | `bad_session_scope` | 路由层 | `Sessions/{sid}/Cancel` 中 `pid` 或 `sid` 非正整数 | 传入正整数路径参数 |
| `400` | `target_unsupported` | 路由层 | `Sessions/{sid}/Cancel` 错误附带了 `generation`/`worker`/`stream`/`parent_task`/`task` 参数 | 移除多余查询参数 |
| `401` | `unauthorized` | 认证层 | 密码错误、缺失 Bearer 头、令牌格式非 64 位小写 hex、令牌不存在/已过期/已注销或源 IP 不匹配 | 重新调用 `POST /Operations/Auth/Login` |
| `403` | `forbidden` | 安全层 | `Host` 头与实际监听回环 IP 字面量不匹配，或 `Origin` 头与 `http://<Host>` 不匹配，或无法取得客户端源地址 | 勿用域名别名，确保 `Host` 为实际监听回环 IP:端口 |
| `404` | `route_not_found` | 路由层 | 未匹配任何已注册的 `/Operations/*` 路径 | 核对路径大小写（区分大小写）与段数 |
| `405` | `method_not_allowed` | 路由层（内部保底） | 路径存在但 HTTP 方法不受支持（注：HTTP 解析层已在前置阶段对非 `GET`/`POST` 直接返回 `400 bad_request`） | 仅使用接口声明的 `GET` 或 `POST` 方法 |
| `409` | `incarnation_mismatch` | 防重放层 | 运维变更 `POST` 缺失或携带旧进程代次的 `X-Prism-Incarnation` | 重新登录或调用 `GET /Operations/Metadata` 刷新代次并重新确认状态后再操作 |
| `413` | `request_too_large` | 解析层 | 请求行 > 2 KiB、请求头 > 16 KiB、请求体超过路由上限（Login 2 KiB / UsageAdjustments 8 KiB / Reload 72 KiB）或总长 > 88 KiB | 精简请求内容，确认配置 JSON 不超过 64 KiB |
| `429` | `rate_limited` | 防爆破层 | 命中单 IP 渐进退避、单 IP 指数封禁或全局防爆破锁（附 `retry_after` 与 `Retry-After` 头） | 等待至少 `retry_after` 秒后再试 |
| `500` | `response_too_large` / `handler_failed` / `auth_response_failed` / `session_response_failed` / `revoke_response_failed` / `metadata_unavailable` | 编码/执行层 | 序列化超过 2 MiB 上限或路由 handler 抛出未预期异常 | 缩小分页 `limit` 或查看服务端日志 |
| `503` | `auth_unavailable` | 就绪层 | 管理服务未配置认证存储或未就绪 | 检查服务启停状态 |
| `503` | `auth_busy` | 并发门控 | 另一登录请求正在执行 `scrypt` 运算（附 `Retry-After: 1`） | 等待 1 秒后退避重试 |
| `503` | `request_budget_exhausted` | 内存预算 | 并发在途请求共享字节预算（704 KiB）暂时耗尽 | 降低管理接口并发并短暂退避重试 |

### 4.3 能力清单矩阵（全部 31 项 `capabilities`）

`Login`、`Auth/Session` 与 `Metadata` 返回的 `capabilities` 数组声明本实例开放的能力（当历史采样未启用时自动剔除 `history.read` 与 `history.batch`）：

| 能力标识 | 对应端点 | 能力标识 | 对应端点 |
| --- | --- | --- | --- |
| `overview.read` | `GET /Operations/Overview` | `generations.read` | `GET /Operations/Generations` 与 `Processes/{pid}/Generations/{gid}` |
| `ingresses.read` | `GET /Operations/Ingresses` | `events.read` | `GET /Operations/Events` |
| `groups.read` | `GET /Operations/Groups` | `events.filter.process` | `GET /Operations/Events?process_id=...` |
| `protocols.read` | `GET /Operations/Protocols` | `operations.status` | `GET /Operations/Operations/{oid}` |
| `operations.read` | `GET /Operations/Operations` | `configuration.read` | `GET /Operations/Configuration` |
| `health.read` | `GET /Operations/Health` | `configuration.reload.validate` | `POST /Operations/Reload`（`validate_only`） |
| `metrics.read` | `GET /Operations/Metrics` | `configuration.reload.apply` | `POST /Operations/Reload`（`apply`） |
| `workers.read` | `GET /Operations/Workers` | `configuration.reload.persist` | `POST /Operations/Reload`（`apply_and_persist`） |
| `accounts.read` | `GET /Operations/Accounts` | `workers.drain` | `POST /Operations/Drain?worker=<id>` |
| `accounts.revoke` | `POST /Operations/Accounts/{aid}/Revoke` | `process.drain` | `POST /Operations/Drain`（`worker=0`） |
| `sessions.read` | `GET /Operations/Sessions` | `history.read` | `GET /Operations/History`（仅历史启用时出现） |
| `sessions.cancel` | `POST /Operations/Processes/{pid}/Sessions/{sid}/Cancel` | `history.batch` | `GET /Operations/HistoryBatch`（仅历史启用时出现） |
| `streams.read` | `GET /Operations/Processes/{pid}/Sessions/{sid}/Streams[/{stid}]` | `accounts.usage.read` | `GET /Operations/AccountUsage` |
| `streams.reset` | `POST /Operations/Processes/{pid}/Sessions/{sid}/Streams/{stid}/Reset` | `accounts.usage.adjust` | `POST /Operations/UsageAdjustments` |
| `tasks.read` | `GET /Operations/Processes/{pid}/Workers/{wid}/Sessions/{sid}/Tasks[/{tid}]` | `search.read` | `GET /Operations/Search` |
| `tasks.cancel` | `POST /Operations/Processes/{pid}/Workers/{wid}/Sessions/{sid}/Tasks/{tid}/Cancel` | — | — |

---

## 5. 认证与实例元数据（5 个端点）

本组端点均直接返回平铺 JSON 对象（无外层 `{correlation, status, value}` 信封）。

### 5.1 `POST /Operations/Auth/Login`

使用管理员密码进行恒定时间 `scrypt` 验证，签发绑定当前源 IP 的一次性 256 位会话令牌，并返回进程身份与能力清单。

| 属性 | 取值 |
| --- | --- |
| **认证** | 免 Bearer 令牌（唯一免认证端点；仍强制 `Host` / 可选 `Origin` 校验） |
| **需 `X-Prism-Incarnation`** | 否 |
| **请求体上限** | `2 KiB`（2,048 B），`Content-Type: application/json` |
| **防攻击保护** | KDF 单槽并发锁 + 单 IP 软退避/指数封禁 + 全局锁 + 审计事件记录 |

#### 请求体参数（严格 JSON：缺失、空值或任何未知键均返回 `400`）

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `password` | `string` | 是 | 非空，UTF-8/ASCII 管理员密码明文 | 与配置的 `Auth.PasswordHash` 或 `Auth.PasswordSecretRef` 进行 `scrypt` 校验；校验后立即 `OPENSSL_cleanse` 擦除 |

#### 响应字段（`200 OK`）

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `session_id` | `string` | 否 | 32 位小写十六进制非秘密会话标识（可用于审计日志关联） |
| `session_token` | `string` | 否 | **64 位小写十六进制 Bearer 会话令牌**（仅此响应返回一次，服务端仅存 SHA-256 摘要） |
| `expires_in` | `number (uint64)` | 否 | 会话绝对过期时长（秒，等于 `Operations.Auth.SessionMaxSeconds`） |
| `idle_timeout` | `number (uint64)` | 否 | 会话空闲超时时长（秒，等于 `Operations.Auth.SessionIdleSeconds`） |
| `api_version` | `string` | 否 | 固定 `"2"` |
| `instance_key` | `string` | 否 | 当前 Prism 实例持久身份标识 |
| `process_id` | `string (uint64)` | 否 | 当前运行进程逻辑 ID（供带 `Processes/{pid}` 的路径使用） |
| `process_incarnation` | `string` | 否 | 32 位小写十六进制进程启动代次，后续运维 `POST` 须通过 `X-Prism-Incarnation` 传回 |
| `capabilities` | `string[]` | 否 | 当前实例已装配的能力列表（最多 31 项） |

#### 请求与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Auth/Login" \
  -H "Content-Type: application/json" \
  -d '{"password":"YourStrongAdminPassword!2026"}'
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Auth/Login" `
  -ContentType "application/json" -Body '{"password":"YourStrongAdminPassword!2026"}'
```

**成功响应 `200 OK`**：

```json
{
  "session_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "session_token": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "expires_in": 28800,
  "idle_timeout": 900,
  "api_version": "2",
  "instance_key": "prism-main",
  "process_id": "1",
  "process_incarnation": "9f8e7d6c5b4a39281716151413121110",
  "capabilities": [
    "overview.read", "ingresses.read", "groups.read", "protocols.read",
    "operations.read", "health.read", "metrics.read", "workers.read",
    "accounts.read", "accounts.revoke", "sessions.read", "sessions.cancel",
    "streams.read", "streams.reset", "tasks.read", "tasks.cancel",
    "generations.read", "events.read", "operations.status",
    "configuration.read", "configuration.reload.validate",
    "configuration.reload.apply", "configuration.reload.persist",
    "workers.drain", "process.drain", "events.filter.process",
    "history.read", "history.batch", "accounts.usage.read",
    "accounts.usage.adjust", "search.read"
  ]
}
```

**常见错误响应**：`400 invalid_login_payload`、`401 unauthorized`、`403 forbidden`、`413 request_too_large`、`429 rate_limited`（含 `retry_after`）、`503 auth_busy`（含 `Retry-After: 1`）、`503 auth_unavailable`。

---

### 5.2 `GET /Operations/Auth/Session`

验证当前 Bearer 令牌是否有效，同时刷新该会话的空闲计时器并返回剩余 TTL、进程身份与能力清单。

| 属性 | 取值 |
| --- | --- |
| **认证** | 必填 `Authorization: Bearer <token>` |
| **查询参数 / 请求体** | 不接收任何参数或正文 |

#### 响应字段（`200 OK`）

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `session_id` | `string` | 否 | 当前会话 32 位十六进制标识 |
| `expires_in` | `number (uint64)` | 否 | 距离绝对过期剩余秒数（向下取整） |
| `idle_expires_in` | `number (uint64)` | 否 | 本次续期后距离空闲过期的剩余秒数（`min(expires_in, SessionIdleSeconds)`） |
| `api_version` | `string` | 否 | `"2"` |
| `instance_key` | `string` | 否 | 实例持久标识 |
| `process_id` | `string (uint64)` | 否 | 进程 ID |
| `process_incarnation` | `string` | 否 | 32 位小写十六进制进程代次 |
| `capabilities` | `string[]` | 否 | 当前实例能力列表 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Auth/Session" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Auth/Session" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "session_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "expires_in": 28612,
  "idle_expires_in": 900,
  "api_version": "2",
  "instance_key": "prism-main",
  "process_id": "1",
  "process_incarnation": "9f8e7d6c5b4a39281716151413121110",
  "capabilities": ["overview.read", "..."]
}
```

**常见错误响应**：`401 unauthorized`、`403 forbidden`、`500 session_response_failed`。

---

### 5.3 `POST /Operations/Auth/Logout`

立即注销并安全擦除当前 Bearer 令牌对应的会话槽位，同时记录安全审计事件。

| 属性 | 取值 |
| --- | --- |
| **认证** | 必填 `Authorization: Bearer <token>` |
| **需 `X-Prism-Incarnation`** | 否 |
| **请求体** | 必须为空（`Content-Length: 0`） |

#### 响应字段（`200 OK`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `status` | `string` | 固定 `"logged_out"` |

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Auth/Logout" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Auth/Logout" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "status": "logged_out"
}
```

**常见错误响应**：`400 bad_request`（携带了非空请求体）、`401 unauthorized`、`403 forbidden`。

---

### 5.4 `POST /Operations/Auth/RevokeAll`

立即吊销并擦除当前实例上的**全部活跃管理员会话**（包含发起本次请求的当前令牌本身），用于凭据疑似泄露时的紧急止损。

| 属性 | 取值 |
| --- | --- |
| **认证** | 必填 `Authorization: Bearer <token>` |
| **需 `X-Prism-Incarnation`** | 否 |
| **请求体** | 必须为空 |

#### 响应字段（`200 OK`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `status` | `string` | 固定 `"revoked_all"` |
| `revoked_count` | `number (uint64)` | 本次实际清除的活跃会话总数（至少为 `1`，即包含当前会话） |

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Auth/RevokeAll" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Auth/RevokeAll" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "status": "revoked_all",
  "revoked_count": 3
}
```

**常见错误响应**：`400 bad_request`、`401 unauthorized`、`403 forbidden`、`500 revoke_response_failed`。

---

### 5.5 `GET /Operations/Metadata`

读取已认证实例的公共身份、进程代次与能力清单（不包含会话标识与令牌，适合客户端探测当前实例是否发生重启）。

| 属性 | 取值 |
| --- | --- |
| **认证** | 必填 `Authorization: Bearer <token>` |
| **查询参数 / 请求体** | 不接收任何参数或正文 |

#### 响应字段（`200 OK`）

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `api_version` | `string` | 否 | `"2"` |
| `instance_key` | `string` | 否 | 持久实例身份 |
| `process_id` | `string (uint64)` | 否 | 进程逻辑 ID |
| `process_incarnation` | `string` | 否 | 32 位小写十六进制进程启动代次 |
| `capabilities` | `string[]` | 否 | 当前实例能力清单 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Metadata" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Metadata" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "api_version": "2",
  "instance_key": "prism-main",
  "process_id": "1",
  "process_incarnation": "9f8e7d6c5b4a39281716151413121110",
  "capabilities": ["overview.read", "..."]
}
```

**常见错误响应**：`401 unauthorized`、`403 forbidden`、`500 metadata_unavailable`。

---

## 6. 运行总览、健康与核心指标（3 个端点）

本章及第 7–9 章端点（除 `GET /Operations/Operations/{operation_id}` 外）均返回[统一查询响应信封](#2统一查询响应信封第-69-章全部-23-个查询端点不含-get-operationsoperationsoid)。

### 6.1 `GET /Operations/Overview`

单次请求获取仪表盘级全量运行快照：进程阶段、健康就绪、连接与线程计数、实时流量与速率、各阶段延迟、进程与 Worker 内存分配、统计观测队列状态、近期采样点以及协议维度汇总。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `overview.read` |
| **允许查询参数** | 仅可选 `correlation`（传入其他参数返回 `400 bad_query`） |

#### `value` 响应字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `sampled_at` | `string (UTC)` | 否 | 本次总览快照采样时间 |
| `process` | `object` | 否 | 进程概览：`id`（`string (uint64)`）、`generation`（`string (uint64)`）、`phase`（`created` \| `ready` \| `stopping` \| `failed` \| `stopped`） |
| `health` | [HealthSnapshot](#111-healthsnapshot) | 否 | 进程健康状态与 TCP/UDP/QUIC 各层就绪标志 |
| `counts` | `object` | 否 | 实时资源计数对象（见下表） |
| `counts.configured_accounts` | `string (uint64)` | 否 | 配置中声明的账户总数 |
| `counts.active_accounts` | `string (uint64)` | 否 | 当前有活跃连接的账户数 |
| `counts.ungrouped_accounts` | `string (uint64)` | 否 | 未归属任何账户组的账户数 |
| `counts.tcp_sessions` | `string (uint64)` | 否 | 当前活跃 TCP 会话总数 |
| `counts.udp_connections` | `string (uint64) \| null` | 是 | 当前活跃 UDP 关联数；未配置或不可用时为 `null` |
| `counts.quic_connections` | `string (uint64) \| null` | 是 | 当前活跃 QUIC 连接数；未配置或不可用时为 `null` |
| `counts.workers_total` | `string (uint64)` | 否 | 运行时总工作线程数 |
| `counts.workers_accepting` | `string (uint64)` | 否 | 当前仍接受新会话的工作线程数 |
| `traffic` | `object` | 否 | 进程级累计流量与瞬时速率（见下表） |
| `traffic.available` | `boolean` | 否 | 流量统计是否已启用 |
| `traffic.up_bytes` / `down_bytes` / `events` / `errors` | `string (uint64) \| null` | 是 | 累计上行字节、下行字节、数据事件数、错误数；`available=false` 时均为 `null` |
| `traffic.up_bytes_per_second` / `down_bytes_per_second` | `string (uint64) \| null` | 是 | 最近采样周期的上/下行速率（B/s）；尚无足够采样点时为 `null` |
| `sample_interval_ms` | `string (uint64)` | 否 | 采样周期宽度（毫秒） |
| `latency` | `object` | 否 | 延迟摘要：`recognition_admission`（[LatencySummary](#114-latencysummary)）与 `stages`（`LatencySummary[]`） |
| `memory` | `object` | 否 | 内存占用：`process_available`（`bool`）、`process_rss_bytes` / `working_set_bytes` / `process_peak_rss_bytes`（`string (uint64) \| null`）、`byte_pool`（[MemoryPoolSnapshot](#115-memorypoolsnapshot)）、`allocations`（[MemoryAllocationSnapshot](#116-memoryallocationsnapshot)）、`worker_allocations`（`[{worker_id, allocation}]`） |
| `observations` | `object` | 否 | 统计管线观测计数：`accepted`、`consumed`、`dropped`、`aggregation_failures`（均为 `string (uint64)`） |
| `history` | `array` | 否 | 近期进程流量采样点数组：`[{ timestamp: string(UTC), traffic: TrafficValue }]` |
| `protocols` | [ProtocolSnapshot](#117-protocolsnapshot)[] | 否 | 当前代次各已配置协议维度的连接、流量与延迟汇总 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Overview" -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Overview" -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "1",
  "status": "ok",
  "value": {
    "sampled_at": "2026-12-18T15:00:05.000Z",
    "process": { "id": "1", "generation": "1", "phase": "ready" },
    "health": {
      "status": "healthy",
      "checked_at": "2026-12-18T15:00:05.000Z",
      "active": "12",
      "errors": "0",
      "ready": true,
      "tcp_ready": true,
      "udp_ready": false,
      "udp_socket_ready": false,
      "quic_ready": true,
      "quic_socket_ready": true,
      "quic_handshake_ready": true,
      "quic_protocol_ready": true
    },
    "counts": {
      "configured_accounts": "5",
      "active_accounts": "2",
      "ungrouped_accounts": "1",
      "tcp_sessions": "10",
      "udp_connections": null,
      "quic_connections": "2",
      "workers_total": "4",
      "workers_accepting": "4"
    },
    "traffic": {
      "available": true,
      "up_bytes": "5242880",
      "down_bytes": "41943040",
      "events": "1820",
      "errors": "0",
      "up_bytes_per_second": "65536",
      "down_bytes_per_second": "524288"
    },
    "sample_interval_ms": "1000",
    "latency": {
      "recognition_admission": {
        "name": "recognition_admission",
        "available": true,
        "sample_count": "240",
        "p50_ms": "1",
        "p95_ms": "3",
        "p99_ms": "6",
        "max_ms": "11"
      },
      "stages": []
    },
    "memory": {
      "process_available": true,
      "process_rss_bytes": "48234496",
      "working_set_bytes": "48234496",
      "process_peak_rss_bytes": "52428800",
      "byte_pool": {
        "available": true,
        "used_bytes": "262144",
        "capacity_bytes": "16777216",
        "available_blocks": "252",
        "block_size": "65536",
        "peak_used_bytes": "524288",
        "allocation_count": "128",
        "release_count": "124"
      },
      "allocations": {
        "available": true,
        "current_bytes": "1048576",
        "peak_bytes": "2097152",
        "allocation_count": "4096",
        "release_count": "3900",
        "coverage": "process"
      },
      "worker_allocations": [
        {
          "worker_id": "1",
          "allocation": {
            "available": true,
            "current_bytes": "262144",
            "peak_bytes": "524288",
            "allocation_count": "1024",
            "release_count": "980",
            "coverage": "worker"
          }
        }
      ]
    },
    "observations": {
      "accepted": "1820",
      "consumed": "1820",
      "dropped": "0",
      "aggregation_failures": "0"
    },
    "history": [
      {
        "timestamp": "2026-12-18T15:00:04.000Z",
        "traffic": { "up_bytes": "65536", "down_bytes": "524288", "events": "42", "errors": "0" }
      }
    ],
    "protocols": [
      {
        "id": "protocol-socks5",
        "name": "socks5",
        "configured_bindings": "1",
        "active_sessions": "10",
        "traffic": { "up_bytes": "5242880", "down_bytes": "41943040", "events": "1820", "errors": "0" },
        "latency": null,
        "coverage": "活动数仅统计 TCP Session；流量按已接受 Session 的协议身份聚合"
      }
    ]
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 6.2 `GET /Operations/Health`

轻量级健康探针接口，返回各传输入口就绪状态与进程级动态对象退休失败计数（比 `Overview` 开销更低，适合高频探活）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `health.read` |
| **允许查询参数** | 仅可选 `correlation` |

#### `value` 响应字段表

包含 [HealthSnapshot](#111-healthsnapshot) 的全部 12 个字段，并额外包含：

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `retirement_failures` | [RetirementFailures](#112-retirementfailures) | 否 | 动态范围统计退休失败分项：`session`、`stream`、`task`（均为 `string (uint64)`） |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Health" -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Health" -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "2",
  "status": "ok",
  "value": {
    "status": "healthy",
    "checked_at": "2026-12-18T15:00:05.000Z",
    "active": "12",
    "errors": "0",
    "ready": true,
    "tcp_ready": true,
    "udp_ready": false,
    "udp_socket_ready": false,
    "quic_ready": true,
    "quic_socket_ready": true,
    "quic_handshake_ready": true,
    "quic_protocol_ready": true,
    "retirement_failures": {
      "session": "0",
      "stream": "0",
      "task": "0"
    }
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 6.3 `GET /Operations/Metrics`

读取进程级累计流量、统计观测管线健康指标（含丢包与聚合失败）、短窗采样历史以及微秒级协议识别准入延迟直方图。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `metrics.read` |
| **允许查询参数** | 仅可选 `correlation` |

#### `value` 响应字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `process` | `string (uint64)` | 否 | 进程逻辑 ID |
| `generation` | `string (uint64)` | 否 | 当前统计对应的配置代次 ID |
| `checked_at` | `string (UTC)` | 否 | 快照生成时间 |
| `traffic` | [TrafficValue](#113-trafficvalue) | 否 | 进程累计流量：`up_bytes`、`down_bytes`、`events`、`errors` |
| `observations` | `object` | 否 | 观测管线指标：`accepted`、`consumed`、`dropped`、`aggregation_failures`、`recognition_latency_queue_dropped`、`recognition_latency_aggregation_failures`、`retirement_failures`（[RetirementFailures](#112-retirementfailures)） |
| `sample_interval_ms` | `string (uint64)` | 否 | 流量历史采样间隔（毫秒） |
| `history_ready` | `boolean` | 否 | `history` 是否已有实际采样点（空历史明确为 `false`，不伪造零点） |
| `history` | `array` | 否 | `[{ timestamp: string(UTC), traffic: TrafficValue }]` |
| `recognition_latency` | `object` | 否 | 当前代次识别准入微秒延迟统计（见下表） |
| `recognition_latency.sample_boundary` | `string` | 否 | 固定 `"recognition_admission"` |
| `recognition_latency.unit` | `string` | 否 | 固定 `"microseconds"` |
| `recognition_latency.generation` | `string (uint64)` | 否 | 所属代次（严格与顶层 `generation` 一致） |
| `recognition_latency.ready` | `boolean` | 否 | `sample_count > 0` 时为 `true` |
| `recognition_latency.sample_count` | `string (uint64)` | 否 | 累计有效延迟样本数 |
| `recognition_latency.tracer_written` / `tracer_dropped` | `string (uint64)` | 否 | 近期追踪环写入数 / 丢弃数 |
| `recognition_latency.histogram_range_exceeded` | `string (uint64)` | 否 | 超出直方图上界桶的样本数 |
| `recognition_latency.recent_us` | `string (uint64)[]` | 否 | 最近采样的微秒值列表 |
| `recognition_latency.p50_bucket_lower_bound_us` / `p95_bucket_lower_bound_us` / `p99_bucket_lower_bound_us` / `max_observed_us` | `string (uint64) \| null` | 是 | P50/P95/P99 直方图桶下界与真实观测最大值（微秒）；无样本时均为 `null` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Metrics" -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Metrics" -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "3",
  "status": "ok",
  "value": {
    "process": "1",
    "generation": "1",
    "checked_at": "2026-12-18T15:00:05.000Z",
    "traffic": { "up_bytes": "5242880", "down_bytes": "41943040", "events": "1820", "errors": "0" },
    "observations": {
      "accepted": "1820",
      "consumed": "1820",
      "dropped": "0",
      "aggregation_failures": "0",
      "recognition_latency_queue_dropped": "0",
      "recognition_latency_aggregation_failures": "0",
      "retirement_failures": { "session": "0", "stream": "0", "task": "0" }
    },
    "sample_interval_ms": "1000",
    "history_ready": true,
    "history": [
      {
        "timestamp": "2026-12-18T15:00:04.000Z",
        "traffic": { "up_bytes": "65536", "down_bytes": "524288", "events": "42", "errors": "0" }
      }
    ],
    "recognition_latency": {
      "sample_boundary": "recognition_admission",
      "unit": "microseconds",
      "generation": "1",
      "ready": true,
      "sample_count": "240",
      "tracer_written": "240",
      "tracer_dropped": "0",
      "histogram_range_exceeded": "0",
      "recent_us": ["412", "530", "389"],
      "p50_bucket_lower_bound_us": "400",
      "p95_bucket_lower_bound_us": "2000",
      "p99_bucket_lower_bound_us": "4000",
      "max_observed_us": "11240"
    }
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

## 7. 配置与运行代次（3 个端点）

### 7.1 `GET /Operations/Configuration`

获取当前活跃配置代次的脱敏公开 JSON 视图。响应中自动省略所有内联凭据与密码哈希（`Secrets`、`Accounts[].Credential`、`Accounts[].Credentials`、`Protocols[].Quic.Uuid`、`Operations.Auth.PasswordHash`），同时保留 `SecretRef`、`PasswordSecretRef` 及全部结构字段，可直接编辑后提交至 `POST /Operations/Reload`。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `configuration.read` |
| **允许查询参数** | 仅可选 `correlation` |
| **快照上限** | 脱敏配置 JSON 超过 `64 KiB` 时返回 `503` 且 `message: "configuration_snapshot_limit"` |

#### `value` 响应字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `generation` | `string (uint64)` | 否 | 当前活跃配置代次 ID（提交 `POST /Operations/Reload` 时作为 `base_generation`） |
| `reloadable` | `boolean` | 否 | 配置中 `HotReload.Enabled` 是否为 `true` |
| `configuration` | `object` | 否 | 脱敏后的完整 `PrismConfig` JSON 对象 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Configuration" -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Configuration" -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "4",
  "status": "ok",
  "value": {
    "generation": "1",
    "reloadable": true,
    "configuration": {
      "SchemaVersion": 1,
      "Runtime": { "WorkerCount": 4, "MaxConnections": 4096 },
      "Operations": {
        "Enabled": true,
        "Endpoint": "127.0.0.1:9090",
        "Timeout": 1000,
        "MaxConnections": 32,
        "Auth": {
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
    }
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`（`message` 可能为 `configuration_snapshot_limit` 或 `configuration_snapshot_failed`）。

---

### 7.2 `GET /Operations/Generations`

查询当前进程的当前活跃配置代次，或按 `?id=<uint64>` 查询指定代次的状态快照。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `generations.read` |

#### 查询参数

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `id` | `uint64` | 否 | 默认 `0` | `0` 或省略表示当前活跃代次；正整数表示精确查询该代次 |
| `correlation` | `uint64` | 否 | 自动分配 | 非零请求关联 ID |

#### `value` 响应字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `id` | `string (uint64)` | 否 | 配置代次 ID |
| `created_at` | `string (UTC)` | 否 | 代次发布时间 |
| `active` | `boolean` | 否 | 是否为当前接收新流量的活跃代次 |
| `retiring` | `boolean` | 否 | 是否处于热重载后的旧代次退役排空阶段 |
| `health` | [HealthSnapshot](#111-healthsnapshot) | 否 | 该代次对应的健康与入口就绪快照 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Generations?id=1" -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Generations?id=1" -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "5",
  "status": "ok",
  "value": {
    "id": "1",
    "created_at": "2026-12-18T14:30:00.000Z",
    "active": true,
    "retiring": false,
    "health": {
      "status": "healthy",
      "checked_at": "2026-12-18T15:00:05.000Z",
      "active": "12",
      "errors": "0",
      "ready": true,
      "tcp_ready": true,
      "udp_ready": false,
      "udp_socket_ready": false,
      "quic_ready": true,
      "quic_socket_ready": true,
      "quic_handshake_ready": true,
      "quic_protocol_ready": true
    }
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_generation_id`、`401 unauthorized`、`403 forbidden`、`503 unavailable`（查询非当前活跃代次或进程不匹配时返回 `503`，旧代次不支持查询）。

---

### 7.3 `GET /Operations/Processes/{process_id}/Generations/{generation_id}`

按显式进程 ID 与代次 ID 精确查询指定代次快照（适用于多实例聚合客户端严格校验目标进程归属）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `generations.read` |

#### 路径参数

| 参数名 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `process_id` | `uint64` | 是 | `> 0` | 目标进程 ID（来自 `Login`/`Metadata` 的 `process_id`） |
| `generation_id` | `uint64` | 是 | `> 0` | 目标配置代次 ID |

#### `value` 响应结构

与 [7.2 `GET /Operations/Generations`](#72-get-operationsgenerations) 完全一致。

#### 调用示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Processes/1/Generations/1" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Processes/1/Generations/1" `
  -Headers @{ Authorization = "Bearer $Token" }
```

**常见错误响应**：`400 bad_generation_scope`、`401 unauthorized`、`403 forbidden`、`503 unavailable`（进程 ID 或代次 ID 与当前活跃代次不匹配时返回 `503`）。

---

## 8. 实时资源目录与检索（9 个端点）

### 8.1 `GET /Operations/Ingresses`

分页查询当前代次全部 TCP / UDP / QUIC 入站监听口状态、绑定地址及关联协议/传输载体列表。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `ingresses.read` |
| **响应结构** | 统一查询信封，`value` 为 [PageEnvelope](#1113-pageenvelope) |

#### 查询参数（禁止未知参数，否则 `400 bad_query`）

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `cursor` | `uint64` | 否 | `0` | 分页起始游标 |
| `limit` | `uint64` | 否 | `50`（上限钳制 `256`） | 单页最大条数 |
| `correlation` | `uint64` | 否 | 自动分配 | 非零请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `id` | `string` | 否 | 监听器配置 ID（如 `"tcp-main"`） |
| `transport` | `string` | 否 | 传输类型：`"tcp"` \| `"udp"` \| `"quic"` |
| `configured_address` | `string` | 否 | 配置中的监听地址与端口（如 `"0.0.0.0:443"`） |
| `bound_address` | `string \| null` | 是 | 实际绑定成功的本地套接字地址；未绑定或不可用时为 `null` |
| `ready` | `boolean` | 否 | 该监听口当前是否就绪 |
| `protocols` | `string[]` | 否 | 绑定到该监听口的协议名称列表 |
| `carriers` | `string[]` | 否 | 绑定到该监听口的传输载体列表（如 `["tls"]`） |
| `active_connections` | `string (uint64) \| null` | 是 | 该监听口当前活跃连接数；底层未独立按口统计时为 `null` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Ingresses?cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Ingresses?cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "6",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "tcp-main",
        "transport": "tcp",
        "configured_address": "127.0.0.1:1080",
        "bound_address": "127.0.0.1:1080",
        "ready": true,
        "protocols": ["socks5"],
        "carriers": [],
        "active_connections": "10"
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 8.2 `GET /Operations/Groups`

分页查询当前代次账户组配置规模、活跃成员及累计流量汇总。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `groups.read` |
| **查询参数** | `cursor`（默认 `0`）、`limit`（默认 `50`，最大钳制 `256`）、可选 `correlation`（禁未知参数） |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `id` | `string` | 否 | 账户组唯一标识 |
| `name` | `string` | 否 | 账户组显示名称 |
| `configured_account_count` | `string (uint64)` | 否 | 属于该组的已配置账户数 |
| `active_account_count` | `string (uint64)` | 否 | 该组内当前有活跃连接的账户数 |
| `active_sessions` | `string (uint64) \| null` | 是 | 该组当前活跃会话数；不可用时为 `null` |
| `traffic` | [TrafficValue](#113-trafficvalue) `\| null` | 是 | 该组累计流量；统计未启用时为 `null` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Groups?cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Groups?cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "7",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "group-default",
        "name": "默认组",
        "configured_account_count": "4",
        "active_account_count": "2",
        "active_sessions": "8",
        "traffic": { "up_bytes": "2097152", "down_bytes": "20971520", "events": "900", "errors": "0" }
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 8.3 `GET /Operations/Protocols`

分页查询当前代次各已配置协议实例的绑定数、活跃会话数、流量、延迟摘要与统计口径说明。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `protocols.read` |
| **查询参数** | `cursor`（默认 `0`）、`limit`（默认 `50`，最大钳制 `256`）、可选 `correlation`（禁未知参数） |

#### `value.items[]` 字段表

每项结构为 [ProtocolSnapshot](#117-protocolsnapshot)。

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Protocols?cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Protocols?cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "8",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "protocol-socks5",
        "name": "socks5",
        "configured_bindings": "1",
        "active_sessions": "10",
        "traffic": { "up_bytes": "5242880", "down_bytes": "41943040", "events": "1820", "errors": "0" },
        "latency": {
          "name": "recognition_admission",
          "available": true,
          "sample_count": "120",
          "p50_ms": "1",
          "p95_ms": "2",
          "p99_ms": "5",
          "max_ms": "9",
          "protocol": "socks5"
        },
        "coverage": "活动数仅统计 TCP Session；流量按已接受 Session 的协议身份聚合"
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 8.4 `GET /Operations/Workers`

分页或按精确 `id` 查询工作线程（Worker）的运行态、CPU 占用、任务队列深度、派发计数与命令执行计数。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `workers.read` |

#### 查询参数

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `cursor` | `uint64` | 否 | `0` | 分页游标 |
| `limit` | `uint64` | 否 | `50`（上限钳制 `256`） | 单页最大条数 |
| `id` | `uint64` | 否 | `0` | `0` 表示列表查询；正整数表示仅返回该 Worker |
| `correlation` | `uint64` | 否 | 自动分配 | 非零请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `process` / `id` / `generation` | `string (uint64)` | 否 | 所属进程 ID、Worker ID、当前配置代次 ID |
| `health` | [HealthSnapshot](#111-healthsnapshot) | 否 | 该 Worker 的健康状态 |
| `traffic` | [TrafficValue](#113-trafficvalue) `\| null` | 是 | 该 Worker 累计流量；未装配统计器时为 `null` |
| `running` | `boolean` | 否 | Worker 线程事件循环是否在运行 |
| `accepting` | `boolean` | 否 | 是否仍接受新会话派发（`Drain` 后变为 `false`） |
| `active_tasks` | `string (uint64)` | 否 | 当前在途异步任务数 |
| `dropped_events` | `string (uint64)` | 否 | 该 Worker 丢弃的事件数 |
| `cpu_basis_points` | `string (uint64) \| null` | 是 | CPU 使用率万分比（`0`–`10000` 对应 `0.00%`–`100.00%`）；未采样时为 `null` |
| `aggregation_failures` | `string (uint64)` | 否 | 该 Worker 统计聚合失败次数 |
| `queue` | `object` | 否 | 邮箱队列状态：`depth`（当前深度）、`capacity`（队列容量） |
| `tasks` | `object` | 否 | 任务生命周期累计：`started`、`completed`、`cancelled` |
| `dispatch` | `object` | 否 | 连接派发统计：`accepted`、`full`、`closed`、`unavailable`、`generation_rejected` |
| `commands` | `object` | 否 | 控制命令统计：`executed`、`failed` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Workers?id=1" -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Workers?id=1" -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "9",
  "status": "ok",
  "value": {
    "items": [
      {
        "process": "1",
        "id": "1",
        "generation": "1",
        "health": {
          "status": "healthy",
          "checked_at": "2026-12-18T15:00:05.000Z",
          "active": "3",
          "errors": "0",
          "ready": true,
          "tcp_ready": true,
          "udp_ready": false,
          "udp_socket_ready": false,
          "quic_ready": true,
          "quic_socket_ready": true,
          "quic_handshake_ready": true,
          "quic_protocol_ready": true
        },
        "traffic": { "up_bytes": "1310720", "down_bytes": "10485760", "events": "455", "errors": "0" },
        "running": true,
        "accepting": true,
        "active_tasks": "3",
        "dropped_events": "0",
        "cpu_basis_points": "325",
        "aggregation_failures": "0",
        "queue": { "depth": "0", "capacity": "1024" },
        "tasks": { "started": "64", "completed": "61", "cancelled": "0" },
        "dispatch": { "accepted": "64", "full": "0", "closed": "0", "unavailable": "0", "generation_rejected": "0" },
        "commands": { "executed": "2", "failed": "0" }
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_page`、`400 bad_id`、`401 unauthorized`、`403 forbidden`（按 `?id=` 查询不存在的 Worker 时返回 `200 OK` 及空 `items: []`）。

---

### 8.5 `GET /Operations/Accounts`

分页或按精确 `id` 查询代理账户的实时连接数、流数、瞬时速率、吊销状态以及继承合并后的生效策略与策略来源。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `accounts.read` |

#### 查询参数

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `cursor` | `uint64` | 否 | `0` | 分页游标 |
| `limit` | `uint64` | 否 | `50`（上限钳制 `256`） | 单页最大条数 |
| `id` | `uint64` | 否 | `0` | `0` 表示列表；正整数表示精确查询单个账户 |
| `correlation` | `uint64` | 否 | 自动分配 | 非零请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `id` | `string (uint64)` | 必含 | 账户运行时数值 ID（供 `Accounts/{aid}/Revoke` 使用） |
| `generation` | `string (uint64)` | 必含 | 所属配置代次 ID |
| `traffic` | [TrafficValue](#113-trafficvalue) `\| null` | 可空 | 累计流量；未装配统计器时为 `null` |
| `active_sessions` | `string (uint64)` | 必含 | 该账户当前活跃根连接/租约数（含 TCP/QUIC 账户租约） |
| `active_connections` | `string (uint64)` | 必含 | 同 `active_sessions`，活跃连接数别名 |
| `label` | `string` | 必含 | 账户配置名称 / 显示标签 |
| `revoked` | `boolean` | 必含 | 是否已被吊销 |
| `group_id` | `string` | **无归属组时省略** | 所属账户组 ID |
| `account_key` | `string` | **无持久键时省略** | 账户持久标识（用于 `AccountUsage` 与 `UsageAdjustments`） |
| `active_streams` | `string (uint64) \| null` | 可空 | 当前活跃多路复用子流数；不可用时为 `null` |
| `upload_bytes_per_second` / `download_bytes_per_second` | `string (uint64) \| null` | 可空 | 最近采样周期的上/下行速率（B/s）；无样本为 `null` |
| `effective_policy` | `object` | **无策略快照时省略** | 合并后的生效策略：`max_connections`、`max_streams`、`upload_bytes_per_second`、`download_bytes_per_second`、`limit_bytes`、`admissions_per_second`（均 `string (uint64) \| null`，`null` 表示不限）、`cycle`（`"day"` \| `"week"` \| `"month"` \| `"none"`）、`utc_offset_minutes`（`string (int64)`） |
| `policy_sources` | `object` | **无策略快照时省略** | 与 `effective_policy` 同名的 8 个键，每个值为 `"account"` \| `"group"` \| `"system"`，说明该项策略的继承来源 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Accounts?cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Accounts?cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "10",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "1",
        "generation": "1",
        "traffic": { "up_bytes": "1048576", "down_bytes": "10485760", "events": "320", "errors": "0" },
        "active_sessions": "2",
        "label": "local",
        "revoked": false,
        "group_id": "group-default",
        "account_key": "local",
        "active_connections": "2",
        "active_streams": "4",
        "upload_bytes_per_second": "16384",
        "download_bytes_per_second": "131072",
        "effective_policy": {
          "max_connections": "64",
          "max_streams": "256",
          "upload_bytes_per_second": null,
          "download_bytes_per_second": "10485760",
          "limit_bytes": "107374182400",
          "admissions_per_second": "20",
          "cycle": "month",
          "utc_offset_minutes": "480"
        },
        "policy_sources": {
          "max_connections": "group",
          "max_streams": "group",
          "upload_bytes_per_second": "system",
          "download_bytes_per_second": "account",
          "limit_bytes": "account",
          "admissions_per_second": "group",
          "cycle": "account",
          "utc_offset_minutes": "account"
        }
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_page`、`400 bad_id`、`401 unauthorized`、`403 forbidden`、`503 unavailable`（按 `?id=` 查询不存在的账户时返回 `200 OK` 及空 `items: []`）。

---

### 8.6 `GET /Operations/Sessions`

分页或按精确 `id` 查询活跃 TCP 会话，含所属 Worker、账户、源地址、识别协议、目标地址及是否支持下钻查询子流。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `sessions.read` |

#### 查询参数

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `cursor` | `uint64` | 否 | `0` | 分页游标 |
| `limit` | `uint64` | 否 | `50`（上限钳制 `256`） | 单页最大条数 |
| `id` | `uint64` | 否 | `0` | `0` 表示列表；正整数表示精确查询该会话 |
| `correlation` | `uint64` | 否 | 自动分配 | 非零请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `id` / `process` / `worker` / `account` / `generation` | `string (uint64)` | 必含 | 会话、进程、Worker、账户、配置代次 ID（下钻查询 `Streams` / `Tasks` / `Trace` 时必须携带这些父 ID） |
| `traffic` | [TrafficValue](#113-trafficvalue) `\| null` | 可空 | 会话累计流量；不可用时为 `null` |
| `started_at` | `string (UTC)` | 必含 | 会话建立时间 |
| `transport` | `string` | 必含 | 传输类型（如 `"tcp"`） |
| `identity` | `string` | 必含 | 账户身份标识文本 |
| `source_address` | `string` | 必含 | 客户端源 IP 与端口 |
| `protocol` | `string` | 必含 | 已识别的代理协议类型枚举十进制编号字符串（对应 `ProtocolType` 数值，如 `"2"`） |
| `target` | `string` | 必含 | 代理目标地址与端口（如 `"example.com:443"`） |
| `active` | `boolean` | 必含 | 会话是否活跃 |
| `draining` | `boolean` | 必含 | 是否正处于停机/排空状态 |
| `active_tasks` | `string (uint64) \| null` | 可空 | 当前挂载在此会话上的在途任务数 |
| `streams_available` | `boolean` | **未设置时省略** | 为 `true` 时表示该会话挂载了多路复用子流，可下钻调用 `Streams` 端点 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Sessions?cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Sessions?cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "11",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "42",
        "process": "1",
        "worker": "1",
        "account": "1",
        "generation": "1",
        "traffic": { "up_bytes": "4096", "down_bytes": "32768", "events": "18", "errors": "0" },
        "started_at": "2026-12-18T14:59:50.125Z",
        "transport": "tcp",
        "identity": "local",
        "source_address": "127.0.0.1:54321",
        "protocol": "2",
        "target": "example.com:443",
        "active": true,
        "draining": false,
        "active_tasks": "1",
        "streams_available": false
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_page`、`400 bad_id`、`401 unauthorized`、`403 forbidden`（按 `?id=` 查询不存在的会话时返回 `200 OK` 及空 `items: []`）。

---

### 8.7 `GET /Operations/Operations`

按操作 ID **降序**分页查询事件环中保留的历史与进行中的管理操作记录（一次操作对应受理/完成/失败事件合并后的最新状态）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `operations.read` |
| **查询参数** | `cursor`（默认 `0`）、`limit`（默认 `50`，最大钳制 `256`）、可选 `correlation`（禁未知参数） |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `id` | `string (uint64)` | 必含 | 操作 ID |
| `command` | `string` | 必含 | 操作类别：`worker_drain` \| `account_revoke` \| `session_cancel` \| `stream_reset` \| `task_cancel` \| `process_operation` |
| `status` | `string` | 必含 | 最新状态：`"accepted"` \| `"completed"` \| `"failed"` |
| `correlation` | `string (uint64)` | 必含 | 发起该操作时的关联 ID |
| `accepted_at` | `string (UTC) \| null` | 可空 | 操作受理时间（若早期受理事件已被环覆盖则为 `null`） |
| `updated_at` | `string (UTC) \| null` | 可空 | 最新状态更新时间 |
| `message` | `string` | 必含 | 操作详情说明 |
| `process` / `generation` / `worker` / `account` / `session` / `stream` / `task` | `string (uint64)` | **为零时省略** | 仅输出与本操作关联的非零实体 ID |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Operations?cursor=0&limit=20" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Operations?cursor=0&limit=20" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "12",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "5",
        "command": "worker_drain",
        "status": "completed",
        "correlation": "9",
        "accepted_at": "2026-12-18T14:58:00.000Z",
        "updated_at": "2026-12-18T14:58:01.250Z",
        "message": "",
        "process": "1",
        "generation": "1",
        "worker": "2"
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 8.8 `GET /Operations/Operations/{operation_id}`

按操作 ID 轮询单个异步控制命令（如 `Drain`、`Reload`、`Cancel`）的当前或最终执行回执。

> **注意**：本端点返回的是 **[统一命令响应信封](#3统一命令响应信封第-10-章全部-7-个控制端点--get-operationsoperationsoid)**（而非查询信封），与命令提交响应格式完全一致。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `operations.status` |
| **响应信封** | 统一命令响应信封 |

#### 路径参数

| 参数名 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `operation_id` | `uint64` | 是 | `> 0` | 异步命令返回的 `operation` ID |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Operations/5" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Operations/5" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "13",
  "status": "completed",
  "operation": "5",
  "generation": "1",
  "worker": "2",
  "account": "0",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

**常见错误响应**：`400 bad_operation_id`（路径非正整数）、`400`（`status: "invalid"`，操作 ID 不存在）、`401 unauthorized`、`403 forbidden`。

---

### 8.9 `GET /Operations/Search`

对当前代次的公开资源目录执行不区分 ASCII 大小写的子串检索，按固定优先级依次匹配：**活跃会话**（纯数字 ID 或 `session-<id>`）→ **监听口**（端口/ID/协议族/地址）→ **协议**（ID/名称）→ **账户组**（ID/名称）→ **工作线程**（`worker-<n>` / `工作线程`）→ **代理账户**（名称）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `search.read` |

#### 查询参数（禁未知参数，违规返回 `400 bad_search`）

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `q` | `string` | 是 | URL 解码后 `1..256` 字节，禁止控制字符 | 检索关键词 |
| `limit` | `uint64` | 否 | 默认 `20`，范围 `1..20` | 最大返回条目数 |
| `correlation` | `uint64` | 否 | 自动分配 | 非零请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `kind` | `string` | 必含 | 资源类型：`"session"` \| `"ingress"` \| `"protocol"` \| `"group"` \| `"worker"` \| `"account"` |
| `id` | `string` | 必含 | 资源标识（供对应详情端点使用） |
| `label` | `string` | 必含 | 展示名称（如 `"Session 42"`、`"Worker 1"`、`"socks5"`） |
| `detail` | `string` | 必含 | 补充描述（如 `"TCP · 127.0.0.1:1080"`、`"活动 TCP 会话"`、`"代理账户"`） |
| `process` / `generation` / `worker` | `string (uint64)` | **仅 `session` 项输出** | 当 `process != 0` 时一并输出父作用域 ID |
| `account` | `string (uint64)` | **仅 `session` 且非零时输出** | 会话所属账户 ID |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Search?q=socks5&limit=10" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Search?q=socks5&limit=10" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "14",
  "status": "ok",
  "value": {
    "items": [
      {
        "kind": "protocol",
        "id": "protocol-socks5",
        "label": "socks5",
        "detail": "protocol-socks5"
      }
    ]
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_search`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

## 9. 子流、任务、追踪、事件、历史与账本（9 个端点）

> **作用域强校验原则**：严禁直接调用 `GET /Operations/Streams` 或 `GET /Operations/Tasks`（均返回 `400 parent_identity_required`），必须通过完整的父级路径与必选查询参数精确定位所属代次与 Worker，防止跨重启或跨代次 ID 复用导致误读。

### 9.1 `GET /Operations/Processes/{process_id}/Sessions/{session_id}/Streams`

分页查询指定多路复用根会话下的活跃与排空中子流（Stream）列表。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `streams.read` |

#### 路径与查询参数

| 参数名 | 位置 | 类型 | 必填 | 约束 / 默认值 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` | Path | `uint64` | 是 | `> 0` | 进程 ID |
| `session_id` | Path | `uint64` | 是 | `> 0` | 父会话 ID |
| `generation` | Query | `uint64` | **是** | `> 0` | 父会话绑定的配置代次 ID |
| `worker` | Query | `uint64` | **是** | `> 0` | 父会话所在的 Worker ID |
| `cursor` | Query | `uint64` | 否 | `0` | 分页游标 |
| `limit` | Query | `uint64` | 否 | `50`（最大钳制 `256`） | 单页最大条数 |
| `correlation` | Query | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `id` / `task` / `parent_task` / `process` / `session` / `account` / `worker` / `generation` | `string (uint64)` | 否 | 子流及其完整归属链 ID（调用 `Streams/{stid}/Reset` 时须回传其中的 `generation`、`worker`、`parent_task`、`task`） |
| `traffic` | [TrafficValue](#113-trafficvalue) `\| null` | 是 | 该子流累计流量；不可用时为 `null` |
| `protocol` | `string` | 否 | 多路复用/子流协议名称（如 `"yamux"`、`"smux"`、`"h2mux"`） |
| `state` | `string` | 否 | 子流状态：`"active"` \| `"draining"` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Streams?generation=1&worker=1&cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Streams?generation=1&worker=1&cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "15",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "3",
        "task": "105",
        "parent_task": "100",
        "process": "1",
        "session": "42",
        "account": "1",
        "worker": "1",
        "generation": "1",
        "traffic": { "up_bytes": "2048", "down_bytes": "16384", "events": "12", "errors": "0" },
        "protocol": "yamux",
        "state": "active"
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_page`、`400 bad_stream_scope`、`401 unauthorized`、`403 forbidden`、`404 not_found`。

---

### 9.2 `GET /Operations/Processes/{process_id}/Sessions/{session_id}/Streams/{stream_id}`

精确查询指定会话下的单条子流快照（结果仍封装在 `PageEnvelope` 的 `items` 数组中，命中时返回单元素数组）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `streams.read` |

#### 路径与查询参数

在 [9.1](#91-get-operationsprocessesprocess_idsessionssession_idstreams) 基础上增加必填路径参数 `stream_id`（`uint64 > 0`），必填查询参数仍为 `generation > 0` 与 `worker > 0`。

#### 调用示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Streams/3?generation=1&worker=1" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Streams/3?generation=1&worker=1" `
  -Headers @{ Authorization = "Bearer $Token" }
```

**常见错误响应**：`400 bad_page`、`400 bad_stream_scope`、`401 unauthorized`、`403 forbidden`、`404 not_found`。

---

### 9.3 `GET /Operations/Processes/{process_id}/Workers/{worker_id}/Sessions/{session_id}/Tasks`

分页查询指定 Worker 与会话下登记的异步任务（Task）及其取消/排空/故障状态。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `tasks.read` |

#### 路径与查询参数

| 参数名 | 位置 | 类型 | 必填 | 约束 / 默认值 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` | Path | `uint64` | 是 | `> 0` | 进程 ID |
| `worker_id` | Path | `uint64` | 是 | `> 0` | Worker ID |
| `session_id` | Path | `uint64` | 是 | `> 0` | 会话 ID |
| `generation` | Query | `uint64` | **是** | `> 0` | 会话绑定的配置代次 ID |
| `cursor` | Query | `uint64` | 否 | `0` | 分页游标 |
| `limit` | Query | `uint64` | 否 | `50`（最大钳制 `256`） | 单页最大条数 |
| `correlation` | Query | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value.items[]` 字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `id` / `process` / `worker` / `session` / `stream` / `generation` / `parent_task` | `string (uint64)` | 否 | 任务及完整父作用域 ID（无子流/无父任务时 `stream`/`parent_task` 为 `"0"`） |
| `status` | `string` | 否 | 任务状态：`"pending"` \| `"running"` \| `"succeeded"` \| `"failed"` \| `"canceled"` \| `"quarantined"` |
| `started_at` | `string (UTC) \| null` | 是 | 开始时间（未开始为 `null`） |
| `completed_at` | `string (UTC) \| null` | 是 | 结束时间（尚未完成为 `null`） |
| `cancel_requested` | `boolean` | 否 | 是否已提交取消请求 |
| `cancellable` | `boolean` | 否 | 是否允许通过管理 API 发起取消 |
| `drain_blocked` | `boolean` | 否 | 是否因未按期退出而阻塞排空 |
| `failure` | [FailureObject](#1111-failureobject) `\| null` | 是 | 任务执行失败原因，无失败为 `null` |
| `drain_failure` | [FailureObject](#1111-failureobject) `\| null` | 是 | 排空阶段故障原因，无失败为 `null` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Processes/1/Workers/1/Sessions/42/Tasks?generation=1&cursor=0&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Processes/1/Workers/1/Sessions/42/Tasks?generation=1&cursor=0&limit=50" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "16",
  "status": "ok",
  "value": {
    "items": [
      {
        "id": "100",
        "process": "1",
        "worker": "1",
        "session": "42",
        "stream": "0",
        "generation": "1",
        "parent_task": "0",
        "status": "running",
        "started_at": "2026-12-18T14:59:50.125Z",
        "completed_at": null,
        "cancel_requested": false,
        "cancellable": true,
        "drain_blocked": false,
        "failure": null,
        "drain_failure": null
      }
    ],
    "next_cursor": "0",
    "has_more": false
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_page`、`400 bad_task_scope`、`401 unauthorized`、`403 forbidden`、`404 not_found`。

---

### 9.4 `GET /Operations/Processes/{process_id}/Workers/{worker_id}/Sessions/{session_id}/Tasks/{task_id}`

按完整任务归属链精确查询单个任务快照（封装于 `PageEnvelope.items`）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `tasks.read` |

#### 路径与查询参数

| 参数名 | 位置 | 类型 | 必填 | 约束 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` / `worker_id` / `session_id` / `task_id` | Path | `uint64` | 是 | 均 `> 0` | 进程、Worker、会话与目标任务 ID |
| `generation` | Query | `uint64` | **是** | `> 0` | 配置代次 ID |
| `stream` | Query | `uint64` | **是** | `>= 0` | 关联子流 ID（根会话任务传 `0`） |
| `parent_task` | Query | `uint64` | **是** | `>= 0` | 父任务 ID（根任务传 `0`） |
| `cursor` / `limit` / `correlation` | Query | `uint64` | 否 | 默认 `0` / `50` | 分页与关联 ID |

#### 调用示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Processes/1/Workers/1/Sessions/42/Tasks/100?generation=1&stream=0&parent_task=0" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Processes/1/Workers/1/Sessions/42/Tasks/100?generation=1&stream=0&parent_task=0" `
  -Headers @{ Authorization = "Bearer $Token" }
```

**常见错误响应**：`400 bad_page`、`400 bad_task_scope`、`401 unauthorized`、`403 forbidden`、`404 not_found`。

---

### 9.5 `GET /Operations/Processes/{process_id}/Sessions/{session_id}/Trace`

查询单条代理会话跨 Worker 采集的生命周期追踪 Span（用于排查握手、DNS、拨号、转发各阶段耗时与失败原因）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 |

#### 路径与查询参数（禁未知参数，违规返回 `400 bad_trace_query`）

| 参数名 | 位置 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` | Path | `uint64` | 是 | `> 0` | 进程 ID |
| `session_id` | Path | `uint64` | 是 | `> 0` | 会话 ID |
| `limit` | Query | `uint64` | 否 | `50`（上限钳制 `256`） | 单页最大 Span 数 |
| `cursor` | Query | `string` | 否 | `"0"` | `"0"` 或 `<worker_id>:<sequence>` 逗号列表（如 `1:100,2:45`），`worker_id > 0` 且不可重复 |
| `correlation` | Query | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value` 响应字段表

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `items` | `TraceSpan[]` | 必含 | Span 列表（字段见下表） |
| `next_cursor` | `string` | 必含 | 下一页复合游标字符串 |
| `has_more` | `boolean` | 必含 | 是否还有未读 Span |
| `lost` | `boolean` | 必含 | 任一 Worker 是否出现自上次游标以来的覆盖丢失或并发读跳过 |
| `cursors` | `array` | 必含 | 各 Worker 当前游标：`[{ worker_id: string(uint64), sequence: string(uint64) }]` |
| `lost_ranges` | `array` | 必含 | 仅包含发生丢失的 Worker：`[{ worker_id, overwritten, lost_since_cursor, concurrent_read_skips }]` |

**`TraceSpan` 字段表**：

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `span_id` | `string` | 必含 | Span 唯一标识 |
| `parent_span_id` | `string \| null` | 可空 | 父 Span 标识，根 Span 为 `null` |
| `sequence` | `string (uint64)` | 必含 | 单调序号 |
| `name` | `string` | 必含 | Span 名称 |
| `start_time` | `string (UTC)` | 必含 | 开始时间（毫秒精度 UTC） |
| `duration_ms` | `string (uint64) \| null` | 可空 | 持续毫秒数，进行中为 `null` |
| `status` | `string` | 必含 | Span 状态文本（如 `"succeeded"`、`"failed"`） |
| `process` / `generation` / `session` | `string (uint64)` | 必含 | 所属进程、代次与会话 ID |
| `worker` / `account` / `task` / `parent_task` / `stream` | `string (uint64)` | **无值/为零时省略** | 关联运行实体 ID |
| `attributes` | `object` | 必含 | `stage`（阶段名 `string`）、`outcome`（结果 `string`）、`elapsed_ns`（纳秒耗时 `string (uint64)`）、`failure_code`（整数领域码 `string \| null`） |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Trace?limit=50&cursor=0" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Trace?limit=50&cursor=0" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "17",
  "status": "ok",
  "value": {
    "items": [
      {
        "span_id": "1-42-1",
        "parent_span_id": null,
        "sequence": "1",
        "name": "recognition_admission",
        "start_time": "2026-12-18T14:59:50.125Z",
        "duration_ms": "1",
        "status": "succeeded",
        "process": "1",
        "generation": "1",
        "session": "42",
        "worker": "1",
        "account": "1",
        "attributes": {
          "stage": "recognition_admission",
          "outcome": "succeeded",
          "elapsed_ns": "512000",
          "failure_code": null
        }
      }
    ],
    "next_cursor": "1:1",
    "has_more": false,
    "lost": false,
    "cursors": [{ "worker_id": "1", "sequence": "1" }],
    "lost_ranges": []
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_trace_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 9.6 `GET /Operations/Events`

分页读取全局有界事件环（`EventRing`），支持按实体 ID、严重级别和是否携带详情过滤；所有管理员认证安全审计事件（登录成功/失败、限流、全局锁、无效令牌、注销、全量吊销）均脱敏写入此流。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `events.read`、`events.filter.process` |

#### 查询参数（禁未知参数，违规返回 `400 bad_query`）

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `cursor` | `uint64` | 否 | `0` | 起始事件序号游标（`0` 从当前最早可用序号开始） |
| `limit` | `uint64` | 否 | `50`（上限钳制 `256`） | 单页最大事件数 |
| `include_details` | `boolean` | 否 | `true`（接受 `true`/`1`/`false`/`0`） | 设为 `false` 时响应中省略每条事件的 `detail` 字段 |
| `process_id` | `uint64` | 否 | `> 0`（非法返回 `400 bad_process_id`） | 按进程 ID 过滤 |
| `worker_id` | `uint64` | 否 | `> 0`（非法返回 `400 bad_worker_id`） | 按 Worker ID 过滤 |
| `account_id` | `uint64` | 否 | `> 0`（非法返回 `400 bad_account_id`） | 按账户 ID 过滤 |
| `session_id` | `uint64` | 否 | `> 0`（非法返回 `400 bad_session_id`） | 按会话 ID 过滤 |
| `severity` | `string` | 否 | `debug` \| `info` \| `warning` \| `error`（非法返回 `400 bad_severity`） | 按事件严重级别精确过滤 |
| `correlation` | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value` 响应字段表

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `severity_filter_supported` | `boolean` | 必含 | 固定 `true` |
| `dropped` / `terminal_dropped` / `overwritten` | `string (uint64)` | 必含 | 历史丢弃数、终态事件丢弃数、环覆写数 |
| `items` | `EventItem[]` | 必含 | 事件列表（字段见下表） |
| `next_cursor` | `string (uint64)` | 必含 | 下次增量拉取的游标序号 |
| `has_more` | `boolean` | 必含 | 环中是否还有更新事件 |
| `earliest_cursor` | `string (uint64)` | 必含 | 当前环中尚存的最早序号 |
| `lost` | `boolean` | 必含 | 请求的 `cursor` 与 `earliest_cursor` 之间是否发生了覆写丢失 |
| `lost_ranges` | `array` | 必含 | 丢失序号闭区间列表：`[{ first: string(uint64), last: string(uint64) }]` |

**`EventItem` 字段表**：

| 字段 | 类型 | 省略条件 | 说明 |
| --- | --- | :---: | --- |
| `sequence` | `string (uint64)` | 必含 | 单调递增事件序号 |
| `timestamp` | `string (UTC)` | 必含 | 产生时间 |
| `kind` | `string` | 必含 | `data` \| `started` \| `failed` \| `session_closed` \| `stream_closed` \| `task_completed` \| `task_canceled` \| `worker_drained` \| `generation_reloaded` \| `operation_accepted` \| `operation_completed` \| `operation_failed` |
| `operation` | `string (uint64)` | 必含 | 关联操作 ID（无则 `"0"`） |
| `scope` | `string` | 必含 | `process` \| `worker` \| `account` \| `session` \| `stream` \| `task` |
| `correlation` / `generation` / `process` / `worker` / `account` / `session` / `stream` / `parent_task` / `task` | `string (uint64)` | 必含 | 关联数值实体 ID（无则 `"0"`） |
| `severity` | `string` | 必含 | `debug` \| `info` \| `warning` \| `error` |
| `terminal` | `boolean` | 必含 | 是否为终态事件 |
| `truncated` | `boolean` | 必含 | `detail` 文本是否在入环时因超长截断 |
| `detail` | `string` | **`include_details=false` 时省略** | 脱敏详情文本（绝不含明文密码或会话令牌） |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/Events?cursor=0&limit=20&severity=warning&include_details=true" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/Events?cursor=0&limit=20&severity=warning&include_details=true" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "18",
  "status": "ok",
  "value": {
    "severity_filter_supported": true,
    "dropped": "0",
    "terminal_dropped": "0",
    "overwritten": "0",
    "items": [
      {
        "sequence": "14",
        "timestamp": "2026-12-18T15:00:01.000Z",
        "kind": "operation_failed",
        "operation": "0",
        "scope": "process",
        "correlation": "0",
        "generation": "1",
        "process": "1",
        "worker": "0",
        "account": "0",
        "session": "0",
        "stream": "0",
        "parent_task": "0",
        "task": "0",
        "severity": "warning",
        "terminal": false,
        "truncated": false,
        "detail": "admin_auth login_failed peer=127.0.0.1 retry_after=1"
      }
    ],
    "next_cursor": "15",
    "has_more": false,
    "earliest_cursor": "1",
    "lost": false,
    "lost_ranges": []
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_query`、`400 bad_process_id`、`400 bad_worker_id`、`400 bad_account_id`、`400 bad_session_id`、`400 bad_severity`、`401 unauthorized`、`403 forbidden`。

---

### 9.7 `GET /Operations/History`

查询单个资源在指定左闭右开时间窗口 `[from, to)` 内的流量或分阶段延迟时间序列。底层按时间跨度自动在多级保留粒度中选择分辨率（内存细粒度保留 `15 分钟`、10 秒粒度保留 `24 小时`、1 分钟粒度保留 `7 天`、15 分钟粒度保留 `30 天`）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `history.read`（须启用统计采样） |

#### 查询参数（禁未知参数，违规返回 `400 bad_history_query`）

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `scope` | `string` | **是** | `process` \| `worker` \| `account` \| `group` \| `ingress` \| `protocol_type` \| `protocol_instance` | 资源维度 |
| `key` | `string` | **是** | URL 解码后 `1..256` 字节，禁止控制字符 | 持久资源键（`scope=process` 时传 `process`；`scope=account` 传 `account_key`；`scope=protocol_type` 传正整数 `ProtocolType` 枚举值字符串；其余传对应资源 ID） |
| `from` | `string (UTC)` | **是** | 严格 24 位 `YYYY-MM-DDTHH:MM:SS.sssZ`（URL 编码），`>= 1970-01-01` | 窗口起点（含） |
| `to` | `string (UTC)` | **是** | 严格 24 位 UTC，`to > from` 且 `to - from <= 30 天` | 窗口终点（不含） |
| `metric` | `string` | 否 | 默认 `traffic`；可选 `traffic` \| `recognition_admission` \| `dns_resolution` \| `tcp_connect` | 指标类型 |
| `max_points` | `uint64` | 否 | 默认 `1200`，范围 `1..1200` | 返回时间点上限 |
| `correlation` | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value` 响应结构

返回单个 [HistoryWindow](#118-historywindow) 对象。

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/History?scope=process&key=process&metric=traffic&from=2026-12-18T14:55:00.000Z&to=2026-12-18T15:00:00.000Z&max_points=60" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/History?scope=process&key=process&metric=traffic&from=2026-12-18T14:55:00.000Z&to=2026-12-18T15:00:00.000Z&max_points=60" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "19",
  "status": "ok",
  "value": {
    "generation": "1",
    "key": "process",
    "sampled_at": "2026-12-18T15:00:05.000Z",
    "from": "2026-12-18T14:55:00.000Z",
    "to": "2026-12-18T15:00:00.000Z",
    "resolution_ms": "10000",
    "coverage": "complete",
    "gaps": [],
    "items": [
      {
        "time": "2026-12-18T14:59:50.000Z",
        "observed_ms": "10000",
        "up_bytes": "131072",
        "down_bytes": "1048576",
        "sample_count": "80",
        "errors": "0",
        "quality": "ok"
      }
    ]
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_history_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`（统计历史未启用）。

---

### 9.8 `GET /Operations/HistoryBatch`

单次请求批量查询同一 `scope` 下 **1–6 个资源** 的流量（`traffic`）与识别准入延迟（`recognition_admission`）双时间序列，结果按 `key0..key5` 请求顺序返回。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `history.batch`（须启用统计采样） |

#### 查询参数（禁未知参数，违规返回 `400 bad_history_query`）

| 参数名 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `scope` | `string` | **是** | 同 `History` 的 7 种维度 | 资源维度 |
| `from` / `to` | `string (UTC)` | **是** | 严格 24 位 UTC，`to > from` 且跨度 `<= 30 天` | 查询窗口 |
| `max_points` | `uint64` | **建议显式传入** | **必须 `<= 180`**（注意：省略时默认 1200 会超过 180 上限并报 `400 bad_history_query`！） | 每个序列的最大点数 |
| `key0` .. `key5` | `string` | 至少 `key0` | **必须从 `key0` 起连续编号不得跳号**；每个 `1..256` 字节无控制字符 | 待查询资源键列表（最多 6 个） |
| `correlation` | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value` 响应字段表

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `items` | `array` | 按 `key0..keyN` 顺序排列的对象数组 |
| `items[].key` | `string` | 资源键 |
| `items[].generation` | `string (uint64)` | 配置代次 ID |
| `items[].traffic` | [HistoryWindow](#118-historywindow) | 该资源的流量时间序列 |
| `items[].recognition_admission` | [HistoryWindow](#118-historywindow) | 该资源的识别准入延迟时间序列 |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/HistoryBatch?scope=account&key0=alice&key1=bob&from=2026-12-18T14:55:00.000Z&to=2026-12-18T15:00:00.000Z&max_points=60" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/HistoryBatch?scope=account&key0=alice&key1=bob&from=2026-12-18T14:55:00.000Z&to=2026-12-18T15:00:00.000Z&max_points=60" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "20",
  "status": "ok",
  "value": {
    "items": [
      {
        "key": "alice",
        "generation": "1",
        "traffic": {
          "generation": "1",
          "key": "alice",
          "sampled_at": "2026-12-18T15:00:05.000Z",
          "from": "2026-12-18T14:55:00.000Z",
          "to": "2026-12-18T15:00:00.000Z",
          "resolution_ms": "10000",
          "coverage": "complete",
          "gaps": [],
          "items": []
        },
        "recognition_admission": {
          "generation": "1",
          "key": "alice",
          "sampled_at": "2026-12-18T15:00:05.000Z",
          "from": "2026-12-18T14:55:00.000Z",
          "to": "2026-12-18T15:00:00.000Z",
          "resolution_ms": "10000",
          "coverage": "complete",
          "gaps": [],
          "items": []
        }
      }
    ]
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_history_query`、`401 unauthorized`、`403 forbidden`、`503 unavailable`。

---

### 9.9 `GET /Operations/AccountUsage`

读取指定账户当前计费周期的流量额度账本快照（包括上限、追加额度、已结算用量、在途预约、异常未结清占额、剩余可用额度及乐观锁 `revision`）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 能力** | Bearer 令牌 / `accounts.usage.read` |

#### 查询参数（禁未知参数，违规返回 `400 bad_usage_query`）

| 参数名 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `account_key` | `string` | **是** | URL 解码后 `1..256` 字节，无控制字符 | 账户持久标识（来自 `Accounts[].account_key`） |
| `cycle` | `string` | **是** | **仅接受字面值 `current`** | 查询当前计费周期 |
| `correlation` | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### `value` 响应字段表

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `account_key` | `string` | 否 | 账户持久键 |
| `cycle_start` | `string (UTC)` | 否 | 当前计费周期起始时间（调用 `UsageAdjustments` 时需换算为 Unix 毫秒字符串） |
| `cycle_end` | `string (UTC) \| null` | 是 | 当前计费周期结束时间；无周期上限时为 `null` |
| `revision` | `string (uint64)` | 否 | 账本乐观锁修订号（提交 `POST /Operations/UsageAdjustments` 时必填） |
| `limit_bytes` | `string (uint64) \| null` | 是 | 本周期生效总上限（**已包含**基础额度 + `additional_bytes` 人工追加额度，字节）；不限额账户为 `null`，客户端切勿再次累加 `additional_bytes` |
| `additional_bytes` | `string (uint64)` | 否 | 本周期人工追加的额外额度（字节） |
| `settled_bytes` | `string (uint64)` | 否 | 本周期已结算用量（字节） |
| `reserved_bytes` | `string (uint64)` | 否 | 当前在途连接已块预约但尚未结算的字节数 |
| `uncertain_bytes` | `string (uint64)` | 否 | 异常中断遗留的未结清占额字节数（可通过 `release_uncertain` 释放） |
| `remaining_bytes` | `string (uint64) \| null` | 是 | 当前剩余可用字节数（已扣除 `settled + reserved + uncertain`）；不限额时为 `null` |
| `overage_bytes` | `string (uint64)` | 否 | 超额字节数 |
| `available` | `boolean` | 否 | 账本是否可用（正常返回 `true`） |
| `failure` | `null` | 是 | 保留故障字段，成功响应中为 `null` |

#### 调用与响应示例

```bash
curl -sS "http://127.0.0.1:9090/Operations/AccountUsage?account_key=local&cycle=current" \
  -H "Authorization: Bearer $TOKEN"
```

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/Operations/AccountUsage?account_key=local&cycle=current" `
  -Headers @{ Authorization = "Bearer $Token" }
```

```json
{
  "correlation": "21",
  "status": "ok",
  "value": {
    "account_key": "local",
    "cycle_start": "2026-12-01T00:00:00.000Z",
    "cycle_end": "2027-01-01T00:00:00.000Z",
    "revision": "1",
    "limit_bytes": "107374182400",
    "additional_bytes": "0",
    "settled_bytes": "1048576",
    "reserved_bytes": "65536",
    "uncertain_bytes": "0",
    "remaining_bytes": "107373068288",
    "overage_bytes": "0",
    "available": true,
    "failure": null
  },
  "message": "",
  "failure": null
}
```

**常见错误响应**：`400 bad_usage_query`、`401 unauthorized`、`403 forbidden`、`404 not_found`（账户不存在）、`503 unavailable`（账本未启用）。

---

## 10. 运维控制命令（7 个端点）

> **本章公共强校验**：以下全部 7 个控制端点均返回 **[统一命令响应信封](#3统一命令响应信封第-10-章全部-7-个控制端点--get-operationsoperationsoid)**，并且**强制要求**以下两个安全请求头：
> 1. `Authorization: Bearer <64位小写十六进制会话令牌>`
> 2. `X-Prism-Incarnation: <32位小写十六进制进程启动代次>`（失配即返回 `409 {"correlation":"0","error":"incarnation_mismatch"}`）

### 10.1 `POST /Operations/Reload`

校验候选配置、执行无中断内存热重载（发布新代次并平滑退役旧代次），或热重载并原子写回磁盘配置文件。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` / `configuration.reload.{validate,apply,persist}` |
| **查询参数** | **禁止任何 query 参数**（连 `?correlation=` 也不可放 query，关联 ID 请用 `X-Correlation-Id` 头；带 query 返回 `400 bad_command`） |
| **请求头与正文上限** | `Content-Type: application/json`，正文上限 `72 KiB`（73,728 B） |

#### 请求体参数（严格 JSON：必须恰好包含以下 3 个顶层键，禁止缺失、重复或未知键）

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `mode` | `string` | **是** | `validate_only` \| `apply` \| `apply_and_persist` | `validate_only` 仅校验与重启策略检查；`apply` 切换内存运行代次；`apply_and_persist` 生效并持久化到磁盘配置 |
| `base_generation` | `string (uint64)` | **是** | 正整数十进制字符串（如 `"1"`） | 乐观并发锁，必须匹配当前活跃代次，否则返回 `409 conflict` |
| `configuration` | `object` | **是** | 完整 `PrismConfig` JSON 对象（嵌套深度上限 64） | **严禁提交任何内联 `Secrets` map 或明文凭据字段**（会被 `ParseForOperationsReload` 直接拒绝）；省略已有账户 `Credential`、QUIC `Uuid` 或 `Operations.Auth.PasswordHash` 时，服务端自动继承当前运行代次的秘密来源；`apply_and_persist` 写盘时也会原子保留磁盘原文件中的 `Secrets` 对象 |

#### 不可热重载字段（触发 `409 restart_required`）

修改以下任意字段将返回 `409`（`status: "restart_required"`），并在 `restart_required_fields` 数组列出具体字段名：

- `Runtime.*`：`WorkerCount`、`MaxConnections`、`MaxConnectionsPerIp`、`MaxAdmissionsPerIpPerSecond`、`IngressBurstPerIp`、`AuthFailureThreshold`、`AuthBanSeconds`、`BytePool.{InitialBytes,GrowthBytes,LimitBytes}`
- `Listeners.{Tcp,Udp,Quic}`（增删、地址、端口、超时或识别模式变更）
- `Operations.*` 及全部 `Operations.Auth.*`（9 个认证与防爆破字段）
- `Logging.{Directory,FileName}`、`Storage.{Directory,HistoryMaxBytes}`、`Statistics.Enabled`、`Protocols.Quic.Engine`

#### 请求与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Reload" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION" \
  -H "X-Correlation-Id: 101" \
  -H "Content-Type: application/json" \
  -d '{
    "mode": "validate_only",
    "base_generation": "1",
    "configuration": { "SchemaVersion": 1 }
  }'
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Reload" `
  -Headers @{
    Authorization         = "Bearer $Token"
    'X-Prism-Incarnation' = $Incarnation
    'X-Correlation-Id'    = '101'
  } `
  -ContentType "application/json" `
  -Body $ReloadBody
```

**异步受理响应 `202 Accepted`（`validate_only` / `apply` / `apply_and_persist` 均异步提交并返回 `operation` ID，须轮询 `GET /Operations/Operations/{operation}` 获取最终结果）**：

```json
{
  "correlation": "101",
  "status": "accepted",
  "operation": "6",
  "generation": "2",
  "worker": "0",
  "account": "0",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

**校验失败响应 `400 Bad Request`**：

```json
{
  "correlation": "101",
  "status": "invalid",
  "operation": "0",
  "generation": "0",
  "worker": "0",
  "account": "0",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "configuration_invalid",
  "configuration_issues": [
    {
      "code": "invalid_value",
      "path": "Operations.Auth.SessionIdleSeconds",
      "message": "配置字段未通过当前服务端校验"
    }
  ],
  "restart_required_fields": [],
  "failure": {
    "code": "ConfigErr"
  }
}
```

**需重启响应 `409 Conflict`**：

```json
{
  "correlation": "101",
  "status": "restart_required",
  "operation": "0",
  "generation": "1",
  "worker": "0",
  "account": "0",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": ["Operations.Auth.MaxAuthFailures"]
}
```

**常见错误响应**：`400 bad_command`、`400 invalid`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 conflict`、`409 restart_required`、`413 request_too_large`、`503 unavailable`。

---

### 10.2 `POST /Operations/Drain`

优雅排空指定工作线程（停止向该 Worker 派发新会话并等待在途任务退出），或排空整个 Prism 进程以执行优雅停机。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` / `workers.drain`（`worker > 0`）或 `process.drain`（`worker = 0`） |
| **请求体** | **必须为空** |

#### 查询参数

| 参数名 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `worker` | `uint64` | 否 | `0` | `0` 表示排空整个进程并优雅停机；正整数表示仅排空该 Worker |
| `force` | `boolean` | 否 | `false`（接受 `true`/`1`/`false`/`0`） | 当前实现**不支持强制排空**：传 `true`/`1` 会直接返回 `400 rejected`（`force_drain_unsupported` / `force_worker_drain_unsupported`），请固定保持 `false` 或省略 |
| `correlation` | `uint64` | 否 | 自动分配 | 请求关联 ID（也可使用 `X-Correlation-Id` 头） |

> **禁止参数**：不可传递已废弃的 `stop_accepting` 参数，否则返回 `400 bad_command`。

#### 调用与响应示例

```bash
# 排空 Worker 2（优雅排空）
curl -sS -X POST "http://127.0.0.1:9090/Operations/Drain?worker=2&force=false" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Drain?worker=2&force=false" `
  -Headers @{ Authorization = "Bearer $Token"; 'X-Prism-Incarnation' = $Incarnation }
```

**异步受理响应 `202 Accepted`**：

```json
{
  "correlation": "22",
  "status": "accepted",
  "operation": "7",
  "generation": "1",
  "worker": "2",
  "account": "0",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

后续可通过 `GET /Operations/Operations/7` 轮询执行结果。

**常见错误响应**：`400 bad_command`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 blocked`、`503 unavailable`。

---

### 10.3 `POST /Operations/UsageAdjustments`

幂等调整指定账户当前计费周期的流量额度账本：追加本周期额外流量额度（`add_allowance`），或释放异常中断遗留的未结清占额（`release_uncertain`）。本端点是**全系统唯一强制要求 `Idempotency-Key` 请求头**的接口。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 幂等 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` + **`Idempotency-Key`** / `accounts.usage.adjust` |
| **路径与查询参数** | **严格精确匹配 `/Operations/UsageAdjustments`**，禁止携带任何 query 参数（含 `?correlation=`；携带任意 query 会返回 `404 route_not_found`，关联 ID 请用 `X-Correlation-Id` 请求头） |
| **请求头与正文上限** | `Content-Type: application/json`；HTTP 上限 `8 KiB`，业务解析器上限 `4,096 B` |

#### 专用必填请求头

| 请求头 | 必填 | 约束 | 说明 |
| --- | :---: | --- | --- |
| `Idempotency-Key` | **是** | 长度 `16..96` 字节，仅允许 `[0-9a-zA-Z_-]` | 幂等去重键：相同键 + 相同参数重试返回幂等成功不重复入账；相同键 + 不同参数返回 `409 conflict` |

#### 请求体参数（严格 JSON：必须恰好包含以下 7 个非空字符串字段，禁止缺失、重复、空值或未知键）

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `account_key` | `string` | **是** | `1..256` 字节，非全空白、无控制字符 | 账户持久标识（来自 `AccountUsage.account_key`） |
| `generation` | `string (uint64)` | **是** | 正整数十进制字符串 | 当前配置代次 ID |
| `cycle_start` | `string (uint64)` | **是** | `0 .. 9223372036854775807`（Unix 毫秒时间戳字符串） | 当前计费周期起始毫秒值（与 `AccountUsage.cycle_start` 对应） |
| `revision` | `string (uint64)` | **是** | 非负整数字符串 | 账本乐观锁修订号（须匹配当前 `AccountUsage.revision`，失配返回 `409 conflict`） |
| `kind` | `string` | **是** | `add_allowance` \| `release_uncertain` | `add_allowance` 追加额度；`release_uncertain` 释放未结清占额 |
| `bytes` | `string (uint64)` | **是** | 正整数字符串（`> 0`） | 调整字节数 |
| `reason` | `string` | **是** | `1..512` 字节，非全空白、无控制字符 | 审计原因说明 |

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/UsageAdjustments" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION" \
  -H "Idempotency-Key: adj-local-20261218-0001" \
  -H "Content-Type: application/json" \
  -d '{
    "account_key": "local",
    "generation": "1",
    "cycle_start": "1764547200000",
    "revision": "1",
    "kind": "add_allowance",
    "bytes": "1073741824",
    "reason": "monthly bonus 1GiB"
  }'
```

```powershell
$AdjBody = @{
  account_key = 'local'
  generation  = '1'
  cycle_start = '1764547200000'
  revision    = '1'
  kind        = 'add_allowance'
  bytes       = '1073741824'
  reason      = 'monthly bonus 1GiB'
} | ConvertTo-Json -Compress

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/UsageAdjustments" `
  -Headers @{
    Authorization         = "Bearer $Token"
    'X-Prism-Incarnation' = $Incarnation
    'Idempotency-Key'     = 'adj-local-20261218-0001'
  } `
  -ContentType "application/json" `
  -Body $AdjBody
```

**同步成功响应 `200 OK`（同步账本写入完成，不创建异步操作，`operation` 固定为 `"0"`）**：

```json
{
  "correlation": "23",
  "status": "completed",
  "operation": "0",
  "generation": "1",
  "worker": "0",
  "account": "1",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "usage_adjusted",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

**常见错误响应**：`400 bad_usage_adjustment`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 conflict`（修订号过期或同幂等键参数冲突）、`413 request_too_large`、`503 unavailable`。

---

### 10.4 `POST /Operations/Accounts/{account_id}/Revoke`

即时吊销指定代理账户（阻止该账户建立任何新连接），并可选择同步断开该账户当前全部活动会话。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` / `accounts.revoke` |
| **请求体** | **必须为空** |

#### 路径与查询参数

| 参数名 | 位置 | 类型 | 必填 | 默认值 / 约束 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `account_id` | Path | `uint64` | **是** | `> 0`（非法返回 `400 bad_account_id`） | 代理账户数值 ID（来自 `Accounts[].id`） |
| `close_sessions` | Query | `boolean` | 否 | `true`（接受 `true`/`1`/`false`/`0`） | 是否同时关闭该账户的所有活跃会话 |
| `correlation` | Query | `uint64` | 否 | 自动分配 | 请求关联 ID |

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Accounts/1/Revoke?close_sessions=true" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Accounts/1/Revoke?close_sessions=true" `
  -Headers @{ Authorization = "Bearer $Token"; 'X-Prism-Incarnation' = $Incarnation }
```

**异步受理响应 `202 Accepted`（须通过 `GET /Operations/Operations/9` 轮询执行与排空结果）**：

```json
{
  "correlation": "24",
  "status": "accepted",
  "operation": "9",
  "generation": "1",
  "worker": "0",
  "account": "1",
  "session": "0",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

**常见错误响应**：`400 bad_account_id`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 blocked`、`503 unavailable`。

---

### 10.5 `POST /Operations/Processes/{process_id}/Sessions/{session_id}/Cancel`

强制取消并关闭指定活跃代理会话。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` / `sessions.cancel` |
| **请求体** | **必须为空** |

#### 路径与查询参数

| 参数名 | 位置 | 类型 | 必填 | 约束 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` | Path | `uint64` | **是** | `> 0` | 进程 ID |
| `session_id` | Path | `uint64` | **是** | `> 0` | 目标会话 ID |
| `correlation` | Query | `uint64` | 否 | `> 0` | 请求关联 ID |

> **禁止参数**：严禁传入 `generation`、`worker`、`stream`、`parent_task` 或 `task` 查询参数，否则返回 `400 target_unsupported`。

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Cancel" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Cancel" `
  -Headers @{ Authorization = "Bearer $Token"; 'X-Prism-Incarnation' = $Incarnation }
```

```json
{
  "correlation": "25",
  "status": "accepted",
  "operation": "10",
  "generation": "1",
  "worker": "1",
  "account": "1",
  "session": "42",
  "stream": "0",
  "task": "0",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

**常见错误响应**：`400 bad_session_scope`、`400 target_unsupported`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 blocked`。

---

### 10.6 `POST /Operations/Processes/{process_id}/Sessions/{session_id}/Streams/{stream_id}/Reset`

按完整归属链精准复位多路复用会话中的单条子流（不影响同一根会话上的其他子流）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` / `streams.reset` |
| **请求体** | **必须为空** |

#### 路径与查询参数（所有父标识均须先从 `Streams` 接口获取并原样回传，违规返回 `400 bad_stream_scope`）

| 参数名 | 位置 | 类型 | 必填 | 约束 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` / `session_id` / `stream_id` | Path | `uint64` | **是** | 均 `> 0` | 进程、会话与目标子流 ID |
| `generation` | Query | `uint64` | **是** | `> 0` | 所属配置代次 ID |
| `worker` | Query | `uint64` | **是** | `> 0` | 所属 Worker ID |
| `parent_task` | Query | `uint64` | **是** | `> 0` | 子流父任务 ID |
| `task` | Query | `uint64` | **是** | `> 0` | 子流关联任务 ID |
| `correlation` | Query | `uint64` | 否 | `> 0` | 请求关联 ID |

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Streams/3/Reset?generation=1&worker=1&parent_task=100&task=105" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Processes/1/Sessions/42/Streams/3/Reset?generation=1&worker=1&parent_task=100&task=105" `
  -Headers @{ Authorization = "Bearer $Token"; 'X-Prism-Incarnation' = $Incarnation }
```

```json
{
  "correlation": "26",
  "status": "accepted",
  "operation": "11",
  "generation": "1",
  "worker": "1",
  "account": "0",
  "session": "42",
  "stream": "3",
  "task": "105",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1",
  "parent_task": "100"
}
```

**常见错误响应**：`400 bad_stream_scope`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 blocked`。

---

### 10.7 `POST /Operations/Processes/{process_id}/Workers/{worker_id}/Sessions/{session_id}/Tasks/{task_id}/Cancel`

按完整作用域链取消指定会话下的单个可取消异步任务（需 `Tasks[].cancellable == true`）。

| 属性 | 取值 |
| --- | --- |
| **认证 / 防重放 / 能力** | Bearer 令牌 + `X-Prism-Incarnation` / `tasks.cancel` |
| **请求体** | **必须为空** |

#### 路径与查询参数（违规返回 `400 bad_task_scope`）

| 参数名 | 位置 | 类型 | 必填 | 约束 | 说明 |
| --- | :---: | --- | :---: | --- | --- |
| `process_id` / `worker_id` / `session_id` / `task_id` | Path | `uint64` | **是** | 均 `> 0` | 进程、Worker、会话与目标任务 ID |
| `generation` | Query | `uint64` | **是** | `> 0` | 所属配置代次 ID |
| `stream` | Query | `uint64` | **是** | `>= 0` | 关联子流 ID（无子流填 `0`） |
| `parent_task` | Query | `uint64` | **是** | `>= 0` | 父任务 ID（根任务填 `0`） |
| `correlation` | Query | `uint64` | 否 | `> 0` | 请求关联 ID |

#### 调用与响应示例

```bash
curl -sS -X POST "http://127.0.0.1:9090/Operations/Processes/1/Workers/1/Sessions/42/Tasks/100/Cancel?generation=1&stream=0&parent_task=0" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Prism-Incarnation: $INCARNATION"
```

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9090/Operations/Processes/1/Workers/1/Sessions/42/Tasks/100/Cancel?generation=1&stream=0&parent_task=0" `
  -Headers @{ Authorization = "Bearer $Token"; 'X-Prism-Incarnation' = $Incarnation }
```

```json
{
  "correlation": "27",
  "status": "accepted",
  "operation": "12",
  "generation": "1",
  "worker": "1",
  "account": "0",
  "session": "42",
  "stream": "0",
  "task": "100",
  "message": "",
  "configuration_issues": [],
  "restart_required_fields": [],
  "process": "1"
}
```

**常见错误响应**：`400 bad_task_scope`、`401 unauthorized`、`403 forbidden`、`409 incarnation_mismatch`、`409 blocked`。

---

## 11. 公共数据模型（Schemas）与枚举字典

### 11.1 `HealthSnapshot`

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `status` | `string` | 否 | 健康状态：`healthy` \| `degraded` \| `unhealthy` \| `draining` \| `unknown` |
| `checked_at` | `string (UTC)` | 否 | 检查时间戳 |
| `active` | `string (uint64)` | 否 | 当前活跃连接/工作项数量 |
| `errors` | `string (uint64)` | 否 | 累计错误计数 |
| `ready` | `boolean` | 否 | 综合就绪状态（所有已配置入口均就绪时为 `true`） |
| `tcp_ready` | `boolean` | 否 | TCP 监听入口是否就绪 |
| `udp_ready` / `udp_socket_ready` | `boolean` | 否 | UDP 业务入口与底层 UDP socket 是否就绪 |
| `quic_ready` / `quic_socket_ready` / `quic_handshake_ready` / `quic_protocol_ready` | `boolean` | 否 | QUIC 综合就绪、socket 就绪、握手层就绪、协议层就绪标志 |

### 11.2 `RetirementFailures`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `session` | `string (uint64)` | 会话维度统计对象退休失败计数 |
| `stream` | `string (uint64)` | 子流维度统计对象退休失败计数 |
| `task` | `string (uint64)` | 任务维度统计对象退休失败计数 |

### 11.3 `TrafficValue`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `up_bytes` | `string (uint64)` | 上行累计字节数（客户端 → 上游） |
| `down_bytes` | `string (uint64)` | 下行累计字节数（上游 → 客户端） |
| `events` | `string (uint64)` | 流量观测事件数 |
| `errors` | `string (uint64)` | 业务传输错误计数（不含观测队列丢弃） |

### 11.4 `LatencySummary`

| 字段 | 类型 | 可空 / 省略 | 说明 |
| --- | --- | :---: | --- |
| `name` | `string` | 必含 | 阶段名称（如 `"recognition_admission"`） |
| `available` | `boolean` | 必含 | 是否存在有效样本 |
| `sample_count` | `string (uint64)` | 必含 | 样本总数 |
| `p50_ms` / `p95_ms` / `p99_ms` / `max_ms` | `string (uint64) \| null` | 可空 | 分位数与最大值（毫秒）；无样本时为 `null` |
| `worker_id` | `string (uint64)` | **无值时省略** | 按 Worker 拆分时的 Worker ID |
| `protocol` | `string` | **为空时省略** | 按协议拆分时的协议名 |

### 11.5 `MemoryPoolSnapshot`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `available` | `boolean` | 字节池统计是否可用 |
| `used_bytes` / `capacity_bytes` / `peak_used_bytes` | `string (uint64)` | 当前占用、总容量与峰值占用（字节） |
| `available_blocks` / `block_size` | `string (uint64)` | 当前空闲块数与单块字节大小 |
| `allocation_count` / `release_count` | `string (uint64)` | 累计借出与归还次数 |

### 11.6 `MemoryAllocationSnapshot`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `available` | `boolean` | PMR / 分配器统计是否可用 |
| `current_bytes` / `peak_bytes` | `string (uint64)` | 当前活跃分配字节数与历史峰值 |
| `allocation_count` / `release_count` | `string (uint64)` | 累计分配与释放次数 |
| `coverage` | `string` | 覆盖口径标识（如 `"process"`、`"worker"`） |

### 11.7 `ProtocolSnapshot`

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | :---: | --- |
| `id` | `string` | 否 | 协议实例配置 ID |
| `name` | `string` | 否 | 协议显示名称 |
| `configured_bindings` | `string (uint64)` | 否 | 引用此协议实例的绑定数量 |
| `active_sessions` | `string (uint64) \| null` | 是 | 当前活跃会话/连接数；不可用时为 `null` |
| `traffic` | [TrafficValue](#113-trafficvalue) `\| null` | 是 | 该协议累计流量；未装配统计器时为 `null` |
| `latency` | [LatencySummary](#114-latencysummary) `\| null` | 是 | 该协议延迟摘要；无样本时为 `null` |
| `coverage` | `string` | 否 | 当前统计覆盖口径的显式说明 |

### 11.8 `HistoryWindow`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `generation` | `string (uint64)` | 采样对应配置代次 ID |
| `key` | `string` | 持久资源键 |
| `sampled_at` | `string (UTC)` | 窗口查询生成时间 |
| `from` / `to` | `string (UTC)` | 查询起止时间（左闭右开 `[from, to)`） |
| `resolution_ms` | `string (uint64)` | 实际返回的时间桶宽度（毫秒，如 `"1000"`、`"10000"`、`"60000"`、`"900000"`） |
| `coverage` | `string` | 覆盖状态描述（如 `"complete"`、`"partial"`） |
| `gaps` | [HistoryGap](#1110-historygap)[] | 数据缺测或边界区间列表 |
| `items` | [HistoryPoint](#119-historypoint)[] | 按时间升序排列的采样桶点列 |

### 11.9 `HistoryPoint`

| 字段 | 类型 | 可空 / 适用指标 | 说明 |
| --- | --- | :---: | --- |
| `time` | `string (UTC)` | 全部 | 当前时间桶起点 |
| `observed_ms` | `string (uint64)` | 全部 | 本桶内实际被观测覆盖的毫秒数 |
| `up_bytes` / `down_bytes` | `string (uint64)` | **仅 `metric=traffic`** | 本桶内上行与下行字节增量 |
| `p50_us` / `p95_us` / `p99_us` | `string (uint64) \| null` | **仅延迟类 metric** | 本桶内微秒级 P50/P95/P99；无样本为 `null` |
| `sample_count` | `string (uint64)` | 全部 | 流量模式为事件数；延迟模式为延迟样本数 |
| `errors` | `string (uint64)` | 全部 | 本桶错误计数 |
| `quality` | `string` | 全部 | `"ok"` \| `"incomplete"` |

### 11.10 `HistoryGap`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `from` / `to` | `string (UTC)` | 缺测区间起止时间 |
| `reason` | `string` | 缺测原因（如进程重启、保留窗口外、统计关闭等） |

### 11.11 `FailureObject`

| 字段 | 类型 | 省略条件 | 说明 |
| --- | --- | :---: | --- |
| `code` | `string` | 必含 | Prism 领域故障码名称（如 `"InvalidArgument"`、`"TimedOut"`、`"Blocked"`、`"IoError"`） |
| `native_category` | `string` | **无底层 OS 错误时省略** | 原生错误类别（如 `"system"`、`"asio.misc"`） |
| `native_value` | `number (int32)` | **无底层 OS 错误时省略** | 原生 OS/库整数错误值（注意：此处为无引号 JSON 数字） |

### 11.12 `ConfigurationIssue`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `code` | `string` | `snake_case` 配置校验错误码（如 `"missing_field"`、`"invalid_value"`、`"unresolved_secret"`） |
| `path` | `string` | 出错的配置 JSON 路径（如 `"Operations.Auth.PasswordHash"`） |
| `message` | `string` | 脱敏后的固定中文说明（如 `"配置字段未通过当前服务端校验"`），不回显原始配置值 |

### 11.13 `PageEnvelope`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `items` | `array` | 当前页条目列表 |
| `next_cursor` | `string (uint64)` | 下一页请求游标（无更多数据时为 `"0"` 或当前末位游标） |
| `has_more` | `boolean` | 为 `true` 表示仍有后续分页 |

### 11.14 全量枚举值汇总

| 枚举位置 | 允许取值 |
| --- | --- |
| `HealthSnapshot.status` | `healthy` \| `degraded` \| `unhealthy` \| `draining` \| `unknown` |
| `Overview.process.phase` | `created` \| `ready` \| `stopping` \| `failed` \| `stopped` |
| `IngressSnapshot.transport` | `tcp` \| `udp` \| `quic` |
| `StreamSnapshot.state` | `active` \| `draining` |
| `TaskSnapshot.status` | `pending` \| `running` \| `succeeded` \| `failed` \| `canceled` \| `quarantined` |
| `OperationSnapshot.command` | `worker_drain` \| `account_revoke` \| `session_cancel` \| `stream_reset` \| `task_cancel` \| `process_operation` |
| `OperationSnapshot.status` | `accepted` \| `completed` \| `failed` |
| `EventItem.kind` | `data` \| `started` \| `failed` \| `session_closed` \| `stream_closed` \| `task_completed` \| `task_canceled` \| `worker_drained` \| `generation_reloaded` \| `operation_accepted` \| `operation_completed` \| `operation_failed` |
| `EventItem.scope` | `process` \| `worker` \| `account` \| `session` \| `stream` \| `task` |
| `EventItem.severity` | `debug` \| `info` \| `warning` \| `error` |
| `History.scope` | `process` \| `worker` \| `account` \| `group` \| `ingress` \| `protocol_type` \| `protocol_instance` |
| `History.metric` | `traffic` \| `recognition_admission` \| `dns_resolution` \| `tcp_connect` |
| `SearchItem.kind` | `session` \| `ingress` \| `protocol` \| `group` \| `worker` \| `account` |
| `Reload.mode` | `validate_only` \| `apply` \| `apply_and_persist` |
| `UsageAdjustments.kind` | `add_allowance` \| `release_uncertain` |
| `PolicyOrigin` | `account` \| `group` \| `system` |
