# Prism 原生数据面基线：G0–G3

记录日期：2026-11-04，时间均为 UTC+08:00。本报告整合已有结果；本次整理未运行 benchmark 或编译。用户已确认保留原绝对门槛，本报告未按裸链路结果调整门槛。

**结果：G0 的三组裸链路基线已采集；G1、G2 的既有三轮、G3 的既有两轮，以及使用新客户端重新采集的 G1/G2/G3 对照均 FAIL。G4–G10 未测。** HTTP CONNECT 另有完整对照，但没有单独指定的性能 gate。客户端或目标端的 `PASS` 表示该次传输完成及其已有检查通过，不表示性能 gate 达标。

## 环境、构建和比较口径

- Windows 11 专业版 10.0.26300；Intel Core i9-13900K，24 物理核、32 逻辑核；物理内存 102,744,010,752 字节。均为同机 IPv4 loopback。
- G1–G3 及 HTTP CONNECT 的每组对照均使用 Prism 1 worker、mihomo `GOMAXPROCS=1`，并在同一组 Prism/mihomo case 中使用同一原生 Go 客户端和真实 TCP 目标端；mihomo 为 Meta v1.19.32。既有 G3 两轮的客户端和目标端 `GOMAXPROCS` 记录为 32，既有 G1/G2 三轮没有单独记录该设置；本次新增的两组记录为 Go runtime 默认值。
- Prism 可执行文件 SHA-256：`18533A769367F7B44D490623B25DC3F92AF03A0B49A852E3E4DDBF4095DCCAD0`；mihomo：`04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314`。既有 G1/G2 三轮和 G3 两轮使用的旧客户端 SHA-256 为 `07A7A8353349E0CB22DEC69DEBE2FD3191AE66CAEB5B9E882D32DEF46EBC89F3`，当时记录的客户端源码 SHA-256 为 `571B1EF703AE894660BA5B44045F16A33964ACD470DF1154C2122399643826B0`。
- 新增 HTTP CONNECT 和 G1/G2/G3 匹配客户端复跑使用另一客户端：exe SHA-256 为 `B0DEC6167A1D1D26E03239A62D5F8EE4C9149A1A2D0CE562E783A9738BE520E1`，构建时源码副本与构建前后源码 SHA-256 均为 `24CC5288F55649C366A3338706D6788BF3C78C6297D07BBD9DF0657833D2840B`。[构建记录](NativeHttpConnectBefore-20261104-111156-61dba1baa39d4efba5112b77447c979b/client-build.json)记载 Go 1.26.1、`go build -p 1`、PID 31228 和退出码 0；[源码副本](NativeHttpConnectBefore-20261104-111156-61dba1baa39d4efba5112b77447c979b/client-source.go.txt)及该 exe 已保留供 M1 对照。旧客户端结果与新客户端结果不能直接视为同一客户端的 before/after。
- 各轮记录的 Git HEAD 为 `df06b61cad0ceb442f214cb71247b2e2b12c0bf6`，工作树有未提交修改；各 case 的源码快照、配置哈希、命令和 PID 见其元数据。G3 两轮各自的 Prism 与 mihomo 对照期间源码快照一致。
- 当前测量记录中的 CMake 缓存为 Release、MinGW Makefiles，ASAN、coverage 和 benchmark 选项关闭。按本次任务交接，2026-11-04 10:20:04 +08 后执行了 `cmake --build build --config Release --target Prism -j 32`，退出码为 0，所有 target 均已是 up-to-date，没有重新编译；执行文件 SHA-256 与已有两轮及 SOCKS5 第三轮一致。该结果**不能证明完整重新编译，也不能单独证明可执行文件由当前脏工作树完整构建**。
- 最新测量没有重建 Prism，使用的仍是该初始哈希的 exe。测量交接明确指出，工作树中的 M1 新数据面文件尚未接入此 exe；本报告的新增结果是初始二进制的基线，不是新数据面的 after 结果。
- 记录中有既存的 `verge-mihomo` 后台进程；未测量其活动量。各轮结果有明显波动，不能据此判断稳定性能提升或退化。

环境原始记录：[G0](NativeG0-20261104-100536-53a68a32/environment.json)、[G1/G2 第 1 轮](NativeM0Before-20261104-101317-9fba7cf7/environment.json)、[G1/G2 第 2 轮](NativeM0Before-20261104-102312-e95046d7/environment.json)、[G1/G2 第 3 轮](NativeM0Before-20261104-103124-a4cd6ed3/environment.json)、[G3 第 1 轮](NativeVless-20261104-101839-81ecec5f-environment.json)、[G3 第 2 轮](NativeVless-20261104-102421-048db135-environment.json)、[新客户端 G1/G2/G3](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/environment.json)、[HTTP CONNECT](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/environment.json)。

## 工作负载及验证范围

- **G0**：iperf3 3.21 直连 loopback，分别 1、8、32 TCP 流，每组 `-t 10` 秒。服务端和客户端的完整命令、PID 与资源结果保存在各组 metadata；未设置 CPU 亲和性或核数上限。
- **G1 / G3 单流**：真实 socket，目标端发送 **1,073,741,824 字节（1 GiB）**，客户端精确计数接收量。工作负载另有一个用于启动目标端的控制字节，不计入吞吐。VLESS 检查响应版本并读取响应附加字段；SOCKS5 检查认证及连接响应。单流客户端将内容丢弃，未验证下行内容，也未检查额外尾随字节。
- **G2 / G3 echo**：8 条并发连接，每条上传 **2,097,152 字节（2 MiB）**并接收同样大小的 echo；合计上行 16 MiB、下行 16 MiB。客户端比较全部返回 payload 内容并对写侧发起半关闭；未检查额外尾随字节。聚合吞吐按 **(上行 + 下行) / 总耗时**计算，即 32 MiB / 耗时。
- **HTTP CONNECT 对照**：同样使用 1 GiB 单流下行和 8×2 MiB 双向 echo，采用 Basic 认证、真实代理和真实 TCP 目标。新客户端检查 CONNECT 的 2xx 响应；单流逐块核对目标发送的零值内容，echo 核对全部返回 payload，两种工作负载均要求指定长度后的 EOF。HTTP 握手在流传输计时之前完成；启动目标的每连接一个控制字节不计入 payload。
- 以上验证属于基准客户端及目标端的行为检查，不等于完整协议互操作、取消、关闭或资源边界验收。

对最新匹配轮次的源码审计还确认：八个 socket 在启动传输前均已建立，但客户端没有记录各流实际传输时间区间，也没有确认全部 goroutine 已到达开始屏障，故不能从现存结果证明八条流的有效传输区间重叠。echo 的八条流使用相同确定性 payload；单流只核对接收长度。单流 SOCKS5 在计时前读完连接回复，VLESS 的首次回复在计时内读取，因此两个协议的结果不能直接视为同一段纯转发时间。匹配轮次中 Prism 使用 Info 文件日志，mihomo 使用 silent；代理未绑定特定物理核心，后台负载和实际落核未记录。这些限制不改变上面已低于绝对门槛的实测值，但影响精确归因和接近相对门槛时的结论。

现有匹配 runner 固定检查初始 Prism 二进制哈希，且缺少源码到该二进制的构建证明；即使新构建后的吞吐数值达标，也不能直接用其现有 gate 分支宣告 M1 PASS。`run-status.json` 的 `COMPLETE` 和 runner 退出码 0 仅表示 case 完成，必须检查 `summary.json` 中的具体 gate。后续 after 运行需使用同一已保存客户端二进制、完整原负载和可核对的源码、构建及目标二进制指纹。

## G0：裸 TCP 链路基线 — PASS

数值是 iperf JSON 中的发送 / 接收速率，Gbps 按十进制 `10^9` bit/s 换算。CPU 核当量为客户端和服务端 CPU 时间之和除以客户端墙钟时间，并非核亲和性限制。

| 流数 | 发送 Gbps | 接收 Gbps | 收发字节各为 | CPU 核当量 | 客户端 / 服务端 PID | 原始结果 |
| ---: | ---: | ---: | ---: | ---: | --- | --- |
| 1 | 28.457470 | 28.456978 | 35,597,058,048 | 0.998923 | 30228 / 29352 | [client](NativeG0-20261104-100536-53a68a32/g0-1-client-stdout.json)、[server](NativeG0-20261104-100536-53a68a32/g0-1-server-stdout.json)、[metadata](NativeG0-20261104-100536-53a68a32/g0-1-metadata.json) |
| 8 | 301.083385 | 301.080676 | 376,371,544,064 | 12.082897 | 16424 / 36576 | [client](NativeG0-20261104-100536-53a68a32/g0-8-client-stdout.json)、[server](NativeG0-20261104-100536-53a68a32/g0-8-server-stdout.json)、[metadata](NativeG0-20261104-100536-53a68a32/g0-8-metadata.json) |
| 32 | 365.107542 | 365.093453 | 457,687,040,000 | 27.464069 | 6880 / 30444 | [client](NativeG0-20261104-100536-53a68a32/g0-32-client-stdout.json)、[server](NativeG0-20261104-100536-53a68a32/g0-32-server-stdout.json)、[metadata](NativeG0-20261104-100536-53a68a32/g0-32-metadata.json) |

这些是 loopback 结果，不能用来声称物理网卡或网络链路具备上述速率。三组发送、接收字节在原始 JSON 中一致。[修正汇总](NativeG0-20261104-100536-53a68a32/summary-verified.json)与原始 JSON 数值一致；同目录原始 `summary.json` 的字段为空，不能作为数值来源。

原 G0 采集后，[G0 runner](NativeG0LoopbackM0.ps1) 只修正了失败清理路径：确认本次 iperf 进程退出后才读取 stdout 和回收句柄；未退出则标为 `FAIL`，避免无限等待。这一后续修改不改变上述原始数据。

## G1、G2：SOCKS5 — 既有三轮及新客户端复跑均 FAIL

G1 要求单流 **≥1100 MiB/s 且 ≥mihomo 的 95%**；G2 要求 8 流双向聚合 **≥3000 MiB/s 且 ≥mihomo 的 90%**。下表数值四舍五入，完整精度见链接的客户端原始输出。

| Gate / 轮次 | Prism MiB/s | mihomo MiB/s | Prism / mihomo | 绝对 / 相对门槛 | Gate |
| --- | ---: | ---: | ---: | --- | --- |
| G1 第 1 轮 | [866.638253](NativeM0Before-20261104-101317-9fba7cf7/G1-prism-socks5-single-client-stdout.txt) | [1281.285610](NativeM0Before-20261104-101317-9fba7cf7/G1-mihomo-socks5-single-client-stdout.txt) | 67.6382% | FAIL / FAIL | **FAIL** |
| G1 第 2 轮 | [805.310583](NativeM0Before-20261104-102312-e95046d7/G1-prism-socks5-single-client-stdout.txt) | [617.277997](NativeM0Before-20261104-102312-e95046d7/G1-mihomo-socks5-single-client-stdout.txt) | 130.4616% | FAIL / PASS | **FAIL** |
| G1 第 3 轮 | [931.881636](NativeM0Before-20261104-103124-a4cd6ed3/G1-prism-socks5-single-client-stdout.txt) | [687.496375](NativeM0Before-20261104-103124-a4cd6ed3/G1-mihomo-socks5-single-client-stdout.txt) | 135.5471% | FAIL / PASS | **FAIL** |
| G1 新客户端复跑 | [611.133929](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G1-prism-socks5-single-client-stdout.txt) | [775.046001](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G1-mihomo-socks5-single-client-stdout.txt) | 78.8513% | FAIL / FAIL | **FAIL** |
| G2 第 1 轮 | [1474.885466](NativeM0Before-20261104-101317-9fba7cf7/G2-prism-socks5-echo-client-stdout.txt) | [1590.813055](NativeM0Before-20261104-101317-9fba7cf7/G2-mihomo-socks5-echo-client-stdout.txt) | 92.7127% | FAIL / PASS | **FAIL** |
| G2 第 2 轮 | [1748.758108](NativeM0Before-20261104-102312-e95046d7/G2-prism-socks5-echo-client-stdout.txt) | [1413.315196](NativeM0Before-20261104-102312-e95046d7/G2-mihomo-socks5-echo-client-stdout.txt) | 123.7345% | FAIL / PASS | **FAIL** |
| G2 第 3 轮 | [1431.562371](NativeM0Before-20261104-103124-a4cd6ed3/G2-prism-socks5-echo-client-stdout.txt) | [1062.716902](NativeM0Before-20261104-103124-a4cd6ed3/G2-mihomo-socks5-echo-client-stdout.txt) | 134.7078% | FAIL / PASS | **FAIL** |
| G2 新客户端复跑 | [1712.952059](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G2-prism-socks5-echo-client-stdout.txt) | [1515.668220](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G2-mihomo-socks5-echo-client-stdout.txt) | 113.0163% | FAIL / PASS | **FAIL** |

[第 1 轮完整汇总](NativeM0Before-20261104-101317-9fba7cf7/summary.json) · [第 2 轮完整汇总](NativeM0Before-20261104-102312-e95046d7/summary.json) · [第 3 轮完整汇总](NativeM0Before-20261104-103124-a4cd6ed3/summary.json)。同目录按 `G1/G2-代理-协议-工作负载` 命名的 `metadata.json`、目标端 stdout、代理 stdout/stderr 和脱敏配置记录了每次实际命令、PID、字节数及配置。第 3 轮 metadata：[G1 Prism](NativeM0Before-20261104-103124-a4cd6ed3/G1-prism-socks5-single-metadata.json)、[G1 mihomo](NativeM0Before-20261104-103124-a4cd6ed3/G1-mihomo-socks5-single-metadata.json)、[G2 Prism](NativeM0Before-20261104-103124-a4cd6ed3/G2-prism-socks5-echo-metadata.json)、[G2 mihomo](NativeM0Before-20261104-103124-a4cd6ed3/G2-mihomo-socks5-echo-metadata.json)。

最初两轮基线完成后，[SOCKS runner](NativeProxyBeforeM0.ps1) 的清理保护已修正：确认脚本持有的进程均退出后，才清理已知普通文件；进程退出未确认或出现未知、非普通文件时保留现场。该修改不改变最初两轮数据，也不代表其测量时已具备这些保护。第 3 轮在修正后以完整真实工作负载复跑，用于验证清理保护和观察噪声，并非优化后的结果；四个 case 的 `status` 和 `scratchCleanup` 均为 `COMPLETE`，各 case 前后暂存和未暂存的已跟踪文件 diff 哈希相同。

另有一次[较早的准备尝试](NativeM0Before-20261104-101232-e99366b4/summary.json)：Prism 侧在配置生成时因缺少 `Storage` 属性失败，mihomo 侧有单独输出。该尝试没有有效的 Prism/mihomo 成对结果，未计入上表三轮或用于计算 gate。

新客户端复跑的[完整汇总](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/summary.json)和[运行状态](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/run-status.json)包含 G1/G2/G3 共八个 case；[runner 命令](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/runner-invocation.json)及各 case 的 metadata、目标端和代理原始输出、脱敏配置在同目录。八个 case 的 `status` 和 `scratchCleanup` 均为 `COMPLETE`；测量前后 HEAD、暂存和未暂存 diff 以及所记录的未跟踪源码指纹均一致。runner PID 为 30212，各 case PID 见下方资源表和 metadata；测量后客户端按记录保留，供后续相同二进制的 M1 对照。

## G3：明文 VLESS — 既有两轮及新客户端复跑均 FAIL

单流要求 **≥1100 MiB/s 且 ≥mihomo 的 95%**；8 流双向要求 **≥3000 MiB/s 且 ≥mihomo 的 95%**。这里使用真实明文 VLESS inbound，不是通过其他协议替代。

| 工作负载 / 轮次 | Prism MiB/s | mihomo MiB/s | Prism / mihomo | 绝对 / 相对门槛 | Gate |
| --- | ---: | ---: | ---: | --- | --- |
| 单流第 1 轮 | [665.662063](NativeVless-20261104-101839-81ecec5f-prism-single-client-stdout.txt) | [1382.817680](NativeVless-20261104-101839-81ecec5f-mihomo-single-client-stdout.txt) | 48.1381% | FAIL / FAIL | **FAIL** |
| 单流第 2 轮 | [875.647607](NativeVless-20261104-102421-048db135-prism-single-client-stdout.txt) | [617.114130](NativeVless-20261104-102421-048db135-mihomo-single-client-stdout.txt) | 141.8939% | FAIL / PASS | **FAIL** |
| 单流新客户端复跑 | [576.599855](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Single-prism-vless-single-client-stdout.txt) | [1117.263333](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Single-mihomo-vless-single-client-stdout.txt) | 51.6082% | FAIL / FAIL | **FAIL** |
| 8 流第 1 轮 | [1132.538904](NativeVless-20261104-101839-81ecec5f-prism-echo-client-stdout.txt) | [1035.253621](NativeVless-20261104-101839-81ecec5f-mihomo-echo-client-stdout.txt) | 109.3972% | FAIL / PASS | **FAIL** |
| 8 流第 2 轮 | [666.704169](NativeVless-20261104-102421-048db135-prism-echo-client-stdout.txt) | [914.821538](NativeVless-20261104-102421-048db135-mihomo-echo-client-stdout.txt) | 72.8781% | FAIL / FAIL | **FAIL** |
| 8 流新客户端复跑 | [1334.462066](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Echo-prism-vless-echo-client-stdout.txt) | [1424.526790](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Echo-mihomo-vless-echo-client-stdout.txt) | 93.6776% | FAIL / FAIL | **FAIL** |

[第 1 轮完整汇总](NativeVless-20261104-101839-81ecec5f-summary.json) · [第 2 轮完整汇总](NativeVless-20261104-102421-048db135-summary.json)。同前缀的每个 case 另有 metadata、目标端 stdout、代理 stdout/stderr 和脱敏配置。

## HTTP CONNECT：新客户端对照

这是第一里程碑的 HTTP CONNECT 补充基线，**没有单独指定的 HTTP 性能 gate**；下表的传输完成不能计为 G1、G2 或 G3 的 PASS。单流和八流工作负载均按上文的完整真实 socket 规格执行。

| 工作负载 | Prism MiB/s | mihomo MiB/s | Prism / mihomo | 结果 |
| --- | ---: | ---: | ---: | --- |
| 1 GiB 单流 | [655.691350](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpSingle-prism-http-single-client-stdout.txt) | [916.474862](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpSingle-mihomo-http-single-client-stdout.txt) | 71.5449% | 完成，HTTP gate 未指定 |
| 8×2 MiB 双向 echo | [1458.869012](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpEcho-prism-http-echo-client-stdout.txt) | [1500.009375](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpEcho-mihomo-http-echo-client-stdout.txt) | 97.2573% | 完成，HTTP gate 未指定 |

[HTTP 完整汇总](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/summary.json) · [运行状态](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/run-status.json) · [runner 命令及 PID 记录说明](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/runner-invocation.json)。四个 case 的 metadata 分别为[单流 Prism](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpSingle-prism-http-single-metadata.json)、[单流 mihomo](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpSingle-mihomo-http-single-metadata.json)、[echo Prism](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpEcho-prism-http-echo-metadata.json)、[echo mihomo](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpEcho-mihomo-http-echo-metadata.json)；同目录保留目标端和代理原始输出及脱敏配置。

四个 case 的 `status` 和 `scratchCleanup` 均为 `COMPLETE`，所记录的源码快照在各自 case 前后及两代理对照之间一致。代理、客户端和目标 PID 见下表；runner 自身的 PID 未记录，事后没有找到可可靠匹配的进程创建证据，因此不能补写 PID。客户端按记录保留供后续对照。

## CPU、内存和完成时间

CPU 是代理进程从启动客户端前到客户端退出后的 `TotalProcessorTime` 增量；每 GiB 的分母采用已计入吞吐的上行加下行字节。`Private bytes` 是代理进程的开始值和采样峰值，不是单连接内存。p50/p99 是各流从开始信号到完成的时间，**不是逐请求 RTT**；单流只有 1 个样本，echo 只有 8 个样本，不能据此评价可靠的尾延迟。G0 未采集 p50/p99。

| Gate / 轮次 / 代理 | CPU s/GiB | Private bytes 开始 / 采样峰值 | 流完成 p50 / p99 ms | 代理 / 客户端 / 目标 PID |
| --- | ---: | --- | --- | --- |
| G1 / 1 / Prism | 0.437500 | 8,450,048 / 8,777,728 | 1181.5772 / 1181.5772 | 10048 / 38848 / 4372 |
| G1 / 1 / mihomo | 0.453125 | 60,256,256 / 61,530,112 | 799.1973 / 799.1973 | 30064 / 38524 / 17712 |
| G1 / 2 / Prism | 0.468750 | 8,437,760 / 8,781,824 | 1271.5591 / 1271.5591 | 33724 / 10292 / 37868 |
| G1 / 2 / mihomo | 0.859375 | 60,289,024 / 61,562,880 | 1658.8960 / 1658.8960 | 21316 / 26284 / 11604 |
| G1 / 3 / Prism | 0.390625 | 8,429,568 / 8,773,632 | 1098.8520 / 1098.8520 | 23056 / 36236 / 38544 |
| G1 / 3 / mihomo | 0.671875 | 60,219,392 / 61,505,536 | 1489.4624 / 1489.4624 | 10252 / 16448 / 10656 |
| G2 / 1 / Prism | 1.000000 | 8,445,952 / 10,366,976 | 17.9807 / 21.6966 | 34928 / 33724 / 16192 |
| G2 / 1 / mihomo | 1.000000 | 60,211,200 / 60,395,520 | 17.4350 / 19.5596 | 18584 / 30588 / 33788 |
| G2 / 2 / Prism | 1.000000 | 8,445,952 / 10,350,592 | 17.2332 / 18.2987 | 37020 / 23788 / 4472 |
| G2 / 2 / mihomo | 1.000000 | 60,284,928 / 60,547,072 | 17.1256 / 22.6418 | 31292 / 17076 / 34952 |
| G2 / 3 / Prism | 1.500000 | 8,445,952 / 10,391,552 | 20.0917 / 21.8368 | 12592 / 32372 / 36888 |
| G2 / 3 / mihomo | 1.000000 | 60,235,776 / 60,391,424 | 23.5302 / 30.1115 | 20392 / 35704 / 6172 |
| G3 单流 / 1 / Prism | 0.328125 | 8,474,624 / 8,765,440 | 1538.3181 / 1538.3181 | 17144 / 3360 / 37320 |
| G3 单流 / 1 / mihomo | 0.375000 | 60,243,968 / 61,562,880 | 740.5170 / 740.5170 | 12548 / 26012 / 34168 |
| G3 单流 / 2 / Prism | 0.500000 | 8,441,856 / 8,761,344 | 1169.4202 / 1169.4202 | 23796 / 15288 / 35336 |
| G3 单流 / 2 / mihomo | 0.796875 | 60,260,352 / 61,575,168 | 1659.3365 / 1659.3365 | 37868 / 37152 / 22288 |
| G3 echo / 1 / Prism | 1.000000 | 8,445,952 / 9,535,488 | 16.3667 / 28.2551 | 29528 / 30348 / 37588 |
| G3 echo / 1 / mihomo | 1.500000 | 60,252,160 / 60,358,656 | 17.7629 / 30.9103 | 15256 / 19952 / 34664 |
| G3 echo / 2 / Prism | 1.500000 | 8,454,144 / 9,605,120 | 26.7580 / 47.9973 | 34416 / 33088 / 4472 |
| G3 echo / 2 / mihomo | 0.500000 | 60,211,200 / 60,628,992 | 24.9850 / 34.4631 | 31892 / 38576 / 38208 |

下表仅使用新客户端匹配复跑和 HTTP CONNECT 各自 metadata 中对应 case 的数据；数字没有借用旧轮或 WPR 诊断轮。

| Case / 代理 | CPU s/GiB | Private bytes 开始 / 采样峰值 | 流完成 p50 / p99 ms | 代理 / 客户端 / 目标 PID |
| --- | ---: | --- | --- | --- |
| [G1 新客户端 / Prism](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G1-prism-socks5-single-metadata.json) | 0.437500 | 8,445,952 / 8,761,344 | 1675.5738 / 1675.5738 | 10840 / 13780 / 29856 |
| [G1 新客户端 / mihomo](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G1-mihomo-socks5-single-metadata.json) | 0.515625 | 60,235,776 / 61,468,672 | 1321.2119 / 1321.2119 | 4408 / 32680 / 5644 |
| [G2 新客户端 / Prism](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G2-prism-socks5-echo-metadata.json) | 1.000000 | 8,433,664 / 10,289,152 | 13.0730 / 18.1376 | 38252 / 33360 / 29840 |
| [G2 新客户端 / mihomo](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G2-mihomo-socks5-echo-metadata.json) | 1.000000 | 60,235,776 / 60,248,064 | 17.4346 / 21.1128 | 16128 / 27884 / 18452 |
| [G3 单流新客户端 / Prism](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Single-prism-vless-single-metadata.json) | 0.312500 | 8,454,144 / 8,773,632 | 1775.9283 / 1775.9283 | 9736 / 18908 / 37872 |
| [G3 单流新客户端 / mihomo](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Single-mihomo-vless-single-metadata.json) | 0.421875 | 60,252,160 / 61,534,208 | 916.5252 / 916.5252 | 32356 / 17472 / 36616 |
| [G3 echo 新客户端 / Prism](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Echo-prism-vless-echo-metadata.json) | 1.000000 | 8,458,240 / 9,584,640 | 15.6419 / 23.9797 | 24872 / 15320 / 11364 |
| [G3 echo 新客户端 / mihomo](NativeVlessSocksMatched-20261104-113532-e2a5ecb6c6a5462bbbe16c2f4b2e2290/G3Echo-mihomo-vless-echo-metadata.json) | 1.000000 | 60,260,352 / 60,411,904 | 20.3533 / 22.4636 | 38584 / 38860 / 10160 |
| [HTTP 单流 / Prism](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpSingle-prism-http-single-metadata.json) | 0.343750 | 8,462,336 / 8,753,152 | 1561.7104 / 1561.7104 | 30300 / 35072 / 34792 |
| [HTTP 单流 / mihomo](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpSingle-mihomo-http-single-metadata.json) | 0.468750 | 60,256,256 / 61,480,960 | 1117.3247 / 1117.3247 | 38844 / 26420 / 18684 |
| [HTTP echo / Prism](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpEcho-prism-http-echo-metadata.json) | 2.500000 | 8,425,472 / 10,231,808 | 17.9556 / 21.3498 | 20184 / 20676 / 11008 |
| [HTTP echo / mihomo](NativeHttpConnectBefore-20261104-112804-e9f8bbf3ee7b42b6bb3fef6c16da8c69/HttpEcho-mihomo-http-echo-metadata.json) | 0.500000 | 60,289,024 / 60,301,312 | 17.2074 / 20.8135 | 29732 / 19828 / 38456 |

新增两组均按 25 ms 采样 private bytes，而 echo 传输本身约 19–24 ms，可能漏掉瞬时峰值；metadata 记录了开始值、采样峰值和结束值，没有记录采样次数。这些是代理进程样本，不是每连接内存或流量结束 10 秒后的回落结果。单流的 p50 和 p99 都来自同一个样本，echo 的每项来自 8 个流；短 echo 的 CPU 时间也受系统计时粒度及客户端进程启动开销影响。

内存峰值可能漏掉短暂峰值：既有 G3 两轮 echo 每轮每代理只有 2–3 个样本。短 echo 的 CPU 时间按系统计时粒度量化，且采样窗口包含客户端进程启动等开销；这些数字不能单独作为 G8/G9 验收。首次非管理员 WPR CPU 采样启动失败，错误为 `0xc5585011`。经用户授权提升权限后，独立 WPR 实例已采集真实 SOCKS5 负载：采集器 PID 35984，G1 Prism PID 21632，G2 Prism PID 35208；[采集元数据](../../build/NativeM0Wpr-20261104-110643-4bbbb34d/Metadata.json)、[原始 ETL](../../build/NativeM0Wpr-20261104-110643-4bbbb34d/Cpu.etl) 和[负载原始数据](NativeM0Before-20261104-110644-a2d6a445/)保留在本机。ETL 含系统进程活动，分享前需检查。该轮使用 mihomo 1.19.33，而本报告的未插桩基线使用 1.19.32；客户端使用上述旧二进制，其源码文件在本轮前已增加 HTTP CONNECT 支持。因此该轮仅供诊断，不作为性能 gate 对照。[G1 CPU 热点报告](NativeG1WprFindings.md)按进程生命周期与客户端时间窗口筛选了 1,312 条有效 on-CPU 样本：主要落在 Windows 网络栈，常见 Prism 调用上下文是 `RelaySession::TryRead` 和 `TryWrite`；WPR 自身的堆栈采集开销及符号边界限制在报告中单独说明。

## 尚未测量的 gate

| Gate | 状态 |
| --- | --- |
| G4：Trojan-TLS、VLESS-TLS、AnyTLS | **NOT MEASURED** |
| G5：SS2022 | **NOT MEASURED** |
| G6：VMess 明文及 TLS | **NOT MEASURED** |
| G7：Hysteria2、TUIC 的 pps 与持续传输 | **NOT MEASURED** |
| G8：空闲 / 活跃连接内存及回落 | **NOT MEASURED** |
| G9：完整 CPU 验收 | **NOT MEASURED**；上表只记录 G1–G3 和 HTTP 的代理采样值 |
| G10：1、2、4、8、16 worker 扩展 | **NOT MEASURED** |
