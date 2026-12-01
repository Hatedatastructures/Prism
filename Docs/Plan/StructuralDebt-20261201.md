# Prism 结构债施工图（2026-12-01）

## 范围和证据

本图依据调查时工作树与 `HEAD 1799e469b514eceaba891c31540f099ca85f7d92` 的源码、测试和 CMake 编制；开始时工作树干净，调查期间出现了其他会话的并发修改，整个调查不是原子快照。这里只提出施工方案，不代表代码已经修改、性能已经改善或问题已验收。后续施工前必须重新核对源码、门禁和并发工作。

只读检查结果：

| 检查 | 实际结果 |
| --- | --- |
| `Scripts/CheckPrismContracts.ps1` | 失败：46 项；其中 18 个超长文件为 5 个生产头和 13 个测试文件，另有 28 个测试树文件名问题。 |
| `node Scripts/CheckPrismStyle.mjs` | 失败：5 个生产头、13 个函数体、9 个 lambda、17 个超参声明；覆盖生产树，不扫描测试。 |
| `node Scripts/CheckPrismReachability.mjs` | 失败：统计 16 个超长文件，为上述 5 个生产头及 11 个测试 CPP；两个测试 HPP 未计入此项。测试 owner 链接覆盖为 partial，报告 397 个有歧义的测试支持头跳过项；不能把其零缺失计数当成完整覆盖。 |
| `node Scripts/CheckPrismDocPaths.mjs --include-docs` | 失败：10 个既有失效路径，涉及 `logs/issues.md`、`Docs/Prism/CodeReview-20261116.md` 和 `Docs/Prism/CodingStyle.md`；未报告本图的问题。 |
| `node Scripts/CheckPrismCitations.mjs --include-docs` | 失败：`Docs/Prism/CodeReview-20261116.md` 的一处既有证据文件引用失效；未报告本图的问题。 |

本图中的“机械拆分”指保留行为、owner、测试名称和断言，按已有职责重新组织文件；不等于只按行号截断，也不保证拆分后无需审查生命周期。“需要边界设计”只陈述问题，不预定重构方案。长函数、lambda 和超参清单以当前 Style 门禁输出为准，不能假设拆文件后自动消失。

## 18 个超长文件分级与施工图

每行的相对路径基于仓库根目录。生产头和测试 HPP 的新增文件都需登记在现有 owner 的 CMake target；测试 CPP 追加到原 target，保持 CTest 注册名及测试标签。共享测试 HPP 只放类型、fixture 和辅助函数，不放 `TEST` 正文；跨编译单元的定义要检查命名空间、内部链接、inline 与 ODR。

| 文件及行数 | 分级 | 施工图或需解决的问题 |
| --- | --- | --- |
| `Include/Prism/Protocols/Common/Datagram/Relay/Pump.hpp` 622 | 机械 | 将 `DatagramPacket`、`DatagramRelayOptions`、`CaptureDatagramCarrierActivities` 和所需前向声明移到同目录 `Types.hpp`；Pump 包含它，按需让 Trojan/Vmess 的 wire 使用者直接包含。登记到 `Src/Prism/Protocols/Common/CMakeLists.txt` 的 `PrismProtocolsCommon`；保留模板 pump 及 retirement 的唯一 owner。 |
| `Include/Prism/Protocols/Mux/Stream/State.hpp` 649 | 机械 | 将独立的 `SessionIface` 及其必要声明移至同目录 `SessionInterface.hpp`；`State.hpp` 和直接使用 `SessionIface` 的 `Mux/Session/Contract.hpp` 显式包含它。登记到 `Src/Prism/Protocols/Mux/CMakeLists.txt` 的 `PrismProtocolMux`；不改 stream 状态机。 |
| `Include/Prism/Protocols/Trojan/Conn.hpp` 621 | 需设计 | 一个模板 owner 同时持有认证握手、请求/租约、预读及粘滞错误、透传和异步读写；拆分必须先确定握手状态与传输状态之间的所有权和退休边界，不能只外移成员实现压行数。 |
| `Src/Prism/Protocols/Shadowtls/Detail/Conn.hpp` 816 | 需设计 | 标准/私有握手、记录保护、部分读取、byte-stream 借用及 close/cancel 共用连接状态；`ReadPartial` 本身也超限。需要先决定状态与借用生命周期的责任边界，不预设拆法。 |
| `Src/Prism/Protocols/Ws/Detail/Connection/Frame.hpp` 604 | 机械 | 将与 `ConnFrame` 状态无关的 `IsValidUtf8` 和 `IsValidClosePayload` 移到同目录私有 `FrameValidation.hpp`，由原读写调用；登记到 `Src/Prism/Protocols/Ws/CMakeLists.txt` 的 `PrismProtocolWs`。保持 close code、UTF-8、分片验证与异常行为。 |
| `Test/Prism/Integration/Session/Mux/ProviderConfigTest.cpp` 812 | 机械 | 把 `UdpBindingAttempt`、UDP binding 驱动及 `Socks5UdpAdmissionRemainsBindingSpecificInEitherOrder` 移到同目录 `ProviderUdpBindingTest.cpp`；按实际共享依赖提取小型 `ProviderConfigSupport.hpp`，保留 TCP 场景。向 `Test/Prism/Integration/Session/Mux/CMakeLists.txt` 的 `ConfiguredMuxProviderTest` 追加文件。 |
| `Test/Prism/Net/Dialer/DialerTest.cpp` 805 | 机械 | 把 `AttemptRetirementEvent`、`AttemptRetirementWaitState`、两条 retirement 协程及 `AttemptRetirementWaitsAfterResultDelivery` 移到同目录 `AttemptRetirementTest.cpp`，携带必要驱动辅助；追加到 `Test/Prism/Net/CMakeLists.txt` 的 `DialerNgxTest`。 |
| `Test/Prism/Net/Relay/TlsPendingWriteCancellationTest.cpp` 805 | 机械 | 将 `TlsWriteObservation` 和 `WriteObservedByteStream` 提取到同目录 `TlsWriteObservation.hpp`，测试正文和场景 owner 留在原 CPP；追加到 `Test/Prism/Net/CMakeLists.txt` 的 `StreamRelayCancellationTest`。保留 2 MiB 背压、真正完成/排空及所有断言。 |
| `Test/Prism/Protocols/Gun/Performance/SocketGrpcPerf.cpp` 909 | 机械 | 将 `IoCounters`、`CountingTransmission` 移至同目录 `SocketGrpcCountingTransport.hpp`；原 CPP 保留唯一样本测试、测量循环及报告。向 `Test/Prism/Protocols/Gun/CMakeLists.txt` 的条件 target `GunSocketGrpcPerf` 追加头；改变编译组织后须重新确认性能证据身份。 |
| `Test/Prism/Protocols/Hysteria2/Datagram/EndTest.cpp` 806 | 机械 | 将 `DatagramReadPlan` 与 `ScriptedDatagramProvider` 移到同目录 `ScriptedDatagramProvider.hpp`，其他场景、协程和测试正文不动；追加到 `Test/Prism/Protocols/Hysteria2/CMakeLists.txt` 的 `Hysteria2DgramEndTest`。 |
| `Test/Prism/Protocols/Mux/Mux/RealRootFixture.hpp` 804 | 机械 | 将 `RealRootMode`、诊断/终态枚举、`RealRootState` 和必要的 `RealRootEgress` 前向声明移至同目录 `RealRootState.hpp`；原 fixture 包含它，确保 `RealRootTrace.hpp`、`RealRootWorkload.hpp` 等依赖显式且无环。登记到 `Test/Prism/Protocols/Mux/CMakeLists.txt` 中复用此 fixture 的各 target。 |
| `Test/Prism/Protocols/Quic/Connection/LifecycleFailureTest.cpp` 819 | 机械 | 将 `ContextThread`、`SubmissionGate`、`SubmissionRelease` 和它们所需声明提取到同目录 `LifecycleFailureSupport.hpp`；fixture 的派生类及测试保持原顺序。追加到 `Test/Prism/Protocols/Quic/CMakeLists.txt` 的 `QuicOwnershipTest`。 |
| `Test/Prism/Protocols/Quic/Connection/OwnershipTest.cpp` 877 | 机械 | 将 buffered read/FIN/reset/drain 一组测试及 `TerminalBufferedReadObservation`、`FragmentedBufferedReadObservation`、`TerminalBufferedDrainObservation` 和对应 `Run*` 协程移到同目录 `NativeBufferedReadTest.cpp`；`NativeReceiveTestAccess` 与外部 ingress 测试留在原文件。追加到 `QuicOwnershipTest`。 |
| `Test/Prism/Protocols/Quic/Performance/NativeHysteria2Perf.cpp` 1074 | 机械 | 将 receive queue、stream notify、stream lookup 三组微基准的模式/结果/辅助函数和 6 个测试移到同目录 `NativeHysteriaQueuePerf.cpp`；多流 Hysteria2 传输场景留在原文件，必要的 CPU 计时辅助单独共享。追加到条件 target `NativeHysteria2Perf`，不改变用例名、负载或报告字段。 |
| `Test/Prism/Protocols/Reality/Core/CarrierTest.cpp` 837 | 机械 | 将 `TlsReadResult`、`ReadTlsRecordAtEof`、`WriteShutdownAndRead`、`SendCloseNotifyAndRead` 与两个 EOF/close_notify 测试移到同目录 `CarrierCloseTest.cpp`；追加到 `Test/Prism/Protocols/Reality/CMakeLists.txt` 的 `RealityCarrierTest`。 |
| `Test/Prism/Protocols/Trusttunnel/Datagram/TrustTunnelSupport.hpp` 805 | 机械 | 将无状态测试 TLS 准备函数 `LoadSelfSigned`、`SelectH2` 移到同目录 `TrustTunnelTlsSupport.hpp`，由原头包含并补齐独立依赖；向 `Test/Prism/Protocols/Trusttunnel/CMakeLists.txt` 的 `TrusttunnelHttp2Transport`、`TrustTunnelIngressTest`、条件 target `TrusttunnelSubmitBlockPerf` 登记。匿名命名空间语义和 TLS 参数保持不变。 |
| `Test/Prism/Protocols/Vless/Datagram/XudpTest.cpp` 808 | 机械 | 将 `WriterScript`、`ScriptedTransmission`、writer 场景/重叠协程及 `Writer*` 测试移至同目录 `XudpWriterTest.cpp`；帧编解码测试留在原文件，共用内容只提取真正必要的测试支持。追加到 `Test/Prism/Protocols/Vless/CMakeLists.txt` 的 `VlessXudpTest`。 |
| `Test/Prism/Runtime/Session/RegistryTest.cpp` 980 | 机械 | 将 `CancelAndDrainDoesNotAwaitReceiptAfterBlockedDrain`、`AccountDrainConfirmsSafeReceiptsBeforeReturningBlocked` 等 drain/退休场景移到同目录 `RegistryDrainTest.cpp`；`SessionRegistryTestAccess`、`MakeInfo` 和必要驱动按实际共享关系提取 `RegistryTestSupport.hpp`，保持 friend 类型 owner 唯一。追加到 `Test/Prism/Runtime/CMakeLists.txt` 的 `SessionRegistryTest`。 |

拆分后必须重新计数每个文件，验证新头完整自包含、每个测试只注册一次、无匿名命名空间或链接错误。对于 fixture 被多个 target 引用的情况，在所有现有消费者上验证依赖，而不是只验证一个 target。

## 转发选路收敛设计

### 当前事实

1. `Src/Prism/Runtime/Session/DataPlane/Relay.cpp` 的 `CanUseNativeRelay` 在拨号成功且出站还是原生 socket 时先决定原生路径：协议限 SOCKS5/HTTP/VLESS，无 pad、出站 decorator 和外层 carrier，存在 worker relay 池，原缓冲尺寸在 `2..RelayLaneInput::MaxBufferSize`。没有 `RelayReadLimit` 时随后使用 `NativeRelayBufferSize`。`PrepareNativeRelay` 把 socket 及退休 owner 移交；`NativeRelay.cpp` 再借用入站 `RelaySession`、提交流并运行 `RelayLane`。
2. 在其他场景 Runtime 先把 socket 包成 `Reliable`，执行 `PostDial` 后经 `RelayMiddleware` 调用 `Prism::Network::Relay::Run`。`Src/Prism/Net/Relay.cpp` 又为两端分别 `RelaySession::Open`：两端均可借用、存在 relay 池且缓冲不超过 `BufferPool::BlockSize` 时运行 `RelayLane`；否则进入混合双泵，可在一侧直接驱动 TCP、另一侧走 Transmission 或同 executor 的 `AcquireRelayStream`。
3. 两次判断并非完全相同：Runtime 原生路径上限为 `RelayLaneInput::MaxBufferSize`，Net 的现有双端 lane 上限为一个 `BufferPool::BlockSize`；Net 通用入口还要求 `Bytes` 和 `BufferSize <= Bytes->BlockSize()`。不能不加说明地统一成某一个上限。
4. 原生路径可在入站 byte stream 提交后写 `NativeSuccessReply`；若没有该优化，原路径执行协议 `PostDial`。Net 双端路径是在普通响应完成后尝试提交。`RelaySession::Open` 不消费根载体但会持有预约；`ActivateTls`、prepare、commit 后失败按现有逻辑关闭并退休，不是可无条件回退。`NativeRetirement`、`InboundRetirement` 与 `ActiveTransports` 还服务于会话取消和异常退出。

### 建议的 owner 和接口

由 **`PrismNet` 的 `Prism::Network::Relay` 拥有唯一一次转发方式决策**：它已经是 `StreamRelayService` 等非 Session 调用者的中立入口，不能让 Net 反向依赖 Runtime。`PrismRuntime` 继续负责识别、拨号、装饰、协议响应准备、会话控制与将控制/退休句柄发布给 session owner；协议模块负责声明传输是否可透传以及成功响应可否安全以拥有型字节发送。`PrismTransport` 继续提供 `RelaySession`、`RelayLane` 和具体传输，不负责识别协议。

替换现有 `Network::Relay::Request` 的内容，仍保留一个按值移交的 `Run(Request) -> awaitable<Result>` 入口；下列是接口语义，不是已存在的 C++ 类型：

| 领域输入 | 语义 |
| --- | --- |
| 两端 `RelayEndpoint` | 每端以 typed variant 表示拥有型 `Transmission` 或拥有型原生 socket/退休句柄；绑定 executor 与可借用、预读、粘滞终态和协议处理需求。能力以现有协议/传输契约为依据，未知时走受支持的通用路径。 |
| `RelayOptions` | 两类缓冲池、通用和原生 lane 的实际上限、idle timeout、观测与 first-transfer owner；不从 Runtime 的全部 Context 借入无关状态。 |
| `RelayStart` | 可选的成功响应动作：普通 `PostDial` 回调或等价的拥有型预编码响应，并携带只能执行一次的状态；协议层提供，Net 只保证时序与错误交付。没有响应的 `StreamRelayService` 传空。 |
| 退休登记端口 | 会话提供窄类型的登记/取消协调能力；新 owner 在可中断点前把原生流与入站借用的退休句柄发布给实际 session 关闭链，登记失败必须保留原始失败并收口。Net 不依赖 `SessionRunContext` 或具体协议。 |
| `Result` | 保留首因、原生错误、两方向实际写出量及方向故障；统计完成事件只由一个明确 owner 提交一次。 |

在入站串行域只做一次能力驱动的计划选择：**双端满足 byte-stream 提交条件时选 `RelayLane`；否则选混合双泵，分别利用能安全直接驱动的端点，其他端点经 Transmission**。可用的池、合法缓冲大小、executor、预读/粘滞终态、装饰器和协议必须处理的数据都属于能力约束；不是每个 frame 重新查表。协议 whitelist 应由各协议的显式能力取代，而不是把协议名称判断复制到 Net；在每个协议的等价性得到证明之前，保守维持原有准入集合。

响应与提交必须作为同一个有序事务：保留普通 callback 与预编码回复各自可执行的合法时点；选择普通方式前释放妨碍 callback 的非消费预约，或设计可以证明安全的等价顺序。双端尚未封止且能够无损释放全部预约时才允许回退；一旦 TLS 激活或一端已提交，失败就取消共享 lifetime、关闭已提交端并按真实退休路径排空，不能重放/重复回复。现有原生 socket 出站登记、失败回调、carrier 安装、异常和取消均须覆盖。

### 迁移阶段和风险

| 阶段 | 改动及完成条件 | 主要风险 |
| --- | --- | --- |
| 0. 建立行为矩阵 | 冻结当前各路径及开关；覆盖原生 socket、双 Transmission、双 TLS、单端直接/单端通用、pad/decorator、carrier、预读、原生/普通回复、缓冲边界。记下真实 executor、首因、方向字节和完成事件。 | 只测成功收发会漏掉 response 与关闭差异；此阶段是未来测试计划，本次未运行。 |
| 1. 收窄能力契约 | 协议及传输暴露真实可借用条件与可选预编码回复；先保留现有允许集合和两种缓冲策略，完成所有调用方迁移，不制造旧 overload 或双字段同步。 | 把“支持协议”简单等同“可透传”会绕过预读、加解密或状态；跨 executor 检查不能省。 |
| 2. 统一启动事务 | Net 接管按值端点、响应动作和退休登记，建立统一的准备、选路、commit/回退/失败收口；Runtime 仅准备事实和协议动作。 | socket 提前移动、登记未完成时取消、半次 commit、响应重复、TLS 激活失败可能造成悬空、重复关闭或数据丢失。 |
| 3. 移除旧分支 | `CanUseNativeRelay` 与 `Runtime/Session/DataPlane/NativeRelay.cpp` 的选路/泵实现退场；普通中间件与 `StreamRelayService` 共用新入口。将原有诊断、超时、first-transfer、统计与故障映射接到同一结果。 | 可能无意改变 native 默认缓冲、诊断阶段、首因优先级或在弱内存压力下的退化路径；应按最终源码重审 target 依赖。 |
| 4. 分层验证 | 先门禁及聚焦回归，再单列全量、真实协议互操作与同配置性能对照；按项目测量规则决定是否保留。 | 源码检查和单测不能证明真实 listener/互操作或性能；无有效配对不得声称提速。 |

每一阶段结束都必须可独立构建和撤销；最终公共异步契约应写清输入 owner、输出/错误、取消、EOF 半关闭、唯一最终关闭者和 executor。测试须涵盖部分读写、EOF 反向继续、idle、重复关闭、同时取消、首次传输事件只一次、两方向统计、回调失败、半次提交及完整 drain；异步测试等待自身任务真正退休。

## Composition 中连接运行职责清单

下表按迁移难度排序，目的地为责任建议，不是已完成改动。冷配置、candidate 注册、能力校验及 provider 装配仍属 Composition。不能通过让 Runtime 引入具体协议头或让 Protocols 反向依赖 Composition 实现迁移；应先提供中立的 typed contract 与明确 owner。

| 难度 | 位置及现有连接行为 | 建议责任和主要风险 |
| --- | --- | --- |
| 低 | `Recognition/CandidateFactoryHelpers.cpp` 的 `CommitReplay`：检查污染和输入是否存在，再把已有入站载体移交给候选结果；此函数本身不读取或构造 replay。 | 通用 commit 语义迁至 Runtime recognition，Composition 保留 candidate 配置；实际重放由下文的内层识别/载体逻辑处理。 |
| 低—中 | `Recognition/TlsCarrierHelpers.cpp` 的 `RetireCarrierInput`，以及 `Recognition/Detail/CarrierCatalog.hpp` 的 `InvokeOrRetire`/`RejectInput`：单连接准入失败时退休 carrier。 | 通用拒绝及 drain 迁至 Runtime/中立 admission owner；catalog 的 generation lease 与冻结仍由 provider owner 管理，避免退休和 lease 释放次序倒置。 |
| 中 | `Recognition/TlsRecognitionHelpers.cpp` 的 `ExecuteCarrier`、`CommitScheme`、`CloseAndDrainOriginal`：调用承载回调、提交/失败映射并在部分失败路径关闭和 drain 原根。 | 通用识别事务及原根的关闭协调迁至 Runtime；Composition 保留 scheme 到已编译回调的装配。必须保住污染、fallback、异常、原生故障和单一关闭者。 |
| 中 | `Recognition/NativeTlsCarrier.cpp`、`AnytlsCarrier.cpp` 的 `NativeTlsCarrier::Run`、`XhttpCarrier.cpp`、`TrusttunnelCandidate.cpp`：每连接执行 TLS upgrade/accept 或 XHTTP、TrustTunnel accept，并映射结果。 | TLS 运行放传输/Native owner，协议 accept 放各自 Protocols；Composition 只构建类型化闭包与配置。需逐项核对 accept 失败后入站所有权及 metadata。 |
| 中—高 | `Recognition/CandidateFactory.cpp` 的 `PrepareHttp`、`PrepareBoundSs` 和绑定的 `Prepare`/`SyncPrepare` 回调，以及 `Recognition/CandidateFactoryHelpers.cpp` 的 `InspectHttp`/`InspectSocks5`/`InspectVless`/`InspectTrojan`、`PrepareVless`/`PrepareTrojan`/`PrepareVmess`/`PrepareSs2022`/`PrepareAnytls`：逐连接检查快照、协议结构与凭据。 | 通用候选调度保留 Runtime，协议结构、认证检查与状态交给对应 Protocols；Composition 保留冷路径配置和回调绑定。要逐协议核对 NeedMore/NoMatch、常量时间比较、凭据所有权和 VMess trial 状态，不能因为函数不直接读 socket 就视为冷装配。 |
| 中—高 | `Recognition/WebsocketCarrier.cpp` 的 `PrepareWebsocketTls`、`RunWebsocketServerAccept`：TLS accept，切换 executor 获取 ticket/leaf，失败时关闭 TLS owner 并 drain，再执行 WS accept。 | TLS 与 WS 各自协议/传输 owner 实现连接动作，Runtime 统筹入站事务；Composition 只装配。不得丢掉 ticket 唯一性、executor 约束、close/drain 的失败信息。 |
| 高 | `Recognition/RealityCarrier.cpp` 的 `RunRealityServerAccept`：按已识别 ClientHello 长度重新读取并逐字核验，再调用 Reality accept，失败退休输入。 | Reality wire 校验和 accept 放 `Protocols/Reality`，通用载体准入/退休放 Runtime；保持预读重放顺序、完整 raw record 对比、部分读和失败首因。 |
| 高 | `Recognition/GunCarrier.cpp` 的 `RunGunServerAccept`：入站 admission、TLS、可选 gRPC transport、Gun accept 和多级失败退休。 | Gun 专属握手与层级关闭归 `Protocols/Gun`，通用 admission 归 Runtime；注意中途所有权交接、不同失败点重复退休及异常路径。 |
| 高 | `Recognition/ShadowtlsCarrier.cpp`、`Recognition/RestlsCarrier.cpp`：per-connection `Session->Run` 及目标拨号回调；文件内同时有冷配置解析。 | 将协议会话/拨号的运行逻辑交给对应 Protocols，并由注入的中立服务提供拨号；冷路径 host/port 解析及绑定可留 Composition。核对回落、超时、取消和上游失败。 |
| 高 | `Recognition/LayeredCandidateFactory.cpp` 的 `InspectCandidates`、`Accept`/`AcceptPrepared`、`AdmitWinner`：内层候选检查、读取 `ProbeBuffer`、winner 选择、preview/replay、`Accept` 和 admission 提交/拒绝。 | 通用多候选识别/读取/replay 调度应由 Runtime 拥有；Composition 只冻结候选和映射。难点是已读字节、pending read failure、污染、预算上限、候选优先级、carrier activity 与最终关闭者的联合转移。 |

盘点边界：`Provider/BoundCatalog.cpp`、`Provider/MuxProvider.cpp`、`Provider/TlsCarrierCatalogOwner.cpp` 还聚合 provider 的 `Close`/`Drain` 与 generation/use lease。它们管理的是装配后的 provider 生命周期；应审查关闭协调，却不能仅凭调用 `Close` 就认定其逐连接协议业务越界。`SessionRunContext` 内嵌 `Middleware::Context` 且重复携带服务、入站和运行状态，是另一项独立边界债；本任务不预设其拆分方案。

## 优先级和后续验收

1. 先冻结转发和连接关闭行为矩阵，完成可复核的分层验证设计；转发与 Composition 迁移涉及共享生命周期，不能与无关性能测量或其他 lane 的实现并发构建。
2. 在文件写入范围不冲突时先做测试文件和独立值类型/纯校验的机械拆分；每批登记 CMake，运行相关静态检查和受影响的聚焦测试，保持原用例名称与断言。
3. 再推进 Net 单点选路，分阶段处理能力、回复和退休事务；经聚焦、全量、真实请求/互操作及正式性能对照分别验收。
4. 依赖中立识别/admission contract 后迁移 Composition 中的连接运行职责；Trojan/ShadowTLS 及嵌套 Context 的边界设计另行决策，不通过调整行数冒充完成。

本次只运行上述五项静态检查及源码/CMake 只读核对；未构建、未运行聚焦或全量测试、真实请求、互操作、压力或性能测量。后续命令须在施工任务获得构建授权后选择实际 CTest 注册名执行。

## 产物与清理

- 最终报告：`Docs/Plan/StructuralDebt-20261201.md`。
- 保留证据：无外部证据，报告自包含；检查器完整原始输出未保存，无法由本报告独立重放原始输出。
- 已删除：无；本任务未生成运行目录、临时日志或测试进程。
- 残留：无本任务产生的 scratch 产物；其他会话及已有构建产物未清理或统计。
