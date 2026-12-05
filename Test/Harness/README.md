# Measurement harness（开发中）

本目录提供版本化场景表、Windows 采样与失格判定器、TCP 自验、UDP 关联/在途阶梯、等负载回放和 JSON/Markdown 输出。当前六对入口覆盖指定的 UDP、XHTTP 和 Trojan 场景；完整矩阵仍未实现，场景表中的 `planned` 不代表全部场景已完成验收。自验和资格结果不能替代正式性能或 G1 签收。

入口在 `Runner/`，场景和矩阵在 `Scenarios/`，路径、判定及窗口模块在 `Core/`；遥测、协议适配器、分析、报告和检查分别位于 `Platform/`、`Adapters/`、`Analysis/`、`Reporting/` 和 `Tests/`。两个 Go fixture 使用 `Fixtures/Go/` 下同一模块。仓库根目录由 `Core/Paths.psm1` 解析。

迁移改变了脚本和 Go 模块的身份：旧预构建 manifest 和资格归档不能直接复用。新的资格和预构建须在冻结输入后重新生成；路径模块及 Go 模块文件也参与资格身份校验。

```powershell
& ./Test/Harness/Runner/Invoke-Run.ps1 -Action Plan
```

`Invoke-Run.ps1 -Action SelfTest` 需要一个不存在的结果 JSON 路径，结果目录须已存在。默认创建 `build/MeasurementHarness-时间戳-32位ID/`，在其中设置 `TEMP`、`TMP`、`GOTMPDIR`、`GOCACHE`、`GOPATH` 和 `GOMODCACHE`，按需经守护器构建 Go fixture；结束时通过仓库清理入口先 dry-run 再删除。调用方也可指定尚不存在且满足相同规则的 build 临时目录。运行器以 `Guard.ps1 -PerformanceMode` 启动负载；子进程还查询 Windows Job CPU 限额，若存在 CPU cap 则拒绝执行。测试只设置自己创建的进程的亲和性，不修改电源计划或其他进程。结果和 journal、守护器记录并排保存，失败样本不会被替换。

```powershell
& ./Test/Harness/Runner/Invoke-Run.ps1 -Action SelfTest `
    -Phase Smoke -Protocol trojan -ResultPath '<新结果路径>.json'
```

可选阶段为 `Smoke`、`DirectSmoke`、`DownDiagnostic`、`AA`、`Latency`、`Slow`、`Churn30`、`Datagram`、`UdpLadder`、`EqualLoad`、`Mixed`、`Overload`、`CapacityDown` 和 `CapacityUp`。这些是功能自验，窗口短于正式容量矩阵；`AA` 固定三对，同镜像任何一对失格或对称比超过 1.05 则整批 `AA_INCONCLUSIVE`。`Slow` 会建立 256 条实际连接。`Datagram` 为单在途 64 包互操作；`UdpLadder` 接受包长 64/512/1200、关联数 1/8/64 和每关联在途数 1/8/64。`Plan` 展开 54 个稳定 UDP ID，但没有自动执行全部阶梯。`EqualLoad` 重放 8 用户固定计划。`CapacityDown`/`CapacityUp -Streams` 指定客户端连接数，尚不证明 XHTTP 物理连接复用或 H2 流数。所有阶段应串行执行。

XHTTP 的显式流数模式可使用 `-XhttpDirect -XhttpConnections 64 -XhttpStreamsPerConnection 1 -XhttpTotalStreams 64`，fixture 检查证书和 h2 ALPN，并记录每个物理连接的流数量。当前 Prism stream-one 接受路径每个物理连接只接纳第一条流，因此六场景选择 64 条连接各 1 条流；这不代表 1 条连接复用 64 条流。此模式使用直接客户端，拓扑不同于默认 SOCKS 前端；功能互操作仍须以实际结果为准。

`Invoke-M6.ps1 -OutputDirectory <仓库内已有目录>` 只写六场景正式窗口计划。`-DevelopmentSelfTest` 才串行执行短窗口自验；`-ExistingXudpResult <同目录已有结果>` 可引用先前 XUDP 8×8 诊断并记录散列，不重跑或替换该样本。旧入口的 `-Execute` 拒绝执行，因为它没有实现当前六对交错计划；正式比较使用 `Runner/Invoke-36P.ps1`。正式基线必须先由主会话通知并冻结源码、配置和二进制，入口本身不能证明源码与二进制对应，也不能单独证明 G1。SS2022 首关联复现使用 `Scenarios/Invoke-SsRp.ps1 -ResultPath <新结果文件>`。

历史矩阵 1.3.1 依主会话裁决，以每臂窗口内系统级单核 CPU 时间加权均值 ≥15% 定义频率门槛的负载核，要求 CPU 采样覆盖 ≥80%；两臂某核活跃状态不对称则失格。两臂均低载的核仍报告频率跨度，但不用于 5% 判定；负载核的 5% 门槛、所有热点与构建检查不变。这一新定义不能追溯改判 1.3.0 的数据。直接 XHTTP 的客户端使用四个同一效率等级的独立物理核；若无法满足则拒绝。

UDP 负载可在测量前单独准备：创建符合 `build/MeasurementHarness-时间戳-32位ID/` 规则的任务目录，执行 `Prepare-Udp.ps1 -Directory <该目录>`，再设置 `PRISM_HARNESS_UDP_FIXTURE_MANIFEST` 指向其中的 `prepared-udp.json`。每次复用都会核对 fixture、Go 源和模块文件散列，批次内不再构建该 UDP fixture；调用者负责保留所需证据和按规定清理缓存。预构建失败仍遵守守护器资源门槛。

如果 A/A 守护任务中断，`Recover-Jrn.ps1` 仅在矩阵与判定器散列和原运行一致时从逐臂 journal 复算已完成对，并将缺失臂记为 `AA_INCONCLUSIVE`；它不会补跑或修改原始记录。入口也会在适用的中断情况下尝试生成 `.recovered.json`。

当前 TCP 自验预定 controller/ingress 各 1 个物理核、target/front/client 各 2 个物理核，角色不共用物理核并按预算设置进程亲和性和 `GOMAXPROCS`；不满足拓扑或余量条件即失格。每臂等到指定构建进程连续空闲至少 3 秒才启动，并周期检查窗口内是否出现构建；扫描间隔内的短命进程无法保证被观察到。

探索性 worker 对照可在 `Invoke-Run.ps1 -Action SelfTest -Phase CapacityDown -Protocol vmess|trojan -ExploratoryWorkers 1|8` 指定；结果路径等参数仍为调用者提供，实际执行会构建 Go fixture 并产生负载。该模式每臂为 ingress 指定相同的 8 个独立物理核（每核一个逻辑处理器），其他角色仍使用各自不重叠的预算，拓扑不足时拒绝。结果和 journal 保存请求值、Prism 配置文件读回、角色拓扑与预算，进程亲和性设置后读回；mihomo ingress 启动环境的 `GOMAXPROCS` 为 8，属于设置值而非进程内运行时读回。配置读回不证明正在运行的二进制实际使用了该配置或 worker 数量。亲和性也不独占物理核，其他进程和 SMT 兄弟线程仍可干扰。

该模式仅支持上述两个协议和下载容量，不支持正式窗口、采样校验或 profile；其他组合明确拒绝。两种 worker 数需要分别运行，并核对两次记录的角色拓扑一致；结果固定 `EXPLORATORY_ONLY`，不接受或产生资格，不可复用旧资格，也不能作为正式性能结论。默认未指定时保持原先单 worker、单物理核 ingress 的行为。

UDP 探索对照使用 `-Phase UdpLadder -Protocol ss2022-udp|xudp -ExploratoryWorkers 1|8`，可使用正常的关联数、在途数、包长和客户端分片参数。每个独立臂给 ingress 分配 8 个不同物理核，启动并读回相同的亲和掩码，mihomo 的 `GOMAXPROCS` 设置为 8；合并时核对两臂角色拓扑。结果和 journal 保留请求值、每臂生成的 Prism 配置读回及原始判定，最终强制 `EXPLORATORY_ONLY`，不能用于或复用正式资格。两次 worker 对照仍须由使用者核对拓扑相同；配置和环境变量读回的限制、非独占核心和实际运行产生负载的限制与 TCP 相同。未指定时 UDP 原有行为不变。

源码入口为 `Test/Harness/Fixtures/Go/MatrixLoad/` 和 `Test/Harness/Fixtures/Go/UdpLadder/`；单在途 XUDP 互操作复用 `Test/Prism/Integration/Go/Interop/XudpProbe/`，单在途 SS2022 UDP 使用 `UdpLadder` 的固定包数校验模式，诊断前从当前源码构建。守护器遥测先复制到结果旁，再通过仓库清理入口删除 build 顶层临时文件。可在当前进程设置 `PRISM_HARNESS_GO_CACHE` 和 `PRISM_HARNESS_GO_MODULE_CACHE`，各自指向本任务 build scratch 下既有的 `go-cache`、`go-mod` 以跨串行自验复用；调用者须负责最终清理。Go 在 Windows 解压模块可能留下只读文件，即使 `-modcacherw` 也可能导致清理器拒绝；清理收据会报告残留，不应改用其他删除方式。

## 指标与限制

- READY 后使用同机 QPC 约定预热和计量窗口。PDH 样本包含核心、计数器、采样区间前后 QPC、原始计数器值、状态和采样序号；只纳入完整位于计量窗口且计数器时间戳独立的样本。
- 频率估计为 PDH `Processor Frequency`（名义 MHz）乘 `% Processor Performance`；两种计数器的原始值及计算出的 MHz 均保留，不将该估计称为硬件瞬时频率。相同核心跨两臂的频率跨度及其负载核标记均保留；矩阵 1.5.0 将频率全部作为观察数据，不参与资格判定。
- 进程 CPU 时间覆盖采样区间；客户端、前端和目标的预算均值须低于 70%，热点逻辑核及其 SMT 同胞 p95 须低于 85%。矩阵 1.1.0 另要求开环计划到实际开始的 p99 延迟不超过半个计划周期。其他用户进程可以继续运行；本工具只观察其带来的干扰。
- 峰值私有提交来自 `GetProcessMemoryInfo` 的 `PeakPagefileUsage`，驻留峰值来自 `PeakWorkingSetSize`；后者与提交内存不同。采样和终止前均尝试记录峰值，强制终止可能只保留此前样本。
- 当前拓扑读取 processor group、物理核、SMT 和效率等级，但角色只分配在 group 0；group 0 核数不足会拒绝执行。每臂预绑定互不重叠的连续 TCP/UDP 服务端口块，释放后仍存在竞争窗口，绑定失败应保留为失格。
- `Churn30` 使用直接 Trojan/TLS 客户端，证书验证开启，为 3,000 个请求预检并分配 3,000 个非动态 TCP 源端口；每请求还估计一个服务端到目标的动态端口。其他三段 TCP 拓扑在 100/s × 30 s 下的保守需求为 9,000，超过守护器的 4,096 增量限制，必须拒绝，不能调高阈值。直接拓扑只验证端口预算和真实请求，不能与包含独立前端的容量结果混用。
- VMess、Trojan、XHTTP、SS2022 UDP 和 XUDP 有适配器，XHTTP 已完成双臂短请求内容校验，但该测量对失格。TrustTunnel 修正账号 ID 与用户名一致后曾完成双臂内容校验，该对失格且迁移后需复验。SS2022 的一次 8×8 自验曾在 Prism 首关联就绪时失败，后续 1×1 自验两臂均完成内容校验，但性能对失格，不能解释先前失败；另一轮 8×8 的 mihomo 首关联超时。当前源码和客户端仍需复验。 [历史自验](../../Scripts/Performance/MeasurementHarness-20261201.md)
- 持续容量、短连接、慢读、UDP 阶梯及等负载 fixture 仍处于自验阶段；缺少完整双工、全部 UDP 组合、过载恢复、单连接复用 64 条 XHTTP H2 流证据、连接续期和冻结源码验证。不得通过复用 VMess nonce 绕过连接上限。

历史矩阵 1.4.0 依主会话裁决：仅 target/ingress 共同负载核适用 5% 频率门槛；估计跨度大于 100% 标记 `ARTIFACT_SUSPECT` 并保留原值，不单独因跨度失格，100% 只是显式启发式，不是硬件真值证明。客户端/前端环境对等由 3 对同镜像 A/A 的每对对称比 ≤1.05 验证，热点和 CPU 余量不变。`Invoke-XQua.ps1 -OutputDirectory <仓库内已有空目录>` 先做 64 流 A/A，全部通过才执行正式窗口；六场景 `-Execute` 目前因未接入 A/A 保护而拒绝执行。历史 1.3.x 不重判。

矩阵 1.5.0 依主会话裁决将频率全部降为伴随数据，任何频率采样问题、跨度或活动不对称均不参与失格；继续保存原始数据。三对 A/A 每对必须 ≤1.05，热点 p95 <85%、负载角色 CPU 预算 <70%、构建扫描及完整校验保持。主会话据先前短 A/A 对称和异常 PDH 跨度认为该间接指标不可靠；A/A 并不直接证明实际物理频率。

矩阵 1.6.0 依主会话裁决将 A/A 降为可选噪声观察；理由是本宿主多次无法满足 1.05 硬门槛，而预先登记的相邻配对及 log-ratio t 区间用于表达剩余噪声。配对并不保证消除噪声，须满足独立区组和方法适用性。频率继续只观察；85% 热点、70% 角色预算、构建扫描、字节校验等硬门槛不变。`Invoke-36P.ps1 -OutputDirectory <仓库内已有空目录>` 执行 SS2022、XUDP、XHTTP 各六对，首臂 P/R/R/P/P/R；环境变量 `PRISM_HARNESS_BATCH_SCRATCH` 指向 build 内本任务唯一 scratch，`PRISM_HARNESS_EXPECT_PRISM_SHA256` 必须固定，UDP 可用 `PRISM_HARNESS_UDP_FIXTURE_MANIFEST` 预构建。六对全有效才计算 df=5 的 95% t 区间；失格保留、不补跑。旧 A/A 闸门入口和旧六场景正式入口已禁用，不能绕过新方案。

UDP 四分片正式计划需要 `-UdpQualificationArchive <zip>` 和 `PRISM_HARNESS_UDP_FIXTURE_MANIFEST`；入口在计划前验证所选协议资格对 VALID、四分片 8×8 及运行输入散列。分别选择 `ss2022-8x8` 或 `xudp-8x8` 时只要求对应协议资格；默认 `all` 仍要求两者。`-PlanOnly` 可只做前置检查，需要主会话调度独占窗口执行正式批次。

单独复测可在同一入口使用 `-Scenario xhttp-64`、`-Scenario ss2022-8x8` 或 `-Scenario xudp-8x8`；默认仍执行全部三个场景。单独 XHTTP 不要求与其无关的 UDP 资格归档，UDP 场景仍执行完整四分片资格和身份核验。选择结果固定在批次计划中，续跑须使用相同选择；这不替代新 fixture 的资格验证、二进制冻结或主会话安排的窗口。

XHTTP 64×1 容量场景使用 `-XhttpClientShards 8`：八个独立 Go 进程各建立 8 条经过证书与 ALPN 验证的连接，分别绑定一颗同类性能核，`GOMAXPROCS=1`；controller、target 和 ingress 使用四颗与客户端不重叠的效率核。入口执行在效率核会改变 DUT 的容量上限，必须与旧的性能核入口结果分开报告。全部分片共用 QPC 计量窗口，聚合前检查 0–63 号连接、物理端点、分片 PID/亲和性、各分片完整字节校验及 T1 后完成；任一分片失败不能被其他分片掩盖。进程 CPU 按每次采样求和，内存峰值之和只是上界；原始逐分片进程样本保留在结果及 journal。H2 小记录最多等待 1 ms 或聚合至 16 KiB，应用读取缓冲为 64 KiB；此前 5 ms 候选未通过资格，未证明更优。

资格对预先规定：每臂继续满足矩阵所有硬门槛，并将 30 秒窗口的校验字节按读取完成 QPC 分入三个等长 10 秒区间；最后一区间的字节数须不少于第一区间，不设容差，中间区间也须有数据。该规则检查首末净变化，不能排除区间内波动。`Test-HarnessXhttpShardTrend` 核验八分片、连接、CPU 亲和性、退出、字节与时间窗后应用此规则；剖析模式为 `PROFILE_ONLY`，不能用于资格。XHTTP 正式六对必须提供 `-XhttpQualificationArchive <zip>`，其中恰有一个 `xhttp-qualification.json`，入口核对上述资格、当前二进制/源码/脚本身份，并在每对后核对 fixture 二进制及完整身份；未匹配时保留该失格对并停止批次。

矩阵 1.7.0 登记 XHTTP 负载保真备选，默认关闭；现有饱和容量客户端没有预先规定的逐段字节计划，不能通过该备选。`Test-HarnessXhttpLoadFidelity` 对显式固定工作计划检查两臂及每段相对误差严格小于 2%，结果最多是 `FIDELITY_MATCH_ONLY`。即使固定工作相等，也不能证明两臂饱和容量未被共同瓶颈截断，因此不据此产生容量有效结论或六对区间。

`-ProfileClient` 对 MatrixLoad 客户端记录 CPU profile 和每秒 Go runtime 遥测，结果强制标为 `PROFILE_ONLY`。`PRISM_HARNESS_PROFILE_DURATION_SECONDS` 可将被剖析的下载计量期设为 30–300 秒；仅用于诊断。`PrismGoRuntimeTelemetry/2` 的 `windowCountedBytes` 是容量读循环在计量窗口内累计的已校验字节，`batchPendingBytes` 包含尚未完成底层写入的 XHTTP 攒批字节；flush 和 timer 次数为累计值。堆、GC 暂停和 goroutine 记录的是 Go 进程快照，不包含对 HTTP/2 内部队列的直接观测。采样和 CPU profile 会扰动负载，不能当作正式性能结果。

仅在 `-ProfileClient` 下设置 `PRISM_HARNESS_HOST_PROCESS_DIAGNOSTIC=1`，可每 5 秒额外记录宿主可读取进程的 PID、启动时间、名称及累计 CPU 时间，用于寻找并发负载；不记录进程命令行或路径，不修改其他进程。不可读取或已经退出的进程计入 unavailable；这些全进程 CPU 值不能指出它们运行在哪个核，也不能独立归因系统核热点。该扫描本身有额外开销，资格和正式窗口不启用。

## Trojan 等负载与慢连接

`Invoke-TQua.ps1 -Scenario trojan-equal|trojan-slow -OutputDirectory <已有目录> -PlanOnly` 只核对输入、参考二进制、八个独立物理核和资格计划；设置 `PRISM_HARNESS_EXPECT_PRISM_SHA256` 固定 Prism 哈希。真实资格须在主会话开放窗口后设置 `PRISM_HARNESS_BATCH_SCRATCH` 为现有 `build/MeasurementHarness-时间戳-32位ID/`，去掉 `-PlanOnly` 并提供 `-WindowDeadlineUtc`。每个场景各运行一对，保留失格结果，不替换；逐项验哈希后产生 `trojan-equal-qualification.zip` 或 `trojan-slow-qualification.zip`。

`Invoke-36P.ps1` 支持 `-Scenario trojan-equal`、`trojan-slow` 或 `trojan-both`；分别以 `-TrojanEqualQualificationArchive`、`-TrojanSlowQualificationArchive` 提供对应有效资格归档。入口重算资格硬门槛，核对二进制、fixture、源码、计划、资格脚本和六对入口身份；每个正式对再次重算并复核身份。六对固定首臂顺序 P/R/R/P/P/R，失格不补，六对全有效才计算对应指标的配对 log-ratio t 区间。`-PlanOnly` 不启动真实负载。

等负载为 8 用户、200 个预先固定事件，1 秒预热、3 秒计量。主指标是入口进程 CPU 秒/GiB：CPU 取计量窗口内进程采样首末之差，分母只算完全落在该采样区间内的已校验请求，边界部分工作仍计入 CPU；各臂的采样跨度和请求数也保留。慢连接为 256 条连接、1 秒预热和 30 秒计量，主指标是入口进程生命周期峰值私有提交；目标侧或客户端错误使该臂无效。两个指标均以较小为好，区间只表达 Prism/mihomo 比值，不把固定工作量吞吐当作主指标。

## 日常混合负载

`-Phase Mixed -Protocol vmess` 和 `-Phase Mixed -Protocol trojan` 每臂预建 8 条持久连接。两臂重放同一时间表，30 秒内每秒新建 100 个 4 KiB 短请求，同时由 8 条持久连接轮流发送 100 次/秒，另留 3 秒收完在途响应。报告分列 TCP 建连、代理握手、目标就绪、首字节与整请求的延迟。

## 过载与恢复诊断

`-Phase Overload -Protocol vmess -OverloadSteadyRate <预试速率> -OverloadBurstRate <预试速率>`（也支持 `trojan`） 复用 Mixed 的 8 用户短连接与持久连接负载；默认依次运行 240、120、240 秒，恢复速率等于稳态。每个周期将最多 8 个用户安排在相同计划时刻，并在两个实现的同一运行中重用一份 SHA-256 计划。参数也可指定三个较短持续时间，事件总数上限 120000；不调整冻结矩阵或其硬门槛。该阶段始终标为诊断，原有有效性判断另存为 diagnosticAssessment。

结果保留每位相、每用户的短连接和持久连接计划/完成/错误，逐秒持久连接进展，以及按 QPC 对应 arm.processSamples 的资源曲线索引。请求结果按计划位相归属，persistentProgressBytes 按实际完成时间归属。恢复耗时只在稳态末尾连续不少于 5 秒合格且覆盖全部用户、突发出现不合格秒、恢复阶段再次连续不少于 5 秒合格且覆盖全部用户时报告：每秒全部计划请求须在该秒内完成并校验，且每个启动延迟不得超出矩阵的 lag 阈值。此结果只表示观察到符合条件的安静窗口，不能证明整机或所有服务已恢复。缺数据、基线不合格、未观察到退化或未恢复均分别标记，不填恢复耗时。

已发生读写失败的持久连接会封止，后续请求记录该用户长流已失败而不重用未知字节状态。现有动态端口预检仍按三腿、整个工作量且不假定 TIME_WAIT 复用保守计数；预选速率不满足预算时拒绝启动，不自动降载。
慢组在每臂另外预建独立连接（默认各 1 条慢读、慢写，可用 `-OverloadSlowReaders`、`-OverloadSlowWriters`、`-OverloadSlowBytes` 指定，默认每秒 1024 字节），并纳入同一散列计划和动态端口预算。慢读目标持续发送，客户端稳态和恢复期每秒消费并校验一次，突发期不再发起读取；这测量暂停消费及其缓冲/背压，不声称目标停止发送。慢写使用独立回显连接，稳态和恢复期每秒写入并校验回显，突发期不发起读写。每次操作以当前秒或位相结束为截止时间，错过时隙不会补发并会逐条记录；跨边界、错误、部分字节及实际暂停和首个恢复字节的 QPC 均保留；发生错误或跨边界的流不再复用，不能声称已恢复。慢组与 Mixed 的持久连接字节和请求统计分开；若任一慢组证据缺失或退化，过载臂不会标为完全验证。
结果的 resourceReturn 报告入口进程稳态末、突发中采样的私有提交/驻留峰值及恢复末，并给出采样峰值至恢复末的有符号差值；缺少任一位相采样时标记 INCOMPLETE，不据此虚报资源已回落。

## 五场景冻结复测入口

`Runner/Invoke-FRet.ps1` 串行执行 Trojan 等负载、SS2022 8×8、XUDP 8×8、XHTTP 64×1、Trojan 256 慢连接。每个场景先进行一次资格对；失格归档保留、该场景不启动六对，继续下一个场景。资格通过后调用各自的六对入口，沿用 P/R/R/P/P/R、失格不补和六对均 VALID 才计算区间。UDP 资格检查协议、正式窗口、角色核数、分片、工作负载及重新计算的矩阵硬门槛，还绑定当前 HEAD；UDP 的每个正式对必须与资格对身份一致。旧 UDP 资格没有这一身份字段，须重新执行，不能用旧归档放行。

在构建前后分别用 `Get-HarnessSourceIdentity` 核对源码，确认基线 HEAD 和源码散列一致，再记录构建产出的可执行文件散列。源码散列含当前生产文件、构建补丁、未提交内容和新增文件。配置、负载工具、矩阵和参考程序另行校验。建立一个已有的空输出目录及一个新的空 scratch，确保窗口内没有并发构建或测量。预构建 UDP manifest 也必须通过 fixture 校验。`-PlanOnly` 只验证身份、文件、角色拓扑和计划，不写结果或启动负载。

```powershell
Import-Module ./Test/Harness/Core/SrcId.psm1
$source = Get-HarnessSourceIdentity (Get-Location).Path
$expectedSha256 = '<冻结 Prism.exe 的 SHA-256>'
$fixtureManifest = '<已校验的 prepared-udp.json 绝对路径>'
$out = '<仓库内已有空证据目录的绝对路径>'
$scratch = Join-Path (Join-Path (Get-Location).Path 'build') ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $scratch)
$env:PRISM_HARNESS_BATCH_SCRATCH = $scratch
$arguments = @{
    OutputDirectory=$out; ExpectedHead=$source.gitHead; ExpectedSourceSha256=$source.sourceSha256
    ExpectedPrismSha256=$expectedSha256; UdpFixtureManifest=$fixtureManifest
}
& ./Test/Harness/Runner/Invoke-FRet.ps1 @arguments -PlanOnly
# 仅在主会话开放窗口后，提供预先约定的 UTC 截止时刻：
& ./Test/Harness/Runner/Invoke-FRet.ps1 @arguments -WindowDeadlineUtc '<截止时刻 ISO 8601 UTC>'
```

入口逐阶段保存 `retest-manifest.json`，资格失格导致跳过场景时整体状态为 `COMPLETE_WITH_SKIPS`；`COMPLETE` 仅表示编排结束，各正式对是否有效仍须逐项查看。资格及正式对归档经逐文件 SHA-256 核对后清理暂存；它只在启动新资格或正式对前检查至少余下 180 秒，不能强制中途等待构建或压缩在截止时刻前结束。`WINDOW_ENDING` 时不得重新调用该入口覆盖结果；如之后另开窗口，应使用原六对入口和原资格归档的 `-Resume`，先以 `-PlanOnly` 核验原计划、身份与已归档对，再续跑未开始的对。未开始的后续场景仍需另行安排。运行后调用者按仓库清理入口清理 scratch 并记录残留；不得覆盖证据或把计划检查当作资格通过。
