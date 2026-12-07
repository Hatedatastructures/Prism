# 构建与测试

## 第一次编译和运行测试

如果你只想构建 Prism 服务端并试用 SOCKS5 示例，请按[快速开始](Tutorial/Start.md)操作。本页讲的是开发者如何编译功能测试并运行 CTest。

下面几个名词的区别是：

- **配置（configure）**：CMake 读取项目，检查编译器和依赖，并生成本机的构建文件。
- **构建（build）**：编译源码并生成可执行文件。指定 `--target Prism` 只构建服务端，不会因此生成全部测试程序。
- **发现测试（discovery）**：CTest 从构建目录收集当前可运行的测试名称；发现出来不代表测试已经运行。
- **运行测试**：CTest 启动已构建的测试程序并检查退出结果。

仓库的 GoogleTest target 使用 `POST_BUILD` discovery，测试清单在构建目标时生成。
因此全量 CTest 不会在 32 路测试执行期间再并发启动大量 `--gtest_list_tests` 子进程；
修改或新增 test target 后必须重新构建该 target，再按当前 CTest 注册名运行。

在仓库根目录配置项目：

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

要构建服务端和默认启用的功能测试目标，构建默认目标，不要只指定 `Prism`：

```powershell
Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
cmake --build build --config Release -j 32
```

`-j` 是构建工具的并发参数；当前仓库规则固定使用 32 路构建与 32 路 CTest，并通过 `Scripts/Guard.ps1` 施加资源门禁。实际执行应遵守[仓库执行与临时产物规范](Standards/Execute.md)，避免构建与压测并行。首次构建可能需要 CMake 下载依赖，耗时会比后续构建长。

构建完成后先看 CTest 当前发现了什么，再选择运行范围：

```powershell
ctest --test-dir build -N
ctest --test-dir build -R 'Configuration|Socks5' --output-on-failure -j 32 --timeout 30
```

第一条只列出测试，不执行测试。第二条中的 `-R` 按测试名称的正则表达式筛选；`--output-on-failure` 只在失败时打印详细输出；`--timeout 30` 限制单个用例的最长运行时间为 30 秒。筛选名称需要以 `ctest -N` 的当前输出为准。

确认改动相关用例通过后，按项目验收要求再运行全量功能测试：

```powershell
ctest --test-dir build --output-on-failure -j 32 -LE 'benchmark|perf|stress|interop'
```

如果 CTest 报告找不到测试程序，先确认你构建的是默认目标、而不是只构建了 `Prism`，并确认 `build/` 是当前源码配置生成的构建目录。不要把旧构建目录里的测试结果当成本次源码的结果。

## 构建

项目使用 CMake 3.23+ 和 C++23。依赖由 CMake FetchContent 管理。首次配置示例：

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

在 Windows PowerShell 中，每次构建前先检查当前时间，并使用当前仓库规定的 `-j 32`：

```powershell
Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
cmake --build build --config Release --target Prism -j 32
```

产物为 `build/src/Prism.exe`（Windows）或 `build/src/Prism`（Linux）。

## 测试

默认启用功能测试。功能测试和组件微基准位于 `Test/Prism/`，性能和压力源码分别位于 `Test/Performance/` 和 `Test/Stress/`。C++ 共用 runner 和 fixture 位于 `Test/TestSupport/`。端到端测量入口、场景矩阵、Go 夹具和自测位于 [Test/Harness](../Test/Harness/README.md)。可先按当前 CTest 注册名筛选：

```powershell
ctest --test-dir build -R 'Configuration|Socks5' --output-on-failure
```

全量 CTest 示例：

```powershell
ctest --test-dir build --output-on-failure -j 32 --timeout 30
```

新增联网测试优先绑定端口 `0` 后读取系统分配的端口。必须使用固定端口的测试要通过
`RESOURCE_LOCK` 或 `RUN_SERIAL` 显式隔离；使用 `AddPrismTest` 时可在 target 和 timeout
之后传入第四个参数 `RUN_SERIAL`，例如
`AddPrismTest(Source.cpp TargetTest 300 RUN_SERIAL)`。组件微基准、吞吐和延迟、压力及外部互操作单独运行。

改动影响的 focused tests 通过后，再执行更大范围回归。CTest discovery 成功不等于测试已运行；构建成功也不等于真实请求、互操作或性能通过。

Reality 线程缓存与 HTTP/3 随机失败回收测试使用链接器的符号包装，当前只在 MinGW 或非 Apple Unix 的 GNU/Clang 构建中注册；其他平台需要单独验证相同的资源释放行为。

GoCmp 参考向量测试遇到非零退出码或输出中的 `FAIL:` 即判为失败。`interop` 标签还包含由独立客户端与服务端驱动的互操作测试。
XHTTP 向量用独立帧读取器验证 6 个流号和 6 种路径长度，逐项核对 SETTINGS、HEADERS 和解码后的 HPACK 字段。

### HTTP/1.1 字段解析属性

[HttpFieldText](../Test/Prism/Protocols/Http/V1/Codec/FieldProp.cpp) 从请求和响应公开入口检查全部 256 个字节、媒体类型的 1,536 种拼写以及十进制长度的上界和溢出。对重复的 `Content-Length`，请求总是拒绝，普通响应要求数值相同，忽略正文分帧的响应记录最后一个值。可在 Release 构建 `HttpForwardResponseTest` 后用 `ctest --test-dir build -C Release -R HttpFieldText --output-on-failure -j 32` 单独复验。

### CTest 运行时路径继承

`ctest --test-dir build -C Release -R PrismTestPath --output-on-failure -j 32` 运行 12 个子进程组合，覆盖两种工具链目录、三种调用者路径长度以及 MinGW 和继承两种规则。MinGW 将实际编译器目录前置，后续路径保留原顺序。常规测试与实验测试共用此设置。 [路径属性](../Test/Prism/CMake/PathProp.cmake)

### 源码包含路径的大小写

在仓库根运行 `node --test Scripts/Tests/ReachTest.mjs` 可单独验证[源码门禁](../Scripts/CheckReach.mjs)。[属性测试](../Scripts/Tests/ReachTest.mjs)枚举引号包含的 C++ 源文件路径，分别改变目录名、文件名和扩展名的大小写。它同时检查相对于调用文件和相对于目标 include 目录的两种查找方式。CI 先运行这些夹具，再检查仓库本身。

### 事件环的形式化检查

模型覆盖串行写入、驱逐、分页，以及按操作 ID 从保留历史还原状态。Z3 4.15.4 检查 35 项证明义务和 3 个可满足反例。受理时间取最后写入的受理事件，当前状态取最后写入的事件。归纳证明覆盖任意有限保留历史，假设遍历与分页取值期间槽位内容稳定。三个反例分别是终态计数随驱逐减少、先完成后受理时状态重新变为已受理，以及槽位复用后旧引用读到另一操作。 [事件环模型](../Test/Prism/Telemetry/Statistics/RingModel.smt2)

构建 `ApplicationRequestPathTest` 后，用 `ctest --test-dir build -C Release -R ApplicationOperations --output-on-failure -j 32` 对照独立的逆向扫描实现。除三步历史外，测试对 4 个 ID 的 24 种排列逐一验证，每种排列含重复受理、旧受理被驱逐、非操作事件和 36 个游标与页长组合。 [操作查询属性](../Test/Prism/Application/Startup/Options/OpProp.cpp)

本地已安装 `z3` 时，在仓库根运行 `z3 -smt2 Test/Prism/Telemetry/Statistics/RingModel.smt2` 即可查看各项结果。使用 CI 的 [Node 校验器](../Test/Prism/Telemetry/Statistics/CheckRing.cjs)时，将 `NODE_PATH` 指向已安装 `z3-solver@4.15.4` 的 `node_modules`，再运行 `node Test/Prism/Telemetry/Statistics/CheckRing.cjs`。

### QUIC CID 登记与短头路由

在相同的 `NODE_PATH` 下，从仓库根运行 `node Test/Prism/Network/Boundary/Datagram/CidModel.cjs`。CI 逐项核对 11 个证明条件，包括重复登记和删除、分配失败后保持计数，以及在 1 至 20 字节间选出最长的精确前缀。模型假设调用串行、集合按约定执行插入和删除。另有一个可满足的反例：表中只有 CID `01` 时，短头 `40 02` 仍找不到路由。

[分类器属性测试](../Test/Prism/Network/Boundary/Datagram/CidProp.cpp)以独立登记表核对真实 C++ 分类器，覆盖增删交错、同长度成员、复制和移后复用。[Z3 模型](../Test/Prism/Network/Boundary/Datagram/CidModel.cjs)

## 可选验收层

| CMake 选项 | 用途 | 默认值 |
| --- | --- | --- |
| `PRISM_BUILD_TESTING` | 配置 Prism 功能测试 | `ON` |
| `PRISM_ENABLE_INTEROP` | 注册外部客户端互操作矩阵，需要 PowerShell | `OFF` |
| `PRISM_ENABLE_BENCHMARK` | 启用组件微基准、吞吐和延迟程序及已接线的实验性能目标 | `OFF` |
| `PRISM_ENABLE_STRESS` | 启用 `Test/Stress` 与已接线的协议压力目标 | `OFF` |
| `PRISM_ENABLE_EXPERIMENT_TESTS` | 启用独立实验测试 | `OFF` |
| `PRISM_ENABLE_COVERAGE` | GCC/Clang 覆盖率编译 | `OFF` |
| `PRISM_ENABLE_ASAN` | GCC/Clang AddressSanitizer | `OFF` |

互操作矩阵由 `Scripts/Interop/RunMatrix.ps1` 驱动；仅打开 CMake 选项不会代替实际运行和结果检查。性能、压力、互操作、Linux 和全量测试应分别记录命令、配置、源码版本、退出码与输出。

启用互操作后，构建 `Prism` 和 `GoTestXhttp`。安装了 Go 和本机 Prism 产物清理入口时，可运行 `ctest --test-dir build -R '^PrismXhttpHalfCloseInterop$' --output-on-failure`。该用例启动真实 Prism，让独立 HTTP/2 客户端在 1、8、64 条 TLS 连接上写完并半关闭，目标在读到 EOF 后才回传校验值。客户端逐流检查完整响应和结束状态，并验证 StreamOne 拒绝同一连接上的额外流。

Windows 上的 `PrismQuicReload_hysteria2`、`PrismQuicReload_tuic` 通过守护器启动真实服务和独立客户端。测试保持第一代的数据报关联，关闭统计后依序发布十个新代次，核对最后一代已写入测试配置，再分别验证旧关联和新连接并请求服务自然停机。

| 测试内容 | 源码目录 | 单独运行 |
| --- | --- | --- |
| 组件耗时和分配次数 | `Test/Prism/Benchmark/` | `ctest --test-dir build -L '^benchmark$'` |
| 吞吐、延迟和资源消耗 | `Test/Performance/` | `ctest --test-dir build -L '^perf$'` |
| 并发负载、关闭和恢复 | `Test/Stress/` | `ctest --test-dir build -L '^stress$'` |

`PRISM_ENABLE_BENCHMARK` 启用组件微基准与性能目标。`SingMuxFirstResponsePerf` 随功能测试配置。协议性能源码放在 `Test/Performance/Protocol/<Name>/`，由各协议的 CMake 注册。需要分配计数的 Mux 目标从 `Test/TestSupport/Benchmark/` 编译共用探针。

`MuxAccept` 用真实 Smux 和 Yamux OPEN 帧检查并发接入。每种协议均覆盖 1 至 4 个等待者和从零到等待者数量的开流数。交付的流 ID 集合须与 OPEN 完全一致，会话关闭后剩余等待者须全部返回空句柄。

[接流模型](../Test/Prism/Protocols/Mux/Mux/AcceptModel.cjs)穷举 0 至 4 个调用者的执行次序，覆盖 OPEN 先到、通知合并、其他调用者先取走流和关闭后的再次接流。模型假设会话在同一执行器上串行推进，OPEN 合法且各有唯一 ID，所有预期流均交付后才关闭。它检查 FIFO 交付和每个等待者的终态，并分别重放等待前重置通道、关闭时仅唤醒一个等待者的反例。显式取消、载体提前断开和执行器停机另行测试。

`TransferMux.LaneCompletions` 用两种分片、1/2/4 条流、正反启动顺序和两种服务端启动时机检查 24 种组合。每条流须交付全部回显、观察双向 EOF、完成排空，并向协调者发送恰好一次结束通知。`Perf_TransferPerfMux` 单独运行每条流 64 MiB、7 字节分片的五轮性能负载。

[收尾模型](../Test/Performance/Transfer/LaneJoin.cjs)枚举实际启动 0 到 4 条流时，协调者最早可能收到的通知顺序。模型假设完成通道按 FIFO 交付，容量至少等于已启动流数，每条流最终执行一次完成回调。异常可以跳过协程末尾。仓库根运行 `node Test/Performance/Transfer/LaneJoin.cjs` 会检查每次收齐通知时所有流都已完成，并重放旧双发送者的两流反例。网络进度和调度公平性由真实负载另行检验。

`MuxPerf` 覆盖 Smux 和 Yamux；H2Mux 使用 `MuxRealRootMatrix` 中的真实 Mux root 与 HTTP/2 会话测量吞吐和分块往返延迟。历史上名为 `H2muxTransfer100MB` 和 `H2muxThroughputLatency` 的结果来自未接入生产的旧帧实现，不能代表生产 H2Mux，也不能与当前入口混合比较。

`BenchPrismThroughput` 逐块写入并读回固定载荷；只有读回内容一致的完整块计入有效字节和延迟样本，错误结果保留实际读写量。每块开始前初始化接收缓冲，单块延迟在读回完成时停止计时；吞吐的总耗时包含逐块初始化和校验。输出中的 Mbps 使用每秒百万比特，MiB/s 使用每秒 1,048,576 字节，`1 MiB/s = 8.388608 Mbps`。更改校验或计时口径后，受影响的对照两臂须使用同一 runner 重新测量；其他性能入口按各自的测量合同解释。

`PRISM_ENABLE_STRESS` 启用压力目标，CTest 串行执行这些用例。功能、微基准、性能和压力的 GoogleTest 目标分别用 `AddPrismTest`、`AddPrismBenchmarkTest`、`AddPrismPerfTest` 和 `AddPrismStressTest` 注册。`Test/Experiments/Prism/Performance/` 由实验选项控制。

性能和压力源码由 `Test/CMakeLists.txt` 登记。CMake 的二进制子目录分别为 `build/Test/Prism/Performance/` 和 `build/Test/Prism/Stress/`，GoogleTest 可执行文件目录由测试 helper 设定。

默认功能验收包含 `MuxRootWake`、`MuxRootLifecycle` 和 `Http3RequestLifecycle.SequentialReuse`。HTTP/3 顺序复用在同一环回 QUIC 连接上校验 64 次请求，并收齐最后一次响应和关闭回执。

`Test/Prism/Integration/Matrix/RunMihomo.ps1`、`MihomoUdp.ps1` 和 `MihomoQuic.ps1` 是手动本机入口，目前没有注册为 CTest 用例，也不由 `RunMatrix.ps1` 调用。它们要求 Windows 上的 PowerShell 7.4 或更新版本；Windows PowerShell 5.1 和 PowerShell 7.0–7.3 不支持这些脚本使用的 `Start-Process -Environment` 参数。

实跑前可先执行 `Test/Prism/Integration/Matrix/RunnerTest.ps1 -StaticOnly` 与
`Test/Prism/Integration/Matrix/QuicTest.ps1`。前者校验 runner
的回环、随机端口、NoProxy、controller 证据与受控清理约束，后者只使用合成结果验证
QUIC 契约正反例；两者都不启动 Mihomo、Prism 或网络服务。

混合矩阵的独立实跑入口为
`Test/Prism/Integration/Matrix/RunMixed.ps1`。它读取仓库根目录的
`Matrix.json` 和 `Client.yaml`，并通过 `-MihomoExecutable`
指定本机 Mihomo 程序。运行前确认脚本帮助中的参数，并将 `-CaseDirectory` 设为短标签：

```powershell
$env:PRISM_MIHOMO = '<本机 mihomo.exe 的完整路径>'
pwsh -File .\Test\Prism\Integration\Matrix\RunMixed.ps1 `
    -PrismTemplate .\Matrix.json `
    -MihomoTemplate .\Client.yaml `
    -CaseDirectory mixed-smoke `
    -MihomoExecutable $env:PRISM_MIHOMO
```

runner 固定在 `H:\` 根目录创建 `PrismInteropResults-<token>-<label>`；当前脚本没有结果根目录参数。没有本地 H 盘的贡献者不能按下面命令直接运行，需要先准备该目录或另行修改 runner 实现。

每次运行会创建唯一的 `PrismInteropResults-<token>-<label>` 目录，
使用 `127.0.0.1`、随机端口和独立 controller。TCP、UDP、QUIC 专项入口仍分别使用三个
`RunCurrentMihomo*Case.ps1`，QUIC 入口只接受两个已固定的仓库内协议模板。
四个入口的端口参数均可用 `0`（默认值）请求自动分配；显式传入的正整数保持调用者选择。
runner 会核对 Prism 与 Mihomo 的凭据、受控 SNI/Servername，并让 Hysteria2 的
`Quic.Alpn` 与 Mihomo outbound 的 `alpn` 完全一致。

这些 runner 的 `-CaseDirectory` 参数接收由字母、数字、点、下划线和连字符组成的短标签，例如 `tcp-smoke`，不接收文件系统路径。每次运行都会在 `H:\` 根目录下创建新的 `PrismInteropResults-<GUID>-<标签>` 私有结果目录；目录 ACL 只授予当前用户、SYSTEM 和 Administrators。模板、证书、私钥和可执行文件必须解析为本地固定磁盘上的普通文件，不能经过 UNC、映射网络驱动器或 reparse point。完整完成的运行才写出 `results.json`；确认受管进程退出后，脚本会脱敏并保留日志。未完成的尝试可能没有 `results.json`；若无法确认进程已退出，活动日志和相关配置会保留，并将清理标记为失败。模板文件保持只读。

QUIC 响应正文只暂存在该 case 的 `target-root` 中，正常清理时随目录删除。QUIC Mihomo 用例只有在请求收到 HTTP 200、响应正文逐字节匹配本地 target fixture，并观察到 Prism 对应协议的服务端成功日志后才通过。
