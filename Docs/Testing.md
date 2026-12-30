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
cmake --build build --config Release -j 32
```

`-j` 是构建工具的并发参数；当前仓库规则固定使用 32 路构建与 32 路 CTest。实际执行应遵守[仓库执行与临时产物规范](Standards/Execute.md)，避免构建与压测并行。首次构建可能需要 CMake 下载依赖，耗时会比后续构建长。

构建完成后先看 CTest 当前发现了什么，再选择运行范围：

```powershell
ctest --test-dir build -N
ctest --test-dir build -R 'PropertyTest' --output-on-failure -j 32 --timeout 30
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

在 Windows PowerShell 中，使用当前仓库规定的 `-j 32` 构建 `Prism`：

```powershell
cmake --build build --config Release --target Prism -j 32
```

Windows 产物为 `build/src/Prism.exe`，Linux 为 `build/src/Prism`，macOS 为 `build/bin/Prism`。直接启动时从可执行文件所在目录读取 `Prism.json`。

Windows CI 使用 MSYS2 UCRT64，Linux CI 使用 GCC 14（CI 当前仅构建与发布 Windows 和 Linux 平台）。如需在 macOS 本地构建，使用 GCC 14 和 libstdc++ 以支持原子智能指针，配置时为 CMake 传入 `-DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14`。

## 测试

默认启用功能测试与性能/微基准目标。属性与回归测试位于 `Test/Property/`，组件微基准与协议性能注册入口位于 `Test/Prism/Benchmark/` 和 `Test/Prism/Protocols/`，端到端吞吐与延迟性能源码位于 `Test/Performance/`。C++ 共用 runner、mock 客户端、benchmark 探针与 fixture 位于 `Test/TestSupport/`。可先按当前 CTest 注册名筛选：

```powershell
ctest --test-dir build -R 'PropertyTest' --output-on-failure
```

全量 CTest 示例：

```powershell
ctest --test-dir build --output-on-failure -j 32 --timeout 30
```

新增联网测试优先绑定端口 `0` 后读取系统分配的端口。必须使用固定端口的测试要通过
`RESOURCE_LOCK` 或 `RUN_SERIAL` 显式隔离；使用 `AddPrismTest` 时可在 target 和 timeout
之后传入第四个参数 `RUN_SERIAL`，例如
`AddPrismTest(Source.cpp TargetTest 300 RUN_SERIAL)`。组件微基准、吞吐和延迟测试通过 CTest 标签单独运行。

改动影响的 focused tests 通过后，再执行更大范围回归。CTest discovery 成功不等于测试已运行；构建成功也不等于真实请求、互操作或性能通过。

### 资源回收与 DNS 对照

`OperationsAdminAuth.ApplicationBindsLoopbackAndDrainsWithManagementEnabled` 用临时配置启动应用，检查 TCP、UDP、管理端口、未登录请求和重复停机。业务配置要求非零端口，测试先通过系统分配临时回环端口，再将端口交给应用。管理端口直接绑定端口 0。该用例只在本机运行。

`QuicNetPropertyTest.QuicPostQuantumFragmentedAndPerProtocolAccounting` 用单调时钟参数直接检查入口注册表的过期回收、同一标识重用和两组分片交错完成。测试不依赖实际等待五秒，也不测量应用维护线程的调度延迟。

`GovernPropertyTest.F18DialerStrictDeadlineTimeoutClosesSocket` 通过候选连接函数等待拨号器发出取消，核对超时类别、取消回执和套接字关闭。`DialerLatencyPerf.SingleCandidate` 在候选连接函数中实际连接回环监听端口。两项均未验证 strand 上无自定义连接函数的单地址直连超时。

`RecoveryPropertyTest.DnsSingleReceiveClosesSocketBeforeReturning` 保留传输对象并读取套接字状态，覆盖正常接收和接收前已到期。`RecoveryPropertyTest.DnsTruncatedDatagramFallsBackToTcp` 让测试上游在同一个动态端口提供回环 UDP 和 TCP，检查截断后从 TCP 得到的地址。端口可重绑不能单独证明原套接字已关闭。

构建 `DnsPerf` 后可用 `ctest --test-dir build -N -V -R '^Perf_Dns$'` 确认程序位置。运行该程序并传入 `--coalescer-cancel` 可单独检查轮次取消与线程退出，传入 `--coalescer-compare` 可按一、二、四个解析器实例各运行五轮。对照时使用相同的测试程序源码和编译选项，核对轨迹标识、每轮查询和响应数、采样器状态及进程退出码。分配计数包含测量窗口内的本机测试服务和观测开销，不等于生产进程常驻内存。每轮的延迟分位数针对一组同名查询和一次独立查询的组合耗时。

每组单独汇总启动、预热、测量和停止结果。失败会中止该组后续轮次并标为 `valid=no`，进程最终返回非零。无效组不计算耗时分位数，完整对照应保留失败记录并另行复测。

### 属性测试（Test/Property/）

[属性测试清单](../Test/Property/CMakeLists.txt) 将历史缺陷与关键边界条件收敛为快速、确定性的随机属性检查，默认随 `PRISM_BUILD_TESTING=ON` 注册以下 GoogleTest 目标。

| 目标 | 源码 | 覆盖范围 |
| --- | --- | --- |
| `CryptoPropertyTest` | [`CryptoProp.cpp`](../Test/Property/CryptoProp.cpp) | AEAD 加解密与篡改/移动、重放过滤器两代轮转与 64 分片并发、Reality SessionId 时间戳窗口与 AAD、WebSocket Accept 与掩码对合 |
| `ProtocolCodecPropertyTest` | [`ProtocolCodecProp.cpp`](../Test/Property/ProtocolCodecProp.cpp) | VMess 认证头、Shadowsocks 2022 分段/填充/批量解密、Trojan 缓冲握手与分段、Hysteria2 流水线首部、TrustTunnel 数据报分帧、Restls 基础哈希与篡改拒绝 |
| `TransportPropertyTest` | [`TransportProp.cpp`](../Test/Property/TransportProp.cpp) | TLS ClientHello 扩展与 fuzz 安全、ReplayIo 取消与回退、ProbeBuf 携带 EOF 保留字节、XHTTP 预绑定写队列上限与结束顺序、PrefixRelay 流前缀与尾部、ByteStream 同步快路径等价性 |
| `LifecyclePropertyTest` | [`LifecycleProp.cpp`](../Test/Property/LifecycleProp.cpp) | SessionRegistry 分片并发、IoActivity 位图槽位饱和与排空、Strand SOO、DNS LRU 缓存与规则引擎、BytePool 多线程零泄漏、FastAllocator 多线程完整性 |
| `RecoveryPropertyTest` | [`RecoveryProp.cpp`](../Test/Property/RecoveryProp.cpp) | 失败停机保活、H2Mux 读复位和写失败、QUIC 半关闭和空数据报通道、协议别名计数、EDNS 记录数、慢上游取消、Restls 拒绝原因、空闲回收和日志额度 |
| `ConcurrencyPropertyTest` | [`ConcurrencyProp.cpp`](../Test/Property/ConcurrencyProp.cpp) | LeasePool 64 槽并发、RateGate 无时钟反转、CloseStore 64 分片线性化、SerialIoExecutor、GenPublish、FutexSpinMutex 与 PrepAction 无丢失唤醒 |
| `RecognitionPropertyTest` | [`RecognitionProp.cpp`](../Test/Property/RecognitionProp.cpp) | 零拷贝 ClientHello 视图与扁平路由、SIMD/SWAR 协议门控、单端口全协议快速分类与防死锁、RFC 9001 QUIC Initial 提取与单端口多 QUIC 分流 |
| `CompositePropertyTest` | [`CompositeProp.cpp`](../Test/Property/CompositeProp.cpp) | MuxProvider `Auto` 多模式协商、PeelChain 多层代理嵌套零拷贝剥离与 LIFO 排空、密码学证据优先于 SOCKS5 `0x05` 碰撞 |
| `SecurityPropertyTest` | [`SecurityProp.cpp`](../Test/Property/SecurityProp.cpp) | 出站地址策略、认证限流、管理接口和配置校验 |
| `PublicNetPropertyTest` | [`PublicNetProp.cpp`](../Test/Property/PublicNetProp.cpp) | 公网与回环真实监听/接入路径、连接边界和错误传播 |
| `QuicNetPropertyTest` | [`QuicNetProp.cpp`](../Test/Property/QuicNetProp.cpp) | QUIC 多协议入口分流、多包 Initial 重组、过期回收与连接生命周期 |
| `AuditPropertyTest` | [`AuditProp.cpp`](../Test/Property/AuditProp.cpp) | 配置审计、账户额度账本、管理接口权限与统计快照一致性 |
| `GovernPropertyTest` | [`GovernProp.cpp`](../Test/Property/GovernProp.cpp) | 拨号严格截止时间、连接治理、取消收敛与统计归集边界 |
| `AuditCorePropertyTest` | [`AuditCoreProp.cpp`](../Test/Property/AuditCoreProp.cpp) | 存储执行域与空串绑定、身份回滚、回环 `/8` 归一化、异步 scrypt、超时轮、任务注册表并发、RFC 6890 过滤、脱敏、文件事务与配置校验 |
| `AuditProtoPropertyTest` | [`AuditProtoProp.cpp`](../Test/Property/AuditProtoProp.cpp) | VMess nonce 耗尽、防重放满容 fail-closed、HTTP/1.1 与 HTTP/2 限流上限、XHTTP Split 写队列排空、内层探测预算、DNS TTL 钳位与 QUIC Initial 分片准入 |

单端口识别的属性测试在 ASan 下也断言短包判定和重复分类结果。纳秒级时延阈值在常规构建中检查。

### 源码包含路径的大小写

在仓库根运行 `node --test Scripts/Architecture/Tests/VerifyReachability.mjs` 可单独验证[源码门禁](../Scripts/Architecture/Reachability.mjs)。[属性测试](../Scripts/Architecture/Tests/VerifyReachability.mjs)枚举引号包含的 C++ 源文件路径，分别改变目录名、文件名和扩展名的大小写。它同时检查相对于调用文件和相对于目标 include 目录的两种查找方式。CI 先运行这些夹具，再检查仓库本身。

## 可选验收层

| CMake 选项 | 用途 | 默认值 |
| --- | --- | --- |
| `PRISM_BUILD_TESTING` | 配置 Prism 测试树 | `ON` |
| `PRISM_ENABLE_BENCHMARK` | 启用组件微基准、吞吐和延迟性能目标 | `ON` |
| `PRISM_ENABLE_STRESS` | 预留压力测试开关（当前未连接目标） | `OFF` |
| `PRISM_ENABLE_INTEROP` | 预留外部互操作开关（当前未连接目标） | `OFF` |
| `PRISM_ENABLE_COVERAGE` | GCC/Clang 覆盖率编译 | `OFF` |
| `PRISM_ENABLE_ASAN` | GCC/Clang AddressSanitizer | `OFF` |

仅打开 CMake 选项不会代替实际运行和结果检查。性能、互操作、Linux 和全量测试应分别记录命令、配置、源码版本、退出码与输出。

| 测试内容 | 源码目录 | 单独运行 |
| --- | --- | --- |
| 确定性随机属性测试 | `Test/Property/` | `ctest --test-dir build -R 'PropertyTest'` |
| 组件耗时和分配次数 | `Test/Prism/Benchmark/` | `ctest --test-dir build -L '^benchmark$'` |
| 吞吐、延迟和资源消耗 | `Test/Performance/` | `ctest --test-dir build -L '^perf$'` |

`PRISM_ENABLE_BENCHMARK` 默认为 `ON`，启用 `Test/Prism/Benchmark/`、`Test/Performance/` 以及 `Test/Prism/Protocols/` 下挂载的性能与微基准目标。`SingMuxFirstResponsePerf` 由 `Test/Prism/Protocols/Multiplex/CMakeLists.txt` 无条件注册。协议性能源码放在 `Test/Performance/Protocol/`，由对应协议的 `Test/Prism/Protocols/` CMake 注册；需要分配计数的目标从 `Test/TestSupport/Benchmark/` 编译共用探针。

`TransferMux.LaneCompletions` 用两种分片（含 7 字节和 257 字节）、1/2/4 条流、正反启动顺序和两种服务端启动时机检查 24 种组合。每条流须交付全部回显、观察双向 EOF、完成排空，并向协调者发送恰好一次结束通知。`Perf_TransferPerfMux` 单独运行每条流 64 MiB、16 KiB 分片的五轮性能负载。

`Perf_ProtocolTransferBench` 检查所有轮次的完成状态、传输字节、哈希和普通及对齐分配采样。报告中的短 I/O 次数取决于实际读取分段。`ProtocolTransferBench.Series` 用固定样本验证完整 I/O、短 I/O、哈希不一致和分配记录缺失时的判定。

`MuxPerf` 覆盖 Smux 和 Yamux；H2Mux 使用 `MuxRealRootMatrix` 中的真实 Mux root 与 HTTP/2 会话测量吞吐和分块往返延迟。历史上名为 `H2muxTransfer100MB` 和 `H2muxThroughputLatency` 的结果来自未接入生产的旧帧实现，不能代表生产 H2Mux，也不能与当前入口混合比较。

`BenchPrismThroughput` 逐块写入并读回固定载荷；只有读回内容一致的完整块计入有效字节和延迟样本，错误结果保留实际读写量。每块开始前初始化接收缓冲，单块延迟在读回完成时停止计时；吞吐的总耗时包含逐块初始化和校验。输出中的 Mbps 使用每秒百万比特，MiB/s 使用每秒 1,048,576 字节，`1 MiB/s = 8.388608 Mbps`。更改校验或计时口径后，受影响的对照两臂须使用同一 runner 重新测量；其他性能入口按各自的测量合同解释。

功能/属性、微基准和性能的 GoogleTest 目标分别用 `AddPrismTest`、`AddPrismBenchmarkTest` 和 `AddPrismPerfTest` 注册。`Test/CMakeLists.txt` 将 `Test/Performance/` 挂载到二进制子目录 `build/Test/Prism/Performance/`，GoogleTest 可执行文件目录由 `Test/CMakeLists.txt` 中的测试 helper 设定。

## 参考性能基准记录（2026-12-08）

以下结果在无构建并发干扰的串行执行下测得：

- **CPU**：Intel Core i9-13900K（24 核 32 线程）
- **内存**：64 GB（可用 63.7 GB）
- **系统**：Windows 11 专业版（10.0.26300）
- **编译器与构建**：MSYS2 GCC 16.1.0（C++23，`Release`）

| 基准目标 | 测量边界 | 实测吞吐 / 耗时 | 延迟 / 备注 |
| --- | --- | --- | --- |
| `VlessClientServerPerf` | 进程内流传输 | 3,304.2 MiB/s（27,717.3 Mbps） | p50 0.012 ms / p99 0.016 ms |
| `TrojanClientServerPerf` | 进程内流传输 | 3,256.6 MiB/s（27,318.6 Mbps） | p50 0.012 ms / p99 0.017 ms |
| `Hysteria2ClientServerPerf` | 协议流封装（64 MiB） | 2,717.7 MiB/s（22,797.4 Mbps） | p50 0.015 ms / p99 0.020 ms |
| `TuicClientServerPerf` | 协议流封装 | 2,701.4 MiB/s（22,661.0 Mbps） | p50 0.015 ms / p99 0.041 ms |
| `Ss2022ClientServerPerf` | 进程内 AEAD 流 | 1,290.2 MiB/s（10,822.8 Mbps） | p50 0.016 ms / p99 0.020 ms |
| `VmessClientServerPerf` | 进程内 AEAD 流 | 945.6 MiB/s（7,932.1 Mbps） | p50 0.018 ms / p99 0.026 ms |
| `MuxPerf`（Yamux） | 多路复用单根吞吐 | 823.4 MiB/s（6,907.5 Mbps） | p50 0.069 ms / p99 0.138 ms |
| `H2MuxMultiStreamPerf` | 64 MiB 下载（1 流 / 4 流） | 670.8 / 612.8 MiB/s | 单流间隔 p50 0.026 ms / p99 0.033 ms |
| `MuxPerf`（Smux） | 多路复用单根吞吐 | 448.6 MiB/s（3,762.9 Mbps） | p50 0.125 ms / p99 0.217 ms |
| `RealityRecordBulkPerf` | 真实环回 TLS 1 GiB Echo | 420.0 MiB/s | p95 0.040 ms / p99 0.047 ms |
| `WsStreamBulkPerf` | 真实环回 TLS 2 GiB Echo | 150.2 MiB/s | p95 0.685 ms / p99 1.110 ms，全流程 1 次堆分配 |
| `Perf_CompactPathBenchmark` | 异步日志 `CompactHuman` 128 B × 100k | 平均 1.29 µs/条（约 77.5 万条/秒） | 0 次堆分配/条，0 丢弃 |

复现命令示例：

```powershell
ctest --test-dir build -V -R '^Perf_CompactPathBenchmark$' -j 1
.\build\tests\VlessClientServerPerf.exe
.\build\tests\Ss2022ClientServerPerf.exe
.\build\tests\RealityRecordBulkPerf.exe
.\build\tests\H2MuxMultiStreamPerf.exe --gtest_filter='H2MuxMultiStreamPerf.Download1:H2MuxMultiStreamPerf.Download4'
```
