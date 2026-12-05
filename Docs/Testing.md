# 构建与测试

## 第一次编译和运行测试

如果你只想构建 Prism 服务端并试用 SOCKS5 示例，请按[快速开始](Tutorial/Start.md)操作。本页讲的是开发者如何编译功能测试并运行 CTest。

下面几个名词的区别是：

- **配置（configure）**：CMake 读取项目，检查编译器和依赖，并生成本机的构建文件。
- **构建（build）**：编译源码并生成可执行文件。指定 `--target Prism` 只构建服务端，不会因此生成全部测试程序。
- **发现测试（discovery）**：CTest 从构建目录收集当前可运行的测试名称；发现出来不代表测试已经运行。
- **运行测试**：CTest 启动已构建的测试程序并检查退出结果。

仓库的 GoogleTest target 使用 `POST_BUILD` discovery，测试清单在构建目标时生成。
因此全量 CTest 不会在 16 路测试执行期间再并发启动大量 `--gtest_list_tests` 子进程；
修改或新增 test target 后必须重新构建该 target，再按当前 CTest 注册名运行。

在仓库根目录配置项目：

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

要构建服务端和默认启用的功能测试目标，构建默认目标，不要只指定 `Prism`：

```powershell
Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
cmake --build build --config Release -j 16
```

`-j` 是构建工具的并发参数；当前仓库规则固定使用 16 路构建与 16 路 CTest，并通过 `Scripts/Guard.ps1` 施加资源门禁。实际执行应遵守[仓库执行与临时产物规范](Standards/Execute.md)，避免构建与压测并行。首次构建可能需要 CMake 下载依赖，耗时会比后续构建长。

构建完成后先看 CTest 当前发现了什么，再选择运行范围：

```powershell
ctest --test-dir build -N
ctest --test-dir build -R 'Configuration|Socks5' --output-on-failure -j 16 --timeout 30
```

第一条只列出测试，不执行测试。第二条中的 `-R` 按测试名称的正则表达式筛选；`--output-on-failure` 只在失败时打印详细输出；`--timeout 30` 限制单个用例的最长运行时间为 30 秒。筛选名称需要以 `ctest -N` 的当前输出为准。

确认改动相关用例通过后，按项目验收要求再运行全量功能测试：

```powershell
ctest --test-dir build --output-on-failure -j 16 -LE 'benchmark|perf|stress|interop'
```

如果 CTest 报告找不到测试程序，先确认你构建的是默认目标、而不是只构建了 `Prism`，并确认 `build/` 是当前源码配置生成的构建目录。不要把旧构建目录里的测试结果当成本次源码的结果。

## 构建

项目使用 CMake 3.23+ 和 C++23。依赖由 CMake FetchContent 管理。首次配置示例：

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

在 Windows PowerShell 中，每次构建前先检查当前时间，并使用当前仓库规定的 `-j 16`：

```powershell
Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
cmake --build build --config Release --target Prism -j 16
```

产物为 `build/src/Prism.exe`（Windows）或 `build/src/Prism`（Linux）。

## 测试

默认启用功能测试。功能测试和组件微基准位于 `Test/Prism/`，性能和压力源码分别位于 `Test/Performance/` 和 `Test/Stress/`。C++ 共用 runner 和 fixture 位于 `Test/TestSupport/`。端到端测量入口、场景矩阵、Go 夹具和自测位于 [Test/Harness](../Test/Harness/README.md)。可先按当前 CTest 注册名筛选：

```powershell
ctest --test-dir build -R 'Configuration|Socks5' --output-on-failure
```

全量 CTest 示例：

```powershell
ctest --test-dir build --output-on-failure -j 16 --timeout 30
```

新增联网测试优先绑定端口 `0` 后读取系统分配的端口。必须使用固定端口的测试要通过
`RESOURCE_LOCK` 或 `RUN_SERIAL` 显式隔离；使用 `AddPrismTest` 时可在 target 和 timeout
之后传入第四个参数 `RUN_SERIAL`，例如
`AddPrismTest(Source.cpp TargetTest 300 RUN_SERIAL)`。组件微基准、吞吐和延迟、压力及外部互操作单独运行。

改动影响的 focused tests 通过后，再执行更大范围回归。CTest discovery 成功不等于测试已运行；构建成功也不等于真实请求、互操作或性能通过。

Reality 线程缓存与 HTTP/3 随机失败回收测试使用链接器的符号包装，当前只在 MinGW 或非 Apple Unix 的 GNU/Clang 构建中注册；其他平台需要单独验证相同的资源释放行为。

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
