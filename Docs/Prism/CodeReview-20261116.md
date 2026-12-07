# Prism 改动代码审查报告（2026-11-16）

<!-- pathcheck:historical=2026-11-16 的静态审查快照，坐标为当时工作树 -->

## 审查范围与方法

- **分支**：`codex/prism-header-boundaries`；基线提交 `df06b61c`（`chore: checkpoint before performance refactor`）。
- **改动规模**：相对 HEAD 530 个已跟踪文件变更（+39,024 / −15,621），另有 201 个未跟踪新文件；主题为 Transport 数据面重写 + 头文件边界重构。
- **方式**：四个领域并行只读审查（核心 C++ / 架构与模块边界 / 测试质量 / 脚本与文档），并实际运行只读门禁脚本佐证。机械项（行数门禁、CMake 登记、反模式扫描）由主审独立复核。
- **验收边界**：本次为**静态审查 + 只读脚本验证**。未运行构建、CTest、真实互操作请求或性能测试；任何一层的结论都不能替代下一层。以下"缺陷"均为源码/脚本层面可确证的问题，运行时行为需实测。

## 总体结论

改动工程质量整体很高，重构方向正确：Transport 数据面建立了严格的单 strand 串行、取消槽传播、预约—排空—唯一关闭者模型，跨 `co_await` 的 span/引用基本绑定到 coroutine 帧或 owner 持有的租约；异步测试正确采用项目 `co_spawn` + `io_context.run()`，未发现删断言凑通过。核心 C++ 生产代码**未发现可确证的确定性 bug**。

问题集中在**「落地完整性」而非「代码正确性」**：一批已写好但未接入编译的实现、未注册的测试、被本次改动推过行数门禁的文件，以及若干文档/脚本细节。这些不影响当前构建（因为未完成部分无人调用），但会形成潜伏的破损契约与死代码。

**统计**：高 3 项、中 4 项、低 2 项（均为确定性）；需人工确认疑点 10 项。

---

## 一、高（确定性，建议优先处理）

### H1. 三个新增生产 `.cpp` 未登记进任何 CMake target
- **位置**：`Src/Prism/Transport/AeadByteStream.cpp`（384 行）、`QuicByteStream.cpp`（313 行）、`TlsByteStream.cpp`（165 行）。
- **证据**：三者均为未跟踪新文件；`Src/Prism/Transport/CMakeLists.txt:3-8` 的 `PrismByteStream` SOURCES 仅列 5 个旧 `.cpp`，`:10,14,17` 只把对应 `.hpp` 登记为 HEADERS。`PrismTargets.cmake:46-70` 的 `PrismAddStaticTarget` 是 `add_library(... STATIC ${ARG_SOURCES})` 显式列表、无 glob；全仓 CMake 对这三个文件名零引用。`CheckPrismReachability` 报 `diskUnregistered: 3`；现有构建产物 `PrismByteStream.dir/cmake_clean.cmake` 只含 5 个旧对象。
- **影响判定**：三个类共约 34 个非内联方法（如 `AeadByteStream::ReadSome`、`TlsByteStream::Create`）有完整实现。词边界检索确认当前无任何编译单元实例化它们，故**暂不产生链接失败**；但头文件已通过 `FILE_SET public_headers` 对外导出，今后任何调用者 include 并调用即链接失败。生产侧实际仍用 `Reliable::RelayStream` 等嵌套类，新适配器未被采纳。属"实现未接入编译的 WIP 泄漏 + 潜伏破损公共契约"。
- **建议**：二选一——(a) 将三者加入 `PrismByteStream` SOURCES，同时消除 H2 的协议反向依赖并补调用方与测试；(b) 接入完成前不要把这 3 个头登记为公共头。

### H2. `Transport` 反向依赖具体协议装配 `Protocols/Quic`
- **位置**：`Src/Prism/Transport/QuicByteStream.cpp:2-3`（`#include <Prism/Protocols/Quic/Datagram/Adapter.hpp>`、`StreamAdapter.hpp>`）；`Include/Prism/Transport/QuicByteStream.hpp:10-14`（前向声明 `Prism::Quic::StreamProvider` / `DatagramProvider`）。
- **证据**：`CheckPrismConventions` 报 `includeDirection: 2` + `forwardDeclCoupling: 1`，精确指向这两个新增文件；违反 AGENTS.md 依赖方向要求与 `Src/Prism/CMake/PrismBoundary.cmake:196-197`（`PrismByteStream` 仅允许 `PrismFoundation PrismIoContracts`，不含任何 Protocol target）。若按 H1 补登记，CMake target 边界表也会拒绝。
- **建议**：把 QUIC 适配器移到 `Protocols/Quic/`（provider owner 侧），或在 `Contract/Io` 定义中性 provider 接口让 Transport 只依赖契约。不要靠 INTERFACE 传递或作用域 include 掩盖。

### H3. 新增测试 `RetirementPostRaceTest.cpp` 未注册 CMake，永不运行
- **位置**：`Test/Prism/Net/Relay/RetirementPostRaceTest.cpp`（731 行，未跟踪）。
- **证据**：含 `TEST(RelaySessionRetirementPostRace, StaleFailureMustNotReleaseQueuedRetry)`；全仓 CMake 无该文件引用；同目录其它 Relay 测试在 `Test/Prism/Net/CMakeLists.txt:69-75` 通过 `target_sources` 注册，唯独缺它。项目自身可达性证据 `Scripts/Performance/T124NativeFinPermitIsolation-20261115-evidence/reachability-summary.txt:28` 已记录 `unregisteredTestSources`。82 个新增测试 `.cpp` 中仅此一个未注册。
- **影响**：覆盖本次 `Relay.cpp` 重写高变化区（退休 owner 的同步投递拒绝竞态）的测试代码存在但从未执行。
- **建议**：测试注释称"须由外部 guard 在独立进程中运行"，但当前无任何 guard/target 注册它。若保留则建专用 target + guard 使其真正运行；否则删除孤立文件。

---

## 二、中（确定性违规）

### M1. 两个公共生产头在本次改动中越过 600 行上限
| 文件 | HEAD | 当前 | 证据 |
|---|---|---|---|
| `Include/Prism/Protocols/Common/Packet/Relay/Pump.hpp` | 598 | 622 | `CheckPrismContracts.ps1:73`、reachability `oversize.production` |
| `Include/Prism/Protocols/Trojan/Session/Conn.hpp` | 597 | 621 | 同上 |

（`Include/Prism/Protocols/Mux/Stream/State.hpp` 625 行为 HEAD 基线未变，不计入本次。）
**建议**：按状态机/契约拆分，或明确记录豁免；不要放宽门禁。

### M2. 14 个 TrafficBoundary 夹具文件名触发 PascalCase 门禁
- **位置**：`Test/Prism/CMake/Fixtures/TrafficBoundary/` 下 `*.header.txt` / `*.implementation.txt`（如 `Valid.header.txt`），整个 `Test/Prism/CMake/` 为新增目录。
- **证据**：`CheckPrismContracts.ps1:145` 逐条报"文件名未使用 PascalCase"，贡献门禁失败 40 项中的 14 项。
- **建议**：改用 PascalCase（如 `ValidHeader.txt`），或对该 Fixtures 目录登记白名单；否则全套门禁无法变绿。

### M3. 6 个测试 CPP 超过 800 行上限
| 文件 | 当前行 | 性质 |
|---|---|---|
| `Test/Prism/Protocols/Quic/Performance/NativeHysteria2Perf.cpp` | 1074 | 未跟踪新增（需确认 Performance 目录是否豁免） |
| `Test/Prism/Runtime/Session/RegistryTest.cpp` | 980 | 本次 777→980（+274/−71） |
| `Test/Prism/Protocols/Quic/Connection/OwnershipTest.cpp` | 877 | 本次 598→877（+368/−89） |
| `Test/Prism/Protocols/Quic/Connection/LifecycleFailureTest.cpp` | 819 | 未跟踪新增 |
| `Test/Prism/Integration/Session/Mux/ProviderConfigTest.cpp` | 812 | 本次 800→812 |
| `Test/Prism/Integration/Session/Admission/AcceptPathTest.cpp` | 801 | 本次 800→801，仅净增 1 行（边界） |

**建议**：按 owner/状态机拆分，或确认豁免规则；禁止放宽规则达标。

### M4. `PrismTrafficBoundary.cmake` 词法门禁存在已知误报/漏报，且已接入 CTest 硬门禁
- **位置**：`Test/Prism/CMake/PrismTrafficBoundary.cmake:25`（forbidden 匹配发生在 `:32-37` 注释/字符串剥离之前）。
- **证据**：自检 `PrismTrafficBoundarySelfTest.cmake:71,74,84` 明确把以下固化"预期"：`CommentFalsePositive.header.txt` 注释含 `std::mutex` → 期望 FAIL（误报）；`StringFalseNegative.header.txt` raw string 里的 `bounded_push` → 期望 PASS（字符串可伪造合规）；`ImplementationLockBlindSpot.implementation.txt` 实现侧真实 `std::mutex` → 期望 PASS（漏检）。该检查经 `Test/CMakeLists.txt:216` 接入 CTest，是真实门禁。
- **影响**：门禁可被字符串/注释绕过，也可能误伤合法注释；self-test 把盲区记录为基线而非标记待修。
- **建议**：仅作辅助指标，不替代人工/AST；至少把 forbidden 检查移到剥离注释之后，并在输出中显式提示已知盲点。

---

## 三、低（确定性）

### L1. `Docs/Prism/CodingStyle.md:53` 命名空间别名示例错误
写为 `namespace Fault = Prism::Fault::Code;`，与 `AGENTS.md:118` 及全仓 30+ 处实际用法 `namespace Fault = Prism::Fault;` 冲突。按文档写会使 `Fault::Code` 解析为 `Prism::Fault::Code::Code`（不存在）。**建议**：改为 `namespace Fault = Prism::Fault;`。

### L2. `.agents/skills/protocol-handler/SKILL.md:35-38` 接入步骤编号跳过 2
编号为 1、3、4、5，疑为技能合并时删步骤未重编号。**建议**：补回步骤 2 或重排为 1–4。

---

## 四、需人工确认的疑点（非确定缺陷）

| # | 位置 | 疑点 | 说明 |
|---|---|---|---|
| Q1 | `Src/Prism/Transport/Relay/RelayLane.cpp:2138-2143` | 把"无失败但 ReadTotal≠Total"判为 `IoError` | 逐路径核对未发现误报路径；建议短写/半关闭/池耗尽注入测试佐证 |
| Q2 | `RelayLane.cpp:473/760/1944`、`Lifetime.cpp:100-101/198/206-207` | 用构造时快照的 `std::thread::get_id()` 判定 worker | Asio strand 串行但不绑定 OS 线程；仅出现在 post/dispatch 均抛异常的近似死代码分支。建议改用 `strand.running_in_this_thread()` |
| Q3 | `RelayLane.cpp:476-479,542-582,1809-1850`、`TcpStream.cpp:34-128,250-258`、`Detail/TlsInput.hpp:59-60,109-255` | 生产数据面 TU 内嵌数百行环境变量门控的文件 I/O 诊断代码 | 默认关闭时每次 I/O 仅一次空指针判断，非热路径阻塞；建议交付前确认是否应以编译开关剔除 |
| Q4 | `Foundation/Executor/ExecutorReclaimer.hpp:41`、`.cpp:48-57,69-81` | 跨线程解引用外部 `io_context*` 裸指针 | 改动前已存在，本次仅扩展静态重载；依赖"调用方先保活 io_context"的头注释约定，建议审计停机顺序 |
| Q5 | `Test/Prism/Transport/Decorators/CloseTest.cpp:299,315-319,611` 等 | `poll()`/`poll_one()` 忙驱 | 该文件为未跟踪新增，poll 系本次引入；用 co_spawn + run() 驱动主生命周期、poll 做阶段控制，但语义脆弱。建议改为 co_spawn 等待 + run() 驱动 |
| Q6 | `Test/CMakeLists.txt` / `Test/Prism/Transport/CMakeLists.txt:64,94,135,197` | reachability 报 `${_prism_test_main}` unresolved | 变量在父作用域定义并经 `add_subdirectory` 继承，脚本未解析父作用域，属**误报**；建议脚本支持跨作用域变量 |
| Q7 | `Scripts/CheckSkills.ps1:191-197` | frontmatter"逐字一致"只比较 `name`/`description` 两个字段值 | 当前 12 对逐字节比对全部一致，无违规；但字段顺序/额外字段不在校验内，建议整段字节比较 |
| Q8 | `Scripts/CheckSkills.ps1:66-67,204-207` | 适配层"不复制正文"仅用 ≤20 行启发式 | 当前 12 个适配层均约 14 行纯指路，合规；建议改白名单句式校验 |
| Q9 | `Scripts/CheckPrismSkillAnchors.mjs:22` | 用 `process.cwd()` 推导仓库根，与 `CheckSkills.ps1` 的 `$PSScriptRoot` 不一致 | 从非仓库根调用会误报；建议改用 `import.meta.url` 相对路径 |
| Q10 | `.gitignore:64-68` vs `Docs/Prism/AgentExecution.md:29,39` | 正式报告放在 `Scripts/Performance/<Task>-*.md`，但该目录被整体忽略（仅白名单 3 份旧报告） | 按规范新建的报告默认被 git 忽略。建议 AgentExecution.md 补充白名单说明或调整忽略策略 |

---

## 五、正面结论（已核实，非缺陷）

1. **核心生产代码**：深读 `RelayLane.cpp`（2196 行）、`ConnLife`、`BufferPool`、`TlsEngine/TlsInput`、`AeadByteStream`、`Net/Relay.cpp` 等，未见确定性 crash/数据错误/安全问题；跨 `co_await` 引用处理严谨，异常映射完整。
2. **异步测试**：范围内无 `run_for`/`run_until` 掩盖竞态；sleep 仅见 interop echoserver 常驻与 HOL 性能测量两处，非同步手段。删除的断言为合法跨文件重组（CarrierCloseReceipt.*、SharedDependenciesOutliveCallerScope），目标文件均已注册且断言完整。无恒真断言、无被注释断言。
3. **技能两层迁移**：12 个权威技能与 12 个适配层一一对应、frontmatter 逐字节一致、适配层仅指路；退役技能名无残留引用。
4. **只读门禁脚本实跑结果**：
   - 通过：`CheckSkills.ps1`、`CheckPrismSkillAnchors.mjs`（12 技能/20 锚点/0 失败）、`CheckPrismDocPaths.mjs`（23 docs/159 citations/0）、`CheckPrismCitations.mjs`（0）、`PrismTrafficBoundarySelfTest.cmake`（13/13）、`CheckPrismBoundaryEdges.mjs`（287 edges/0 违规）、`CheckCommonHeaders.ps1`（924 headers 唯一归属）。
   - 失败：`CheckPrismReachability.mjs`、`CheckPrismConventions.mjs`、`CheckPrismStyle.mjs`、`CheckPrismContracts.ps1`——失败项均可归因于上文 H1/H2/M1/M2/M3/Q6，另有基线存量（如 `[[nodiscard]]` 933 候选、参数越界 3 条中 2 条为基线）。

## 六、其他观察

- 工作树根目录存在未跟踪文件 `0`（内容 `811`），疑似 shell 重定向误写产生的垃圾文件，建议清理。
- 未跟踪源码中未混入构建产物；新增 diff 中的 `printf`/密码字面量（如 `quic-password`、`provider-password`）均为测试与互操作工具用法，非真实敏感信息。
- 无源码/头文件的纯大小写改名，`git diff HEAD -M` rename 数为 0，AGENTS.md 两步法无适用项；头文件移动后的 CMake/include/脚本/文档引用同步无遗漏。

## 七、产物与清理

- 最终报告：`Docs/Prism/CodeReview-20261116.md`
- 保留证据：无外部证据，报告自包含（问题证据均为文件:行号与脚本输出摘录）。
- 已删除：无（本次为只读审查，未产生临时产物）。
- 残留：无。未修改任何源码、配置、脚本或文档；未启动需清理的进程。
