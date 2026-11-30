# AGENTS.md

本文件是 Prism 的统一仓库规则，适用于 Codex、Claude Code 和其他编码代理。当前事实以源码、CMake、CTest 注册结果和 `Docs/` 为准；历史迁移记录和实施快照不作为当前实现依据。

每个仓库工作会话开始时，必须阅读 [仓库执行与临时产物规范](Docs/Prism/AgentExecution.md)。继续 Transport 数据面重写时，再阅读 [Plan 入口](Docs/Plan/README.md) 与 [Goal](Docs/Plan/Goal.md)，并按 README 指向的本机任务工作区完成交接，且以当前源码和实测重新核对进度。

## 当前实现与权威入口

`Include/Prism/`、`Src/Prism/`、`Test/Prism/` 和 `Prism` 是当前唯一正式实现。公开的 `Application::Start()` 声明位于 `Include/Prism/Application/Definition.hpp`，实现位于 `Src/Prism/Application/Startup/Start.cpp`；`Src/Prism/Application/Startup/Detail/Transaction.hpp` 是私有启动回滚实现，`Src/Prism/Application/Main/PrismMain.cpp` 是最终可执行程序入口编译单元。

当前文档入口：

- [Docs/Index.md](Docs/Index.md)
- [Docs/Architecture.md](Docs/Architecture.md)
- [Docs/Prism/Readme.md](Docs/Prism/Readme.md)
- [Docs/Prism/CodingStyle.md](Docs/Prism/CodingStyle.md)

旧版 `include/prism/`、`src/prism/` 和旧测试树已删除，不是兼容层或可构建源码，也不作为分析入口。

### 代理技能目录

技能分两层，**规则正文只写一份**：

- `.agents/skills/` 是**权威层**，采用 Agent Skills 开放标准的仓库位置。Codex 及其它按仓库根扫描该目录的代理原生发现。
- `.claude/skills/` 是**适配层**，每个技能只有一个薄壳，指向对应的权威副本。Claude Code 目前只从 `.claude/skills` 发现技能，尚未支持 `.agents/skills`（见 Anthropic 仓库的 feature request）。

两层技能名必须一一对应；适配层的 frontmatter 与权威副本逐字一致，正文只允许指路，不得复制规则正文。跨技能复用的规范正文放在 `Docs/` 下由技能引用，不在技能文件之间互相复制。`Scripts/CheckSkills.ps1` 校验两层的清单、frontmatter、路径引用与退役技能名。

2026-11-13 的技能合并对照：

| 旧技能 | 现技能 |
| --- | --- |
| `enforce-coding` | `prism-coding-style`（规范正文在 `Docs/Prism/CodingStyle.md`） |
| `audit-memory` + `pool-audit` | `memory-audit` |
| `crypto-audit` + `replay-audit` | `crypto-audit` |
| `traffic-audit` + `mux-audit` + `tunnel-audit` | `transport-audit` |
| `analyze-module` | 无替代技能；其独有的证据纪律并入 `Docs/Prism/CodingStyle.md` 的"通用执行样板" |

### 模块所有权

| 模块 | 应拥有的责任 | 不应承担的责任 |
| --- | --- | --- |
| `Protocols/<Name>/` | 本协议的 wire、认证、连接/stream/datagram 状态机、服务端和客户端行为 | Application 启停、跨协议 registry、通用 socket/CID 分发 |
| `Composition/` | 编译期内建插件槽位、配置到类型化协议/承载绑定的构造、能力校验、依赖注入和冻结 | 协议帧循环、认证业务、UDP 转发状态机、协议连接的关闭者 |
| `Boundary/` | TCP/UDP socket、包分类、QUIC CID 与入口 drain/close | Hysteria2/TUIC/SS2022 等协议的凭据和业务处理 |
| `Runtime/` | worker、listener、session 调度、识别与通用数据面生命周期 | 具体协议的 wire/auth 实现和 Composition 的注册细节 |
| `Application/` | 读取已编译配置、创建进程级服务、启动/回滚/停机 | 具体协议处理器或 Hysteria2 stream/datagram 业务 |

### 模块边界

- 公共接口位于 `Include/Prism/`，实现和私有头位于 `Src/Prism/`；按模块 CMake target 登记源码。含真实 `.cpp` 的 target 使用编译库，纯契约、值类型和开放模板保持 `INTERFACE`，不得创建空库。
- 协议需要监听前资源时，由 `Composition` 的类型化注册、prepare、bind/start 槽位装配；协议模块仍拥有认证、会话和关闭行为。冷路径可按名称查找，热路径使用已编译绑定。
- 依赖方向必须同时由源码 include 和 CMake target 验证。`Protocols` 不反向依赖 `Composition`/`Application`，`Runtime`/`Boundary` 不引用具体协议装配；禁止通过 `INTERFACE` target、作用域 `#include "Detail/..."` 或文本拼接制造虚假边界。
- Prism 不兼容旧接口，不新增 `Legacy`/`Compat` adapter、旧 overload 或双字段同步。迁移时同步修改调用者、测试与 CMake，再删除旧 API、别名和 fallback。
- 每个公共接口写明输入所有权、输出/错误、取消、半关闭、最终关闭者和 executor。默认函数参数不超过 2 个，复杂边界最多 3 个；不得用万能 context、service locator 或无关字段的 struct 隐藏参数。
- 公共生产头不超过 600 行。长文件按状态机、owner、编译单元和调用者拆分，不以行数替代设计审查；热路径不得按 packet/frame 做字符串查找、动态注册或不必要的类型擦除。

## 执行边界

- 未经用户明确允许，禁止执行 `git commit`、`git push` 或 `git amend`。
- 构建必须有当前任务授权，只使用现有 `build/`；禁止新建其他构建目录，除非先告知用户并取得同意。
- 保留当前脏工作树、用户进程和未授权修改，不执行 `git reset --hard`、`git checkout --` 或无界清理。
- 禁止 Python 脚本；仓库自动化使用现有 PowerShell、Node.js 和 CMake/CTest 工具链。
- 源码检查、构建、focused tests、全量测试、真实请求/互操作和性能是不同验收层；分别报告实际执行内容，任何一层通过都不能替代下一层。
- 每次会话启动的 Prism、测试 server/client、benchmark 和 stress 进程，完成使命后必须按精确 PID 清理；临时可执行文件和日志同样处理。不得按名称终止用户或系统进程。
- 清理 `build/` 中带时间戳和 32 位 run ID 的本任务 scratch 目录时，先运行 `& 'I:\code\Prism\.codex\scripts\CleanupPrismArtifacts.ps1' -Path '<绝对路径>' -DryRun`；其他本次生成的普通 build 文件或目录可增加 `-AnyBuildPath`，`artifacts/`、`logs/`、`out/`、`temp/`、`tmp/` 及仓库根临时日志可改用 `-WorkspaceArtifact`，其他仓库内精确生成路径可改用 `-ExplicitProjectPath`，源码或测试树中的孤立生成文件/目录可改用 `-NonProductionProjectPath`。结果为 `DRY_RUN_ELIGIBLE` 后再去掉 `-DryRun` 执行。该入口会核对 workspace/artifact 边界、Git 跟踪状态、生产文件类型、保护路径、当前用户所有权、重解析点和活动进程，并使用不带 `-Force` 的删除。不得改走 CMD 删除、UAC、`.NET` 删除 API 或其他执行器规避命令策略。
- 任务产物按 `Docs/Prism/AgentExecution.md` 的产物分级管理：长期只保留源码、配置、测试、脚本、当前构建输出、一份最终报告和确有引用的唯一证据目录；本任务生成的旧 run 目录、变体 exe、缓存、日志及 `build/` 顶层临时文件在任务结束前清理。

示例（仅限本会话确认不再使用的 PID）：

```powershell
Get-Process -Id <pid> -ErrorAction SilentlyContinue
Stop-Process -Id <pid> -Force
```

## 构建

默认生产 target 是 `Prism`，配置源为 `Include/Prism/Application/Configuration/PrismConfiguration.json`。构建后 CMake 会把配置复制到可执行文件目录；Windows 入口是 `build/src/Prism.exe`，Linux 入口是 `build/src/Prism`。

`PrismWeb` 是独立的 opt-in target，不属于默认 `all`，也不是 `Prism` 的依赖。需要 Web 资源时显式构建 `PrismWeb`，结果及 `catalog.json` 生成在 `build/Web/`；`Operations.WebDirectory` 可覆盖运行目录。

构建统一使用固定 `-j 16`，不因白天、夜间或其他当前时间条件降低并行度：

```powershell
cmake --build build --config Release --target Prism -j 16
cmake --build build --config Release --target PrismWeb -j 16
```

全量功能验收先构建当前测试 target，再运行：

```powershell
ctest --test-dir build --output-on-failure -j 16
```

全量 CTest 默认使用固定 8 路并行。新增联网测试必须优先绑定端口 `0` 后读取
实际端口，或使用进程唯一端口分配；禁止依赖固定的本机监听端口。

聚焦验收按当前 CTest 注册名筛选，不引用历史测试数量。报告记录所用源码、配置和可执行文件版本。

### 构建选项

- `PRISM_ENABLE_COVERAGE=ON`：启用覆盖率插桩
- `PRISM_ENABLE_ASAN=ON`：启用 AddressSanitizer
- `PRISM_ENABLE_BENCHMARK=ON`：启用已接入的 benchmark target，默认 OFF
- `PRISM_ENABLE_STRESS=ON`：启用已接入的 stress target，默认 OFF
- `PRISM_ENABLE_INTEROP=ON`：启用外部互操作 runner，默认 OFF
- `PRISM_DEPS_CACHE=<dir>`：复用已有 `_deps/` 源码缓存

依赖由 FetchContent 管理，当前主要依赖为 C++23、CMake 3.23+、Boost.Asio、BoringSSL、spdlog、glaze、BLAKE3、nghttp2 和 Google Benchmark；具体版本以 `CMakeLists.txt` 为准。Windows 系统库依赖为 `ws2_32`、`mswsock`、`crypt32`，实际链接项以 CMake target 为准。

## 命名与编码规范

完整规范正文见 [代码风格与接口契约规范](Docs/Prism/CodingStyle.md)，本节只列要点。规范正文区分"门禁"（由 `Scripts/` 下的脚本机械判定）和"人工"（必须逐条判断）两类条目；脚本通过不等于风格合规。

项目使用 `Prism::` 命名空间和 PascalCase 文件/API。新增代码不得引入 `Psm::`、`psm::` 或旧小写路径。

### 命名与别名

- 命名空间、类、结构体、枚举、枚举值、类型别名、模板参数、函数、变量、成员和常量使用 PascalCase；宏使用 UPPER_CASE；头文件使用 `#pragma once`。
- 成员名保留尾下划线，例如 `StreamId_`；避免过长的多词标识符。
- 只在命名空间别名中缩短 owner 段，例如 `namespace Fault = Prism::Fault;`。不为项目类型新增 `using Failure = Prism::Fault::Failure;` 一类别名。
- 同一短名在一个命名空间内只能有一个 owner 声明，其余文件通过包含 owner 头取得短名。Asio 新代码使用 `Net = boost::asio`；存量小写 `net` 按模块迁移，同一文件保持一致。其他第三方短名必须先登记白名单。
- 同一文件不得混用多种 namespace 限定深度。成员名与类型名同名时使用完整限定，例如 `Fault::Code`。
- 禁止 `using namespace`。注释使用中文 Doxygen；公共声明使用 `@file`、`@brief`、`@details`、`@return`、`@note` 等标签，`.cpp` 只写必要的行内说明。

### 排版与签名

- `clang-format --style=file` 的输出是排版依据，不手工凑对齐。`.clang-format` 使用 110 列、`BinPackParameters: true` 和 `AlignAfterOpenBracket: DontAlign`。
- 函数参数按宽度 bin-pack，不强制每个参数独占一行；参数个数上限见“模块边界”。
- 有意义的返回值加 `[[nodiscard]]`。返回类型使用尾随形式，`-> T` 独立成行；`const`、`noexcept` 留在参数表行，`-> void` 同样保留。
- 函数体不超过 120 行，lambda 不超过 10 行。嵌套过深时使用 guard clause。
- `if`/`while` 条件包含至少两个子表达式或跨 owner 状态读取时，提取为命名谓词；谓词使用 `Is`、`Has`、`Can`、`Should`、`Requires`、`Within` 前缀并带中文 `@brief`。
- 不引入阻塞 I/O、互斥锁、同步 DNS、线程睡眠或忙等待到协程热路径。不能安全跨 `co_await` 的引用、迭代器、span、string_view 和裸指针必须重新获取或改为拥有型捕获。

### Windows 大小写改名

Windows 上文件系统大小写不敏感，纯大小写改名必须使用可核查的两步法：

```powershell
git mv a.hpp tmp_a.hpp
git mv tmp_a.hpp A.hpp
```

改名后同步 CMake、include、脚本和文档，并在 Linux CI 或 WSL 验证；不能只凭 Windows 本地构建通过。

## 测试

Prism 测试位于 `Test/Prism/`，按配置、Composition、协议 codec/session、Application/Boundary 真实装配、互操作、压力和性能分别验收。协议 factory 单测不等同于真实 listener、认证、stream/datagram、关闭链路通过。

- 目录、文件和项目自有标识符使用 PascalCase；`CMakeLists.txt`、第三方 API 和外部 wire/config 字段保留规定名称。
- 测试目录按 `Include/Prism/`、`Src/Prism/` 的真实 owner 和 CMake 责任映射，不保留旧分类或空目录。
- `TEST`/`TEST_F` 和参数化用例放在 `.cpp`；测试 CPP 不超过 800 行，共享 HPP 不超过 800 行，且不得承载测试正文。
- 测试同样遵守命名、尾随返回类型、120 行函数体、10 行 lambda 和参数个数规范；第三方宏与 ABI 保留其规定签名。
- 异步测试使用项目的 asio `co_spawn` 启动测试协程，并由 `io_context.run()` 驱动完整生命周期。禁止用 `poll()`、`run_for()` 或固定 sleep 掩盖启动、完成和关闭竞态。
- 测试必须等待自身任务、半关闭和资源释放结束，断言输入、输出、错误和资源生命周期；不得用修改输入、扩大错误候选、延长 timeout 或删断言凑通过。
- 互操作和性能测试保留真实进程入口与测量边界；单独报告其执行状态，不用日志文本代替行为验收。

构建和 CTest 约束见上文。测试结束后按精确 PID 清理本会话启动的 server/client 和辅助进程。

## 静态检查与行尾

项目提供以下当前检查工具：

- `Scripts/CheckSkills.ps1`：仓库技能清单、frontmatter、过期引用和技能内路径
- `Scripts/CheckPrismContracts.ps1`、`Scripts/CheckCommonHeaders.ps1`：接口/实现/测试布局与头文件唯一归属
- `Scripts/CheckPrismStyle.mjs`、`Scripts/CheckPrismConventions.mjs`：结构、格式、命名、参数和源码约定
- `Scripts/CheckPrismBoundaryEdges.mjs`、`Scripts/CheckPrismReachability.mjs`：target 边界、源码可达性和源码清单
- `Scripts/CheckPrismDocPaths.mjs`、`Scripts/CheckPrismCitations.mjs`：文档路径和行号引用；检查 `Docs/` 时加 `--include-docs`
- `Scripts/CheckPrismSkillAnchors.mjs`：技能声明的代码锚点与源码一致性；源码重构后必须同步更新技能里的锚点
- `Scripts/CheckWorkflow.ps1`、`Scripts/AuditDetached.sh`：workflow 命令和 detached 协程资源审计

需要手工运行 clang-tidy 时使用现有 `.clang-tidy` 或 `.clang-tidy-safe`，并先生成 `compile_commands.json`。不要伪造或省略无法执行的检查结果。

`.gitattributes` 强制 LF；Windows 上使用 `core.autocrlf=input` 或 `core.eol=lf`。

## 资源所有权与已知问题

Prism 当前的 owner、executor、取消、关闭和 drain 规则见 [Docs/Prism/Ownership.md](Docs/Prism/Ownership.md)。新增 detached 协程或修改 PMR allocator 时，必须对照该文档审查资源所有权，并运行 `Scripts/AuditDetached.sh`；Windows 上该脚本需经 WSL 执行（`wsl -e bash -lc "cd <WSL 仓库路径> && bash Scripts/AuditDetached.sh"`），直接调用 `bash` 会失败。输出的 `REVIEW` 项必须人工确认，不能因为 `DANGEROUS` 为 0 就判定通过。

本机若存在 `logs/issues.md`，其中的未闭合问题和修复建议可作为上下文，但当前代码事实仍须重新校验。`logs/` 下的运行日志不得提交，日志和报告中不得包含凭据、密钥、完整 token 或本机私有路径。
