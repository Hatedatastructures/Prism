# AGENTS.md

本文件是 Prism 的统一仓库规则，适用于 Codex、Claude Code 和其他编码代理。当前事实以源码、CMake、CTest 注册结果和 `Docs/` 为准；历史迁移记录和实施快照不作为当前实现依据。

每个仓库工作会话开始时，必须阅读 [仓库执行与临时产物规范](Docs/Standards/Execute.md)。继续 Transport 数据面重写时，再阅读 [Plan 入口](Docs/Plan/README.md) 与 [Goal](Docs/Plan/Goal.md)，并按 README 指向的本机任务工作区完成交接，且以当前源码和实测重新核对进度。

## 当前实现与权威入口

`Include/Prism/`、`Src/Prism/`、`Test/Prism/`、`Test/Performance/`、`Test/Stress/` 和 `Prism` 是当前正式实现及测试入口。公开的 `App::Start()` 声明位于 `Include/Prism/Application/App.hpp`，实现位于 `Src/Prism/Application/Startup/Start.cpp`；`Src/Prism/Application/Startup/Detail/StartTxn.hpp` 是私有启动回滚实现，`Src/Prism/Application/Main/PrismMain.cpp` 是最终可执行程序入口编译单元。

当前文档入口：

- [Docs/Index.md](Docs/Index.md)
- [Docs/Design.md](Docs/Design.md)
- [Docs/Prism/Readme.md](Docs/Prism/Readme.md)
- [Docs/Standards/Coding.md](Docs/Standards/Coding.md)

修复 bug 或重构时，按[代码与文档同步](Docs/Standards/Execute.md#代码与文档同步)核对受影响的接口注释、架构、源码导读或教程，和代码在同一批改动中更新。

旧版 `include/prism/`、`src/prism/` 和旧测试树已删除，不是兼容层或可构建源码，也不作为分析入口。

### 代理技能目录

项目规范集中在 [Docs/Standards](Docs/Index.md#项目规范)。处理任务时，按[开发入口](Docs/Prism/Readme.md)选择技能并执行其检查步骤。

- `.agents/skills/` 保存技能正文、检查步骤和示例。
- `.claude/skills/` 保存 Claude Code 入口。技能名和 frontmatter 与对应技能一致，正文链接到该技能。

技能清单、frontmatter、路径引用和退役技能名由 `Scripts/Skills.ps1` 校验。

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
- 公共接口遵守[接口契约](Docs/Standards/Coding.md#公共接口契约)。头文件、函数签名及热路径写法按[编码规范](Docs/Standards/Coding.md)。

## 执行边界

- 未经用户明确允许，禁止执行 `git commit`、`git push` 或 `git amend`。
- 构建必须有当前任务授权，只使用现有 `build/`；禁止新建其他构建目录，除非先告知用户并取得同意。
- 保留当前脏工作树、用户进程和未授权修改，不执行 `git reset --hard`、`git checkout --` 或无界清理。
- 禁止 Python 脚本；仓库自动化使用现有 PowerShell、Node.js 和 CMake/CTest 工具链。
- 按[验证与证据](Docs/Standards/Execute.md#验证与证据)逐层记录实际验收结果。
- 按[执行与临时产物](Docs/Standards/Execute.md#执行与临时产物)核对本会话进程的精确 PID 和身份，并通过仓库清理入口处理本任务临时文件。

## 构建

默认生产 target 是 `Prism`，配置源为 `Include/Prism/Application/Configuration/Prism.json`。构建后 CMake 会把配置复制到可执行文件目录；Windows 入口是 `build/src/Prism.exe`，Linux 入口是 `build/src/Prism`。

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

全量 CTest 默认使用固定 16 路并行。新增联网测试必须优先绑定端口 `0` 后读取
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

命名与别名、声明组织、排版与签名、Doxygen 注释和测试代码写法统一按 [Prism C++ 编码规范](Docs/Standards/Coding.md)。

处理 C++ 代码或 Doxygen 注释的新增、修改和评审时，必须先按[编码与注释检查](Docs/Prism/Readme.md#编码与注释检查)执行对应工作流程。

## 测试

Prism 功能测试和组件微基准位于 `Test/Prism/`。性能和压力源码分别位于 `Test/Performance/` 和 `Test/Stress/`。各测试按配置、Composition、协议 codec/session、Application/Boundary 真实装配、互操作、压力和性能分别验收。协议 factory 单测不等同于真实 listener、认证、stream/datagram、关闭链路通过。

- 测试的目录、命名、文件大小和异步生命周期按[测试代码风格](Docs/Standards/Coding.md#测试代码风格)执行。
- 互操作和性能测试保留真实进程入口与测量边界；单独报告其执行状态，不用日志文本代替行为验收。

构建和 CTest 约束见上文。测试结束后按精确 PID 清理本会话启动的 server/client 和辅助进程。

## 静态检查与行尾

项目提供以下当前检查工具：

- `Scripts/Skills.ps1`：仓库技能清单、frontmatter、过期引用和技能内路径
- `Scripts/CheckCtr.ps1`、`Scripts/CheckHeads.ps1`：接口/实现/测试布局与头文件唯一归属
- `Scripts/CheckStyle.mjs`、`Scripts/CheckRules.mjs`：结构、格式、命名、参数和源码约定
- `Scripts/CheckEdges.mjs`、`Scripts/CheckReach.mjs`：target 边界、源码可达性和源码清单
- `Scripts/CheckDocs.mjs`、`Scripts/CheckCites.mjs`：文档路径和行号引用；检查 `Docs/` 时加 `--include-docs`
- `Scripts/CheckDoxy.mjs` 检查 Git 改动中新增或修改的 Doxygen `@details` 是否超长。
- `Scripts/CheckHooks.mjs` 校验技能声明的代码锚点。每个权威技能至少声明一个锚点，格式见脚本头部。源码重构时同步受影响的锚点。
- `Scripts/Workflow.ps1`、`Scripts/AuditAsync.sh`：workflow 命令和 detached 协程资源审计

需要手工运行 clang-tidy 时使用现有 `.clang-tidy` 或 `.tidy-safe`，并先生成 `compile_commands.json`。不要伪造或省略无法执行的检查结果。

`.gitattributes` 强制 LF；Windows 上使用 `core.autocrlf=input` 或 `core.eol=lf`。

## 资源所有权与已知问题

Prism 的 owner、executor、取消、关闭和 drain 按[所有权与异步生命周期](Docs/Standards/Ownership.md)。新增 detached 协程或修改 PMR allocator 时，必须审查受影响的资源，并按[异步审计技能的验证步骤](.agents/skills/async-audit/SKILL.md#验证)运行脚本和核对发现。

本机若存在 `logs/issues.md`，其中的未闭合问题和修复建议可作为上下文，但当前代码事实仍须重新校验。`logs/` 下的运行日志不得提交，日志和报告中不得包含凭据、密钥、完整 token 或本机私有路径。
