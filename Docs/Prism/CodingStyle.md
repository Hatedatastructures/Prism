# Prism 代码风格与接口契约规范

## 适用范围

本文件是 Prism 代码风格的**唯一规范正文**，对 Codex、Claude Code 和其他编码代理同等适用，也用于人工评审。
规范不因代理而异；技能文件（`.agents/skills/`、`.claude/skills/`）只描述"何时应用本规范"的流程，不复制规则正文。

本文件与其它仓库文档的分工：

| 关注点 | 权威文件 |
| --- | --- |
| 仓库最高规则、执行边界、构建与验收 | `AGENTS.md` |
| 代码风格、接口契约写法、命名与排版 | 本文件 |
| 资源所有权、取消、半关闭、drain 顺序 | `Docs/Prism/Ownership.md` |
| 工作流程与临时产物 | `Docs/Prism/AgentExecution.md` |
| 模块边界与 owner 归属 | `AGENTS.md` 与 `Docs/Architecture.md` |

规则冲突时以 `AGENTS.md` 为准。本文件只补充 `AGENTS.md` 没有展开的判定细节和示例。

## 规则分级

每条规则带一个判定方式标记：

- **门禁**：由仓库脚本机械判定。脚本结论可以直接当作结论，不必二次评审。
- **人工**：脚本不判定，必须由代理或评审者逐条判断；脚本通过不代表满足该条。

| 规则 | 判定方式 | 脚本 |
| --- | --- | --- |
| 公共生产头 ≤ 600 行、测试文件 ≤ 800 行 | 门禁 | `Scripts/CheckPrismStyle.mjs` |
| 函数体 ≤ 120 行 | 门禁 | `Scripts/CheckPrismStyle.mjs` |
| lambda ≤ 10 行 | 门禁 | `Scripts/CheckPrismStyle.mjs` |
| 参数 ≤ 3 个 | 门禁 | `Scripts/CheckPrismStyle.mjs` |
| 默认参数之后的总参数 > 2 | 门禁 | `Scripts/CheckPrismConventions.mjs` |
| 类型与函数名 PascalCase | 门禁 | `Scripts/CheckPrismConventions.mjs` |
| 公共声明使用中文 Doxygen | 门禁 | `Scripts/CheckPrismConventions.mjs` |
| `[[nodiscard]]` 覆盖 | 门禁（结构性下界） | `Scripts/CheckPrismConventions.mjs` |
| 模块 include 方向与 target 边界 | 门禁 | `Scripts/CheckPrismConventions.mjs`、`Scripts/CheckPrismBoundaryEdges.mjs` |
| 源码可达性与清单 | 门禁 | `Scripts/CheckPrismReachability.mjs` |
| 文档路径与行号引用 | 门禁 | `Scripts/CheckPrismDocPaths.mjs`、`Scripts/CheckPrismCitations.mjs` |
| 技能声明的代码锚点与源码一致 | 门禁 | `Scripts/CheckPrismSkillAnchors.mjs` |
| 排版对齐 | 人工（`clang-format --style=file`） | — |
| 公共接口契约语义是否真实 | 人工（脚本只统计关键词命中） | — |
| 热路径开销与阻塞 | 人工 | — |
| 跨 `co_await` 的捕获安全 | 人工（`Scripts/AuditDetached.sh` 只覆盖 detached 任务） | — |

`[[nodiscard]]` 门禁是**结构性下界**：脚本只识别项目自身的尾随返回形状（`auto Name(...)`），构造函数、运算符和非 `auto` 返回形式不纳入统计。它报出的是"该加但没加"的候选，不代表每个都真的该加；最终取舍由人工判断。

## 命名

- 命名空间、类、结构体、枚举、枚举值、类型别名、模板参数、函数、变量、成员和常量使用 PascalCase；宏使用 UPPER_CASE。
- 成员名保留尾下划线，例如 `StreamId_`。避免过长的多词标识符。
- 同一短名在一个命名空间内只能有一个 owner 声明，其余文件通过包含 owner 头取得短名。
- 只在命名空间别名中缩短 owner 段，例如 `namespace Fault = Prism::Fault::Code;` 所在的 `Fault` 命名空间别名本身。不要为项目类型新增 `using Failure = ...;` 一类别名。
- 同一文件不得混用多种 namespace 限定深度。成员名与类型名同名时使用完整限定，例如 `Fault::Code`。
- 禁止 `using namespace`。
- Go 源文件可使用工具链识别的 `_test`、`_windows` 及配合 `//go:build` 的 `_other` 后缀；`Test/Prism/CMake/Fixtures/TrafficBoundary/` 的输入文本允许 `.header.txt` 与 `.implementation.txt` 后缀，主文件名仍使用 PascalCase。
- 第三方 API、STL/allocator 强制要求的方法名（`assign`、`clear`、`empty`、`size`、`data`、`begin`、`end`、`do_allocate`、`get_executor`、`async_read_some`）保留其规定名称，不套用 PascalCase 规则。

## 排版与签名

- 排版以 `clang-format --style=file` 的输出为准，不手工凑对齐。配置为 110 列、`BinPackParameters: true`、`AlignAfterOpenBracket: DontAlign`。
- 有意义的返回值加 `[[nodiscard]]`。返回类型使用尾随形式，`-> T` 独立成行；`const`、`noexcept` 留在参数表行，`-> void` 同样保留。
- 默认函数参数不超过 2 个，复杂边界最多 3 个。第 4 个参数之前先提取职责或 options 结构，不要用万能 context、service locator 或无关字段的 struct 隐藏参数。
- 函数体不超过 120 行，lambda 不超过 10 行。嵌套过深时使用 guard clause。
- `if`/`while` 条件包含至少两个子表达式或跨 owner 状态读取时，提取为命名谓词；谓词使用 `Is`、`Has`、`Can`、`Should`、`Requires`、`Within` 前缀并带中文 `@brief`。
- 公共生产头不超过 600 行；测试 CPP 不超过 800 行，共享测试 HPP 不超过 800 行。长文件按状态机、owner、编译单元和调用者拆分，不以行数替代设计审查。

## 公共接口契约

公共声明必须写清六项契约语义。脚本按关键词命中统计"提到 ≥3 类"，这只用于人工审查辅助，不构成契约正确性证明：

| 语义 | 必须说明 |
| --- | --- |
| 所有权 | 输入引用/指针由谁持有，生命周期到哪，谁负责释放 |
| 输出/错误 | 返回值语义、失败如何表达、错误码或异常 |
| 取消 | 如何被取消，取消后处于什么状态 |
| 半关闭 | 对端 EOF 时本端行为 |
| 最终关闭者 | 谁是唯一最终关闭者，避免重复关闭 |
| executor | 在哪个 executor 上执行，跨 executor 时如何同步 |

推荐写法：

```cpp
/**
 * @brief 提交一次转发尝试。
 * @param Session 所属会话资源，调用方保证在返回前保持有效。
 * @param Buffer 待转发字节，生命周期覆盖本次调用，调用方负责释放。
 * @return 成功返回写入字节数；失败返回故障码，连接不得被隐式关闭。
 * @note 最终关闭者为会话 owner；本接口不关闭 executor。
 */
auto Submit(Session& Session, std::span<const std::byte> Buffer)
    -> std::expected<std::size_t, Fault::Code>;
```

`.cpp` 只写必要的职责、边界和失败说明，不重复头文件已经声明的契约。

## 协程与跨 `co_await` 捕获

- 不能安全跨 `co_await` 的引用、迭代器、`span`、`string_view` 和裸指针必须重新获取，或改为拥有型捕获后再跨挂起点。
- 每个异步挂起点都要能回答：被引用对象的 owner 是谁、存活依据是什么、谁负责最终释放、在哪个 executor 恢复。
- 关闭、取消、超时、析构和重复通知必须幂等，并且存在唯一最终关闭者。
- `co_spawn` 的 detached 任务必须显式处理 completion、异常和取消，不能静默丢弃异常。
- 只关闭 socket 而不取消 timer、channel、子任务和 pending handler，属于未完成的关闭。
- 把"任务已完成"与"资源已退休"、"执行域已销毁"当作三件不同的事。
- 跨 owner 状态读取与原子/strand 同步方案见 `Docs/Prism/Ownership.md`。

## 热路径禁令

协议与转发热路径不得出现：

- 阻塞 I/O、同步 DNS、线程睡眠、忙等待或 `std::mutex`；
- 按 packet/frame 做字符串查找、动态注册或不必要的类型擦除；
- 无界的容器增长或无界的重试次数。

重试策略必须写明次数、边界和最终结果，不能用无限重试或扩大 timeout 掩盖问题。

## 敏感数据

密码、UUID、PSK、私钥、token、会话材料和完整目标地址不进入日志、错误文本、配置示例、测试 fixture、benchmark 输出和报告。

需要脱敏时保留足以定位问题的连接身份，不靠删除全部上下文制造不可定位的日志；也不为隐藏指纹而改变认证、证书验证或协议标准错误。

## 通用执行样板

以下规则适用于所有改动，技能文件不再重复：

- 开工前读取目标文件、相邻公共/私有头、所属模块 `CMakeLists.txt` 和相邻测试。
- 跨 `co_await` 的引用、迭代器、`span`、`string_view` 和裸指针必须重新获取或改为拥有型捕获（见"协程与跨 `co_await` 捕获"）。
- 热路径不得引入阻塞 I/O、同步 DNS、线程睡眠、忙等待或无界重试（见"热路径禁令"）。
- 报告只写实际执行过的检查、实际跑过的命令和实际观察到的结果；未执行的项目标明未执行。
- 所有路径、符号和命令可在当前仓库找到；不把已退役的旧路径、历史报告、旧 API、TODO 或历史计划当作当前事实。
- 推断必须标注证据与不确定性；生产代码、测试设施、实验用例和规划材料分开报告，不把实验测试当作生产验收。

## 资源与 PMR

- 审计 PMR 容器、memory resource、对象分配时，先确认容器实际绑定的 resource 来源，不假定所有 PMR 对象来自同一个 resource。
- 启动阶段的全局内存池与 frame arena、worker resource、session resource 是不同来源，按构造点判断。
- 移动 PMR 容器到不同 resource 后不得继续假设 allocator 不变。
- frame arena 不得在协程恢复前释放。
- 释放顺序不得反转到 allocator、socket 或日志上下文悬空。
- 不为修复分配问题引入线程不安全的全局缓存。

## 测试代码风格

- 目录、文件和项目自有标识符使用 PascalCase；`CMakeLists.txt`、第三方 API 和外部 wire/config 字段保留规定名称。
- 测试目录按 `Include/Prism/`、`Src/Prism/` 的真实 owner 和 CMake 责任映射，不保留旧分类或空目录。
- `TEST`/`TEST_F` 和参数化用例放在 `.cpp`；测试 CPP ≤ 800 行，共享 HPP ≤ 800 行，且共享 HPP 不得承载测试正文。
- 测试同样遵守命名、尾随返回类型、120 行函数体、10 行 lambda 和参数个数规范；第三方宏与 ABI 保留其规定签名。
- 异步测试用项目 asio `co_spawn` 启动测试协程，由 `io_context.run()` 驱动完整生命周期。禁止用 `poll()`、`run_for()` 或固定 sleep 掩盖启动、完成和关闭竞态。
- 测试必须等待自身任务、半关闭和资源释放结束，断言输入、输出、错误和资源生命周期；不得用修改输入、扩大错误候选、延长 timeout 或删断言凑通过。

## 门禁命令

按改动范围选择命令，不要全部盲跑：

```powershell
node Scripts/CheckPrismStyle.mjs
node Scripts/CheckPrismConventions.mjs
node Scripts/CheckPrismBoundaryEdges.mjs
node Scripts/CheckPrismReachability.mjs
node Scripts/CheckPrismDocPaths.mjs --include-docs
node Scripts/CheckPrismCitations.mjs --include-docs
node Scripts/CheckPrismSkillAnchors.mjs
& 'Scripts/CheckSkills.ps1'
```

`Scripts/CheckPrismSkillAnchors.mjs` 校验技能里声明的路径、符号、目录集合与词表是否与当前源码一致。每个技能必须声明至少一个锚点；源码重构后未同步技能，这个门禁会直接报出漂移项。技能里的锚点声明格式见该脚本头部注释。

`Scripts/AuditDetached.sh` 是 detached 协程资源审计，不是上述 Node 门禁的一部分。Windows 本机通常没有 Git Bash，直接 `bash` 调用会失败；此时经 WSL 执行，WSL 仓库路径按实际挂载点替换：

```powershell
wsl -e bash -lc "cd <WSL 仓库路径> && bash Scripts/AuditDetached.sh"
```

判定规则：

- 脚本失败时先看是不是已知假阳性（例如第三方强制命名被 PascalCase 规则命中），是假阳性就在本文件的规则里补充豁免说明，不要直接忽略。
- 脚本通过不等于风格合规。契约语义、热路径开销、跨 `co_await` 捕获仍需人工判断。
- 报告风格结论时写明实际执行了哪些命令、覆盖了哪些目录，不要把未运行的检查写成通过。

## 当前基线

以下为 2026-11-13 对 `Include/Prism/` 与 `Src/Prism/` 的实测结果，作为整改起点，不是永久目标：

`Scripts/CheckPrismStyle.mjs` 扫描 1361 个文件、10370 个函数、547 个 lambda，27 条问题：

| 类别 | 数量 | 主要位置 |
| --- | --- | --- |
| 公共头超 600 行 | 3 | `Include/Prism/Protocols/Mux/Stream/State.hpp`、`Include/Prism/Protocols/Trojan/Conn.hpp`、`Include/Prism/Protocols/Common/Datagram/Relay/Pump.hpp` |
| 函数体超 120 行 | 11 | `Src/Prism/Transport/RelayLane.cpp`、`Src/Prism/Net/Relay.cpp`、`Src/Prism/Transport/AeadByteStream.cpp`、`Src/Prism/Runtime/Session/DataPlane/Relay.cpp` 等 |
| lambda 超 10 行 | 4 | `Src/Prism/Runtime/Statistics.cpp`、`Src/Prism/Composition/Provider/BoundCatalog.cpp`、`Src/Prism/Protocols/Tuic/AdmissionInput.cpp` |
| 参数超 3 个 | 9 | `Src/Prism/Transport/RelayLane.cpp`、`Src/Prism/Transport/TransmissionControl.cpp`、`Src/Prism/Transport/Detail/TransmissionControl.hpp`、`Src/Prism/Composition/Provider/BoundCatalog.cpp` |

`Scripts/CheckPrismConventions.mjs` 扫描 885 个生产头与 476 个生产源：

| 项 | 数量 | 说明 |
| --- | --- | --- |
| 模块 include 方向越界 | 2 | `Src/Prism/Transport/QuicByteStream.cpp` 引用 `Protocols/Quic/` |
| 前向声明耦合越界 | 1 | `Include/Prism/Transport/QuicByteStream.hpp` 前向声明 `Prism::Quic::DatagramProvider` |
| 错误类型形状重复 | 7 | `Include/Prism/Foundation/Fault/`、`Include/Prism/Contract/Ingress/ProviderFailure.hpp` 等 |
| 非 PascalCase 标识符 | 5 | 全部为 STL/allocator/asio 强制命名，属脚本假阳性 |
| 参数超 2 个（必选） | 220 | 下界统计，构造与运算符未纳入 |
| 参数超 3 个（排除 ABI 豁免） | 3 | `CoalesceTcpRead`、`ObserveDrainAttempt`、`TransmissionControlOwner::Execute` |
| 公共接口类缺 3 类以上契约语义 | 327 | 覆盖率：所有权 153/408、取消 87/408、半关闭 69/408、最终关闭者 56/408、executor 97/408 |
| 缺 `[[nodiscard]]` | 928 | 结构性下界，需人工筛选 |
| 三目表达式 | 709（242 文件） | 分散在生产树 |

## 整改顺序

按"先边界、后体量"推进，每批都要能独立构建并通过门禁：

1. **边界越界**（2 + 1 条）：`Src/Prism/Transport/QuicByteStream.cpp` 与 `Include/Prism/Transport/QuicByteStream.hpp` 的 `Protocols/Quic/` 引用必须先解开，否则后续任何结构调整都会放大耦合。
2. **参数超 3 个**（3 条）：`Src/Prism/Transport/RelayLane.cpp` 的 `CoalesceTcpRead`、`Src/Prism/Composition/Provider/BoundCatalog.cpp` 的 `ObserveDrainAttempt`、`Src/Prism/Transport/Detail/TransmissionControl.hpp` 的 `Execute`。这三处是热路径，优先用职责提取而不是 options 结构。
3. **公共头超行数**（3 条）：`Include/Prism/Protocols/Mux/Stream/State.hpp`、`Include/Prism/Protocols/Trojan/Conn.hpp`、`Include/Prism/Protocols/Common/Datagram/Relay/Pump.hpp`，按状态机拆分。
4. **函数体与 lambda 超限**（15 条）：集中在 `Src/Prism/Transport/RelayLane.cpp`、`Src/Prism/Net/Relay.cpp`、`Src/Prism/Runtime/Statistics.cpp`，以提取命名函数为主。
5. **契约语义补齐**（327 个类）：按模块分批补 Doxygen，先补 `Boundary/`、`Transport/`、`Net/`。
6. **`[[nodiscard]]` 补齐**（928 个候选）：在 5 之后做，避免与文档改动交叉。

每一批的验收都是：对应门禁脚本通过 + 相关模块测试通过 + 报告中列出实际执行范围。禁止通过放宽规则、改名或删除断言让门禁变绿。

## 相关入口

- 仓库最高规则：`AGENTS.md`
- 所有权与异步生命周期：`Docs/Prism/Ownership.md`
- 工作流程与临时产物：`Docs/Prism/AgentExecution.md`
- 技能入口：`.agents/skills/prism-coding-style/SKILL.md`
