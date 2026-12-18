# Prism C++ 编码规范

## 适用范围

本规范适用于 Prism C++ 开发和评审，规定代码写法、源码注释和公共接口应说明的契约。异步操作的运行约定见[所有权与异步生命周期](Ownership.md)。

## 执行技能

- 修改或评审 C++ 代码时，按技能核对命名、别名、类型组织、函数签名和排版。 [代码风格技能](../../.agents/skills/prism-coding-style/SKILL.md)
- 编写、更新或评审 Doxygen 注释时，按技能查实现并核对注释覆盖、参数、返回值和接口契约。 [Doxygen 注释技能](../../.agents/skills/prism-doxygen-style/SKILL.md)

## 命名与别名

- 项目命名空间使用 `Prism::`。新增代码使用当前的命名与路径，旧 `Psm::`、`psm::` 和旧小写实现路径禁止引入。
- 项目自有目录、文件、命名空间、类、结构体、枚举、枚举值、类型别名、模板参数、函数、变量和常量使用**大驼峰（PascalCase）**。例如 `ReadWindow.hpp`、`WriteFailure`、`RunWriteWithoutRemote()` 和 `ErrorCode`。宏使用 UPPER_CASE。
- 项目自有目录名与文件名的主体**均不得超过 16 个英文字母**（避免过度缩写出晦涩拼写）。新增或改名时只数 `A` 到 `Z` 和 `a` 到 `z`，扩展名不计；行业通用标准缩写可保留（`Http`、`Tls`、`Quic`、`Dns`、`Mux`、`Udp`、`Tcp`、`Io`、`Ech`、`Ss2022`）。
- 一个头文件有明确主类时，文件名主体与主类名一致，对应的主要实现文件也使用同名。子目录内文件名不再复读父目录名称，严禁 `GroupA/GroupB` 等无业务语义分组；只将同职责微文件高内聚合并（`.hpp` 不超 600 行、`.cpp` 不超 800 行），不得把无关职责缝合进同一文件。目录树最深不超过 4 层、每目录最多 6 个文件，不为 1–2 个文件单独创建孤立子目录（`Detail/` 仅当内部跨文件共享实现达 3–6 个以上且总深度不超 4 层时才建立）。
- 集中声明同一职责的枚举、值类型或多个并列类型时，文件名表达这组类型的共同职责。测试文件名表达被测对象或行为。
- 数据成员也用大驼峰，末尾加下划线，例如 `StreamId_`。名称用能说明职责的短词。
- 用命名空间别名缩短命名空间，例如 `namespace Fault = Prism::Fault;`。同一命名空间已有该短名时，沿用它的归属和声明。
- 命名空间限定或模板嵌套太长、影响签名阅读时，用 `using` 给类型取一个能说明用途的大驼峰名称。例如 `using WriteFailure = Prism::Fault::Failure;`。单处使用但类型过长时也可以起别名。
- 别名放在能覆盖实际使用点的最小作用域。类内复用可放在类中，本文件复用可放在匿名命名空间。多个文件共享同一用途的别名时，由表达该用途的模块统一声明，使用方包含该头文件。
- Asio 新代码使用 `namespace Net = boost::asio;`。存量 `net` 按模块迁移，同一文件保持一致。新增其他第三方短名时先在本节登记。
- 同一文件对同一个 owner 使用一致的限定写法。成员名与类型名同名时，用所属命名空间限定类型，例如 `Fault::Code`。
- 禁止 `using namespace`。
- `CMakeLists.txt`、外部 wire/config 字段及第三方宏保留原定名称。改名后同步 include、CMake、脚本和文档，纯大小写改名须在大小写敏感的 Linux CI 或 WSL 验证。
- Go 源文件可使用工具链识别的 `_test`、`_windows` 及配合 `//go:build` 的 `_other` 后缀；`Test/Prism/CMake/Fixtures/TrafficBoundary/` 的输入文本允许 `.header.txt` 与 `.implementation.txt` 后缀，主文件名仍使用 PascalCase。
- 第三方 API、STL/allocator 强制要求的方法名（`assign`、`clear`、`empty`、`size`、`data`、`begin`、`end`、`do_allocate`、`get_executor`、`async_read_some`）保留其规定名称，不套用 PascalCase 规则。

## 模块类型文件

- 多个文件共享的相关枚举、值类型和类型别名，可以在所属模块或子模块集中到 `Types.hpp`。有更明确的共同职责时，用 `RateTypes.hpp` 这样的名称。
- 公共签名使用的共享类型放在对应的 `Include/Prism/` 模块下。实现间共享的私有类型放在对应的 `Src/Prism/` 模块下，有 `Detail/` 目录时放在其中。
- 只被一个类或实现文件使用的类型放在该处。能单独说明职责和归属的类型可以保留自己的头文件。跨模块使用时，直接包含类型 owner 的头。
- 整理类型时核对谁需要完整定义，保持依赖方向。拆分或移动后同步 include 和对应的 CMake 源码登记。

## 声明组织

- C++ 头文件使用 `#pragma once`。
- 头文件应能在所属目标的编译配置下独立包含。需要完整类型时，直接包含定义它的头文件。有对应接口头的 `.cpp` 先包含该头。
- 公开构造、主要操作和状态查询放在私有实现之前，让调用者顺着公开声明读完用法。
- 私有状态、回调、槽位的完整定义放在需要它们的实现侧。公开头中的模板、内联实现或按值成员按实际依赖保留完整定义。
- 每条声明定义一个数据成员，使注释能对应到成员。按职责分组，例如写入队列、关闭进度和错误记录。组间留一个空行，明确各组由谁更新。调整声明顺序时核对构造、析构和异步回调所依赖的顺序。
- 同一过程的互斥阶段用 `enum class` 表达，由负责该过程的对象集中更新。能同时成立的条件用独立字段表达，明确各自的写入者。

## 排版与签名

- 每级缩进 4 个空格。命名空间内同样缩进，`public:`、`protected:`、`private:` 和所属类型的声明对齐。
- 命名空间、类型、函数和控制语句的左大括号独占一行。短函数也展开函数体。
- 函数体内每条独立语句单独占一行。声明、赋值、调用、断言和返回分别排版。
- 同一作用域中相邻的函数声明或定义之间留**一个空行**，构造、析构和重载也一样。下一函数有 Doxygen 注释时，空行放在注释前，注释贴着声明或定义。
- 指针和引用符号贴近类型，例如 `std::byte*` 和 `const Buffer&`。
- 基础排版使用 `clang-format --style=file`。行宽 110 列，续行缩进 4 格。参数可以按宽度排在同一行，续行按固定缩进。格式化后核对相邻声明之间的空行。
- 有意义的返回值加 `[[nodiscard]]`。普通函数使用尾随返回类型，`-> T` 和 `-> void` 固定另起一行，比函数声明多缩进 4 格。参数后的 `const`、`noexcept` 接在右括号后。`override`、`final` 接在返回类型后。构造、析构、转换运算符和第三方 ABI 保留各自规定的签名语法。
- 默认函数参数不超过 2 个，复杂边界最多 3 个。第 4 个参数之前先提取职责或 options 结构，不要用万能 context、service locator 或无关字段的 struct 隐藏参数。
- 表示模式且从调用处看不出含义的布尔参数，改用有名字的 `enum class`，例如 `Close(CloseMode::Drain)`。
- 时长优先使用 `std::chrono` 类型。整数表示容量、长度或时间时，用名称说明单位，例如 `MaxFrameBytes`、`SlotCount` 和 `TimeoutMs`。
- 函数体不超过 120 行，lambda 不超过 10 行。嵌套过深时使用 guard clause。
- 禁止三目运算符 `?:`。按条件选值或执行分支时，使用带大括号的 `if`、`else if` 和 `else`。
- `if`/`while` 条件包含至少两个子表达式或跨 owner 状态读取时，提取为命名谓词；谓词使用 `Is`、`Has`、`Can`、`Should`、`Requires`、`Within` 前缀并带中文 `@brief`。
- 公共生产头不超过 600 行；测试 CPP 不超过 800 行，共享测试 HPP 不超过 800 行。长文件按状态机、owner、编译单元和调用者拆分，不以行数替代设计审查。

### 排版示例

```cpp
#include <cstddef>
#include <vector>

namespace Prism::Transport
{
    /**
     * @brief 借用一段可读取的缓冲。
     * @details 使用窗口时，缓冲要保持有效。
     */
    class ReadWindow final
    {
    public:
        /** @brief 读取窗口所借用的字节缓冲类型。 */
        using ByteBuffer = std::vector<std::byte>;

        /**
         * @brief 从输入缓冲建立读取窗口。
         * @param Buffer 调用方提供的缓冲。
         */
        explicit ReadWindow(const ByteBuffer& Buffer) noexcept : Buffer_(Buffer)
        {
        }

        /**
         * @brief 查询从指定位置起还剩多少字节。
         * @param Offset 从缓冲开头数起的字节偏移。
         * @return 剩余字节数，偏移到达或超过末尾时返回零。
         */
        [[nodiscard]] auto Remaining(std::size_t Offset) const noexcept
            -> std::size_t
        {
            if (Offset >= Buffer_.size())
            {
                return 0;
            }

            return Buffer_.size() - Offset;
        }

    private:
        /** @brief 由调用方持有的输入缓冲。 */
        const ByteBuffer& Buffer_;
    };
} // namespace Prism::Transport
```

## Doxygen 注释

### 注释范围

新增或修改的项目自有声明按下面的范围逐个写中文 Doxygen 注释。公开头、私有头和实现文件采用同一套写法。

- **类、结构体、联合体和枚举**说明这个类型用来做什么。枚举包括 `enum class`。类模板逐个说明模板参数。
- **数据成员和枚举值**各有自己的注释。成员说明存的是什么，枚举值说明它对应什么状态或结果。
- **函数**说明做什么、接收什么、返回什么。成员函数、函数模板、构造、析构和各个重载同样逐项写。

类型注释放在完整定义前，成员和枚举值的注释放在各自声明前。函数注释放在声明前。仅有定义的函数就写在定义前。

### 写法和标签

用大白话和短句，先说做什么，再说在什么条件下能正确使用。类型注释写共用约定，成员函数注释写自己的用途和条件。函数体内的行内注释说明关键的实现原因。

| 标签 | 写法 |
| --- | --- |
| `@file` | 在公开头的文件注释中配合 `@brief` 说明该文件提供什么。 |
| `@brief` | 每个类型、成员、枚举值或函数各用一句话写清用途或含义。 |
| `@tparam` | 每个模板参数写一项。名称和顺序与声明一致，说明这个参数起什么作用。 |
| `@param` | 每个函数参数写一项，按声明顺序说明用途。具名参数用声明里的名字，未命名参数用从 1 开始的序号。需要区分方向时标明输入或输出。 |
| `@return` | 有返回值的函数必须写，说明拿到的值代表什么。有错误结果或异步结果时，说明失败怎么交付、等待到哪一步。 |
| `@details` | 补充一句会影响使用的说明。 |
| `@note` | 简短说明会影响调用方式的前提或注意事项。 |

**每个声明的 `@details` 正文禁止超过 25 字。** 同一声明的多行或多段正文合计。汉字、字母、数字和标点各计一字。标签、注释符号和空白不计。

通过输出参数或回调交付的结果写在相应参数说明里。较长的流程说明放进所属模块的文档。

### 示例

```cpp
/** @brief 表示一次读取的结果。 */
enum class ReadStatus
{
    /** @brief 读到了数据。 */
    Data,

    /** @brief 已读到末尾。 */
    EndOfInput,
};
```

## 公共接口契约

公共接口写清下表适用的契约。多个操作共用的约定在类型注释中说明，单个方法交代自己的条件和差异。

| 语义 | 必须说明 |
| --- | --- |
| 所有权 | 输入由谁持有，何时能复用或释放。 |
| 输出与错误 | 成功时拿到什么，失败时怎样收到错误。 |
| 取消 | 谁能取消，取消后操作停在哪一步，调用者还需要等什么。 |
| 半关闭 | 收到 EOF 后本端怎么做，另一个方向还能做什么。 |
| 最终关闭者 | 谁最终关闭资源。 |
| executor | 入口、内部操作和回调在哪个执行器上运行，跨执行器时如何同步。 |

```cpp
/**
 * @brief 转发一段数据。
 * @param Owner 负责这次转发的会话。调用期间保持有效。
 * @param Buffer 待转发的数据。调用期间由调用方保留。
 * @return 成功时返回转发的字节数，失败时返回错误码。
 * @note 会话负责关闭连接。
 */
[[nodiscard]] auto Forward(Session& Owner, std::span<const std::byte> Buffer)
    -> std::expected<std::size_t, Fault::Code>;
```

## 热路径禁令

协议与转发热路径不得出现：

- 阻塞 I/O、同步 DNS、线程睡眠、忙等待或 `std::mutex`；
- 按 packet/frame 做字符串查找、动态注册或不必要的类型擦除；
- 无界的容器增长或无界的重试次数。

重试策略必须写明次数、边界和最终结果，不能用无限重试或扩大 timeout 掩盖问题。

## 敏感数据

密码、UUID、PSK、私钥、token、会话材料和完整目标地址不进入日志、错误文本、配置示例、测试 fixture、benchmark 输出和报告。

需要脱敏时保留足以定位问题的连接身份，不靠删除全部上下文制造不可定位的日志；也不为隐藏指纹而改变认证、证书验证或协议标准错误。

## 测试代码风格

- 目录、文件和项目自有标识符使用 PascalCase；`CMakeLists.txt`、第三方 API 和外部 wire/config 字段保留规定名称。
- 测试目录按 `Include/Prism/`、`Src/Prism/` 的真实 owner 和 CMake 责任 1:1 镜像对齐并维持 4–6 文件均衡，不保留旧分类、孤立单文件目录或超限大杂烩目录。
- `TEST`/`TEST_F` 和参数化用例放在 `.cpp`；测试 CPP ≤ 800 行，共享 HPP ≤ 800 行，且共享 HPP 不得承载测试正文。
- 测试同样遵守命名、尾随返回类型、120 行函数体、10 行 lambda 和参数个数规范；第三方宏与 ABI 保留其规定签名。
- 异步测试用项目 asio `co_spawn` 启动测试协程，由 `io_context.run()` 驱动完整生命周期。禁止用 `poll()`、`run_for()` 或固定 sleep 掩盖启动、完成和关闭竞态。
- 测试必须等待自身任务、半关闭和资源释放结束，断言输入、输出、错误和资源生命周期；不得用修改输入、扩大错误候选、延长 timeout 或删断言凑通过。

## 检查覆盖

| 项目 | 判定依据 |
| --- | --- |
| 文件、函数、lambda 的行数和函数参数硬上限 | `Scripts/Quality/SyntaxStyle.mjs` 在所选目录按 C++ 语法树检查。 |
| 代码命名、参数数目候选、`[[nodiscard]]` 和部分文档覆盖 | `Scripts/Quality/CodeConventions.mjs` 报告待审条目，由评审逐一判定。 |
| 改动的 `@details` 长度 | `Scripts/Quality/DoxygenDetails.mjs` 对照 Git 差异检查。 |
| 模块依赖与源码登记 | `Scripts/Quality/CodeConventions.mjs`、`Scripts/Architecture/TargetBoundaries.mjs` 和 `Scripts/Architecture/Reachability.mjs`。 |
| 头文件可独立包含 | 用所属目标的现有编译参数，检查以该头文件为唯一 include 的翻译单元。 |
| 文档路径和行号 | `Scripts/Docs/PathLinks.mjs` 和 `Scripts/Docs/LineCitations.mjs`。 |
| 文件名长度、条件分支、声明组织、实际排版、逐符号注释覆盖及契约语义 | 逐项对照本规范人工核对，排版可用 `clang-format` 辅助。 |
| 跨挂起点的保活、关闭等生命周期行为 | 按[所有权规范](Ownership.md)对照实现和调用方。 |

第三方命名和 ABI 例外以实际契约为据，ABI 例外按 `Scripts/Quality/Support/ForeignAbi.mjs` 中的登记核对。
