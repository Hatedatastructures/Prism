---
name: prism-coding-style
description: 在新增、修改或评审 Prism C++ 代码时，检查大驼峰命名、类型别名、模块类型归属、声明组织、函数签名和排版。
---

# Prism C++ 代码风格

按 [C++ 编码规范](../../../Docs/Standards/Coding.md) 检查本次改动。结构调整涉及借用、并发或关闭时，按[所有权规范](../../../Docs/Standards/Ownership.md)核对原有契约。改动涉及应记录的声明或行为时，同时执行 [Doxygen 注释技能](../prism-doxygen-style/SKILL.md)。

## 逐项核对写法

| 项目 | 合规写法和检查动作 |
| --- | --- |
| 大驼峰命名 | 自有文件、类型、别名、函数、参数和变量使用大驼峰，例如 `ReadWindow.hpp`、`WriteFailure`、`HasBytes()`、`ErrorCode`。数据成员如 `Pending_`，宏如 `PRISM_ENABLE_ASAN`。第三方接口沿用其规定名称。 |
| 文件名长度 | 新增或改名时，只数文件名主体中的英文字母，扩展名不计。最多 16 个，例如 `CandidateFactory.hpp`（16 字母）或 `ReadWindow.hpp`。 |
| 主类与文件 | 有明确主类的头文件及其主要实现文件使用同名主体。需要缩写时同步迁移类、文件和调用者。并列类型的集合按共同职责命名。 |
| 别名 | 命名空间用 `namespace Fault = Prism::Fault;` 或 `namespace Net = boost::asio;`。长类型用有用途的别名，例如 `using WriteFailure = Prism::Fault::Failure;`。先找已有别名，再选择最小作用域。禁止 `using namespace`。 |
| 类型与成员 | 公开构造、操作和查询集中在私有实现之前。数据成员一项一声明，同一职责放一组，组间空一行。先查初始化和析构次序再调整。 |
| 状态 | 同一过程的互斥阶段用 `enum class`。可同时成立的条件分别用字段表达，沿写入点核实各自的更新者。 |
| 头文件 | 直接包含所需完整类型的定义头。有对应接口头的 `.cpp` 先包含该头，再检查头文件能否作为唯一 include。 |
| 大括号与缩进 | 用 4 空格缩进命名空间、类型和函数体。左大括号另起一行，短函数体也展开。访问修饰符和所属类型的声明对齐。 |
| 函数间空行 | 同一作用域里相邻的声明或定义之间留一个空行。下一函数的 Doxygen 注释和签名贴在一起，空行留在注释之前。 |
| 语句排版 | 一行一条独立语句。把挤在一行的声明、赋值、调用或断言拆开，原有执行顺序保持一致。 |
| 指针、引用和续行 | 写 `std::byte*`、`const Buffer&`。续行缩进 4 格，按 110 列摆放参数。同一行可以容纳多个参数。 |
| 函数签名 | 有意义的结果标记 `[[nodiscard]]`。参数后的 `const`、`noexcept` 接在右括号后，`-> T` 和 `-> void` 固定另起一行，多缩进 4 格。`override`、`final` 跟在返回类型后。通常最多 2 个参数，复杂边界最多 3 个。 |
| 模式与单位 | 从调用处核对参数含义。含义不清的布尔模式用命名枚举，例如 `Close(CloseMode::Drain)`。时长优先用 `std::chrono`，整数大小或计数的名称写明单位，例如 `MaxFrameBytes` 和 `SlotCount`。 |
| 条件分支 | 禁止三目运算符 `?:`。用带大括号的 `if`、`else if` 和 `else`。改写时保留原结果类型，只求值选中的分支。 |
| 规模与条件 | 公共生产头最多 600 行，测试 CPP 和共享测试 HPP 最多 800 行，函数体最多 120 行，lambda 最多 10 行。包含两个及以上子表达式或跨 owner 读取状态的 `if`、`while` 提取为带中文 `@brief` 的 `Is…`、`Has…`、`Can…` 等命名谓词。 |

## 确定检查范围

修改前核对目标文件、相邻公共和私有声明、所属 CMake target，以及相关调用者和测试。

| 改动 | 核对对象 |
| --- | --- |
| 命名、签名或排版 | 当前声明、定义及同一类中相邻的接口。签名发生变化时检查重载、override 和直接调用方。 |
| 类型布局或状态重组 | 对外入口、主要调用链、各字段的读写位置，以及构造和析构次序。 |
| 拆分、移动或新增文件 | 需要完整类型的调用方、头文件实际引用、所属 `CMakeLists.txt` 及对应测试。 |
| 排查风格检查失败 | 脚本报告的位置、对应规范和触发检查的语法。必要时查看解析结果和仓库登记的第三方 ABI。 |

## 选择类型和别名的位置

1. 先在当前模块查类型的定义、已有别名和使用者。已有的项目别名通过其声明头取得，保持类型归属清楚。
2. 新别名只服务一个类或 `.cpp` 时，写在类内或该文件的匿名命名空间。多个文件共享同一用途时，由表达该用途的模块放入一个共用头，使用者包含它。
3. 一组枚举、值类型或别名为多个文件所用时，检查本模块现有的 `Types.hpp` 是否合适。公开用法可以参考 `Include/Prism/Protocols/Proxy/Socks5/Types.hpp`，实现内部可以参考 `Src/Prism/Application/Shutdown/Types.hpp`。有独立职责的类型保留自己的头。按[模块类型文件](../../../Docs/Standards/Coding.md#模块类型文件)核对。
4. 移动前查看谁依赖完整类型，移动后核对 include 方向、相应 CMake 登记和使用者的入口。C++ 头文件用 `#pragma once`。
5. 新增或整理头文件时，用所属目标现有的 C++ 标准、宏和 include 路径，做一次只包含该头文件的语法检查。对于有接口头的 `.cpp`，再核对它是否首先包含接口头。

## 走读公开接口和私有状态

1. 从类的公开入口开始。检查调用者能否顺着构造、主要操作和状态查询读完接口。遇到公开区被大段槽位、回调或状态定义隔开时，指出具体声明及其用途。
2. 对放在公开头中的私有类型，定位需要完整定义的代码。检查模板、内联函数、按值成员和析构点，再决定完整定义适合放在当前头、私有头还是实现文件。
3. 从主要调用链定位字段的读写点。按职责把资源、写入队列、关闭状态和错误记录分别排列。组间空一行，每个字段的注释跟着自己的声明。
4. 整理多个状态标志前，列出实际会同时成立的组合及各字段的写入者。由同一对象推进且互斥的阶段可合并为一个 `enum class`。独立条件各用自己的字段，并按所有权规范核对同步方式。
5. 移动成员或提取私有类型前，核对成员初始化及逆序析构、异步回调持有的 owner、原子发布和可见性。按改动内容定位涉及的现有生命周期测试。

## 核对签名和排版

- 用上表逐个走读新增或改动的声明。遇到特殊签名和别名时，核对规范的[命名与别名](../../../Docs/Standards/Coding.md#命名与别名)及[排版与签名](../../../Docs/Standards/Coding.md#排版与签名)。
- 对照声明和定义检查命名、参数、限定符和返回类型。审查 `[[nodiscard]]` 时说明忽略结果会丢失什么。第三方回调的固定签名按实际 ABI 核对。
- 查一个实际调用点。布尔值选择模式且含义难辨时，用枚举值说明意图。时长优先使用 `std::chrono`，再从整数参数或字段的名字确认它数的是字节、槽位还是毫秒。
- 用 `clang-format --style=file <文件>` 预览基础排版，可加 `--lines=起始行:结束行` 限制格式化范围。应用排版后核对相邻函数间的单个空行，把合并到参数行的 `-> T` 和 `-> void` 恢复到下一行。
- 查函数体中同一行的多个动作，拆成独立语句。比如先写一行 `co_await` 取得结果，再另起一行保存错误，最后用单独一行写断言。
- 根据规范检查折行、参数列表和成员声明。记录具体问题，例如多个独立的关闭标志挤在一行，或者依赖长类型名做续行对齐。
- 检查复杂条件和长函数时，先追踪条件含义、错误路径和调用者，再决定命名谓词或拆分点。规模检查和职责检查各自给出结论。

## 示例

以下参考协议与网络属性测试中的协程写法，演示文件内别名、尾随返回和函数间空行。别名、参数和函数名用大驼峰，`Net::io_context` 保留 Asio 的类型名。

```cpp
namespace
{
    using DatagramAssociation = Prism::Contract::DatagramAssoc;
    using TestAwaitable = Net::awaitable<void>;

    /**
     * @brief 关闭并排空关联。
     * @param Association 须保持有效至等待结束的关联。
     * @return 等待关联关闭与排空。
     */
    auto CloseAndDrain(DatagramAssociation& Association)
        -> TestAwaitable;

    /**
     * @brief 检查已联系来源的过滤行为。
     * @param Io 驱动测试网络操作的事件循环。
     * @return 等待来源过滤断言和套接字清理结束。
     */
    auto RunMultiTargetAndSourceFilter(Net::io_context& Io)
        -> TestAwaitable;
} // namespace
```

审查 `Include/Prism/Network/Transport/Relay/Writer.hpp` 时，从 `Write()`、`Close()` 和 `Drain()` 进入实现。沿 `Src/Prism/Network/Transport/Relay/Writer.cpp` 查槽位预约、写入推进和关闭回执的读写路径。

槽位预约可以从 `SlotUsed`、`Slots` 和 `NextTicket` 追到提交和回收。关闭状态按写入位置和推进条件核对。

| 字段 | 写入位置 | 推进条件 |
| --- | --- | --- |
| `StopHandled` | `Stop()` 成功向 driver 发起取消后设置。 | `Pump()` 还要等在途写入退出，才能下发关闭。 |
| `CloseIssued` | `Pump()` 成功调用 driver 的 `Close()` 后设置。 | 关闭已下发，进入等待底层活动排空的路径。 |
| `CloseConfirmed` | `CloseRetirement` 处理关闭回执时设置。 | `IsRetired()` 还要核对预约计数和失败状态。 |

如果公开操作排在大段私有定义之后，先展示调用者需要看到的声明。随后根据完整类型的使用点决定私有定义的落点。

```cpp
/** @brief 按顺序提交和结束写入。 */
class Writer final
{
public:
    /** @brief 关闭请求或排空操作的结果。 */
    using ControlResult = std::expected<void, Fault::Failure>;

    /**
     * @brief 请求关闭写入端。
     * @return 成功表示请求已受理，失败时返回错误。
     */
    [[nodiscard]] auto Close()
        -> ControlResult;

    /**
     * @brief 停止接收新写入，等待已有任务退出。
     * @return 等待结束后交付结果，失败时返回错误。
     */
    [[nodiscard]] auto Drain()
        -> Net::awaitable<ControlResult>;

private:
    struct State;

    /** @brief 写入和关闭操作共用的状态。 */
    std::shared_ptr<State> State_;
};
```

这段展示公开接口的排列。把 `State` 的类型注释和成员注释写在实现侧的完整定义处。整理时核对调用方需要的类型、状态推进条件和释放顺序。

以 `RelayState.hpp` 为例，写入阶段一次只有一个值。读取方向到达 EOF 可以和任一写入阶段同时成立。待写计数和连接状态各放一组。

```cpp
/**
 * @file RelayState.hpp
 * @brief 保存中继会话的转发状态。
 */
#pragma once

#include <cstddef>

namespace Prism::Transport
{
    /** @brief 表示写入方向的关闭阶段。 */
    enum class WriteStage
    {
        /** @brief 可以接收新的写入。 */
        Open,

        /** @brief 正在等待已有写入结束。 */
        Closing,

        /** @brief 写入方向已关闭。 */
        Closed,
    };

    /** @brief 记录由会话在自身 strand 上更新的转发状态。 */
    struct RelayState
    {
        /** @brief 等待写出的请求数。 */
        std::size_t PendingWrites_{0};
        /** @brief 等待写出的字节数。 */
        std::size_t PendingBytes_{0};

        /** @brief 写入方向目前的关闭阶段。 */
        WriteStage Stage_{WriteStage::Open};
        /** @brief 是否已读到 EOF。 */
        bool ReadEnded_{false};
    };
} // namespace Prism::Transport
```

## Windows 纯大小写改名

先确认临时文件名空闲，再用中间名记录两次改名。替换例子中的路径为本次实际文件。

```powershell
git mv a.hpp tmp_a.hpp
git mv tmp_a.hpp A.hpp
```

随后检查 include、CMake、脚本和文档里的名称，并在 Linux CI 或 WSL 验证大小写。

## 验证

在仓库根运行与改动匹配的检查。

| 检查 | 用途 |
| --- | --- |
| `node Scripts/Quality/SyntaxStyle.mjs` | 语法树驱动的文件、函数、lambda 和参数等检查。可用 `--scope` 指定实际受影响的源码或测试目录。 |
| `node Scripts/Quality/CodeConventions.mjs` | 检查依赖与管理接口约定。命名、参数候选和 `[[nodiscard]]` 从报告项逐条确认。 |
| `node Scripts/Architecture/TargetBoundaries.mjs` | 检查 include 与 CMake target 的边界。 |
| `node Scripts/Architecture/Reachability.mjs` | 检查移动或拆分后源码是否仍纳入所属 target。 |
| `node Scripts/Docs/PathLinks.mjs --include-docs` 与 `node Scripts/Docs/LineCitations.mjs --include-docs` | 改名或拆分后验证文档路径和行号。 |

判定误报时先定位报告项和原声明，再验证上游签名或文件归属。参数的外部 ABI 例外按 `Scripts/Quality/Support/ForeignAbi.mjs` 核对。对涉及依赖和资源归属的重构，先确定 owner 和调用关系，再调整声明体量。行为验证保留原有断言，并按仓库授权执行。

报告实际执行的检查及范围。人工发现写明文件、行号、规则依据与修改方向。工具缺失、解析失败和已有差异分别记录实际状态。

<!-- prism-anchor:style-gate-scripts
type=path-set
-->
Docs/Standards/Coding.md, .clang-format, Scripts/Quality/SyntaxStyle.mjs, Scripts/Quality/CodeConventions.mjs, Scripts/Architecture/TargetBoundaries.mjs, Scripts/Architecture/Reachability.mjs, Scripts/Docs/PathLinks.mjs, Scripts/Docs/LineCitations.mjs, Scripts/Quality/Support/ForeignAbi.mjs
<!-- /prism-anchor -->

<!-- prism-anchor:signature-and-declaration-examples
type=path-set
-->
Include/Prism/Network/Transport/Relay/Writer.hpp, Src/Prism/Network/Transport/Relay/Writer.cpp
<!-- /prism-anchor -->
