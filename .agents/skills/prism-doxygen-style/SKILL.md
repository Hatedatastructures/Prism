---
name: prism-doxygen-style
description: 为 Prism C++ 声明补写、更新或评审中文 Doxygen 注释。改动类型、成员、枚举值、函数或模板，以及签名未变但返回结果、借用、取消或关闭行为改变时使用。
---

# Prism Doxygen 注释风格

按下面的顺序完成本次注释改动。写代码时同步更新受影响的注释。做评审时，用文件、行号和符号指出具体缺项或事实冲突。写法依据 [Doxygen 注释规范](../../../Docs/Standards/Coding.md#doxygen-注释)。

## 定位要写的声明

1. 从用户给的符号、文件或本次代码改动圈定范围。跟踪文件可用 `git diff HEAD -- Include/Prism/Network/Transport/Relay/Writer.hpp Src/Prism/Network/Transport/Relay/Writer.cpp` 查看差异，把路径换成本次文件。新文件直接读取。工作区有并行改动时，按任务相关的文件和改动块选择声明。
2. 读完整声明。范围包含整个类型时，展开每个数据成员、枚举和枚举值，以及构造、析构和各个重载。类、结构体和联合体自身也要说明用途。实现改了输入、结果或生命周期时，也找到对应的头文件声明，即便签名原样保留。
3. 函数有单独声明时，把注释写在声明上方。函数只有定义时，写在定义上方。类型注释放在完整定义前，成员和枚举值各写在自身上方。已有注释就更新它。新增公开头时，用 `@file` 和 `@brief` 在文件开头写清它提供什么。

## 核实要写的事实

- **类型、成员和枚举值**。看构造、赋值处和读取处，确定它负责什么、存的是什么、该状态在哪一步成立。
- **函数**。先对签名找齐参数，再读实现及返回分支。确认参数是输入、输出还是两者，成功和失败各交付什么。返回引用或视图时，核实其有效期。
- **公开异步接口**。按适用项追到具体的复制或最后一次借用、回调交付、取消、EOF、最终关闭和 executor 切换点。分清请求受理、底层回执、任务退出和对端收到数据的时刻，把实现能保证的那一步写进结果。共用约定放在类型注释，单个方法写自己的条件和结果。对照[公共接口契约](../../../Docs/Standards/Coding.md#公共接口契约)和[所有权规范](../../../Docs/Standards/Ownership.md)。

遇到事实不清楚时继续查实际调用方和相关测试。把核实的事实写进注释。若实现、测试和现有注释矛盾，写下冲突的符号与位置，报告待确认的约定。

## 写入注释

用调用方能观察到的条件写短句。比如把专用槽占用的分支写成「已有半关闭请求在途时，通过回调报告 WouldBlock」。只有会改变调用方式的前提、错误或时机才留在接口注释中。

1. 先写一句中文 `@brief`，直接说用途。例如给成员写「当前等待回执的请求」，给枚举值写「已收到关闭回执」。只需这一句时用 `/** @brief ... */`。
2. 按签名顺序为每个模板参数写 `@tparam 名称 用途`，为每个函数参数写 `@param 名称 用途`。未命名的普通参数使用从 1 开始的位置。需要区分方向时用 `@param[in]`、`@param[out]` 或 `@param[in,out]`。引用或回调交付的结果写在该参数下。
3. 函数返回非 `void` 类型时写 `@return`。各类返回值按下表交代。
4. 还有一句会影响用法的补充时才加 `@details`。同一声明的多行、多段合计最多 25 字。汉字、字母、数字和标点计数，空白、标签和注释符号去掉。缩短旧注释时保留仍适用的约定，把缓冲有效期和结果分别写入 `@param` 和 `@return`，长流程放到所属模块文档。

| 返回值 | `@return` 要写明的内容 |
| --- | --- |
| `bool` | 哪个条件为真、其余情形返回什么。 |
| 计数或枚举 | 计数的单位及可能的部分结果，或枚举值分别在何时返回。 |
| `std::optional<T>` 或指针 | 何时有值，空值表示什么。 |
| `std::expected<T, E>`，包括 `T = void` | 成功值代表什么，失败时返回什么错误。 |
| `Net::awaitable<T>`，包括 `T = void` | 等待结束表示哪一步完成，以及后续如何取得结果或错误。 |

## 示例

类型和成员分别说清各自的用途。先写模板参数，再按函数声明写参数和结果。

```cpp
#include <cstddef>
#include <span>

namespace Prism::Transport
{
    /**
     * @brief 借用一段只读缓冲。
     * @tparam Element 缓冲里的元素类型。
     * @details 使用视图时，原缓冲要保持有效。
     */
    template <class Element>
    struct ReadView
    {
        /** @brief 调用方持有的元素范围。 */
        std::span<const Element> Data_;
    };

    /** @brief 记录写入端的关闭进度。 */
    enum class WriteState
    {
        /** @brief 关闭请求已受理。 */
        Closing,

        /** @brief 底层关闭已完成。 */
        Closed,
    };

    /**
     * @brief 检查指定位置是否能读取。
     * @tparam Element 缓冲里的元素类型。
     * @param View 要检查的只读缓冲视图。
     * @param Index 从零开始的元素位置。
     * @return 位置在缓冲内时返回 true，否则返回 false。
     */
    template <class Element>
    [[nodiscard]] auto HasElementAt(ReadView<Element> View, std::size_t Index) noexcept
        -> bool
    {
        return Index < View.Data_.size();
    }
} // namespace Prism::Transport
```

查看 `Include/Prism/Network/Transport/Relay/Writer.hpp` 的声明，再查 `Src/Prism/Network/Transport/Relay/Writer.cpp`。沿 `RequestClose()` 确认关闭请求受理的时机，沿 `Submit()` 和 `Complete()` 确认写入通过回调交付结果。对应的注释这样写。

```cpp
/**
 * @brief 请求关闭写入端。
 * @return 成功表示关闭请求已受理，失败时返回错误。
 */
[[nodiscard]] auto Close()
    -> ControlResult;

/**
 * @brief 提交一次借用缓冲的写入。
 * @param Input 调用方的缓冲，保持有效且不变，直到 Handler 开始执行。
 * @param Handler 接收实际写入的字节数和写入结果。
 * @details 取消或部分写入也遵守这一期限。
 */
auto WriteBorrowed(std::span<const std::byte> Input, Completion Handler)
    -> void;
```

## 验证

1. 对着本次差异逐个重读声明和注释。核对标签与参数名、返回分支、借用期限，以及每个成员和枚举值的独立说明。出现 `@see` 或 `@ref` 时确认目标存在。
2. 从仓库根运行 `node Scripts/Quality/DoxygenDetails.mjs`。脚本检查相对 `HEAD` 新增或变化的源码 `@details`，对照提交不同时用 `--base` 指定。用输出中的文件和行号区分本次改动和工作区里的其他改动。只读试写或检查 Git 差异以外的注释时，直接计算目标注释的字数。覆盖范围和事实仍由上一项确认。
3. 交付时说清更新了哪些声明、实际验证结果，以及哪些契约存在冲突或缺少证据。

<!-- prism-anchor:doxygen-contract-references
type=path-set
-->
Docs/Standards/Coding.md, Docs/Standards/Ownership.md, Scripts/Quality/DoxygenDetails.mjs, Include/Prism/Network/Transport/Relay/Writer.hpp, Src/Prism/Network/Transport/Relay/Writer.cpp
<!-- /prism-anchor -->
