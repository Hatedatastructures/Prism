/** @file EntityId.hpp
 * @brief Prism 的强类型数值和文本标识符。
 */
#pragma once

#include <compare>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Identifier
{

    /**
     * @brief 按值持有带类型标签的标识符。
     * @tparam Tag 区分不同标识用途的类型标签。
     * @tparam ValueType 标识值的类型。
     */
    template <typename Tag, typename ValueType = std::uint64_t>
    class Id final
    {
    public:
        /** @brief 标识值类型。 */
        using value_type = ValueType;

        /** @brief 创建值为默认值的标识符。 */
        constexpr Id() noexcept = default;

        /**
         * @brief 从指定值创建标识符。
         * @param ValueValue 要保存的标识值。
         */
        explicit constexpr Id(const ValueType ValueValue) noexcept : Value_(ValueValue)
        {
        }

        /**
         * @brief 查询标识值。
         * @return 保存的标识值。
         */
        [[nodiscard]] constexpr auto Value() const noexcept
            -> ValueType
        {
            return Value_;
        }

        /**
         * @brief 检查标识值是否不同于默认值。
         * @return 非默认值返回 true，否则返回 false。
         */
        [[nodiscard]] constexpr explicit operator bool() const noexcept
        {
            return Value_ != ValueType{};
        }

        /**
         * @brief 比较两个同类型标识符。
         * @param 1 左侧标识符。
         * @param 2 右侧标识符。
         * @return 标识值相同时返回 true，否则返回 false。
         */
        friend constexpr auto operator==(const Id&, const Id&) noexcept -> bool = default;

        /**
         * @brief 按标识值比较两个同类型标识符的顺序。
         * @param 1 左侧标识符。
         * @param 2 右侧标识符。
         * @return 底层标识值的三向比较结果。
         */
        friend constexpr auto operator<=>(const Id&, const Id&) noexcept = default;

    private:
        /** @brief 按值保存的标识。 */
        ValueType Value_{};
    };

    /**
     * @brief 按值持有带类型标签的文本标识符。
     * @tparam Tag 区分不同标识用途的类型标签。
     */
    template <typename Tag>
    class TextId final
    {
    public:
        /** @brief 创建空文本标识符。 */
        TextId() = default;

        /**
         * @brief 复制文本并创建标识符。
         * @param Value 调用期间借用的文本。
         */
        explicit TextId(std::string_view Value) : Value_(Value)
        {
        }

        /**
         * @brief 接收字符串并创建标识符。
         * @param Value 按值接收并移入对象的文本。
         */
        explicit TextId(std::string Value) : Value_(std::move(Value))
        {
        }

        /**
         * @brief 复制文本并创建标识符。
         * @param Value 调用期间借用的文本。
         * @return 拥有文本副本的标识符。
         */
        [[nodiscard]] static auto From(std::string_view Value)
            -> TextId
        {
            return TextId(Value);
        }

        /**
         * @brief 借用标识符文本。
         * @return 文本视图；对象销毁、移动或赋值后不得继续使用。
         */
        [[nodiscard]] auto Value() const noexcept
            -> std::string_view
        {
            return Value_;
        }

        /**
         * @brief 检查文本是否为空。
         * @return 文本为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return Value_.empty();
        }

        /**
         * @brief 检查文本是否非空。
         * @return 文本非空时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return !Empty();
        }

        /**
         * @brief 比较两个同类型文本标识符。
         * @param 1 左侧标识符。
         * @param 2 右侧标识符。
         * @return 文本相同时返回 true，否则返回 false。
         */
        friend auto operator==(const TextId&, const TextId&) noexcept -> bool = default;

        /**
         * @brief 按文本比较两个同类型标识符的顺序。
         * @param 1 左侧标识符。
         * @param 2 右侧标识符。
         * @return 文本的三向比较结果。
         */
        friend auto operator<=>(const TextId&, const TextId&) noexcept = default;

    private:
        /** @brief 标识符持有的文本。 */
        std::string Value_;
    };

    /** @brief 区分内建项标识的类型标签。 */
    struct BuiltinTag;
    /** @brief 区分快照标识的类型标签。 */
    struct SnapshotTag;
    /** @brief 区分内建项快照标识的类型标签。 */
    struct BuiltinSnapshotTag;
    /** @brief 区分请求标识的类型标签。 */
    struct RequestTag;
    /** @brief 区分配置代次标识的类型标签。 */
    struct GenerationTag;
    /** @brief 区分进程标识的类型标签。 */
    struct ProcessTag;
    /** @brief 区分工作线程标识的类型标签。 */
    struct WorkerTag;
    /** @brief 区分会话标识的类型标签。 */
    struct SessionTag;
    /** @brief 区分流标识的类型标签。 */
    struct StreamTag;
    /** @brief 区分任务标识的类型标签。 */
    struct TaskTag;
    /** @brief 区分操作标识的类型标签。 */
    struct OperationTag;
    /** @brief 区分账户标识的类型标签。 */
    struct AccountTag;
    /** @brief 区分类别文本标识的类型标签。 */
    struct KindTag;
    /** @brief 区分名称文本标识的类型标签。 */
    struct NameTag;

    /** @brief 内建项的数值标识。 */
    using BuiltinId = Id<BuiltinTag>;
    /** @brief 快照的数值标识。 */
    using SnapshotId = Id<SnapshotTag>;
    /** @brief 内建项快照的数值标识。 */
    using BuiltinSnapshotId = Id<BuiltinSnapshotTag>;
    /** @brief 请求的数值标识。 */
    using RequestId = Id<RequestTag>;
    /** @brief 配置代次的数值标识。 */
    using GenerationId = Id<GenerationTag>;
    /** @brief 进程的数值标识。 */
    using ProcessId = Id<ProcessTag>;
    /** @brief 工作线程的数值标识。 */
    using WorkerId = Id<WorkerTag>;
    /** @brief 会话的数值标识。 */
    using SessionId = Id<SessionTag>;
    /** @brief 流的数值标识。 */
    using StreamId = Id<StreamTag>;
    /** @brief 任务的数值标识。 */
    using TaskId = Id<TaskTag>;
    /** @brief 操作的数值标识。 */
    using OperationId = Id<OperationTag>;
    /** @brief 账户的数值标识。 */
    using AccountId = Id<AccountTag>;
    /** @brief 类别的文本标识。 */
    using KindId = TextId<KindTag>;
    /** @brief 名称的文本标识。 */
    using NameId = TextId<NameTag>;

} // namespace Prism::Identifier

namespace Prism
{

    using Identifier::AccountId;
    using Identifier::AccountTag;
    using Identifier::BuiltinId;
    using Identifier::BuiltinSnapshotId;
    using Identifier::BuiltinSnapshotTag;
    using Identifier::BuiltinTag;
    using Identifier::GenerationId;
    using Identifier::GenerationTag;
    using Identifier::Id;
    using Identifier::KindId;
    using Identifier::NameId;
    using Identifier::OperationId;
    using Identifier::OperationTag;
    using Identifier::ProcessId;
    using Identifier::ProcessTag;
    using Identifier::RequestId;
    using Identifier::SessionId;
    using Identifier::SessionTag;
    using Identifier::SnapshotId;
    using Identifier::SnapshotTag;
    using Identifier::StreamId;
    using Identifier::StreamTag;
    using Identifier::TaskId;
    using Identifier::TaskTag;
    using Identifier::WorkerId;
    using Identifier::WorkerTag;

} // namespace Prism

namespace Prism::Foundation::Identifier
{

    /**
     * @brief 为 TCP 和 QUIC 入口预留不复用的进程级 SessionId。
     * @return 未耗尽时返回非零 ID；序列耗尽后返回空 ID。
     */
    [[nodiscard]] auto ReserveSessionId() noexcept
        -> Prism::SessionId;

} // namespace Prism::Foundation::Identifier
