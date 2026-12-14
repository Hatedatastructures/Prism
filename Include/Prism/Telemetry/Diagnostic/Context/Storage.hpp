/** @file Storage.hpp
 * @brief 进程拥有的有界不可变上下文槽与固定文本存储。
 */
#pragma once
#include <Prism/Telemetry/Diagnostic/Format/FieldTable.hpp>
#include <Prism/Telemetry/Diagnostic/Format/PrefixBuffer.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 每个字段使用目录定义的真实容量，不给全部文本都分配最大字段容量。 */
    inline constexpr auto ContextTextOffsets = []
    {
        std::array<std::size_t, FieldTable::Count + 1U> Result{};
        for (const auto& Descriptor : FieldTable::Descriptors())
        {
            const auto Index = static_cast<std::size_t>(Descriptor.Id);
            Result[Index + 1U] = Result[Index] + Descriptor.MaxLength;
        }
        return Result;
    }();

    /** @brief 固定字段载荷；文本视图可借用外部存储。 */
    union FieldPayload final
    {
        /** @brief 数值和身份字段使用的无符号载荷。 */
        std::uint64_t Unsigned;
        /** @brief 布尔字段的载荷。 */
        bool Boolean;
        /** @brief 文本字段的借用视图；存储来源由字段绑定决定。 */
        std::string_view Text;

        /** @brief 初始化无符号载荷为零。 */
        constexpr FieldPayload() noexcept : Unsigned(0U)
        {
        }
    };

    /** @brief 字段绑定；借用文本须在提交或长期派生时复制。 */
    struct FieldBinding final
    {
        /** @brief 内置字段目录中的标识。 */
        FieldId Id{};
        /** @brief 指示如何解释载荷的字段值类型。 */
        FieldValueKind Kind{FieldValueKind::Unsigned};
        /** @brief 标记文本视图是否借用外部存储。 */
        bool BorrowedText{false};
        /** @brief 标记该字段文本是否已截断。 */
        bool Truncated{false};
        /** @brief 按 Kind 解释的字段载荷。 */
        FieldPayload Payload{};
    };

    /**
     * @brief 复制固定文本，必要时脱敏并标记 UTF-8 截断。
     * @param Input 调用期间借用的输入文本。
     * @param Output 接收文本的缓冲区。
     * @param Sensitive 为 true 时先对输入执行脱敏。
     * @return 写入的字节数及是否发生截断。
     */
    [[nodiscard]] auto StoreFieldText(const std::string_view Input, const std::span<char> Output,
        const bool Sensitive) noexcept
        -> std::pair<std::size_t, bool>;

    /** @brief 单个长期上下文只拥有每个字段的当前文本。 */
    struct CtxStore final
    {
        /** @brief 长期上下文字段定义允许的最大文本长度，单位字节。 */
        static constexpr std::size_t TextBytes = 256U;
        /** @brief 缓存 Worker 和 Session 身份及其可读前缀。 */
        PrefixBuf Prefix{};
        /** @brief 按加入顺序保存的目录字段绑定。 */
        std::array<FieldBinding, FieldTable::Count> Overflow{};
        /** @brief 按字段目录偏移划分的长期文本存储。 */
        std::array<char, ContextTextOffsets.back()> Text{};
        /** @brief Overflow 中当前有效的字段绑定数量。 */
        std::uint8_t Count{0U};
        /** @brief 槽内容复制后，将有效文本绑定重新指向本槽存储。 */
        auto Rebind() noexcept
            -> void;

        /**
         * @brief 替换或新增一个目录字段，文本复制到当前槽。
         * @param Binding 有效目录字段及其匹配类型；文本在调用期间保持有效。
         * @note 调用方须保证字段 ID 和类型有效；此方法不另行验证。
         */
        auto Set(FieldBinding Binding) noexcept
            -> void;
    };

    /** @brief 进程上下文池，常用槽静态驻留，超过常用容量时按需分配，统一受位图限制。 */
    class ContextPool final
    {
    public:
        /** @brief 进程上下文池的固定槽位数。 */
        static constexpr std::size_t Capacity = 16384U;
        /** @brief 占用位图的 64 位原子字数。 */
        static constexpr std::size_t WordCount = Capacity / 64U;

        /** @brief 保存上下文池槽位的数据和引用计数。 */
        struct Slot final
        {
            /** @brief 当前槽位持有的引用数。 */
            std::atomic<std::uint32_t> References{0U};
            /** @brief 归还时使用的位图索引，与槽的存储地址无关。 */
            std::uint32_t Index{0U};
            /** @brief 槽位内的上下文数据。 */
            CtxStore Value{};
        };

        /**
         * @brief 先尝试常驻槽，全部占用或竞争时从剩余额度申请临时槽。
         * @return 成功时返回持有一份引用的槽，容量耗尽、分配失败或竞争时返回空指针。
         */
        [[nodiscard]] auto TryAcquire() noexcept
            -> Slot*;

        /**
         * @brief 归还一份槽引用，最后一份引用释放时销毁临时存储并归还位图额度。
         * @param Value 本池中持有引用的槽；空指针不操作。
         */
        auto Release(Slot* Value) noexcept
            -> void;

        /**
         * @brief 取得静态存储期的进程上下文池。
         * @return 进程池的引用。
         */
        [[nodiscard]] static auto Get() noexcept
            -> ContextPool&;

    private:
        /** @brief 常驻八个位图字，覆盖 512 份并发上下文。 */
        static constexpr std::size_t InlineWords = 8U;
        /** @brief 常规负载直接使用静态槽，无需分配。 */
        std::array<Slot, InlineWords * 64U> Slots_{};
        /** @brief 槽位占用位图；每位对应一个槽。 */
        std::array<std::atomic<std::uint64_t>, WordCount> Used_{};
        /** @brief 选择下次扫描起始位图字的递增提示。 */
        std::atomic<std::size_t> Hint_{0U};
    };

    /** @brief 静态初始化，不在首条请求时取得 guard 或分配。 */
    extern constinit ContextPool ProcessContextPool;

    inline auto ContextPool::Get() noexcept
        -> ContextPool&
    {
        return ProcessContextPool;
    }

    /** @brief 复制和移动只调整槽引用，归还不分配且无执行器依赖。 */
    class ContextOwner final
    {
    public:
        /** @brief 创建不持有槽的空 owner。 */
        ContextOwner() = default;

        /**
         * @brief 接管进程池中的一份已有槽引用，不增加引用计数。
         * @param Slot 从进程池取得的槽引用；可为空。
         */
        explicit ContextOwner(ContextPool::Slot* Slot) noexcept;

        /**
         * @brief 共享另一 owner 的槽并增加引用计数。
         * @param Other 要复制的 owner。
         */
        ContextOwner(const ContextOwner& Other) noexcept;

        /**
         * @brief 移交槽引用并清空来源 owner。
         * @param Other 要移交的 owner。
         */
        ContextOwner(ContextOwner&& Other) noexcept;

        /**
         * @brief 交换槽引用，释放当前对象原持有的引用。
         * @param Other 按值接收的新 owner。
         * @return 当前 owner 的引用。
         */
        auto operator=(ContextOwner Other) noexcept -> ContextOwner&;

        /** @brief 归还持有的槽引用；空 owner 不操作。 */
        ~ContextOwner();

        /**
         * @brief 检查是否持有上下文槽。
         * @return 持有槽时为 true，否则为 false。
         */
        explicit operator bool() const noexcept
        {
            return Slot_ != nullptr;
        }

        /**
         * @brief 借用槽内存储。
         * @return 槽内存储指针；调用前须确认 owner 非空，使用期间须保持槽引用。
         */
        auto operator->() const noexcept
            -> CtxStore*
        {
            return &Slot_->Value;
        }

        /**
         * @brief 借用槽内存储。
         * @return 槽内存储引用；调用前须确认 owner 非空，使用期间须保持槽引用。
         */
        [[nodiscard]] auto Get() const noexcept
            -> CtxStore&
        {
            return Slot_->Value;
        }

        /**
         * @brief 从进程池取得独立槽，并在来源非空时复制其内容。
         * @return 新槽 owner；池容量不足或竞争失败时为空。
         * @note 来源为空时，取得槽成功仍返回持有空内容的 owner。
         */
        [[nodiscard]] auto Clone() const noexcept
            -> ContextOwner;

    private:
        /** @brief 持有一份引用的进程池槽；空时不持有槽。 */
        ContextPool::Slot* Slot_{nullptr};
    };
} // namespace Prism::Diagnose::Detail
