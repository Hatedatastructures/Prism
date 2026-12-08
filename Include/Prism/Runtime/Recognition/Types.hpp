/**
 * @file Types.hpp
 * @brief Prism 识别模式、状态、预算和预读快照。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Recognition
{

    /** @brief 识别运行模式。 */
    enum class RecognitionMode : std::uint8_t
    {
        /** @brief 使用配置指定的候选。 */
        Configured,
        /** @brief 根据确定性选择器识别候选。 */
        Deterministic,
        /** @brief 串行试探多个候选。 */
        MixedTrial,
    };

    /**
     * @brief 返回识别模式的 canonical 名称
     * @param Mode 识别模式
     * @return 配置、诊断和性能结果使用的名称；未知值返回 Unknown。
     * @details 确定性模式名为 Deterministic。
     */
    [[nodiscard]] auto ToStringView(RecognitionMode Mode) noexcept
        -> std::string_view;

    /** @brief 候选检查阶段。 */
    enum class MatchState : std::uint8_t
    {
        /** @brief 当前输入不足以决定，需继续预读。 */
        NeedMore,
        /** @brief 当前前缀已排除该候选。 */
        Rejected,
        /** @brief 已满足结构检查，尚不能据此推断完成认证。 */
        Structural,
        /** @brief 候选检查返回已认证状态。 */
        Authenticated,
    };

    /** @brief 识别终态。 */
    enum class RecognitionStatus : std::uint8_t
    {
        /** @brief 已接受一个候选。 */
        Accepted,
        /** @brief 没有匹配的候选。 */
        NoMatch,
        /** @brief 不能唯一确定候选。 */
        Ambiguous,
        /** @brief 识别超过预算。 */
        BudgetExceeded,
        /** @brief 识别超过截止时刻。 */
        TimedOut,
        /** @brief 输入到达流结束。 */
        EndOfStream,
        /** @brief 底层 I/O 失败。 */
        IoError,
        /** @brief 连接已标记污染。 */
        Polluted,
    };

    /**
     * @brief 返回识别终态的稳定诊断名称
     * @param Status 识别终态
     * @return 小写下划线格式的状态名称；未知值返回 unknown。
     */
    [[nodiscard]] auto ToStringView(RecognitionStatus Status) noexcept
        -> std::string_view;

    /// 编译后的候选索引编号
    using CandidateId = std::uint16_t;

    /** @brief 表示未指定候选的编号。 */
    inline constexpr CandidateId InvalidCandidate = std::numeric_limits<CandidateId>::max();

    /**
     * @class CandidateBitmap
     * @brief 固定 128 位候选位图
     * @details 候选编号范围为 0 到 127。
     */
    struct CandidateBitmap
    {
        /** @brief 位图可表示的候选数量。 */
        static constexpr std::size_t Capacity = 128;
        /** @brief 位图可表示的候选数量上限。 */
        static constexpr std::size_t MaxCandidates = Capacity;
        /** @brief 存储位图的 64 位整数个数。 */
        static constexpr std::size_t WordCount = 2;

        /** @brief 按候选编号存储的位图字。 */
        std::array<std::uint64_t, WordCount> Words{};

        /**
         * @brief 设置候选位
         * @param Id 候选编号
         * @return 编号有效时返回 true，即使对应位已设置；编号越界时返回 false。
         */
        [[nodiscard]] auto Set(CandidateId Id) noexcept
            -> bool
        {
            const auto Index = static_cast<std::size_t>(Id);
            if (Index >= Capacity)
            {
                return false;
            }
            Words[Index / 64] |= (std::uint64_t{1} << (Index % 64));
            return true;
        }

        /**
         * @brief 清除候选位
         * @param Id 候选编号
         * @return 编号有效时返回 true，即使对应位已清除；编号越界时返回 false。
         */
        [[nodiscard]] auto Reset(CandidateId Id) noexcept
            -> bool
        {
            const auto Index = static_cast<std::size_t>(Id);
            if (Index >= Capacity)
            {
                return false;
            }
            Words[Index / 64] &= ~(std::uint64_t{1} << (Index % 64));
            return true;
        }

        /**
         * @brief 查询候选位
         * @param Id 候选编号
         * @return 编号有效且对应位已设置时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Test(CandidateId Id) const noexcept
            -> bool
        {
            const auto Index = static_cast<std::size_t>(Id);
            if (Index >= Capacity)
            {
                return false;
            }
            return (Words[Index / 64] & (std::uint64_t{1} << (Index % 64))) != 0;
        }

        /** @brief 清空全部候选位。 */
        auto Clear() noexcept
            -> void
        {
            Words = {};
        }

        /**
         * @brief 查询位图是否为空。
         * @return 没有候选位时为 true，否则为 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return Words[0] == 0 && Words[1] == 0;
        }

        /**
         * @brief 查询位图是否包含候选。
         * @return 至少有一个候选位时为 true，否则为 false。
         */
        [[nodiscard]] auto Any() const noexcept
            -> bool
        {
            return !Empty();
        }

        /**
         * @brief 统计候选位数量。
         * @return 已设置的候选位个数。
         */
        [[nodiscard]] auto Count() const noexcept
            -> std::size_t
        {
            return static_cast<std::size_t>(std::popcount(Words[0])) +
                static_cast<std::size_t>(std::popcount(Words[1]));
        }

        /**
         * @brief 与另一个位图求交集
         * @param Other 右侧位图
         */
        auto Intersect(const CandidateBitmap& Other) noexcept
            -> void
        {
            Words[0] &= Other.Words[0];
            Words[1] &= Other.Words[1];
        }

        /**
         * @brief 与另一个位图求并集
         * @param Other 右侧位图
         */
        auto Union(const CandidateBitmap& Other) noexcept
            -> void
        {
            Words[0] |= Other.Words[0];
            Words[1] |= Other.Words[1];
        }

        /**
         * @brief 比较两个候选位图。
         * @param 1 右侧位图。
         * @return 所有位相同时为 true，否则为 false。
         */
        [[nodiscard]] auto operator==(const CandidateBitmap&) const noexcept -> bool = default;
    };

    /** @brief 一次识别允许使用的资源预算。 */
    struct RecognitionBudget
    {
        /** @brief 最多预读的字节数。 */
        std::size_t MaxProbeBytes{64 * 1024};
        /** @brief 允许的候选数量上限。 */
        std::uint16_t MaxCandidates{16};
        /** @brief 允许的密码学试探次数上限。 */
        std::uint16_t MaxCryptoTrials{8};
        /** @brief 允许的路由数量上限。 */
        std::size_t MaxRoutes{256};
        /** @brief 候选名称的最大字节数。 */
        std::size_t MaxCandidateNameBytes{128};
        /** @brief scheme 名称的最大字节数。 */
        std::size_t MaxSchemeBytes{64};
        /** @brief 单次识别的总超时时长。 */
        std::chrono::milliseconds Timeout{3000};
    };

    /** @brief ProbeBuf::Ensure 的字节数量、状态与原生错误结果。 */
    struct ProbeFillResult
    {
        /** @brief 本次读取的识别状态。 */
        RecognitionStatus Status{RecognitionStatus::Accepted};
        /** @brief 本次新增的字节数。 */
        std::size_t Added{0};
        /** @brief 本次返回的错误码；没有错误码时为空。 */
        std::error_code Error{};
    };

    /** @brief 单次 ProbeBuf 读取的字节数量、状态与原始终止失败。 */
    struct ProbeReadResult
    {
        /** @brief 本次读取的识别状态。 */
        RecognitionStatus Status{RecognitionStatus::Accepted};
        /** @brief 本次新增的字节数。 */
        std::size_t Added{0};
        /** @brief 本次或既存终态的失败值；无失败时为成功值。 */
        Prism::Fault::Failure Failure{};
    };

    /**
     * @struct ProbeSnapshot
     * @brief 预读数据的稳定只读快照
     * @details 支持共享缓冲或同步零分配借用视图。
     * @note 快照活跃时 ProbeBuf 增长须写时复制；借用视图仅在同步检查期间有效。
     */
    struct ProbeSnapshot
    {
        /** @brief 快照持有的不可变字节数组；可为空。 */
        std::shared_ptr<const std::vector<std::byte>> Storage;
        /** @brief 同步热路径借用的只读字节范围；仅在 Storage 为空时生效。 */
        std::span<const std::byte> Borrowed{};

        /**
         * @brief 构造零分配同步借用快照。
         * @param View 仅在同步调用期间有效的只读字节视图。
         * @return 持有借用视图的快照，不触发堆分配。
         */
        [[nodiscard]] static auto FromBorrowed(const std::span<const std::byte> View) noexcept
            -> ProbeSnapshot
        {
            ProbeSnapshot Result;
            Result.Borrowed = View;
            return Result;
        }

        /**
         * @brief 借用快照字节。
         * @return 只读视图；没有存储时为空，使用期间须保活原存储或借用缓冲。
         */
        [[nodiscard]] auto Data() const noexcept
            -> std::span<const std::byte>
        {
            if (Storage)
            {
                return std::span<const std::byte>(*Storage);
            }
            return Borrowed;
        }

        /**
         * @brief 读取快照大小。
         * @return 持有的字节数；无存储时为零。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            if (Storage)
            {
                return Storage->size();
            }
            return Borrowed.size();
        }

        /**
         * @brief 检查快照是否为空。
         * @return 无字节时为 true，否则为 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return Size() == 0;
        }
    };

} // namespace Prism::Recognition
