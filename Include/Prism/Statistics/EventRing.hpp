/** @file EventRing.hpp @brief 真实保留、终态配额与可检测丢失区间的有界事件环。 */
#pragma once

#include <Prism/Statistics/Types.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <vector>

namespace Prism::Statistics
{
    /** @brief 表示事件写入的结果。 */
    enum class EventAppendStatus : std::uint8_t
    {
        /** @brief 事件已保存。 */
        Accepted,
        /** @brief 普通事件未保存。 */
        Dropped,
        /** @brief 终态事件未保存。 */
        TerminalDropped,
    };

    /** @brief 一次事件写入的状态和分配结果。 */
    struct EventAppendResult final
    {
        /** @brief 事件写入状态。 */
        EventAppendStatus Status{EventAppendStatus::Dropped};
        /** @brief 已保存事件的序号；未保存时为零。 */
        std::uint64_t Sequence{0};
        /** @brief 终态事件是否使用了预留容量。 */
        bool UsedReservation{false};

        /**
         * @brief 判断事件是否已保存。
         * @return 已保存返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return Status == EventAppendStatus::Accepted;
        }
    };

    /** @brief 事件环当前容量和丢失统计。 */
    struct EventCounts final
    {
        /** @brief 当前保存的事件数。 */
        std::size_t Size{0};
        /** @brief 事件环的总容量。 */
        std::size_t Capacity{0};
        /** @brief 为终态事件预留的容量。 */
        std::size_t TerminalReservation{0};
        /** @brief 已被终态事件使用的预留容量。 */
        std::size_t TerminalReserved{0};
        /** @brief 未保存的普通事件数。 */
        std::uint64_t Dropped{0};
        /** @brief 未保存的终态事件数。 */
        std::uint64_t TerminalDropped{0};
        /** @brief 已淘汰的事件数。 */
        std::uint64_t Overwritten{0};
    };

    /** @brief 已淘汰序号的闭区间，表示保留事实的缺口，不猜测事件内容。 */
    struct EventLoss final
    {
        /** @brief 缺失区间的首个序号。 */
        std::uint64_t First{0};
        /** @brief 缺失区间的最后一个序号。 */
        std::uint64_t Last{0};
    };

    /** @brief 事件分页结果及查询范围内的缺口。 */
    struct EventPage final
    {
        /** @brief 按序号排列的事件副本。 */
        std::vector<DetailedEvent> Items;
        /** @brief 继续查询时使用的游标。 */
        std::uint64_t NextCursor{0};
        /** @brief 游标之后是否还有未返回的事件。 */
        bool HasMore{false};
        /** @brief 最早保留的序号；无记录时为下一序号，已达上限时为上限。 */
        std::uint64_t EarliestCursor{0};
        /** @brief 查询中是否发现序号缺口。 */
        bool Lost{false};
        /** @brief 查询中发现的序号缺口。 */
        std::vector<EventLoss> LostRanges;
        /** @brief 未保存的普通事件数。 */
        std::uint64_t Dropped{0};
        /** @brief 未保存的终态事件数。 */
        std::uint64_t TerminalDropped{0};
        /** @brief 已淘汰的事件数。 */
        std::uint64_t Overwritten{0};
    };

    /**
     * @brief 控制 executor 独占；冷构造槽，Append 移交值，Page 返回不保活业务的拥有快照。
     * @note 内部不提供并发同步，调用方须串行访问。
     */
    class EventRing final
    {
    public:
        /** @brief 事件环的容量设置。 */
        struct Options final
        {
            /** @brief 总槽位数；构造时至少保留一个槽。 */
            std::size_t Capacity{1024};
            /** @brief 终态预留槽数；构造时不超过总容量。 */
            std::size_t TerminalReservation{16};
        };

        /** @brief 使用默认容量创建事件环。 */
        EventRing();

        /**
         * @brief 按指定容量创建事件环。
         * @param Value 总容量与终态预留容量。
         */
        explicit EventRing(Options Value);

        /**
         * @brief 保存事件，必要时淘汰旧事件。
         * @param Event 按值接收的事件；正文会脱敏并限制为 8 KiB。
         * @return 写入状态、分配的序号及终态预留容量使用情况。
         * @details 序号单调递增且不回绕。
         * @note 普通事件只淘汰普通事件；终态事件可淘汰旧事件。
         */
        [[nodiscard]] auto Append(DetailedEvent Event)
            -> EventAppendResult;

        /**
         * @brief 查询当前容量和丢失统计。
         * @return 事件数量、预留容量与丢失计数。
         */
        [[nodiscard]] auto Counts() const noexcept
            -> EventCounts;

        /**
         * @brief 查询游标之后的事件和已发现的序号缺口。
         * @param Cursor 上次消费的事件序号。
         * @param Limit 本次最多返回的事件数。
         * @return 包含事件副本、下一游标和缺口的分页结果。
         */
        [[nodiscard]] auto Page(std::uint64_t Cursor, std::size_t Limit) const
            -> EventPage;

        /**
         * @brief 复制当前保留的全部事件。
         * @return 按序号从旧到新排列的事件副本。
         */
        [[nodiscard]] auto Snapshot() const
            -> std::vector<DetailedEvent>;

        /** @brief 清除保留事件和丢失计数，保留当前序号。 */
        auto Clear() noexcept
            -> void;

    private:
        /** @brief 无有效槽位时使用的索引。 */
        static constexpr auto None = std::numeric_limits<std::size_t>::max();

        /** @brief 事件和其在槽位链中的位置。 */
        struct Slot final
        {
            /** @brief 槽位保存的事件。 */
            DetailedEvent Event;
            /** @brief 较旧的已用槽位索引。 */
            std::size_t Previous{None};
            /** @brief 较新的已用槽位或下一个空闲槽位索引。 */
            std::size_t Next{None};
        };

        /**
         * @brief 记录未保存的事件。
         * @param Terminal 是否为终态事件。
         * @return 与事件类型对应的丢弃结果。
         */
        [[nodiscard]] auto Drop(bool Terminal) noexcept
            -> EventAppendResult;

        /**
         * @brief 向分页结果追加一个序号缺口。
         * @param[in,out] Page 接收缺口的分页结果。
         * @param Range 缺失序号区间。
         */
        static auto AddLoss(EventPage& Page, EventLoss Range)
            -> void;

        /**
         * @brief 截断并脱敏事件正文。
         * @param[in,out] Event 待处理的事件。
         */
        static auto LimitDetail(DetailedEvent& Event)
            -> void;

        /**
         * @brief 查找最旧的普通事件。
         * @return 找到时返回槽位索引，否则返回 None。
         */
        [[nodiscard]] auto FindOrdinary() const noexcept
            -> std::size_t;

        /**
         * @brief 将槽位加入已用链尾部。
         * @param Index 待加入的槽位索引。
         */
        auto LinkNewest(std::size_t Index) noexcept
            -> void;

        /**
         * @brief 淘汰槽位中的事件并回收槽位。
         * @param Index 待淘汰的槽位索引，None 表示无操作。
         */
        auto Evict(std::size_t Index) noexcept
            -> void;

        /** @brief 事件槽位的总容量。 */
        std::size_t Capacity_{1};
        /** @brief 为终态事件预留的容量。 */
        std::size_t Reservation_{0};
        /** @brief 当前已用槽位数。 */
        std::size_t Size_{0};
        /** @brief 当前保存的普通事件数。 */
        std::size_t Ordinary_{0};
        /** @brief 当前保存的终态事件数。 */
        std::size_t Terminal_{0};
        /** @brief 最旧的已用槽位索引。 */
        std::size_t Oldest_{None};
        /** @brief 最新的已用槽位索引。 */
        std::size_t Newest_{None};
        /** @brief 空闲链的首个槽位索引。 */
        std::size_t Free_{None};
        /** @brief 固定容量的事件槽位存储。 */
        std::unique_ptr<Slot[]> Entries_;
        /** @brief 最近一次分配的事件序号。 */
        std::uint64_t NextSequence_{0};
        /** @brief 未保存的普通事件数。 */
        std::uint64_t Dropped_{0};
        /** @brief 未保存的终态事件数。 */
        std::uint64_t TerminalDropped_{0};
        /** @brief 已淘汰的事件数。 */
        std::uint64_t Overwritten_{0};
    };
} // namespace Prism::Statistics
