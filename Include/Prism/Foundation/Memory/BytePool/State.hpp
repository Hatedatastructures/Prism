/**
 * @file State.hpp
 * @brief 字节池分段真实存储与有界块准入。
 */
#pragma once

#include <Prism/Foundation/Exception/Deviant.hpp>
#include <Prism/Foundation/Memory/BytePoolModels.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <source_location>
#include <span>
#include <string_view>

namespace Prism::Memory::Detail
{
    /** @brief 仅用于池冷构造的领域异常，保留错误类别与实际拒绝源码位置。 */
    class BytePoolError final : public Exception::Deviant
    {
    public:
        /** @brief 记录 InvalidArgument 或 OversizedMsg；不用于热路径容量拒绝。 */
        explicit BytePoolError(const Fault::Code Reason,
            const std::source_location Location = std::source_location::current());

    protected:
        /** @brief 返回冷路径字节池异常所属类别。 */
        [[nodiscard]] auto TypeName() const noexcept -> std::string_view override;
    };

    /**
     * @brief 由池与租约共同持有的存储 owner。
     * @details 块状态按容量上限在冷路径一次分配；真实存储构造时为零，首次请求在增长锁内
     *          提交 InitialBlockCount，耗尽后按 GrowthBlockCount 分段扩容。
     *          构建目标必须提供无锁的 64 位原子操作。
     *          整块、分片与回收共用每块一个带代次的原子状态；release/acquire 保护复用交接。
     *          任意线程可获取或归还不同租约，同一租约仍需调用者串行访问。
     *          空闲维护只回收没有租约的分段，已租约 span 的地址始终稳定。
     */
    class BytePoolState final
    {
    public:
        /** @brief 同一块内独占的一段存储；掩码为零时表示整个块。 */
        struct CompactReservation final
        {
            std::size_t Index;
            std::size_t Offset;
            std::size_t Capacity;
            std::uint64_t Mask;
        };

        /** @brief 冷构造容量控制器；不提交真实字节存储，无效配置向启动边界抛出异常。 */
        explicit BytePoolState(const BytePoolOptions Options);
        ~BytePoolState() noexcept;

        /** @brief 尝试预约现有块，必要时增长一段；增长分配失败或达到上限时返回空。 */
        [[nodiscard]] auto TryReserve() noexcept -> std::optional<std::size_t>;

        /** @brief 在相同池预算中预约连续分片；不支持分片的配置退回整块。 */
        [[nodiscard]] auto TryReserveCompact(std::size_t Size) noexcept -> std::optional<CompactReservation>;

        /** @brief 归还调用者独占的有效块；不分配、不等待、不清除业务数据。 */
        auto Release(std::size_t Index) noexcept -> void;

        /** @brief 归还分片；最后一份租约归还其底层块。 */
        auto ReleaseCompact(std::size_t Index, std::uint64_t Mask) noexcept -> void;

        /** @brief 推进一次空闲维护，渐进释放长期空闲分段；可与租约并发。 */
        auto ReclaimIdle() noexcept -> void;

        /** @brief 借用已预约块的完整字节范围；期限受对应租约约束。 */
        [[nodiscard]] auto Block(const std::size_t Index) noexcept -> std::span<std::byte>
        {
            return {ChunkForBlock(Index) + BlockOffset(Index) * Options_.BlockSize, Options_.BlockSize};
        }

        /** @brief 返回固定单块容量。 */
        [[nodiscard]] auto BlockSize() const noexcept -> std::size_t
        {
            return Options_.BlockSize;
        }

        /** @brief 返回当前已经分配的真实字节容量，不包含状态与标记数组开销。 */
        [[nodiscard]] auto CapacityBytes() const noexcept -> std::size_t
        {
            return Options_.BlockSize * AllocatedBlocks_.load(std::memory_order_acquire);
        }

        /** @brief 返回配置允许的最大真实字节容量。 */
        [[nodiscard]] auto LimitBytes() const noexcept -> std::size_t
        {
            return Options_.BlockSize * Options_.BlockCount;
        }

        /** @brief 返回活动租约数观察；并发时非一致快照。 */
        [[nodiscard]] auto UsedBlocks() const noexcept -> std::size_t;

        /** @brief 返回当前已分配但未占用块数；实际准入以 TryReserve 为准。 */
        [[nodiscard]] auto AvailableBlocks() const noexcept -> std::size_t
        {
            const auto Used = UsedBlocks();
            const auto Committed = AllocatedBlocks_.load(std::memory_order_acquire);
            return Committed > Used ? Committed - Used : 0;
        }

        /** @brief 生成容量、租约计数和峰值的独立值快照；允许与获取/归还并发。 */
        [[nodiscard]] auto Metrics() const noexcept -> BytePoolMetrics;

    private:
        struct ChunkRange final
        {
            std::size_t Begin;
            std::size_t End;
        };

        static constexpr std::size_t CompactSlots = 16U;
        static constexpr std::size_t WordBits = std::numeric_limits<std::uint64_t>::digits;
        static constexpr std::uint64_t SlotMask = (std::uint64_t{1} << CompactSlots) - 1U;
        static constexpr std::uint64_t KindMask = std::uint64_t{7} << CompactSlots;
        static constexpr std::uint64_t StateMask = KindMask | SlotMask;
        static constexpr std::uint64_t GenerationStep = StateMask + 1U;
        static constexpr std::uint64_t Unavailable = 0;
        static constexpr std::uint64_t Free = std::uint64_t{1} << CompactSlots;
        static constexpr std::uint64_t Whole = std::uint64_t{2} << CompactSlots;
        static constexpr std::uint64_t Compact = std::uint64_t{3} << CompactSlots;
        static constexpr std::uint64_t Reclaiming = std::uint64_t{4} << CompactSlots;
        static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
        static_assert(std::atomic<std::size_t>::is_always_lock_free);
        static_assert(std::atomic<std::byte*>::is_always_lock_free);

        /** @brief 单次 CAS 更新高水位；竞争下允许漏记瞬时峰值，保持准入工作有界。 */
        auto RecordPeak(std::size_t Current) noexcept -> void;

        /** @brief 单次 CAS 更新已分配容量高水位。 */
        auto RecordPeakCapacity(std::size_t Current) noexcept -> void;

        /** @brief 保留递增代次，避免跨块回收与重建的旧 CAS 命中。 */
        [[nodiscard]] static auto NextBlockState(std::uint64_t Observed, std::uint64_t State) noexcept
            -> std::uint64_t;

        [[nodiscard]] static auto CountWords(std::size_t Blocks) noexcept -> std::size_t;

        [[nodiscard]] auto CommittedMask(std::size_t Word, std::size_t CommittedBlocks) const noexcept
            -> std::uint64_t;

        [[nodiscard]] auto TryReserveWord(std::size_t Word, std::size_t CommittedBlocks) noexcept
            -> std::optional<std::size_t>;

        [[nodiscard]] static auto GrowthChunkCount(std::size_t BlockCount, std::size_t InitialBlockCount,
            std::size_t GrowthBlockCount) noexcept -> std::size_t;

        [[nodiscard]] auto TryReserveCommitted() noexcept -> std::optional<std::size_t>;

        [[nodiscard]] auto TryReserveCompactCommitted(std::size_t Slots) noexcept
            -> std::optional<CompactReservation>;

        [[nodiscard]] auto GrowAndReserve() noexcept -> std::optional<std::size_t>;

        [[nodiscard]] auto GrowAndReserveCompact(std::size_t Slots) noexcept
            -> std::optional<CompactReservation>;

        /** @brief 在增长锁内提交下一段，并公布各块的可用状态。 */
        [[nodiscard]] auto CommitNextChunk() -> bool;

        auto RecordAdmission(std::size_t Index) noexcept -> void;

        [[nodiscard]] auto ClaimRange(ChunkRange Range) noexcept -> bool;

        auto ClearRange(ChunkRange Range) noexcept -> void;

        [[nodiscard]] auto RangeForChunk(std::size_t Chunk) const noexcept -> ChunkRange;

        [[nodiscard]] auto ChunkForBlock(std::size_t Index) noexcept -> std::byte*;

        [[nodiscard]] auto ChunkIndexForBlock(std::size_t Index) const noexcept -> std::size_t;

        [[nodiscard]] auto BlockOffset(std::size_t Index) const noexcept -> std::size_t;

        [[nodiscard]] static auto ColdValidate(BytePoolOptions Options) -> BytePoolOptions;

        const BytePoolOptions Options_;
        const std::size_t WordCount_;
        const std::size_t ChunkCount_;
        std::unique_ptr<std::atomic<std::byte*>[]> Chunks_;
        std::unique_ptr<std::atomic<std::uint64_t>[]> Blocks_;
        /** @brief 整块预约索引；分片和回收的最终所有权仍由 Blocks_ 的状态决定。 */
        std::unique_ptr<std::atomic<std::uint64_t>[]> WholeClaims_;
        std::unique_ptr<std::atomic<std::uint64_t>[]> LastUseTicks_;
        std::mutex Growth_;
        std::atomic<std::uint64_t> MutationEpoch_{0};
        std::atomic<std::uint64_t> MaintenanceTick_{0};
        std::atomic<std::size_t> AllocatedBlocks_{0};
        /** @brief 可扫描范围的末端；中间未提交空洞始终保持不可预约状态。 */
        std::atomic<std::size_t> CommittedBlocks_{0};
        std::atomic<std::uint64_t> Hint_{0};
        std::atomic<std::uint64_t> CompactHint_{0};
        std::atomic<std::size_t> ActiveBlocks_{0};
        std::atomic<std::size_t> PeakUsedBlocks_{0};
        std::atomic<std::size_t> PeakCommittedBlocks_{0};
        std::atomic<std::uint64_t> AllocationCount_{0};
        std::atomic<std::uint64_t> ReleaseCount_{0};
        std::atomic<std::uint64_t> GrowthCount_{0};
    };
} // namespace Prism::Memory::Detail
