/**
 * @file State.hpp
 * @brief 字节池分段真实存储与有界块准入。
 */
#pragma once

#include <Prism/Foundation/Exception/Deviant.hpp>
#include <Prism/Foundation/Memory/PoolModels.hpp>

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
        /**
         * @brief 记录冷构造时的领域错误。
         * @param Reason InvalidArgument 或 OversizedMsg 错误类别。
         * @param Location 拒绝配置的位置，默认取调用位置。
         */
        explicit BytePoolError(const Fault::Code Reason,
            const std::source_location Location = std::source_location::current());

    protected:
        /**
         * @brief 查询冷路径字节池异常的类别名称。
         * @return 固定的字节池异常类别名称。
         */
        [[nodiscard]] auto TypeName() const noexcept
            -> std::string_view override;
    };

    /**
     * @brief 由池与租约共同持有的分段存储 owner。
     * @details 整块、分片和回收共享块状态。
     * @note 构建目标须支持无锁 64 位原子；块状态带代次并以 release/acquire 保护交接。
     *       不同租约可跨线程使用，同一租约须串行访问。
     *       空闲维护只回收无租约的分段，已租约的字节地址保持稳定。
     */
    class ByteState final
    {
    public:
        /** @brief 同一块内独占的一段存储；掩码为零时表示整个块。 */
        struct CompactReservation final
        {
            /** @brief 被预约物理块的索引。 */
            std::size_t Index;
            /** @brief 分片相对块起始位置的字节偏移。 */
            std::size_t Offset;
            /** @brief 本次预约的字节容量。 */
            std::size_t Capacity;
            /** @brief 分片槽位掩码；零表示整块预约。 */
            std::uint64_t Mask;
        };

        /**
         * @brief 冷构造容量控制器和状态数组，不提交字节存储。
         * @param Options 按值接收的池配置；无效配置抛出异常。
         * @details 首次预约时尝试提交初始段。
         */
        explicit ByteState(const BytePoolOptions Options);

        /** @brief 释放状态持有的各个存储段。 */
        ~ByteState() noexcept;

        /**
         * @brief 尝试预约现有块，必要时增长存储。
         * @return 成功返回块索引；未取得预约时返回空值。
         * @note 增长时可能等待增长锁。
         */
        [[nodiscard]] auto TryReserve() noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 在相同池预算中尝试预约连续分片。
         * @param Size 请求的字节数；调用者须保证不超过单块容量。
         * @return 返回预约信息；未取得预约时返回空值。
         * @note 零长度、超过半块或不支持分片的配置退回整块；增长时可能等待增长锁。
         */
        [[nodiscard]] auto TryReserveCompact(std::size_t Size) noexcept
            -> std::optional<CompactReservation>;

        /**
         * @brief 归还调用者独占的整块；不分配、不等待、不清除业务数据。
         * @param Index 尚未归还的整块预约索引。
         */
        auto Release(std::size_t Index) noexcept
            -> void;

        /**
         * @brief 归还分片；最后一份租约归还其底层块。
         * @param Index 分片所属的物理块索引。
         * @param Mask 尚未归还的非零分片槽位掩码。
         */
        auto ReleaseCompact(std::size_t Index, std::uint64_t Mask) noexcept
            -> void;

        /** @brief 推进一次空闲维护，渐进释放长期空闲分段；可与租约并发。 */
        auto ReclaimIdle() noexcept
            -> void;

        /**
         * @brief 借用已预约块的完整字节范围。
         * @param Index 已预约的物理块索引。
         * @return 块的可写视图；有效期受对应租约约束。
         */
        [[nodiscard]] auto Block(const std::size_t Index) noexcept
            -> std::span<std::byte>
        {
            return {ChunkForBlock(Index) + BlockOffset(Index) * Options_.BlockSize, Options_.BlockSize};
        }

        /**
         * @brief 查询单块容量。
         * @return 固定的单块字节容量。
         */
        [[nodiscard]] auto BlockSize() const noexcept
            -> std::size_t
        {
            return Options_.BlockSize;
        }

        /**
         * @brief 查询当前已分配的容量。
         * @return 真实字节容量，不包含状态与标记数组开销。
         */
        [[nodiscard]] auto CapacityBytes() const noexcept
            -> std::size_t
        {
            return Options_.BlockSize * AllocatedBlocks_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询配置允许的容量上限。
         * @return 最大真实字节容量。
         */
        [[nodiscard]] auto LimitBytes() const noexcept
            -> std::size_t
        {
            return Options_.BlockSize * Options_.BlockCount;
        }

        /**
         * @brief 查询活动物理块数。
         * @return 块数观察值；多个分片共享一块时只计一次。
         */
        [[nodiscard]] auto UsedBlocks() const noexcept
            -> std::size_t;

        /**
         * @brief 查询当前已分配但未占用的块数。
         * @return 可用块数观察值；实际准入以 TryReserve 为准。
         */
        [[nodiscard]] auto AvailableBlocks() const noexcept
            -> std::size_t
        {
            const auto Used = UsedBlocks();
            const auto Committed = AllocatedBlocks_.load(std::memory_order_acquire);
            if (Committed > Used)
            {
                return Committed - Used;
            }
            return 0;
        }

        /**
         * @brief 读取容量和预约统计，允许与获取及归还并发。
         * @return 容量、租约计数和峰值的独立值快照。
         */
        [[nodiscard]] auto Metrics() const noexcept
            -> BytePoolMetrics;

    private:
        /** @brief 表示一个内存块组对应的块索引区间。 */
        struct ChunkRange final
        {
            /** @brief 区间首个块的索引，包含此块。 */
            std::size_t Begin;
            /** @brief 区间末端的块索引，不包含此块。 */
            std::size_t End;
        };

        /** @brief 一个块可划分的分片槽位数。 */
        static constexpr std::size_t CompactSlots = 16U;
        /** @brief 一个整块预约标记字可表示的块数。 */
        static constexpr std::size_t WordBits = std::numeric_limits<std::uint64_t>::digits;
        /** @brief 块状态中分片槽位所占的位。 */
        static constexpr std::uint64_t SlotMask = (std::uint64_t{1} << CompactSlots) - 1U;
        /** @brief 块状态中种类所占的位。 */
        static constexpr std::uint64_t KindMask = std::uint64_t{7} << CompactSlots;
        /** @brief 块状态中种类和分片槽位所占的位。 */
        static constexpr std::uint64_t StateMask = KindMask | SlotMask;
        /** @brief 每次更新块状态时增加的代次步长。 */
        static constexpr std::uint64_t GenerationStep = StateMask + 1U;
        /** @brief 尚未提交存储的块状态。 */
        static constexpr std::uint64_t Unavailable = 0;
        /** @brief 可预约的空闲块状态。 */
        static constexpr std::uint64_t Free = std::uint64_t{1} << CompactSlots;
        /** @brief 被整块预约的状态。 */
        static constexpr std::uint64_t Whole = std::uint64_t{2} << CompactSlots;
        /** @brief 被分片预约的状态。 */
        static constexpr std::uint64_t Compact = std::uint64_t{3} << CompactSlots;
        /** @brief 已被空闲回收占用的块状态。 */
        static constexpr std::uint64_t Reclaiming = std::uint64_t{4} << CompactSlots;
        static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
        static_assert(std::atomic<std::size_t>::is_always_lock_free);
        static_assert(std::atomic<std::byte*>::is_always_lock_free);

        /**
         * @brief 用单次 CAS 更新活动块高水位。
         * @param Current 本次观察到的活动块数；竞争下可能漏记瞬时峰值。
         */
        auto RecordPeak(std::size_t Current) noexcept
            -> void;

        /**
         * @brief 用单次 CAS 更新已分配块的高水位。
         * @param Current 本次观察到的已分配块数。
         */
        auto RecordPeakCapacity(std::size_t Current) noexcept
            -> void;

        /**
         * @brief 为新块状态递增代次，避免旧 CAS 跨回收和重建命中。
         * @param Observed 原块状态及其代次。
         * @param State 新的块种类及槽位状态。
         * @return 包含递增代次的新块状态。
         */
        [[nodiscard]] static auto NextBlockState(std::uint64_t Observed, std::uint64_t State) noexcept
            -> std::uint64_t;

        /**
         * @brief 计算块标记需要的完整字数。
         * @param Blocks 块数。
         * @return 向上取整后的标记字数。
         */
        [[nodiscard]] static auto CountWords(std::size_t Blocks) noexcept
            -> std::size_t;

        /**
         * @brief 提取标记字中处于可扫描范围的块位。
         * @param Word 标记字索引。
         * @param CommittedBlocks 可扫描范围的末端块索引。
         * @return 范围内块对应的位掩码；字完全超出范围时为零。
         */
        [[nodiscard]] auto CommittedMask(std::size_t Word, std::size_t CommittedBlocks) const noexcept
            -> std::uint64_t;

        /**
         * @brief 尝试从一个标记字预约空闲整块。
         * @param Word 要扫描的标记字索引。
         * @param CommittedBlocks 可扫描范围的末端块索引。
         * @return 成功返回块索引；未取得预约时返回空值。
         */
        [[nodiscard]] auto TryReserveWord(std::size_t Word, std::size_t CommittedBlocks) noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 计算达到块数上限所需的初始段和增长段数量。
         * @param BlockCount 块数上限。
         * @param InitialBlockCount 初始段块数。
         * @param GrowthBlockCount 每个增长段的块数。
         * @return 向上取整后的段数。
         */
        [[nodiscard]] static auto GrowthChunkCount(std::size_t BlockCount, std::size_t InitialBlockCount,
            std::size_t GrowthBlockCount) noexcept
            -> std::size_t;

        /**
         * @brief 扫描已提交范围并尝试预约整块。
         * @return 成功返回块索引；没有取得预约时返回空值。
         */
        [[nodiscard]] auto TryReserveCommitted() noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 从已提交范围预约连续分片槽位。
         * @param Slots 所需连续槽位数。
         * @return 成功返回预约信息；没有取得预约时返回空值。
         */
        [[nodiscard]] auto TryReserveCompactCommitted(std::size_t Slots) noexcept
            -> std::optional<CompactReservation>;

        /**
         * @brief 在增长锁内重试预约并按需提交存储段。
         * @return 成功返回整块索引；耗尽或分配失败时返回空值。
         */
        [[nodiscard]] auto GrowAndReserve() noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 在增长锁内重试分片预约并按需提交存储段。
         * @param Slots 所需连续槽位数。
         * @return 成功返回预约信息；耗尽或分配失败时返回空值。
         */
        [[nodiscard]] auto GrowAndReserveCompact(std::size_t Slots) noexcept
            -> std::optional<CompactReservation>;

        /**
         * @brief 在增长锁内提交下一段并公布各块的可用状态。
         * @return 提交了一段时返回 true；没有待提交段时返回 false。
         */
        [[nodiscard]] auto CommitNextChunk()
            -> bool;

        /**
         * @brief 登记新活动物理块及其所属段的最近使用时间。
         * @param Index 新预约的物理块索引。
         */
        auto RecordAdmission(std::size_t Index) noexcept
            -> void;

        /**
         * @brief 尝试把区间内的空闲块全部置为回收状态。
         * @param Range 待占用的半开块索引区间。
         * @return 全部占用时返回 true；遇到非空闲块则回退已占部分并返回 false。
         */
        [[nodiscard]] auto ClaimRange(ChunkRange Range) noexcept
            -> bool;

        /**
         * @brief 把回收占用的块区间恢复为空闲状态。
         * @param Range 待恢复的半开块索引区间。
         */
        auto ClearRange(ChunkRange Range) noexcept
            -> void;

        /**
         * @brief 计算存储段对应的块索引区间。
         * @param Chunk 存储段索引。
         * @return 该段对应的半开块索引区间。
         */
        [[nodiscard]] auto RangeForChunk(std::size_t Chunk) const noexcept
            -> ChunkRange;

        /**
         * @brief 读取指定块所属存储段的起始地址。
         * @param Index 物理块索引。
         * @return 段起始地址；尚未提交该段时为空指针。
         */
        [[nodiscard]] auto ChunkForBlock(std::size_t Index) noexcept
            -> std::byte*;

        /**
         * @brief 将物理块索引换算为所属段索引。
         * @param Index 物理块索引。
         * @return 所属段索引。
         */
        [[nodiscard]] auto ChunkIndexForBlock(std::size_t Index) const noexcept
            -> std::size_t;

        /**
         * @brief 计算物理块在所属段内的位置。
         * @param Index 物理块索引。
         * @return 相对所属段首块的偏移，以块计。
         */
        [[nodiscard]] auto BlockOffset(std::size_t Index) const noexcept
            -> std::size_t;

        /**
         * @brief 检查冷构造配置并限制初始及增长块数。
         * @param Options 待检查的池配置。
         * @return 通过校验并归一化的池配置。
         * @throws BytePoolError 容量参数为零或容量计算溢出。
         */
        [[nodiscard]] static auto ColdValidate(BytePoolOptions Options)
            -> BytePoolOptions;

        /** @brief 冷构造时校验和归一化后的池配置。 */
        const BytePoolOptions Options_;
        /** @brief 整块预约标记字的总数。 */
        const std::size_t WordCount_;
        /** @brief 初始段和增长段的总数上限。 */
        const std::size_t ChunkCount_;
        /** @brief 按段索引发布的存储起始地址。 */
        std::unique_ptr<std::atomic<std::byte*>[]> Chunks_;
        /** @brief 各物理块的种类、分片槽位和代次。 */
        std::unique_ptr<std::atomic<std::uint64_t>[]> Blocks_;
        /** @brief 整块预约索引；分片和回收的最终所有权仍由 Blocks_ 的状态决定。 */
        std::unique_ptr<std::atomic<std::uint64_t>[]> WholeClaims_;
        /** @brief 各存储段最近一次准入时的维护计数。 */
        std::unique_ptr<std::atomic<std::uint64_t>[]> LastUseTicks_;
        /** @brief 串行化段增长和空闲回收的互斥锁。 */
        std::mutex Growth_;
        /** @brief 增长或回收前后递增的变更代次；奇数表示正在变更。 */
        std::atomic<std::uint64_t> MutationEpoch_{0};
        /** @brief 空闲维护的累计轮次。 */
        std::atomic<std::uint64_t> MaintenanceTick_{0};
        /** @brief 当前已分配的物理块数，不包含未提交空洞。 */
        std::atomic<std::size_t> AllocatedBlocks_{0};
        /** @brief 可扫描范围的末端；中间未提交空洞始终保持不可预约状态。 */
        std::atomic<std::size_t> CommittedBlocks_{0};
        /** @brief 整块预约扫描的起始标记字提示。 */
        std::atomic<std::uint64_t> Hint_{0};
        /** @brief 分片预约扫描的起始块提示。 */
        std::atomic<std::uint64_t> CompactHint_{0};
        /** @brief 当前被整块或分片占用的物理块数。 */
        std::atomic<std::size_t> ActiveBlocks_{0};
        /** @brief 活动物理块数的近似高水位。 */
        std::atomic<std::size_t> PeakUsedBlocks_{0};
        /** @brief 已分配物理块数的近似高水位。 */
        std::atomic<std::size_t> PeakCommittedBlocks_{0};
        /** @brief 物理块进入活动状态的累计次数。 */
        std::atomic<std::uint64_t> AllocationCount_{0};
        /** @brief 物理块退出活动状态的累计次数。 */
        std::atomic<std::uint64_t> ReleaseCount_{0};
        /** @brief 成功提交存储段的累计次数。 */
        std::atomic<std::uint64_t> GrowthCount_{0};
    };
} // namespace Prism::Memory::Detail
