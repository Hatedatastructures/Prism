/** @file BufferPool.hpp @brief worker 独占的有界 16 KiB / 64 KiB 数据块租约。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>

namespace Prism::Transport
{
    namespace Detail
    {
        struct BufferBlock;
        struct BufferPoolState;
    } // namespace Detail

    class BufferPool;

    /**
     * @brief 独占池中的一个缓冲分片。
     * @details 租约及池状态须在同一执行域串行使用。
     * @note 归还前须等待借用该缓冲的所有 I/O 完成；租约会保活池状态。
     */
    class BufferLease final
    {
    public:
        /**
         * @brief 禁止复制租约，缓冲分片只能移交。
         * @param 1 不可复制的源租约。
         */
        BufferLease(const BufferLease&) = delete;
        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的源租约。
         * @return 此重载已删除，不能调用。
         */
        auto operator=(const BufferLease&)
            -> BufferLease& = delete;
        /**
         * @brief 移交缓冲租约。
         * @param Other 移出分片的租约。
         */
        BufferLease(BufferLease&& Other) noexcept;

        /**
         * @brief 归还当前分片并接管另一租约。
         * @param Other 移出分片的租约。
         * @return 当前租约。
         */
        auto operator=(BufferLease&& Other) noexcept
            -> BufferLease&;

        /** @brief 归还仍持有的分片。 */
        ~BufferLease();

        /**
         * @brief 借用可写缓冲。
         * @return 租约持有分片期间有效的视图；移出后为空。
         */
        [[nodiscard]] auto Bytes() noexcept
            -> std::span<std::byte>;

        /**
         * @brief 借用只读缓冲。
         * @return 租约持有分片期间有效的视图；移出后为空。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::span<const std::byte>;

    private:
        friend class BufferPool;
        /**
         * @brief 接管已预约的分片及其池状态。
         * @param State 按值持有的池状态，保活缓冲块。
         * @param Block 池状态持有的缓冲块。
         * @param Mask 对应已预约分片的位掩码。
         */
        BufferLease(std::shared_ptr<Detail::BufferPoolState> State, Detail::BufferBlock& Block,
                    unsigned Mask) noexcept;
        /** @brief 归还所持分片；调用前须确保借用该缓冲的 I/O 已完成。 */
        auto Release() noexcept
            -> void;

        /** @brief 保活缓冲块及归还逻辑的共享池状态。 */
        std::shared_ptr<Detail::BufferPoolState> State_;
        /** @brief 被池状态持有的缓冲块；租约移出后为空。 */
        Detail::BufferBlock* Block_;
        /** @brief 所持分片在缓冲块内的字节偏移。 */
        std::size_t Offset_;
        /** @brief 所持分片的字节长度。 */
        std::size_t Length_;
        /** @brief 归还分片时清除的预约位掩码。 */
        unsigned Mask_;
    };

    /**
     * @brief worker 独占的有界缓冲池，支持整块或分片租约。
     * @details 池和租约须在所属执行域串行访问。
     * @note 存储计入共享字节池预算；归还租约前须先排空使用它的 I/O。
     *       绑定执行器时可保留空闲块并在空闲 5 秒后回收。
     */
    class BufferPool final
    {
    public:
        /** @brief 小分片大小，单位为字节。 */
        static constexpr std::size_t SmallSize = 16U * 1024U;
        /** @brief 整块大小，单位为字节。 */
        static constexpr std::size_t BlockSize = 64U * 1024U;

        /** @brief 缓冲租约的大小类别。 */
        enum class SizeClass
        {
            /** @brief 16 KiB 分片。 */
            Small,
            /** @brief 64 KiB 整块。 */
            Block
        };

        /**
         * @brief 创建使用共享预算的缓冲池。
         * @param Backing 共享字节池；为空时申请返回参数错误。
         * @param Executor 可选执行器；非空时启用空闲块延迟回收。
         * @note 构造控制状态时分配失败会抛出异常。
         */
        explicit BufferPool(std::shared_ptr<Prism::Memory::BytePool> Backing,
                            boost::asio::any_io_executor Executor = {});
        /**
         * @brief 禁止复制缓冲池。
         * @param 1 不可复制的源池。
         */
        BufferPool(const BufferPool&) = delete;
        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的源池。
         * @return 此重载已删除，不能调用。
         */
        auto operator=(const BufferPool&)
            -> BufferPool& = delete;
        /** @brief 释放本对象对池状态的引用；活动租约继续保活状态。 */
        ~BufferPool();

        /**
         * @brief 申请指定大小的缓冲租约。
         * @param Size 需要的分片或整块类别。
         * @return 成功返回租约；类别无效、共享池失败或分配失败时返回原因。
         */
        [[nodiscard]] auto Acquire(SizeClass Size) noexcept
            -> std::expected<BufferLease, Prism::Fault::Failure>;
        /** @brief 释放当前没有租约的块；仍在 I/O 中的租约保持有效。 */
        auto Trim() noexcept
            -> void;
        /**
         * @brief 查询当前持有的共享池块容量。
         * @return 块容量，单位为字节，不含元数据。
         */
        [[nodiscard]] auto CapacityBytes() const noexcept
            -> std::size_t;
        /**
         * @brief 查询当前分片和整块租约数。
         * @return 本池的活动租约数。
         */
        [[nodiscard]] auto ActiveLeases() const noexcept
            -> std::size_t;
        /**
         * @brief 按共享预算和本地空闲块检查扩展余量。
         * @return 当前观察满足预留策略时为 true，否则为 false。
         * @details 结果不保证后续申请一定成功。
         */
        [[nodiscard]] auto HasBlockHeadroom() const noexcept
            -> bool;

    private:
        /** @brief 被池和活动租约共享持有的块及归还状态。 */
        std::shared_ptr<Detail::BufferPoolState> State_;
    };
} // namespace Prism::Transport
