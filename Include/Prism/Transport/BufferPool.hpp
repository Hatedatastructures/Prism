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
     * @brief 独占一个池分片；移动转移所有权，销毁时归还原 worker 的池。
     * @details Bytes 只借用到租约归还；调用者必须先等待全部引用该 span 的 I/O 完成。
     *          租约保活块与池状态，即使 BufferPool owner 先销毁也可安全归还。
     *          租约及池状态只在同一 worker executor 串行使用；不执行取消或网络关闭。
     */
    class BufferLease final
    {
    public:
        BufferLease(const BufferLease&) = delete;
        auto operator=(const BufferLease&) -> BufferLease& = delete;
        BufferLease(BufferLease&& Other) noexcept;
        auto operator=(BufferLease&& Other) noexcept -> BufferLease&;
        ~BufferLease();

        [[nodiscard]] auto Bytes() noexcept -> std::span<std::byte>;
        [[nodiscard]] auto Bytes() const noexcept -> std::span<const std::byte>;

    private:
        friend class BufferPool;
        BufferLease(std::shared_ptr<Detail::BufferPoolState> State, Detail::BufferBlock& Block,
            unsigned Mask) noexcept;
        auto Release() noexcept -> void;

        std::shared_ptr<Detail::BufferPoolState> State_;
        Detail::BufferBlock* Block_;
        std::size_t Offset_;
        std::size_t Length_;
        unsigned Mask_;
    };

    /**
     * @brief 每个 worker 独占的有界块池；64 KiB 块可分成四个 16 KiB 租约。
     * @details 存储按需从进程共享 BytePool 取得，容量计入其全局预算；块元数据不计入字节预算。
     *          绑定 executor 的生产池在最后一片归还后保留热块，空闲 5 秒自动 Trim；未绑定 executor
     *          的孤立池立即归还。Trim 同样归还全部没有租约的块。
     *          池与租约不使用 mutex，均须在所属 worker executor 串行访问。
     *          池不拥有 socket，不执行取消或半关闭；I/O owner 须先 drain 再归还租约。
     */
    class BufferPool final
    {
    public:
        static constexpr std::size_t SmallSize = 16U * 1024U;
        static constexpr std::size_t BlockSize = 64U * 1024U;
        enum class SizeClass
        {
            Small,
            Block
        };

        /** @brief 持有共享预算池；可选 executor 开启空闲热块保留。空句柄在 Acquire 时返回 InvalidArgument。
         * @details 构造时仅分配控制状态；分配失败抛出 std::bad_alloc，由创建边界处理。 */
        explicit BufferPool(std::shared_ptr<Prism::Memory::BytePool> Backing,
            boost::asio::any_io_executor Executor = {});
        BufferPool(const BufferPool&) = delete;
        auto operator=(const BufferPool&) -> BufferPool& = delete;
        ~BufferPool();

        /** @brief 借用指定大小；保留共享池的原始 Failure，元数据分配失败为 ResourceUnavailable。 */
        [[nodiscard]] auto Acquire(SizeClass Size) noexcept
            -> std::expected<BufferLease, Prism::Fault::Failure>;
        /** @brief 释放当前没有租约的块；仍在 I/O 中的租约保持有效。 */
        auto Trim() noexcept -> void;
        /** @brief 返回当前预约的共享池块容量；不含元数据，不等于进程已提交的内存。 */
        [[nodiscard]] auto CapacityBytes() const noexcept -> std::size_t;
        /** @brief 返回本 worker 活跃的本地分片和整块租约数。 */
        [[nodiscard]] auto ActiveLeases() const noexcept -> std::size_t;
        /** @brief 再借一个整块后仍会为共享预算保留至少一个块。 */
        [[nodiscard]] auto HasBlockHeadroom() const noexcept -> bool;

    private:
        std::shared_ptr<Detail::BufferPoolState> State_;
    };
} // namespace Prism::Transport
