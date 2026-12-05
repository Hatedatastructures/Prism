/**
 * @file BytePool.hpp
 * @brief 小容量起步、分段增长、有界准入且可回收的字节池。
 */
#pragma once

#include <Prism/Foundation/Memory/PoolModels.hpp>
#include <Prism/Foundation/Memory/OwnedBytes.hpp>

#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Memory
{
    /**
     * @brief 按需分段增长并发放整块或分片租约的字节池。
     * @details 池析构后租约仍保活存储。
     * @note 整块与分片共享同一预算，外部队列节点须另行预约；不使用全局池或 PMR 回退。
     *       不同租约可并发获取和归还，但不得与池析构并发调用成员。
     *       生产进程资源将同一池共享给 worker，容量不随 worker 数量相乘。
     */
    class BytePool final
    {
    public:
        /**
         * @brief 在冷路径创建容量上限标记与分段控制器，不提交字节存储。
         * @param Options 按值接收；默认首次和每次增长均为 64 KiB，上限为 128 MiB。
         * @throws Detail::BytePoolError 任一容量参数为零为 InvalidArgument，容量溢出为 OversizedMsg。
         * @throws std::bad_alloc 位图或分段指针元数据分配失败，由启动边界收口。
         * @note 首次真实存储分配失败通过 TryAcquire 投影为 ResourceUnavailable，不抛出异常。
         */
        explicit BytePool(const BytePoolOptions Options = {});

        /**
         * @brief 禁止复制字节池。
         * @param 1 被禁止复制的字节池。
         */
        BytePool(const BytePool&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的字节池。
         * @return 此操作已禁用。
         */
        auto operator=(const BytePool&)
            -> BytePool& = delete;

        /**
         * @brief 禁止移动字节池。
         * @param 1 被禁止移动的字节池。
         */
        BytePool(BytePool&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的字节池。
         * @return 此操作已禁用。
         */
        auto operator=(BytePool&&)
            -> BytePool& = delete;

        /**
         * @brief 尝试预约一个整块并返回拥有型字节；零长度同样持有真实块。
         * @param Size 初始逻辑长度，不能超过单块容量；大消息由业务逐块处理。
         * @return 成功返回租约；超单块容量为 OversizedMsg，容量耗尽或分配失败为 ResourceUnavailable。
         * @details 调用者须保活租约至异步访问结束。
         * @note 增长时可能等待增长锁；缩短逻辑长度不会提前归还预约容量。
         */
        [[nodiscard]] auto TryAcquire(const std::size_t Size) noexcept
            -> std::expected<OwnedBytes, Fault::Failure>;

        /**
         * @brief 从相同总预算内预约连续分片，多个短租约可共享一个块。
         * @param Size 初始逻辑长度；零、超过半块或不支持分片的配置使用整块。
         * @return 成功返回容量至少为 Size 的租约；超单块容量为 OversizedMsg，耗尽或分配失败为 ResourceUnavailable。
         * @details 调用者须保活租约至异步访问结束。
         * @note 增长时可能等待增长锁；分片归还后可复用，最后一片归还后整块才可回收。
         *       Resize 不得超过实际容量。
         */
        [[nodiscard]] auto TryAcquireCompact(std::size_t Size) noexcept
            -> std::expected<OwnedBytes, Fault::Failure>;

        /** @brief 推进一次空闲维护；只释放没有活动租约的分段，可与获取和归还并发。 */
        auto ReclaimIdle() noexcept
            -> void
        {
            State_->ReclaimIdle();
        }

        /**
         * @brief 查询池当前已分配的容量。
         * @return 真实字节容量，不含状态与标记开销。
         */
        [[nodiscard]] auto CapacityBytes() const noexcept
            -> std::size_t
        {
            return State_->CapacityBytes();
        }

        /**
         * @brief 查询池允许的最大容量。
         * @return 配置允许的真实字节容量上限，不含状态与标记开销。
         */
        [[nodiscard]] auto LimitBytes() const noexcept
            -> std::size_t
        {
            return State_->LimitBytes();
        }

        /**
         * @brief 查询已占用物理块的容量。
         * @return 容量观察值，以字节计；共享块的多个分片只计一次。
         */
        [[nodiscard]] auto UsedBytes() const noexcept
            -> std::size_t
        {
            return State_->UsedBlocks() * State_->BlockSize();
        }

        /**
         * @brief 查询已分配但未占用的块数。
         * @return 当前可用块数的观察值。
         */
        [[nodiscard]] auto AvailableBlocks() const noexcept
            -> std::size_t
        {
            return State_->AvailableBlocks();
        }

        /**
         * @brief 查询单块容量，供大消息分块使用。
         * @return 单块容量上限，以字节计。
         */
        [[nodiscard]] auto BlockSize() const noexcept
            -> std::size_t
        {
            return State_->BlockSize();
        }

        /**
         * @brief 在冷快照边界读取池的使用情况。
         * @return 包含容量、使用量、可用量及租约计数的独立值快照。
         */
        [[nodiscard]] auto Snapshot() const noexcept
            -> BytePoolMetrics
        {
            return State_->Metrics();
        }

    private:
        /** @brief 池与未归还租约共享持有的存储状态。 */
        std::shared_ptr<Detail::ByteState> State_;
    };
} // namespace Prism::Memory
