/**
 * @file BytePool.hpp
 * @brief 小容量起步、分段增长、有界准入且可回收的字节池。
 */
#pragma once

#include <Prism/Foundation/Memory/BytePoolModels.hpp>
#include <Prism/Foundation/Memory/OwnedBytes.hpp>

#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Memory
{
    /**
     * @brief 创建按实际请求提交真实存储并发放独占块租约的冷路径 owner。
     * @details 无全局池或 PMR 回退；构造时不提交字节存储，首次成功请求才提交
     *          InitialBlockCount，容量耗尽后按 GrowthBlockCount 分段扩容，达到
     *          BlockCount 上限后拒绝。生产 Runtime 由 Process 创建唯一池并共享给全部 Worker，
     *          因此总容量不会随 worker 数量相乘；没有活动租约的 worker 不单独提交字节存储。
     *          整块或分片租约均从同一总预算预约，缩短逻辑长度不提前释放预约容量。
     *          标记数组与分段指针按容量上限固定；外部队列节点须另行预约预算。
     *          租约归还后立即可复用；由调用者周期维护时逐步释放长期空闲的分段。
     *          不绑定 executor；可并发获取不同租约，不可与池析构并发调用成员。
     *          池析构后已发放租约仍保活存储，最后一个 owner 负责最终释放。
     */
    class BytePool final
    {
    public:
        /**
         * @brief 在冷路径创建容量上限标记与分段控制器，不提交字节存储。
         * @param Options 按值消费；默认首次请求提交 64 KiB、每次增长 64 KiB、最大 128 MiB。
         * @throws Detail::BytePoolError 任一容量参数为零为 InvalidArgument，容量溢出为 OversizedMsg。
         * @throws std::bad_alloc 位图或分段指针元数据分配失败，由启动边界收口。
         * @note 首次真实存储分配失败通过 TryAcquire 投影为 ResourceUnavailable，不抛出异常。
         */
        explicit BytePool(const BytePoolOptions Options = {});

        BytePool(const BytePool&) = delete;
        auto operator=(const BytePool&) -> BytePool& = delete;
        BytePool(BytePool&&) = delete;
        auto operator=(BytePool&&) -> BytePool& = delete;

        /**
         * @brief 即时预约一个整块并返回拥有型字节；零长度同样持有真实块。
         * @param Size 初始逻辑长度，不能超过单块容量；大消息由业务逐块处理。
         * @return 超单块容量为 OversizedMsg；达到上限或增长分配失败为 ResourceUnavailable。
         * @details 成功租约由调用者持有至异步访问全部结束；不取消或半关闭 I/O。
         *          常态执行有界原子扫描；只有现有容量耗尽时才串行增长并分配下一段。
         *          不抛出异常，增长失败统一投影为 ResourceUnavailable。
         */
        [[nodiscard]] auto TryAcquire(const std::size_t Size) noexcept
            -> std::expected<OwnedBytes, Fault::Failure>;

        /**
         * @brief 从相同总预算内预约连续分片，多个短租约可共享一个块。
         * @param Size 初始逻辑长度；零、超过半块或不支持分片的配置使用整块。
         * @return 容量至少为 Size；超单块容量为 OversizedMsg，耗尽或分配失败为 ResourceUnavailable。
         * @details 租约可跨线程移动；分片归还后可立即复用，最后一片归还后整块可被回收。
         *          不能在异步访问完成之前释放；Resize 不能超过实际分片容量。
         */
        [[nodiscard]] auto TryAcquireCompact(std::size_t Size) noexcept
            -> std::expected<OwnedBytes, Fault::Failure>;

        /** @brief 推进一次空闲维护；只释放没有活动租约的分段，可与获取和归还并发。 */
        auto ReclaimIdle() noexcept -> void
        {
            State_->ReclaimIdle();
        }

        /** @brief 返回池当前已经分配的真实字节容量，不含状态与标记开销。 */
        [[nodiscard]] auto CapacityBytes() const noexcept -> std::size_t
        {
            return State_->CapacityBytes();
        }

        /** @brief 返回配置允许的最大真实字节容量，不含状态与标记开销。 */
        [[nodiscard]] auto LimitBytes() const noexcept -> std::size_t
        {
            return State_->LimitBytes();
        }

        /** @brief 返回预约整块容量观察值；并发变化时不是一致快照。 */
        [[nodiscard]] auto UsedBytes() const noexcept -> std::size_t
        {
            return State_->UsedBlocks() * State_->BlockSize();
        }

        /** @brief 返回当前已分配但未占用的块数观察值。 */
        [[nodiscard]] auto AvailableBlocks() const noexcept -> std::size_t
        {
            return State_->AvailableBlocks();
        }

        /** @brief 返回单块上限，供合法大消息分块使用。 */
        [[nodiscard]] auto BlockSize() const noexcept -> std::size_t
        {
            return State_->BlockSize();
        }

        /** @brief 在冷快照边界返回容量、使用量、可用量及租约计数的独立值快照。 */
        [[nodiscard]] auto Snapshot() const noexcept -> BytePoolMetrics
        {
            return State_->Metrics();
        }

    private:
        std::shared_ptr<Detail::BytePoolState> State_;
    };
} // namespace Prism::Memory
