/**
 * @file SnapshotGate.hpp
 * @brief Worker TaskRegistry 值快照与退休之间的读者闸门。
 */
#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

namespace Prism::Runtime::Detail
{

    /** @brief 关闭新快照并等待现有读取结束后，Worker 才可销毁 root TaskRegistry。 */
    class SnapGate final
    {
    public:
        /**
         * @brief 创建读者退出通知通道。
         * @param Executor 驱动通知通道的执行器。
         */
        explicit SnapGate(boost::asio::any_io_executor Executor);

        /**
         * @brief 保存关闭后可供读取的任务统计。
         * @param Stats 要发布的退休统计值。
         * @note 分配共享统计快照失败时异常向调用方传播。
         */
        auto StoreRetiredStats(Prism::Lifecycle::TaskStats Stats)
            -> void;

        /**
         * @brief 封止新读者并查询封止瞬间是否仍有读者。
         * @return 有读者时为 true，否则为 false。
         */
        [[nodiscard]] auto Close() noexcept
            -> bool;

        /**
         * @brief 读取活动注册表统计，或读取已保存的退休统计。
         * @param Tasks 闸门保护的任务注册表；可为空。
         * @return 统计值；读者计数耗尽或无可用统计时 DrainBlocked 为 true。
         */
        [[nodiscard]] auto Snapshot(
            const std::unique_ptr<Prism::Lifecycle::TaskRegistry>& Tasks) const noexcept
            -> Prism::Lifecycle::TaskStats;

        /**
         * @brief 等待关闭闸门后的最后一个读者退出。
         * @return 收到退出通知为 true，接收通知出错为 false。
         * @note 用于 Close 返回 true 后的一次等待；等待期间禁用取消。
         */
        [[nodiscard]] auto WaitForReaders()
            -> boost::asio::awaitable<bool>;

    private:
        /** @brief 闸门状态中表示已封止的最高位。 */
        inline static constexpr std::uint64_t ClosedBit = std::uint64_t{1} << 63;
        /** @brief 提取当前读者数量的低位掩码。 */
        inline static constexpr std::uint64_t ReaderMask = ClosedBit - 1;

        /** @brief 归还一次读取预约；关闭后最后一名读者通知等待者。 */
        auto ReleaseReader() const noexcept
            -> void;

        /** @brief 读者退出通知通道类型。 */
        using Signal = boost::asio::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 最后一名读者退出时使用的通知通道。 */
        mutable Signal Released_;
        /** @brief 同时保存封止位与活动读者计数。 */
        mutable std::atomic<std::uint64_t> Gate_{0};
        /** @brief 已发布的退休统计；尚未保存时为空。 */
        std::atomic<std::shared_ptr<const Prism::Lifecycle::TaskStats>> RetiredStats_{};
    };

} // namespace Prism::Runtime::Detail
