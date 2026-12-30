/**
 * @file Writer.hpp
 * @brief 按序处理借用写入和半关闭请求。
 */
#pragma once
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Activity/WritePort.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/strand.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Transport
{
    /**
     * @brief 按序处理最多 64 个数据写入及一个写半关闭请求。
     * @details 写入结果保留累计字节数和失败原因。
     * @note 提交调用须位于写入器所属的单线程 io_context；多线程调用未受保护。
     *       取消不关闭底层；关闭受理后仍须等待活动真实退休。
     */
    class Writer final
    {
    public:
        /** @brief 写入完成时接收字节数和失败原因的处理器。 */
        using Completion = Prism::IoTransport::Completion;
        /** @brief 写入器控制操作的结果。 */
        using ControlResult = std::expected<void, Fault::Failure>;

    private:
        /** @brief 同时接纳的数据写入数上限。 */
        static constexpr std::size_t Capacity = 64;
        /** @brief 单次底层写入的最大字节数。 */
        static constexpr std::size_t MaxWriteBytes = 64U * 1024U;

        /** @brief 写入队列中的操作种类。 */
        enum class SubmissionKind
        {
            /** @brief 写入期间借用调用方输入。 */
            Data,
            /** @brief 写入队列中的半关闭请求。 */
            Shutdown,
        };

        /** @brief 异步操作返回后用于归还状态的通知通道。 */
        using ReturnSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 请求槽位及其异步完成与归还状态。 */
        struct Slot;
        /** @brief 写入器共享状态的前向声明。 */
        struct State;
        /** @brief 接收关闭完成并通知回执归还。 */
        struct CloseCompletion;
        /** @brief 等待关闭回执归还并确认退休。 */
        struct CloseRetirement;
        /** @brief 用户回调返回后归还写入槽位。 */
        struct Release;
        /** @brief 交付完成结果并通知槽位归还。 */
        class CompletionDelivery;
        /** @brief 区分向执行域投递的写入器工作。 */
        enum class WakeKind;
        /** @brief 投递推进或停止任务。 */
        struct Wake;
        /** @brief 向写入器执行域转交取消请求。 */
        struct CancelRequest;
        /** @brief 在写入器执行域处理请求取消。 */
        struct CancelAction;
        /** @brief 接收底层部分写入或半关闭结果。 */
        class PartialCompletion;

    public:
        /**
         * @brief 使用写入驱动创建写入器。
         * @param Driver 按值持有的底层写入驱动，不能为空。
         */
        explicit Writer(std::shared_ptr<WritePort> Driver);

        /**
         * @brief 按序提交借用缓冲的写入，不复制输入。
         * @param Input 调用方的缓冲，保持有效且不变至 Handler 开始。
         * @param Handler 接收驱动报告的累计字节数及失败原因。
         * @details 取消或部分写入也遵守缓冲借用期限。
         */
        auto WriteBorrowed(std::span<const std::byte> Input, Completion Handler)
            -> void;

        /**
         * @brief 将写半关闭排在先前写入之后。
         * @param Handler 接收半关闭操作结果；控制槽占用时报告 WouldBlock。
         */
        auto WriteShutdown(Completion Handler)
            -> void;

        /**
         * @brief 封止写入并请求底层关闭。
         * @return 成功表示请求已受理，失败时返回原因。
         * @details 实际关闭和活动退休需要后续回执。
         */
        [[nodiscard]] auto Close()
            -> ControlResult;

        /**
         * @brief 封止写入并请求取消在途操作。
         * @return 成功表示请求已受理，失败时返回原因。
         * @details 此操作不关闭底层驱动。
         */
        [[nodiscard]] auto Cancel()
            -> ControlResult;

        /**
         * @brief 封止准入并等待已有写入和任务退出。
         * @return 等待排空结束；成功无值，阻断或等待失败时返回原因。
         * @details 成功不代表底层关闭已退休。
         * @note 创建等待对象时即保活内部状态。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 外层停止发起后封止普通写入并等待在途任务。
         * @return 等待排空结束；成功无值，失败时返回原因。
         * @details 此操作不接管最终关闭。
         * @note 创建等待对象时即保活内部状态。
         */
        [[nodiscard]] auto DrainForTransfer()
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 获取写入器的活动回执。
         * @return 共享的活动句柄。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction>;

        /**
         * @brief 检查写入预约与任务是否空闲且未阻断。
         * @return 空闲且未阻断时为 true，否则为 false。
         * @details 不能据此推断并发发起安全。
         */
        [[nodiscard]] auto IsIdle() const noexcept
            -> bool;

    private:
        /** @brief 写入器持有的共享状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Transport
