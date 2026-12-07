/**
 * @file Assoc.hpp
 * @brief Hysteria2 包关联的完整私有状态定义。
 * @note 根状态定义后提供关联的完整定义。
 */
#pragma once

#include <Prism/Protocols/Proxy/Hysteria2/Pump/State.hpp>

namespace Prism::Hysteria2
{
    /**
     * @brief 管理一条 Hysteria2 包关联的转发状态。
     * @note 创建、完成和输入提交在根执行域；其余动作在关联执行域。
     */
    struct DatagramSession::PumpState::PumpAssoc final : std::enable_shared_from_this<PumpAssoc>
    {
        /** @brief 跟踪关联协程接管是否已经确定。 */
        enum class StartPhase : std::uint8_t
        {
            /** @brief 尚未由关联协程取得启动权。 */
            Pending,

            /** @brief 关联协程已取得启动权且尚未完成。 */
            Running,

            /** @brief 启动提交失败且确认没有关联协程接管。 */
            Aborted
        };

        /**
         * @brief 创建指定执行域和会话编号的关联状态。
         * @param ExecutorValue 关联 I/O、计时器和取消动作使用的执行域。
         * @param Id 入站包标识的关联编号。
         */
        PumpAssoc(Net::any_io_executor ExecutorValue, std::uint32_t Id);

        /**
         * @brief 查询关联是否仍可接纳提交。
         * @return Closing 尚未置位时返回 true，否则返回 false。
         * @note 队列容量由实际 try_send 单独检查。
         */
        [[nodiscard]] auto CanAccept() const noexcept
            -> bool;

        /**
         * @brief 检查数值目标能否复用最近一次解析结果。
         * @param Target 待发送的协议地址。
         * @return 非域名且类型、主机和端口均匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasCachedTarget(const Address& Target) const noexcept
            -> bool;

        /**
         * @brief 在关联执行域取消空闲计时器以重新计算期限。
         * @param State 用于回报计时器失败的根状态弱引用。
         */
        auto WakeTimerOnExecutor(std::weak_ptr<PumpState> State) noexcept
            -> void;

        /**
         * @brief 在关联执行域取消计时器、等待者和包关联。
         * @param State 用于回报关闭失败并支持重试的根状态弱引用。
         * @note 首次被拒绝的取消或关闭最多投递一次重试。
         */
        auto CancelOnExecutor(std::weak_ptr<PumpState> State) noexcept
            -> void;

        /** @brief 非阻塞取出输入队列中的剩余包并累计丢弃数。 */
        auto DiscardInputs() noexcept
            -> void;

        /**
         * @brief 在关联执行域丢弃输入并关闭、排空包关联。
         * @note 调用方须在关联执行域串行调用。
         * @return 关联已退休时成功；关闭或排空失败时返回错误，允许后续重试。
         */
        [[nodiscard]] auto DrainOnExecutor()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 封止关联输入并向其执行域提交取消动作。
         * @param State 用于回报取消或关闭失败的会话弱引用。
         * @return 提交成功返回空结果；封止或投递失败时返回错误。
         * @note 提交成功不表示关联已经退休。
         */
        [[nodiscard]] auto Stop(std::weak_ptr<PumpState> State) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 入站包选择的 UDP 关联编号。 */
        std::uint32_t SessionId;

        /** @brief 该关联全部异步动作使用的执行域。 */
        Net::any_io_executor Executor;

        /** @brief 关联协程打开并拥有的包对端。 */
        std::unique_ptr<Prism::Contract::DatagramAssoc> Socket;

        /** @brief 根执行域提交给发送协程的有界包队列。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code, Packet)> Inputs;

        /** @brief 唤醒 IPv4 回复协程的首个已发送通知。 */
        Signal V4Ready;

        /** @brief 唤醒 IPv6 回复协程的首个已发送通知。 */
        Signal V6Ready;

        /** @brief 根执行域处理关联失败事件后的回执。 */
        Signal FailureHandled;

        /** @brief 用于空闲期限和输入收尾期限的计时器。 */
        Net::steady_timer Timer;

        /** @brief 取消该关联协程的共享取消信号。 */
        Net::cancellation_signal Cancellation;

        /** @brief 关联取消、关闭和排空路径的首个失败。 */
        Prism::Fault::FailState CloseFailure;

        /** @brief 包关联打开路径的首个失败。 */
        Prism::Fault::FailState OpenFailure;

        /** @brief 由根和关联执行域共同观察的启动阶段。 */
        std::atomic<StartPhase> Phase{StartPhase::Pending};

        /** @brief 最近成功发送或接收回复的稳定时钟时刻。 */
        std::chrono::steady_clock::time_point LastActivity;

        /** @brief 根输入结束后的截止时刻纳秒值；零表示未设置。 */
        std::atomic<std::int64_t> InputDeadlineTicks{0};

        /** @brief 根输入是否已经结束并向本关联广播。 */
        std::atomic<bool> InputFinished{false};

        /** @brief 退休前从输入队列取出但未交付的包数。 */
        std::atomic<std::size_t> DiscardedInputs{0U};

        /** @brief 最近一次解析成功的协议目标，仅用于数值地址缓存。 */
        std::optional<Address> CachedTarget;

        /** @brief CachedTarget 对应的 UDP 端点。 */
        Net::ip::udp::endpoint CachedEndpoint;

        /** @brief IPv4 和 IPv6 回复分片复用的 wire 缓冲。 */
        std::array<boost::container::small_vector<std::uint8_t, 2048>, 2> TxWire;

        /** @brief 回复分片递增的数据包编号。 */
        std::uint16_t NextPacketId{0};

        /** @brief IPv4 回复协程是否已唤醒。 */
        bool V4Started{false};

        /** @brief IPv6 回复协程是否已唤醒。 */
        bool V6Started{false};

        /** @brief 是否已封止新输入并进入关联关闭路径。 */
        std::atomic<bool> Closing{false};

        /** @brief 被子执行域拒绝、需根重试的取消或关闭状态。 */
        std::atomic<bool> CancelRetryPending{false};

        /** @brief 关联协程从启动到 FinishAssociation 之间的活动标记。 */
        bool Running{false};

        /** @brief 包关联和排队输入是否已完成物理退休。 */
        bool Retired{false};

        /** @brief 是否已经为取消重试投递过本关联的回调。 */
        bool CancellationRetried{false};

        /** @brief 收尾前是否等待根处理已排队的失败回执。 */
        bool AwaitFailureHandling{false};

        /** @brief 未获得 Socket 时，启动异常是否应作为致命打开失败。 */
        bool OpenThrew{false};

        /** @brief 协程提交异常后是否仍可能已有启动协程接管。 */
        bool StartUnknown{false};
    };
} // namespace Prism::Hysteria2

#include <Prism/Protocols/Proxy/Hysteria2/Pump/Action.hpp>
