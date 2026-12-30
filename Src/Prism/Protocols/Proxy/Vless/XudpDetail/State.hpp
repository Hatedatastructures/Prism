/**
 * @file State.hpp
 * @brief XUDP 根与每 id 私有 socket、目标、期限和真实 StreamLease。
 */
#pragma once
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Protocols/Common/Packet/Binding.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Writer.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <unordered_map>
#include <utility>

namespace Prism::Vless::Xudp
{
    /**
     * @brief 根据任务统计查询实体是否退休。
     * @param Stats 待检查的任务统计。
     * @return 无活动任务且排空未阻塞时返回 true，否则返回 false。
     */
    [[nodiscard]] auto TaskScopePhysicallyRetired(const Prism::Lifecycle::TaskStats& Stats) noexcept
        -> bool;

    /**
     * @brief 查询任务域是否已退休。
     * @param Scope 借用的任务域句柄。
     * @return 句柄非空且任务域退休时返回 true，否则返回 false。
     */
    [[nodiscard]] auto TaskScopePhysicallyRetired(
        const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Scope) noexcept
        -> bool;

    /**
     * @brief 在不抛出异常的前提下执行清理动作并将异常合入运行失败记录。
     * @tparam Action 无参可调用清理函数类型。
     * @param Failure 记录清理异常的共享失败状态。
     * @param Work 待执行的清理动作。
     * @return 未抛异常返回 true，捕获异常并记录失败返回 false。
     */
    template <class Action>
    [[nodiscard]] inline auto TryAssociationCleanup(RunFailureState& Failure, Action&& Work) noexcept
        -> bool
    {
        try
        {
            Work();
            return true;
        }
        catch (...)
        {
            Failure.Record(Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
            return false;
        }
    }

    /** @brief 一个 XUDP 会话标识对应的 socket、任务和流租约。 */
    struct Association final : std::enable_shared_from_this<Association>
    {
        /** @brief 等待关联发送的入站帧队列。 */
        using Queue = Net::experimental::channel<void(boost::system::error_code, Frame)>;
        /**
         * @brief 创建关联 socket、队列和任务状态。
         * @param Ex 驱动关联操作的执行器。
         * @param Scope 共享持有的关联任务域。
         * @param FailureValue 共享持有的失败记录。
         */
        Association(Net::any_io_executor Ex, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Scope,
            std::shared_ptr<RunFailureState> FailureValue);

        /** @brief 在关联 executor 取消本 id 的任务与 socket；失败项在后续取消或 drain 中重试。 */
        auto Cancel() noexcept
            -> void;
        /** @brief 本关联独立使用的 UDP socket。 */
        Net::ip::udp::socket Socket;
        /** @brief 缓存已打开的 socket 地址族，避免每包调用 local_endpoint()/getsockname。 */
        std::optional<Net::ip::udp> SocketProtocol;
        /** @brief 等待解析和发送的帧队列。 */
        Queue Incoming;
        /** @brief strand 上统计待处理载荷，限制预读突发的内存占用。 */
        std::size_t IncomingBytes{0U};
        /** @brief socket 可用于接收时的通知。 */
        Net::experimental::channel<void(boost::system::error_code)> Ready;
        /** @brief 空闲或发送期限计时器。 */
        Net::steady_timer Deadline;
        /** @brief 跟踪本关联子任务的任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        /** @brief 清理失败使用的共享记录。 */
        std::shared_ptr<RunFailureState> Failure;
        /** @brief 已结束但尚未退休的下一关联。 */
        std::shared_ptr<Association> RetiringNext;
        /** @brief 关联发送任务的取消信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 仅由关联 executor 更新；成功后不重复发信号，失败保留后续重试入口。 */
        bool CancellationDelivered{false};
        /** @brief 是否正在交付取消信号。 */
        bool CancellationInProgress{false};
        /** @brief 是否已成功取消期限计时器。 */
        bool DeadlineCanceled{false};
        /** @brief 子任务退栈且两个关闭队列的缓冲内容已回收。 */
        bool QueuesDrained{false};
        /** @brief 关联持有的账户流租约。 */
        Prism::Account::StreamLease Lease;
        /** @brief 关联任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity;
        /** @brief XUDP 会话标识。 */
        std::uint16_t Id{0};
        /** @brief 最近保存的发送目标。 */
        Prism::Network::Target Target;
        /** @brief 是否已保存发送目标。 */
        bool HasTarget{false};
        /** @brief 当前接受回包的目标端点。 */
        std::optional<Net::ip::udp::endpoint> ExpectedSource;
        /** @brief socket 变更代次，用于识别过期的接收结果。 */
        std::uint64_t SocketEpoch{0};
        /** @brief 最近一次关联活动时间。 */
        std::chrono::steady_clock::time_point Activity{std::chrono::steady_clock::now()};
        /** @brief 当前发送操作的可选期限。 */
        std::optional<std::chrono::steady_clock::time_point> SendDeadline;
        /** @brief 当前发送是否因期限到达而超时。 */
        bool SendTimedOut{false};
        /** @brief 是否已请求关闭关联。 */
        std::atomic_bool Closed{false};
        /** @brief 是否已标记关联完成并开始上报。 */
        bool CompletionReported{false};
        /** @brief 累计发送返回的载荷字节数。 */
        std::uint64_t Up{0};
        /** @brief 已写回的载荷字节数。 */
        std::uint64_t Down{0};
        /** @brief 已尝试发送的包数。 */
        std::uint64_t Datagrams{0};
    };

    /** @brief XUDP 根会话及其关联和回包写入状态。 */
    struct State final : std::enable_shared_from_this<State>
    {
        /**
         * @brief 创建根会话状态和各任务域。
         * @param Value 共享持有的非空入站载体。
         * @param Binding 包服务与观测信息。
         * @param UseState 运行请求需匹配的代次使用状态。
         */
        State(Prism::SharedIoTransport Value, Prism::Protocols::DatagramBinding Binding,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /** @brief 在根执行域请求停止关联和任务。 */
        auto Stop() noexcept
            -> void;

        /** @brief 记录取消并请求停止根会话。 */
        auto Cancel() noexcept
            -> void;

        /**
         * @brief 保存会话失败。
         * @param Value 待保存的失败。
         */
        auto RecordFailure(Prism::Fault::Failure Value) noexcept
            -> void;

        /**
         * @brief 检查各实体资源的退休前提。
         * @return 前提均满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto PhysicalRetirementReady() const noexcept
            -> bool;

        /**
         * @brief 在取得全部物理回执后释放协议资源和代次租约。
         * @return 等待执行域处理结束；已释放返回 true，条件未满足返回 false。
         * @note 调用方须保持本对象存活至协程结束。
         */
        [[nodiscard]] auto ReleaseResources()
            -> Net::awaitable<bool>;

        /** @brief 在根执行器上关闭写入器并取消关联和任务。 */
        auto StopOnExecutor() noexcept
            -> void;

        /** @brief 在根执行器上取消活动及待退休关联。 */
        auto CancelAssociationsOnExecutor() noexcept
            -> void;
        /** @brief 共享持有的入站载体。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 包解析和流量服务。 */
        Prism::Contract::DatagramServices Services;
        /** @brief 会话观测信息。 */
        Prism::Protocols::DatagramObserver Observation;
        /** @brief 根状态使用的串行执行器。 */
        Net::any_io_executor Executor;
        /** @brief 读帧作用域退出时的通知。 */
        Net::experimental::channel<void(boost::system::error_code)> FrameFinished;
        /** @brief 等待另一轮排空结束的通知计时器。 */
        Net::steady_timer DrainChanged;
        /** @brief 共享的会话失败记录。 */
        std::shared_ptr<RunFailureState> Failure;
        /** @brief 读帧循环任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Loops;
        /** @brief 关联任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Children;
        /** @brief 排队写入任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Writes;
        /** @brief 根运行预约的排空屏障。 */
        Prism::Lifecycle::DrainFence Lifetime;
        /** @brief 本会话要求的代次使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> RequiredGenerationUseState;
        /** @brief 共享的回包写入器。 */
        std::shared_ptr<Writer> Output;
        /** @brief 可选独占借用；reader 与 writer 退栈后归还。 */
        std::unique_ptr<Prism::Transport::RelaySession> Borrowed;
        /** @brief 直接写入的共享排空屏障。 */
        const std::shared_ptr<Prism::Lifecycle::DrainFence> DirectWrites;
        /** @brief 按会话标识保存的活动关联。 */
        boost::unordered_flat_map<std::uint16_t, std::shared_ptr<Association>> Associations;
        /** @brief 已结束但尚待退休的关联链。 */
        std::shared_ptr<Association> RetiringAssociations;
        /** @brief 根会话持有的账户租约。 */
        Prism::Account::AccountLease Lease;
        /** @brief 本 XUDP 根唯一代次预约，所有实体操作退栈前不得释放。 */
        Prism::Foundation::GenerationUseLease GenerationLease;
        /** @brief 创建关联时使用的流准入。 */
        Prism::Account::StreamAdmission Admission;
        /** @brief 根会话请求元数据。 */
        Prism::Contract::RequestMetadata Metadata;
        /** @brief 是否已开始运行。 */
        std::atomic_bool Started{false};
        /** @brief 是否已请求停止。 */
        std::atomic_bool Stopping{false};
        /** @brief 是否已请求显式取消。 */
        std::atomic_bool Cancelled{false};
        /** @brief 根执行器上是否已有排空尝试在进行。 */
        bool DrainInProgress{false};
        /** @brief 底层 TransportAction 独立 IsRetired 回执；Drain error 与此事实分开保存。 */
        std::atomic_bool CarrierRetired{false};
        /** @brief 物理退休前提满足且资源和代次租约释放后置位。 */
        std::atomic_bool ResourcesReleased{false};
    };
} // namespace Prism::Vless::Xudp
