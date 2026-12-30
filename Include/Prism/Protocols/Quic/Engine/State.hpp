/**
 * @file State.hpp
 * @brief 原生 QUIC 连接拥有的状态和资源。
 */
#pragma once

#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Quic/Engine/Support.hpp>
#include <Prism/Protocols/Quic/Options.hpp>
#include <Prism/Protocols/Quic/Session/State.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/steady_timer.hpp>
#if defined(_WIN32)
#include <boost/asio/windows/object_handle.hpp>
#endif
#include <boost/unordered/unordered_flat_map.hpp>
#include <openssl/rand.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <memory>
#include <ngtcp2/ngtcp2.h>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace Prism::Quic::Detail
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    class QuicSession;
    struct SocketToken;
    struct DatagramSendControl;
    class DatagramSendRegistration;
    struct StreamProviderCloseActionOwner;
    class NativeStream;
    class NativeDatagram;
    class QuicHooks;

    /**
     * @brief 在连接执行器上提供亚毫秒级 QUIC pacing/expiry 定时唤醒。
     * @details Windows 用高精度 waitable timer。
     */
    class HighResPumpTimer final
    {
    public:
        /**
         * @brief 绑定所属连接执行器并初始化回退定时器。
         * @param Executor 串行驱动定时器的连接执行器。
         */
        explicit HighResPumpTimer(Net::any_io_executor Executor);

        /** @brief 尝试启用平台高精度定时器；失败时保持回退到 steady_timer。 */
        auto Initialize() noexcept
            -> void;

        /**
         * @brief 按相对时长挂起等待下一次唤醒。
         * @param Delay 等待时长；小于等于零时尽快触发。
         * @return 正常到期返回空错误码，取消或系统故障返回对应错误码。
         */
        [[nodiscard]] auto Wait(std::chrono::nanoseconds Delay)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 当新期限早于当前已布防期限时提前触发等待中的定时器。
         * @param Deadline 新的绝对到期时刻。
         */
        auto Advance(std::chrono::steady_clock::time_point Deadline) noexcept
            -> void;

        /** @brief 取消当前挂起的定时器等待。 */
        auto Cancel() noexcept
            -> void;

        /** @brief 在循环排空后释放平台高精度定时器句柄。 */
        auto Reset() noexcept
            -> void;

    private:
        /** @brief 定时器绑定的连接执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 跨平台默认及回退使用的 steady_timer。 */
        Net::steady_timer Steady_;
#if defined(_WIN32)
        /** @brief Windows 高精度 waitable timer 句柄封装。 */
        std::optional<Net::windows::object_handle> HighRes_;
#endif
        /** @brief 当前已布防等待的绝对到期时刻。 */
        std::chrono::steady_clock::time_point Expiry_{};
        /** @brief 定时器当前是否处于等待布防状态。 */
        bool Armed_{false};
        /** @brief 本次挂起等待是否使用平台高精度定时器。 */
        bool UsingHighRes_{false};
    };

    /** @brief 保存原生 QUIC 连接拥有的载体、流、包和关闭状态。 */
    class ConnState
    {
    protected:
        /**
         * @brief 按端点配置初始化共享载体、通道和状态。
         * @tparam EndpointOptions 客户端或服务端端点配置类型。
         * @param Options 构造期间借用的端点配置。
         */
        template <typename EndpointOptions>
        explicit ConnState(const EndpointOptions& Options);

        friend class NativeStream;
        friend class NativeDatagram;
        friend class DatagramSendRegistration;
        friend struct StreamProviderCloseActionOwner;
        friend struct DgSendAcc;
        friend struct StreamWriteOperation;
        friend struct SendLoopOperation;
        friend class QuicHooks;

        /** @brief 连接的客户端或服务端角色。 */
        EndpointRole Role_;
        /** @brief 原生连接状态和 I/O 所属的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 交付协议侧包和回调所用的执行器。 */
        Net::any_io_executor ProtocolExecutor_;
        /** @brief 记录执行域致命异常的共享状态。 */
        std::shared_ptr<Prism::Executor::FatalState> Fatal_;
        /** @brief 共享持有的 UDP 套接字。 */
        std::shared_ptr<Udp::socket> Socket_;
        /** @brief 已缓存的本地套接字地址。 */
        std::optional<Udp::endpoint> LocalEndpoint_;
        /** @brief 服务端使用的共享包发送器。 */
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender_;
        /** @brief 当前使用的远端地址。 */
        Udp::endpoint Peer_;
        /** @brief 路径候选、校验和回退状态。 */
        PathState Paths_;
        /** @brief 保活 TLS 上下文的共享对象。 */
        std::shared_ptr<Net::ssl::context> TlsContextOwner_;
        /** @brief 由 TLS 上下文 owner 保活的原生句柄。 */
        SSL_CTX* TlsContext_{nullptr};
        /** @brief 客户端使用的服务器名称。 */
        std::string ServerName_;
        /** @brief 当前原生 ngtcp2 连接句柄。 */
        ngtcp2_conn* Conn_{nullptr};
        /** @brief 当前连接的原生 TLS 会话句柄。 */
        SSL* Ssl_{nullptr};
        /** @brief 连接使用的随机字节来源。 */
        Prism::Quic::RandomSource Random_{};
        /** @brief 握手超时期限。 */
        std::chrono::milliseconds HandshakeTimeout_;
        /** @brief 连接空闲超时期限。 */
        std::chrono::milliseconds IdleTimeout_;
        /** @brief 随机字节生成是否已经失败。 */
        bool RandomFailed_{false};
        /** @brief 是否由外部入口投递接收的数据包。 */
        bool ExternalReceive_{false};
        /** @brief 服务端期望的协商 ALPN。 */
        std::string ExpectedAlpn_;
        /** @brief 服务端期望的客户端请求名称。 */
        std::string ExpectedServerName_;
        /** @brief 服务端允许的活动双向流上限。 */
        std::size_t MaxActiveBidirectionalStreams_{64};
        /** @brief 服务端连接建立通知。 */
        Prism::Quic::ServerOptions::EstablishedHandler OnEstablished_;
        /** @brief 服务端双向流接入通知。 */
        Prism::Quic::ServerOptions::StreamHandler OnStream_;
        /** @brief 服务端单向流接入通知。 */
        Prism::Quic::ServerOptions::UnidirectionalHandler OnUnidirectional_;
        /** @brief 服务端包提供者通知。 */
        Prism::Quic::ServerOptions::DatagramHandler OnDatagram_;
        /** @brief 服务端连接关闭通知。 */
        Prism::Quic::ServerOptions::ClosedHandler OnClosed_;
        /** @brief 服务端 TLS exporter 通知。 */
        Prism::Quic::ServerOptions::ExporterHandler OnExporter_;
        /** @brief 服务端连接生命周期观察回调。 */
        Prism::Quic::ServerLifecycleHandler OnLifecycle_;
        /** @brief 远端路径变更通知。 */
        Prism::Quic::ServerOptions::PeerChangeHandler OnPeerChange_;
        /** @brief 是否已经尝试发送关闭通知。 */
        bool CloseNotified_{false};
        /** @brief 连接本地的 QUIC 连接标识。 */
        ngtcp2_cid LocalCid_{};
        /** @brief 连接对端的 QUIC 连接标识。 */
        ngtcp2_cid RemoteCid_{};
        /** @brief 连接循环是否已开始启动。 */
        bool Started_{false};
        /** @brief 连接执行域中的关闭状态。 */
        bool Closed_{false};
        /** @brief 是否正在执行关闭流程。 */
        bool Closing_{false};
        /** @brief 是否有等待原生回调退出的关闭请求。 */
        bool CloseDeferred_{false};
        /** @brief 当前嵌套的原生回调深度。 */
        std::size_t NativeCallbackDepth_{0};
        /** @brief 握手结果是否已经发布。 */
        bool HandshakeSignaled_{false};
        /** @brief 已发布的握手成功状态。 */
        bool HandshakeResult_{false};
        /** @brief 持久化发送循环是否已经启动并追踪中。 */
        bool SendLoopSpawned_{false};
        /** @brief 发送循环是否处于活跃排空出站队列状态。 */
        bool Sending_{false};
        /** @brief 底层发送操作是否仍在途。 */
        bool SendInFlight_{false};
        /** @brief 包写循环是否已经启动。 */
        bool DatagramWriteStarted_{false};
        /** @brief 发送路径记录的失败。 */
        Prism::Fault::Failure SendFailure_{};
        /** @brief 服务端原生连接状态是否已经就绪。 */
        bool ServerReady_{false};
        /** @brief 独占原生套接字接收入口的预约。 */
        std::shared_ptr<SocketToken> SocketToken_;
        /** @brief 跨执行域读取的 socket 就绪快照。 */
        std::atomic<bool> SocketReadyAtomic_{false};
        /** @brief 跨执行域读取的接收循环启动快照。 */
        std::atomic<bool> ReceiveLoopReadyAtomic_{false};
        /** @brief 跨执行域读取的握手成功快照。 */
        std::atomic<bool> HandshakeReadyAtomic_{false};
        /** @brief 跨执行域读取的协议就绪快照。 */
        std::atomic<bool> ProtocolReadyAtomic_{false};
        /** @brief 跨执行域读取的连接关闭标志。 */
        std::atomic<bool> ClosedAtomic_{false};
        /** @brief 原生句柄退休流程完成的原子标志。 */
        std::atomic<bool> NativeHandlesRetiredAtomic_{false};
        /** @brief 回调所有者退休清理步骤完成的原子标志。 */
        std::atomic<bool> CallbackOwnersRetiredAtomic_{false};
        /** @brief 排空时检查的资源边界失败状态。 */
        Prism::Fault::FailState BoundedFailure_;
        /** @brief 接收包丢弃次数的饱和计数。 */
        std::atomic<std::uint64_t> DroppedDatagramsAtomic_{0};
        /** @brief 向握手等待者发布成功或失败结果的有界通道。 */
        HandshakeChannel HandshakeNotify_;
        /** @brief 在双向流进入接入队列后唤醒本地接受者。 */
        NotifyChannel IncomingNotify_;
        /** @brief 在单向流进入接入队列后唤醒本地接受者。 */
        NotifyChannel IncomingUnidirectionalNotify_;
        /** @brief 在外部接收入口提交数据包后唤醒消费者。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code)> ReceiveNotify_;
        /** @brief 外部接收入口的生产者全部退出时唤醒排空等待者。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code)> ReceiveProducerNotify_;
        /** @brief 串行化流写入并限制同类写入等待者的许可通道。 */
        NotifyChannel WritePermit_;
        /** @brief 限制同时取得包发送回执许可的预约通道。 */
        NotifyChannel ReceiptPermit_;
        /** @brief 在已接纳流数据获得进展时唤醒等待写入的操作。 */
        NotifyChannel WriteProgressNotify_;
        /** @brief 在出站队列产生新包时唤醒持久化发送循环。 */
        NotifyChannel SendWake_{Executor_, 1};
        /** @brief 在发送队列排空或关闭时唤醒发送排空等待者。 */
        NotifyChannel SendNotify_;
        /** @brief 在连接级发送额度变化时唤醒流控等待者。 */
        NotifyChannel FlowNotify_;
        /** @brief 在出站包槽位释放后唤醒容量等待者。 */
        NotifyChannel OutboundSpaceNotify_{Executor_, QuicLimits::MaxPendingWriteWaiters};
        /** @brief 调度 ngtcp2 下一次到期工作的连接执行器高精度定时器。 */
        HighResPumpTimer PumpTimer_;
        /** @brief 取消当前在途 socket 发送的共享取消信号。 */
        std::shared_ptr<Net::cancellation_signal> SendCancellation_;
        /** @brief 当前在途包对应的弱回执控制节点。 */
        std::weak_ptr<DatagramSendControl> SendingReceipt_;
        /** @brief 当前登记在包重试等待链上的首节点。 */
        DatagramSendControl* DatagramRetryWaiters_{nullptr};
        /** @brief 递增后使旧包重试通知失效的代次。 */
        std::uint64_t DatagramRetryEpoch_{0};
        /** @brief 连接拥有的包接收、取消和出站状态。 */
        std::shared_ptr<DatagramState> Datagram_;
        /** @brief 供提供者检查包状态是否仍存活的弱引用。 */
        std::weak_ptr<DatagramState> DatagramHandle_;
        /** @brief 承接外部投递数据包的有界单生产者入口队列。 */
        PacketIngressQueue ReceiveIngress_;
        /** @brief 正在执行外部投递的存活生产者数。 */
        std::atomic<std::size_t> ReceiveProducers_{0};
        /** @brief 是否已向外部接收循环发出待消费唤醒，避免批投递重复加锁。 */
        std::atomic<bool> ReceiveWakePending_{false};
        /** @brief 等待本地接受者取走的对端双向流队列。 */
        std::deque<std::shared_ptr<StreamState>> IncomingStreams_;
        /** @brief 等待本地接受者取走的对端单向流队列。 */
        std::deque<std::shared_ptr<StreamState>> IncomingUnidirectionalStreams_;
        /** @brief 按预约和提交顺序等待 socket 发送的出站包队列。 */
        std::deque<QuicPacket> Outbound_;
        /** @brief 出站队列当前占用的数据包槽位数。 */
        std::size_t OutboundDataPackets_{0};
        /** @brief 出站队列当前占用的控制包槽位数。 */
        std::size_t OutboundControlPackets_{0};
        /** @brief 已分配但尚未提交或回滚的出站包预约数。 */
        std::size_t OpenOutboundReservations_{0};
        /** @brief 已回滚且等待从出站队列清除的包预约数。 */
        std::size_t RolledBackOutboundPackets_{0};
        /** @brief 当前等待串行写入许可的操作数。 */
        std::size_t PendingWriteWaiters_{0U};
        /** @brief 当前等待已接纳流数据写入进展的操作数。 */
        std::size_t PendingWriteProgressWaiters_{0U};
        /** @brief 当前等待连接级流控额度的操作数。 */
        std::size_t PendingFlowWaiters_{0U};
        /** @brief 当前等待出站发送队列排空的操作数。 */
        std::size_t PendingSendDrainWaiters_{0};
        /** @brief 当前等待可用出站包槽位的操作数。 */
        std::size_t PendingOutboundSpaceWaiters_{0};
        /** @brief 当前等待包发送回执许可的操作数。 */
        std::size_t PendingReceiptWaiters_{0};
        /** @brief 是否已有待构建的出站工作及需推进发送冲刷。 */
        bool FlushPending_{false};
        /** @brief 是否已在当前执行域投递合并后的流控窗口冲刷。 */
        bool ReadFlushPosted_{false};
        /** @brief 客户端 UDP 发送段卸载支持状态。 */
        enum class ClientUsoSupport : std::uint8_t
        {
            /** @brief 尚未探测当前 socket 是否支持分段卸载。 */
            Unknown,
            /** @brief 当前 socket 已确认支持分段卸载。 */
            Supported,
            /** @brief 当前 socket 或平台不支持分段卸载。 */
            Unsupported,
        };

        /** @brief 客户端 UDP 分段卸载探测状态。 */
        ClientUsoSupport ClientUsoState_{ClientUsoSupport::Unknown};
        /** @brief 缓存的平台扩展发送函数指针，仅在客户端发包循环内使用。 */
        void* ClientUsoSendFn_{nullptr};
        /** @brief 客户端多包聚合发送暂存缓冲，按需延迟分配并在关闭时释放。 */
        std::vector<std::byte> ClientUsoStaging_;
        /** @brief 连接已创建且尚未关闭的流状态索引。 */
        boost::unordered_flat_map<std::int64_t, std::shared_ptr<StreamState>> Streams_;
        /** @brief 追踪连接活动，并在关闭路径中协助封止与排空。 */
        Prism::Lifecycle::DrainFence Loops_;
    };

} // namespace Prism::Quic::Detail
