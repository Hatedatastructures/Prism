/**
 * @file Core.hpp
 * @brief 原生 QUIC 连接的状态、循环和内部操作。
 */
#pragma once

#include <Prism/Protocols/Quic/Engine/State.hpp>

#include <boost/asio/awaitable.hpp>

namespace Prism::Quic::Detail
{
    /** @brief 实现原生 QUIC 连接的初始化、循环、发送和关闭操作。 */
    class QuicCore : public ConnState
    {
    protected:
        using ConnState::BoundedFailure_;
        using ConnState::CallbackOwnersRetiredAtomic_;
        using ConnState::Closed_;
        using ConnState::ClosedAtomic_;
        using ConnState::CloseDeferred_;
        using ConnState::CloseNotified_;
        using ConnState::Closing_;
        using ConnState::Conn_;
        using ConnState::Datagram_;
        using ConnState::DatagramHandle_;
        using ConnState::DatagramRetryEpoch_;
        using ConnState::DatagramRetryWaiters_;
        using ConnState::DatagramWriteStarted_;
        using ConnState::DroppedDatagramsAtomic_;
        using ConnState::Executor_;
        using ConnState::ExpectedAlpn_;
        using ConnState::ExpectedServerName_;
        using ConnState::ExternalReceive_;
        using ConnState::Fatal_;
        using ConnState::FlowNotify_;
        using ConnState::FlushPending_;
        using ConnState::HandshakeNotify_;
        using ConnState::HandshakeReadyAtomic_;
        using ConnState::HandshakeResult_;
        using ConnState::HandshakeSignaled_;
        using ConnState::HandshakeTimeout_;
        using ConnState::IdleTimeout_;
        using ConnState::IncomingNotify_;
        using ConnState::IncomingStreams_;
        using ConnState::IncomingUnidirectionalNotify_;
        using ConnState::IncomingUnidirectionalStreams_;
        using ConnState::LocalCid_;
        using ConnState::LocalEndpoint_;
        using ConnState::Loops_;
        using ConnState::MaxActiveBidirectionalStreams_;
        using ConnState::NativeCallbackDepth_;
        using ConnState::NativeHandlesRetiredAtomic_;
        using ConnState::OnClosed_;
        using ConnState::OnDatagram_;
        using ConnState::OnEstablished_;
        using ConnState::OnExporter_;
        using ConnState::OnLifecycle_;
        using ConnState::OnPeerChange_;
        using ConnState::OnStream_;
        using ConnState::OnUnidirectional_;
        using ConnState::OpenOutboundReservations_;
        using ConnState::Outbound_;
        using ConnState::OutboundControlPackets_;
        using ConnState::OutboundDataPackets_;
        using ConnState::OutboundSpaceNotify_;
        using ConnState::Paths_;
        using ConnState::Peer_;
        using ConnState::PendingFlowWaiters_;
        using ConnState::PendingOutboundSpaceWaiters_;
        using ConnState::PendingReceiptWaiters_;
        using ConnState::PendingSendDrainWaiters_;
        using ConnState::PendingWriteProgressWaiters_;
        using ConnState::PendingWriteWaiters_;
        using ConnState::ProtocolExecutor_;
        using ConnState::ProtocolReadyAtomic_;
        using ConnState::PumpTimer_;
        using ConnState::Random_;
        using ConnState::RandomFailed_;
        using ConnState::ReceiptPermit_;
        using ConnState::ReceiveIngress_;
        using ConnState::ReceiveLoopReadyAtomic_;
        using ConnState::ReceiveNotify_;
        using ConnState::ReceiveProducerNotify_;
        using ConnState::ReceiveProducers_;
        using ConnState::RemoteCid_;
        using ConnState::Role_;
        using ConnState::RolledBackOutboundPackets_;
        using ConnState::SendCancellation_;
        using ConnState::Sender_;
        using ConnState::SendFailure_;
        using ConnState::SendInFlight_;
        using ConnState::Sending_;
        using ConnState::SendingReceipt_;
        using ConnState::SendNotify_;
        using ConnState::ServerName_;
        using ConnState::ServerReady_;
        using ConnState::Socket_;
        using ConnState::SocketReadyAtomic_;
        using ConnState::SocketToken_;
        using ConnState::Ssl_;
        using ConnState::Started_;
        using ConnState::Streams_;
        using ConnState::TlsContext_;
        using ConnState::TlsContextOwner_;
        using ConnState::WritePermit_;
        using ConnState::WriteProgressNotify_;

        /**
         * @brief 按客户端或服务端端点配置构造内部状态。
         * @tparam EndpointOptions 受约束的端点配置类型。
         * @param Options 构造期间借用的端点配置。
         */
        template <typename EndpointOptions>
            requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
                std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        explicit QuicCore(const EndpointOptions& Options);

        friend class NativeStream;
        friend class NativeDatagram;
        friend class DatagramSendRegistration;
        friend struct StreamProviderCloseActionOwner;
        friend struct DgSendAcc;
        friend struct StreamWriteOperation;
        friend struct SendLoopOperation;
        friend class QuicHooks;

        /** @brief 持有原生连接并在操作退出时释放排空预约。 */
        class OperationReservation;
        /** @brief 防止用户回调在 ngtcp2 调用尚未返回时重入构建或释放连接。 */
        class NativeCallbackScope;
        /** @brief 构建前占用一个有界发送槽；未提交项仅由本预约回滚。 */
        class OutboundReservation;
        /** @brief 在作用域退出时尝试归还借用通道的许可。 */
        class WritePermitRelease;
        /** @brief 登记等待者并在退栈时递减对应计数。 */
        class WaiterReservation;

        /**
         * @brief 取得实际连接所有者。
         * @return 转换为实际连接类型的借用引用。
         */
        [[nodiscard]] auto Self() noexcept
            -> QuicSession&;

        /**
         * @brief 取得实际连接所有者的共享引用。
         * @return 与实际连接共享所有权的新引用。
         */
        [[nodiscard]] auto SharedOwner()
            -> std::shared_ptr<QuicSession>;

        /**
         * @brief 取得实际连接所有者的弱引用。
         * @return 不延长实际连接生命周期的弱引用。
         */
        [[nodiscard]] auto WeakOwner()
            -> std::weak_ptr<QuicSession>;

        /**
         * @brief 创建客户端 ngtcp2 连接并生成初始连接标识。
         * @return 超时有效、随机数成功且连接未关闭时为 true。
         */
        [[nodiscard]] auto InitializeClient()
            -> bool;

        /**
         * @brief 按服务端请求创建 ngtcp2 连接。
         * @param VersionCid 对端版本和连接标识。
         * @return 初始化成功且连接未关闭时为 true。
         */
        [[nodiscard]] auto InitializeServer(const ngtcp2_version_cid& VersionCid)
            -> bool;

        /**
         * @brief 生成并配置服务端本地连接标识。
         * @param Options 调用期间借用的服务端选项。
         */
        auto ConfigureLocalServerCid(const Prism::Quic::ServerOptions& Options)
            -> void;

        /**
         * @brief 取得当前本地地址。
         * @return 已缓存地址；未绑定时查询当前 socket 地址。
         */
        [[nodiscard]] auto LocalEndpoint()
            -> Udp::endpoint;

        /**
         * @brief 初始化连接使用的 BoringSSL 和 ngtcp2 TLS 会话。
         * @param Server 是否按服务端角色初始化。
         * @return 上下文与会话创建成功时为 true。
         */
        [[nodiscard]] auto InitializeTls(bool Server)
            -> bool;

        /** @brief 从连接的随机源填充字节。 @param Destination 接收缓冲。 @param Length 字节数。 @return 成功为 true。 */
        [[nodiscard]] auto FillRandom(std::uint8_t* Destination, std::size_t Length) const
            -> bool;

        /** @brief 解析并读取一个 QUIC UDP 包。 @param From 来源地址。 @param Data 借用包内容。 @param DeferFlush 是否延后冲刷以合并批处理。 @return 处理结果。 */
        [[nodiscard]] auto DecodeAndRead(const Udp::endpoint& From, std::span<const std::byte> Data,
            bool DeferFlush = false)
            -> DecodeResult;

        /** @brief 在批接收结束后统一冲刷出站包并唤醒等待者。 */
        auto FlushAfterReceiveBurst()
            -> void;

        /** @brief 检查连接是否仍持有传输载体。 @return 原生句柄和 TLS 会话均可用时为 true。 */
        [[nodiscard]] auto HasTransportCarrier() const noexcept
            -> bool;

        /** @brief 运行并登记连接生命周期循环。 @param Kind 循环角色分类。 @return 等待循环及登记结束。 */
        [[nodiscard]] auto RunTrackedLoop(LoopKind Kind)
            -> Net::awaitable<void>;

        /** @brief 等待 socket 可读并驱动原生接收。 @return 等待接收循环退出。 */
        [[nodiscard]] auto RunReceiveLoop()
            -> Net::awaitable<void>;

        /** @brief 消费外部接收入口。 @return 等待入口封止并退出。 */
        [[nodiscard]] auto RunIngressReceiveLoop()
            -> Net::awaitable<void>;

        /** @brief 串行发送出站 QUIC 包。 @return 等待发送循环退出。 */
        [[nodiscard]] auto RunSendLoop()
            -> Net::awaitable<void>;

        /** @brief 推进 ngtcp2 定时构建。 @return 等待泵循环退出。 */
        [[nodiscard]] auto RunPumpLoop()
            -> Net::awaitable<void>;

        /** @brief 将已接纳包写入发送路径。 @return 等待包写循环退出。 */
        [[nodiscard]] auto RunDatagramWriteLoop()
            -> Net::awaitable<void>;

        /** @brief 按 ngtcp2 当前期限刷新发送定时器。 */
        auto RefreshPumpTimer()
            -> void;

        /**
         * @brief 将发送定时器推进到指定期限。
         * @param Deadline ngtcp2 时间戳。
         */
        auto AdvancePumpTimer(ngtcp2_tstamp Deadline)
            -> void;

        /** @brief 等待在途 socket 发送退出。 @return 正常排空时为 true。 */
        [[nodiscard]] auto WaitForSendDrain()
            -> Net::awaitable<bool>;

        /**
         * @brief 等待串行写入许可。
         * @param Slot 调用方取消槽位。
         * @return 取得许可或取消、关闭错误。
         */
        [[nodiscard]] auto WaitForWritePermit(Net::cancellation_slot Slot)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 等待连接级出站额度。
         * @param State 调用期间保活的流状态。
         * @param Slot 调用方取消槽位。
         * @param CancelRequested 可空的取消标志。
         * @return 取得额度或取消、关闭错误。
         */
        [[nodiscard]] auto WaitForOutboundSpace(std::shared_ptr<StreamState> State,
            Net::cancellation_slot Slot, const std::atomic<bool>* CancelRequested = nullptr)
            -> Net::awaitable<boost::system::error_code>;

        /** @brief 检查是否有出站包发送额度。 @return 有空闲槽位时为 true。 */
        [[nodiscard]] auto HasOutboundSpace() const noexcept
            -> bool;

        /**
         * @brief 提交一个已构建包。
         * @param Data 调用期间借用的包内容。
         * @param Reservation 当前占用发送槽的预约。
         * @param Receipt 包回执控制节点。
         * @return 成功提交时为 true，否则返回发送错误。
         */
        [[nodiscard]] auto SubmitDatagramPacket(std::span<const std::byte> Data,
            OutboundReservation& Reservation, std::weak_ptr<DatagramSendControl> Receipt)
            -> std::expected<bool, std::error_code>;

        /**
         * @brief 尝试在调用方执行域快速提交包。
         * @param Data 调用期间借用的包内容。
         * @param[out] ErrorCode 提交错误。
         * @return 包快速写入结果。
         */
        [[nodiscard]] auto TryWriteDatagramFast(std::span<const std::byte> Data, std::error_code& ErrorCode)
            -> FastDatagramWrite;

        /**
         * @brief 等待包登记获得发送许可。
         * @param Registration 调用期间登记的包发送。
         * @param Cancellation 调用方取消状态。
         * @return 获得许可时为空错误，否则返回取消或关闭错误。
         */
        [[nodiscard]] auto WaitForDatagramAdmission(DatagramSendRegistration& Registration,
            Net::cancellation_state Cancellation)
            -> Net::awaitable<std::error_code>;

        /**
         * @brief 将包加入连接发送队列。
         * @param Data 调用期间借用的包内容。
         * @param Registration 调用期间登记的包发送。
         * @param Cancellation 调用方取消状态。
         * @return 入队成功时为空错误，否则返回取消或关闭错误。
         */
        [[nodiscard]] auto QueueDatagram(std::span<const std::byte> Data,
            DatagramSendRegistration& Registration, Net::cancellation_state Cancellation)
            -> Net::awaitable<std::error_code>;

        /**
         * @brief 在连接执行域转发包。
         * @param Owner 按值保活的连接。
         * @param Data 调用期间借用的包内容。
         * @param[out] ErrorCode 写入错误。
         * @return 接纳的字节数；失败时为零并设置错误。
         */
        [[nodiscard]] static auto ForwardDatagram(std::shared_ptr<QuicSession> Owner,
            std::span<const std::byte> Data, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 完成一次包发送回执。
         * @param Receipt 回执控制节点的弱引用。
         * @param Error 包发送结果。
         */
        static auto CompleteDatagramReceipt(const std::weak_ptr<DatagramSendControl>& Receipt,
            std::error_code Error)
            -> void;

        /**
         * @brief 以同一结果完成全部在途包回执。
         * @param Error 连接发送路径结果。
         */
        auto CompleteOutboundReceipts(std::error_code Error)
            -> void;

        /**
         * @brief 归还一个出站包槽位。
         * @param Control 是否归还控制包槽位。
         */
        auto ReleaseOutboundSlot(bool Control) noexcept
            -> void;

        /** @brief 清理已退休预约并重新评估发送额度。 */
        auto RetireOutboundReservation()
            -> void;

        /** @brief 清除已回滚且位于队列尾部的包。 */
        auto ClearRolledBackOutbound()
            -> void;

        /**
         * @brief 唤醒出站构建等待者。
         * @param All 是否唤醒全部等待者。
         */
        auto WakeOutboundWriter(bool All = false)
            -> void;

        /** @brief 在流数据获得进展后唤醒等待写入的操作。 */
        auto WakeWriteProgressWaiters()
            -> void;

        /** @brief 唤醒连接级流控等待者。 @return 唤醒的等待者数。 */
        [[nodiscard]] auto WakeFlowWaiters()
            -> std::size_t;

        /**
         * @brief 流结束后归还仍有效的连接级接收信用。
         * @param Bytes 流结束后继续消费的字节数。
         */
        auto OnTerminalStreamReadConsumed(std::size_t Bytes)
            -> void;

        /** @brief 使旧包重试通知失效并唤醒当前等待者。 */
        auto WakeDatagramRetries() noexcept
            -> void;

        /**
         * @brief 记录出站发送失败并封锁新发送。
         * @param Error 原生发送错误。
         */
        auto FailOutbound(std::error_code Error)
            -> void;

        /**
         * @brief 尝试直接把一个 FIN 包加入出站队列。
         * @param State 调用期间借用的流状态。
         * @return 已入队时为 true，否则返回协议失败。
         */
        [[nodiscard]] auto TryQueueFinPacket(const std::shared_ptr<StreamState>& State)
            -> std::expected<FinPacketAttempt, Prism::Fault::Failure>;

        /**
         * @brief 等待并提交流 FIN。
         * @param State 按值保活的流状态。
         * @return FIN 已提交时成功，否则返回关闭或发送错误。
         */
        [[nodiscard]] auto QueueStreamFin(std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 重试提交 FIN，直到接纳或终止。
         * @param State 按值保活的流状态。
         * @return FIN 已提交时成功，否则返回关闭或发送错误。
         */
        [[nodiscard]] auto QueueFinUntilAccepted(std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 在连接执行域转发流关闭。
         * @param Owner 按值保活的连接。
         * @param State 按值保活的流状态。
         * @return 等待 FIN 提交流程结束。
         */
        [[nodiscard]] static auto ForwardStreamShutdown(std::shared_ptr<QuicSession> Owner,
            std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 在连接执行域关闭并排空连接。
         * @param Owner 按值保活的连接。
         * @return 等待排空结束并交付结果。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<QuicSession> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 当前执行域关闭并排空连接。 @return 等待排空结束并交付结果。 */
        [[nodiscard]] auto DrainOnExecutor()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 请求发送循环冲刷已有构建工作。 */
        auto QueueFlush()
            -> void;

        /**
         * @brief 登记并启动一个生命周期循环。
         * @param Kind 循环角色分类。
         * @return 成功登记并启动时为 true。
         */
        [[nodiscard]] auto StartTrackedLoop(LoopKind Kind)
            -> bool;

        /**
         * @brief 完成一个生命周期循环。
         * @param Kind 循环角色分类。
         * @param Error 循环异常，可为空。
         */
        auto CompleteTrackedLoop(LoopKind Kind, std::exception_ptr Error) noexcept
            -> void;

        /** @brief 启动串行发送循环。 */
        auto StartSendLoop()
            -> void;

        /**
         * @brief 记录有界资源失败并保留首个失败。
         * @param Reason 要记录的失败。
         */
        auto RecordBoundedFailure(Prism::Fault::Failure Reason) noexcept
            -> void;

        /** @brief 在连接执行域启动初始化循环。 */
        auto StartOnExecutor()
            -> void;

        /** @brief 在连接执行域关闭连接；原生回调内的关闭会延后。 */
        auto CloseOnExecutor()
            -> void;

        /** @brief 封止外部接收入口。 */
        auto SealReceiveIngress() noexcept
            -> void;

        /** @brief 退出一个外部接收生产者并更新入口计数。 */
        auto LeaveReceiveProducer() noexcept
            -> void;

        /** @brief 封止并排空外部接收入口。 @return 等待已登记生产者退出。 */
        [[nodiscard]] auto DrainReceiveIngress()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 标记关闭，并尝试投递回调退出后的关闭任务。 */
        auto DeferCloseFromCallback()
            -> void;

        /** @brief 完成延后关闭并释放活动预约；失败时封锁排空。 */
        auto FinishDeferredCloseOnExecutor() noexcept
            -> void;

        /** @brief 连接仍打开且有待发送帧时尝试唤醒定时循环。 */
        auto SchedulePendingFlush() noexcept
            -> void;

        /** @brief 封止入口、取消挂起操作并释放原生句柄。 */
        auto FinishCloseOnExecutor()
            -> void;

        /** @brief 排空后清理一组回调和资源，并发布退休流程完成标志。 */
        auto RetireCallbackOwnersOnExecutor() noexcept
            -> void;

        /**
         * @brief 发布握手成功或失败结果。
         * @param Success 握手结果。
         */
        auto SignalHandshake(bool Success)
            -> void;

        /**
         * @brief 检查数据包是否属于当前连接。
         * @param Data 调用期间借用的数据包。
         * @return 数据包可被当前连接接收时为 true。
         */
        [[nodiscard]] auto AcceptsPacket(std::span<const std::byte> Data) const
            -> bool;

        /**
         * @brief 在握手后打开流出站。
         * @param Unidirectional 是否打开单向流。
         * @return 成功返回流提供者，否则返回协议失败。
         */
        [[nodiscard]] auto OpenStream(bool Unidirectional)
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 尝试放弃刚打开但尚未交付的流。
         * @param StreamId 要放弃的流标识。
         * @return 成功时为空，否则返回首个失败。
         */
        [[nodiscard]] auto AbandonOpenedStream(std::int64_t StreamId)
            -> std::optional<Prism::Fault::Failure>;

        /**
         * @brief 登记并创建本地流提供者。
         * @param StreamId 原生流标识。
         * @param Incoming 是否为对端打开。
         * @param Unidirectional 是否为单向流。
         * @return 成功返回流提供者，否则返回协议失败。
         */
        [[nodiscard]] auto MakeStream(std::int64_t StreamId, bool Incoming, bool Unidirectional)
            -> std::expected<SharedStreamProvider, Prism::Fault::Failure>;

        /**
         * @brief 处理 ngtcp2 流打开回调。
         * @param StreamId 原生流标识。
         * @return ngtcp2 回调状态码。
         */
        auto OnStreamOpen(std::int64_t StreamId)
            -> int;

        /**
         * @brief 处理 ngtcp2 流数据回调。
         * @param StreamId 原生流标识。
         * @param Flags ngtcp2 数据标志。
         * @param Data 调用期间借用的流数据。
         * @return ngtcp2 回调状态码。
         */
        auto OnStreamData(std::int64_t StreamId, std::uint32_t Flags, std::span<const std::byte> Data)
            -> int;

        /**
         * @brief 处理 ngtcp2 流关闭回调。
         * @param StreamId 原生流标识。
         * @param Flags ngtcp2 关闭标志。
         * @param ApplicationErrorCode 对端应用错误码。
         */
        auto OnStreamClose(std::int64_t StreamId, std::uint32_t Flags, std::uint64_t ApplicationErrorCode)
            -> void;

        /**
         * @brief 处理 ngtcp2 包回调。
         * @param Data 调用期间借用的包。
         */
        auto OnDatagram(std::span<const std::byte> Data)
            -> void;

        /** @brief 处理 ngtcp2 握手完成回调。 @return ngtcp2 回调状态码。 */
        auto OnHandshakeComplete()
            -> int;

        /** @brief 发布服务端连接生命周期事件。 @param Stage 阶段。 @param Code 可选事件代码。 */
        auto EmitLifecycle(Prism::Quic::ServerLifecycleStage Stage, std::int64_t Code = 0) noexcept
            -> void;

        /** @brief 校验并提交一个路径候选。 @param Candidate 借用路径候选。 @return 通过并提交时为 true。 */
        [[nodiscard]] auto CommitValidatedPath(const PathCandidate& Candidate)
            -> bool;
    };
} // namespace Prism::Quic::Detail
