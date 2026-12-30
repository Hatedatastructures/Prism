/**
 * @file Connection.hpp
 * @brief Prism 原生 ngtcp2 QUIC 连接状态、提供者和传输契约。
 */
#pragma once
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Quic/Engine/Core.hpp>
#include <Prism/Protocols/Quic/Engine/State.hpp>
#include <Prism/Protocols/Quic/Engine/Support.hpp>
#include <Prism/Protocols/Quic/Quic.hpp>
#include <Prism/Protocols/Quic/Session/State.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <expected>
#include <limits>
#include <memory>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;
    struct SocketToken;
    struct DatagramSendControl;
    class DatagramSendRegistration;
    struct StreamProviderCloseActionOwner;
    class NativeStream;
    class NativeDatagram;
    class QuicHooks;

    /** @brief 管理单条原生 QUIC 连接及其流、包和关闭状态。 */
    class QuicSession final : public std::enable_shared_from_this<QuicSession>, private QuicCore
    {
        friend class QuicCore;
        friend class NativeStream;
        friend class NativeDatagram;
        friend class DatagramSendRegistration;
        friend struct StreamProviderCloseActionOwner;
        friend struct DgSendAcc;
        friend struct StreamWriteOperation;
        friend struct SendLoopOperation;
        friend class QuicHooks;

    public:
        /**
         * @brief 按端点配置构造连接，并按值持有所需资源和回调。
         * @tparam EndpointOptions 客户端或服务端端点配置类型。
         * @param Options 调用期间借用的端点配置；所需资源和回调按值保存。
         */
        template <typename EndpointOptions>
            requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
                std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        explicit QuicSession(const EndpointOptions& Options);

        /** @brief 析构连接对象；析构本身不等待关闭或排空。 */
        ~QuicSession() noexcept = default;

        /**
         * @brief 禁止复制连接。
         * @param 1 被禁止复制的连接。
         */
        QuicSession(const QuicSession&) = delete;

        /**
         * @brief 禁止复制赋值连接。
         * @param 1 被禁止复制的连接。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const QuicSession&) -> QuicSession& = delete;

        /** @brief 在连接 executor 上启动循环，不等待握手。 */
        auto Start()
            -> void;

        /** @brief 在连接 executor 上请求关闭并取消挂起操作，不等待退休。 */
        auto Close()
            -> void;

        /** @brief 关闭连接并等待循环及接收入口排空；外部接收模式不关闭共享 socket。
         * @return 等待排空结束；失败返回错误，须另行检查是否退休。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 查询连接是否已退休。
         * @return 关闭、句柄及回调退休标志均已置位，且追踪活动已封止、排空且无阻塞时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /** @brief 将外部接收的数据包复制到有界接收队列。
         * @param From 调用期间借用的包来源地址。
         * @param Data 数据包内容，调用期间借用。
         * @return 入队成功时为 true，拒绝或入队失败时为 false。
         */
        [[nodiscard]] auto ReceivePacket(const Udp::endpoint& From, std::span<const std::byte> Data)
            -> bool;

        /**
         * @brief 批量将外部接收的同连接包复制到有界接收队列并单次唤醒。
         * @param Packets 调用期间借用的包视图切片。
         * @return 成功接纳的前缀包数。
         */
        [[nodiscard]] auto ReceivePacketBatch(
            std::span<const Prism::Contract::QuicIngressPacketView> Packets)
            -> std::size_t;

        /** @brief 等待原生握手结果；成功结果先于建立回调发布。
         * @return 收到握手结果返回其值；预约失败或等待通道出错返回 false。
         */
        [[nodiscard]] auto WaitHandshake()
            -> Net::awaitable<bool>;

        /**
         * @brief 在连接执行域标记协议已就绪。
         * @return 握手成功且连接仍可用时为 true；预约失败、未握手或关闭时为 false。
         */
        [[nodiscard]] auto MarkProtocolReady()
            -> Net::awaitable<bool>;

        /**
         * @brief 在客户端连接上打开双向流。
         * @return 成功返回流提供者；角色、握手、取消或打开失败时返回错误。
         */
        [[nodiscard]] auto OpenBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 在已握手的连接上打开单向流。
         * @return 成功返回流提供者；握手、取消或打开失败时返回错误。
         */
        [[nodiscard]] auto OpenUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 等待并接收对端打开的双向流。
         * @return 服务端成功接收时返回流提供者；角色、关闭或等待失败时返回错误。
         */
        [[nodiscard]] auto AcceptBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 等待并接收对端打开的单向流。
         * @return 成功接收时返回流提供者；关闭或等待失败时返回错误。
         */
        [[nodiscard]] auto AcceptUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 从已握手的 TLS 连接导出密钥材料。
         * @param[out] Output 接收导出字节的缓冲，调用期间须有效且非空。
         * @param Label 调用期间借用的非空标签。
         * @param Context 调用期间借用的上下文。
         * @return 导出成功为 true；TLS 会话缺失、握手未成功、Output 或 Label 为空或导出失败时为 false。
         */
        [[nodiscard]] auto ExportKeyingMaterial(std::span<std::uint8_t> Output,
            std::span<const std::uint8_t> Label, std::string_view Context) const
            -> bool;

        /**
         * @brief 创建关联当前连接的包提供者。
         * @return 成功返回共享提供者；连接已关闭或包状态已释放时为空。
         */
        [[nodiscard]] auto DatagramProvider()
            -> SharedDatagramProvider;

        /**
         * @brief 读取连接健康状态的各项原子快照。
         * @return 各状态和丢弃包计数；各字段分别读取。
         */
        [[nodiscard]] auto Health() const noexcept
            -> Prism::Quic::QuicConnHealth;

        /**
         * @brief 读取握手就绪和连接关闭状态。
         * @return 分别读取的握手与关闭状态快照。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Quic::QuicConnState;

        /** @brief 移交流数据到连接发送路径。
         * @param StreamId 目标流标识。
         * @param Data 按值移交的数据，已提交部分保留至确认或流关闭。
         * @param[out] ErrorCode 写入错误，须保持有效至操作完成。
         * @return 等待提交而非 UDP 发送完成；返回已接纳字节数，可为部分结果。
         */
        [[nodiscard]] auto WriteStream(std::int64_t StreamId, std::vector<std::byte> Data,
            std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /** @brief 在连接执行域直接提交已准备好的流发送缓冲，跳过额外协程包装与流表查找。
         * @param State 按值保活的流状态。
         * @param Data 按值移交的拥有型发送缓冲。
         * @return 等待提交结果，包含已接纳字节数与可选错误码。
         */
        [[nodiscard]] auto WriteStreamOnExecutor(std::shared_ptr<StreamState> State,
            std::shared_ptr<SentStreamData> Data)
            -> Net::awaitable<StreamWriteResult>;

        /** @brief 提交一个包到连接发送路径。
         * @param Data 借用的数据，须保持有效且不变至操作完成。
         * @param[out] ErrorCode 写入错误，须保持有效至操作完成。
         * @return 等待提交而非 UDP 发送；返回接纳字节数，空数据可成功返回零，失败时返回零并设置错误。
         */
        [[nodiscard]] auto WriteDatagram(std::span<const std::byte> Data, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /** @brief 在连接 executor 复用包写路径，调用方须保活连接至协程开始。
         * @param Data 借用的数据，须保持有效且不变至操作完成。
         * @param[out] ErrorCode 写入错误，须保持有效至操作完成。
         * @param Scope 区分调用方操作与已接纳队列包的取消范围。
         * @return 等待提交而非 UDP 发送；返回接纳字节数，空数据可成功返回零，失败时返回零并设置错误。
         */
        [[nodiscard]] auto WriteDatagramOnExecutor(std::span<const std::byte> Data,
            std::error_code& ErrorCode, DatagramSendScope Scope)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 标记流关闭并尝试请求底层流关闭。
         * @param State 调用期间借用的流状态；空值或连接已关闭时忽略。
         */
        auto CloseStream(const std::shared_ptr<StreamState>& State)
            -> void;

        /**
         * @brief 关闭流的写入方向并推进 FIN 发送。
         * @param State 按值保活的流状态。
         * @return FIN 已提交且发送队列排空，或 FIN 已确认并关闭时成功；状态无效、取消或发送失败时返回错误。
         */
        [[nodiscard]] auto ShutdownStreamWrite(std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 标记包状态关闭并取消其挂起操作。
         * @param State 调用期间借用的状态；空值或已关闭时忽略。
         */
        auto CloseDatagram(const std::shared_ptr<DatagramState>& State)
            -> void;

        /** @brief 请求取消接收等待及调用方发送，不关闭包状态。
         * @param State 调用期间借用的共享包状态；空值或已关闭时忽略。
         */
        auto CancelDatagram(const std::shared_ptr<DatagramState>& State)
            -> void;

        /**
         * @brief 记录本地消费者已读取的流字节并归还相应连接信用。
         * @param StreamId 消费数据所属的流标识。
         * @param Bytes 本次交给本地读取者的字节数。
         */
        auto OnStreamReadConsumed(std::int64_t StreamId, std::size_t Bytes)
            -> void;

        /**
         * @brief 应用 ngtcp2 已确认的流数据范围并唤醒写入进展等待者。
         * @param StreamId 确认数据所属的流标识。
         * @param Offset 确认范围在流中的起始偏移。
         * @param DataLength 确认范围的字节数；零表示 FIN 偏移确认。
         */
        auto OnStreamDataAcknowledged(std::int64_t StreamId, std::uint64_t Offset, std::uint64_t DataLength)
            -> void;

        /**
         * @brief 应用 ngtcp2 对端流重置事件并通知本地读取者。
         * @param StreamId 被对端重置的流标识。
         * @param FinalSize 对端声明的流最终字节数。
         * @param ApplicationErrorCode 对端携带的应用错误码。
         */
        auto OnStreamReset(std::int64_t StreamId, std::uint64_t FinalSize, std::uint64_t ApplicationErrorCode)
            -> void;

        /**
         * @brief 应用 ngtcp2 对端停止发送事件并中止本端写入方向。
         * @param StreamId 对端请求停止发送的流标识。
         * @param ApplicationErrorCode 对端携带的应用错误码。
         */
        auto OnPeerStopSending(std::int64_t StreamId, std::uint64_t ApplicationErrorCode)
            -> void;

        /**
         * @brief 唤醒指定流的流控等待者并返回 ngtcp2 回调结果。
         * @param StreamId 获得额外发送额度的流标识。
         * @return 始终返回 0，表示 ngtcp2 回调成功。
         */
        auto OnStreamMaxDataExtended(std::int64_t StreamId)
            -> int;

    private:
        using QuicCore::NativeCallbackScope;
        using QuicCore::OperationReservation;
        using QuicCore::OutboundReservation;
        using QuicCore::WaiterReservation;
        using QuicCore::WritePermitRelease;

        using QuicCore::AbandonOpenedStream;
        using QuicCore::AcceptsPacket;
        using QuicCore::AdvancePumpTimer;
        using QuicCore::ClearRolledBackOutbound;
        using QuicCore::CloseOnExecutor;
        using QuicCore::CommitValidatedPath;
        using QuicCore::CompleteDatagramReceipt;
        using QuicCore::CompleteOutboundReceipts;
        using QuicCore::CompleteTrackedLoop;
        using QuicCore::ConfigureLocalServerCid;
        using QuicCore::DeferCloseFromCallback;
        using QuicCore::DrainOnExecutor;
        using QuicCore::DrainOwned;
        using QuicCore::DrainReceiveIngress;
        using QuicCore::EmitLifecycle;
        using QuicCore::FailOutbound;
        using QuicCore::FillRandom;
        using QuicCore::FinishCloseOnExecutor;
        using QuicCore::FinishDeferredCloseOnExecutor;
        using QuicCore::ForwardDatagram;
        using QuicCore::ForwardStreamShutdown;
        using QuicCore::HasOutboundSpace;
        using QuicCore::HasTransportCarrier;
        using QuicCore::InitializeClient;
        using QuicCore::InitializeServer;
        using QuicCore::InitializeTls;
        using QuicCore::LeaveReceiveProducer;
        using QuicCore::LocalEndpoint;
        using QuicCore::MakeStream;
        using QuicCore::OnDatagram;
        using QuicCore::OnHandshakeComplete;
        using QuicCore::OnStreamClose;
        using QuicCore::OnStreamData;
        using QuicCore::OnStreamOpen;
        using QuicCore::OnTerminalStreamReadConsumed;
        using QuicCore::OpenStream;
        using QuicCore::QueueDatagram;
        using QuicCore::QueueFinUntilAccepted;
        using QuicCore::QueueFlush;
        using QuicCore::QueueStreamFin;
        using QuicCore::RecordBoundedFailure;
        using QuicCore::RefreshPumpTimer;
        using QuicCore::ReleaseOutboundSlot;
        using QuicCore::RetireCallbackOwnersOnExecutor;
        using QuicCore::RetireOutboundReservation;
        using QuicCore::RunDatagramWriteLoop;
        using QuicCore::RunIngressReceiveLoop;
        using QuicCore::RunPumpLoop;
        using QuicCore::RunReceiveLoop;
        using QuicCore::RunSendLoop;
        using QuicCore::RunTrackedLoop;
        using QuicCore::SchedulePendingFlush;
        using QuicCore::SealReceiveIngress;
        using QuicCore::SignalHandshake;
        using QuicCore::StartOnExecutor;
        using QuicCore::StartSendLoop;
        using QuicCore::StartTrackedLoop;
        using QuicCore::SubmitDatagramPacket;
        using QuicCore::TryQueueFinPacket;
        using QuicCore::TryWriteDatagramFast;
        using QuicCore::WaitForDatagramAdmission;
        using QuicCore::WaitForOutboundSpace;
        using QuicCore::WaitForSendDrain;
        using QuicCore::WaitForWritePermit;
        using QuicCore::WakeDatagramRetries;
        using QuicCore::WakeFlowWaiters;
        using QuicCore::WakeOutboundWriter;
        using QuicCore::WakeWriteProgressWaiters;
    };
} // namespace Prism::Quic::Detail

#include <Prism/Protocols/Quic/Endpoints.hpp>
#include <Prism/Protocols/Quic/Session/Providers.hpp>

namespace Prism::Quic::Detail
{
    /**
     * @brief 从端点配置确定连接包队列的容量。
     * @tparam EndpointOptions 客户端或服务端端点配置类型。
     * @param Options 调用期间借用的端点配置。
     * @return 服务端使用配置的数量上限和 64 KiB 字节上限；客户端使用默认配额。
     */
    template <typename EndpointOptions>
    [[nodiscard]] inline auto MakeDatagramLimits(const EndpointOptions& Options)
        -> DgramInbox::Limits
    {
        if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        {
            return DgramInbox::Limits{Options.MaxDatagrams, 512U * 1024U};
        }
        return DgramInbox::Limits{};
    }

    template <typename EndpointOptions>
    ConnState::ConnState(const EndpointOptions& Options)
        : Role_(SelectEndpointRole<EndpointOptions, EndpointRole>()), Executor_(Options.Executor),
          ProtocolExecutor_(SelectProtocolExecutor(Options.ProtocolExecutor, Options.Executor)),
          Fatal_(Prism::Executor::FatalState::For(Executor_)), Socket_(Options.Socket),
          Random_(Options.Random), HandshakeTimeout_(Options.HandshakeTimeout),
          IdleTimeout_(Options.IdleTimeout), HandshakeNotify_(Executor_, 16), IncomingNotify_(Executor_, 1),
          IncomingUnidirectionalNotify_(Executor_, 1), ReceiveNotify_(Executor_, 1),
          ReceiveProducerNotify_(Executor_, 1), WritePermit_(Executor_, 1),
          ReceiptPermit_(Executor_, QuicLimits::MaxOutboundReceipts),
          WriteProgressNotify_(Executor_, QuicLimits::MaxPendingWriteWaiters),
          SendNotify_(Executor_, QuicLimits::MaxPendingWriteWaiters),
          FlowNotify_(Executor_, QuicLimits::MaxPendingWriteWaiters), PumpTimer_(Executor_),
          Datagram_(
              std::make_shared<DatagramState>(Executor_, ProtocolExecutor_, MakeDatagramLimits(Options))),
          DatagramHandle_(Datagram_), Loops_(Prism::Executor::ExecutorReaper::Create(Executor_))
    {
    }

    /**
     * @brief 按端点配置初始化原生连接内部状态和角色字段。
     * @tparam EndpointOptions 受约束的 ClientOptions 或 ServerOptions 类型。
     * @param Options 构造期间借用的端点配置，仅用于复制资源和回调。
     */
    template <typename EndpointOptions>
        requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
            std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
    QuicCore::QuicCore(const EndpointOptions& Options) : ConnState(Options)
    {
        if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions>)
        {
            this->Peer_ = Options.Peer;
            this->ServerName_ = Options.ServerName;
            this->TlsContextOwner_ = Options.TlsContext;
            this->TlsContext_ = BorrowSslContext(this->TlsContextOwner_);
        }
        else
        {
            this->Sender_ = Options.Sender;
            this->TlsContextOwner_ = Options.TlsContext;
            this->TlsContext_ = BorrowSslContext(this->TlsContextOwner_);
            this->ExternalReceive_ = Options.ExternalReceive;
            this->ExpectedAlpn_ = Options.ExpectedAlpn;
            if (Options.LocalEndpoint.port() != 0U)
            {
                this->LocalEndpoint_ = Options.LocalEndpoint;
            }
            this->ExpectedServerName_ = Options.ExpectedServerName;
            this->MaxActiveBidirectionalStreams_ = Options.MaxStreams;
            this->OnEstablished_ = Options.OnEstablished;
            this->OnStream_ = Options.OnStream;
            this->OnUnidirectional_ = Options.OnUnidirectional;
            this->OnDatagram_ = Options.OnDatagram;
            this->OnClosed_ = Options.OnClosed;
            this->OnExporter_ = Options.OnExporter;
            this->OnLifecycle_ = Options.OnLifecycle;
            this->OnPeerChange_ = Options.OnPeerChange;
            this->ConfigureLocalServerCid(Options);
        }
        (void)this->WritePermit_.try_send(boost::system::error_code{});
        for (std::size_t Index = 0; Index < QuicLimits::MaxOutboundReceipts; ++Index)
        {
            (void)this->ReceiptPermit_.try_send(boost::system::error_code{});
        }
    }

    /**
     * @brief 用客户端或服务端选项构造原生连接。
     * @tparam EndpointOptions 受约束的 ClientOptions 或 ServerOptions 类型。
     * @param Options 构造期间借用的端点配置。
     */
    template <typename EndpointOptions>
        requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
            std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
    QuicSession::QuicSession(const EndpointOptions& Options) : QuicCore(Options)
    {
    }

    /**
     * @brief 取得实际连接。
     * @return 当前对象所属的 QuicSession 借用引用。
     */
    inline auto QuicCore::Self() noexcept
        -> QuicSession&
    {
        return static_cast<QuicSession&>(*this);
    }

    /**
     * @brief 取得连接的共享引用。
     * @return 与当前连接共享所有权的新引用。
     */
    inline auto QuicCore::SharedOwner()
        -> std::shared_ptr<QuicSession>
    {
        return Self().shared_from_this();
    }

    /**
     * @brief 取得连接的弱引用。
     * @return 不延长连接生命周期的弱引用。
     */
    inline auto QuicCore::WeakOwner()
        -> std::weak_ptr<QuicSession>
    {
        return Self().weak_from_this();
    }
} // namespace Prism::Quic::Detail
