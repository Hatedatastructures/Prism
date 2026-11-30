/**
 * @file Connection.hpp
 * @brief Prism 原生 ngtcp2 QUIC 连接状态、提供者和传输契约。
 * @details 该头文件只包含单连接 owner 的状态和 callback-facing 声明；非模板行为由源文件实现。
 */

#pragma once
#include <Prism/Foundation/Executor/FatalState.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Lifecycle/DrainBarrier.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include <Prism/Protocols/Quic/Native/Connection/State.hpp>
#include <Prism/Protocols/Quic/Native/Datagram/Inbox.hpp>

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
#include <openssl/rand.h>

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
    class NativeConnection;
    struct SocketToken;
    struct DatagramSendControl;
    class DatagramSendRegistration;
    struct StreamProviderCloseActionOwner;
    [[nodiscard]] inline auto ToStdError(const Prism::Error ErrorCode) -> std::error_code
    {
        return static_cast<std::error_code>(Prism::make_error_code(ErrorCode));
    }
    [[nodiscard]] inline auto ToStdError(const boost::system::error_code& ErrorCode) -> std::error_code
    {
        if (!ErrorCode)
        {
            return {};
        }
        return {ErrorCode.value(), std::generic_category()};
    }
    [[nodiscard]] inline auto Now() -> ngtcp2_tstamp
    {
        return static_cast<ngtcp2_tstamp>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }
    template <typename EndpointOptions>
    [[nodiscard]] inline auto MakeDatagramLimits(const EndpointOptions& Options) -> DatagramInbox::Limits
    {
        if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        {
            return DatagramInbox::Limits{Options.MaxDatagrams, 64U * 1024U};
        }
        return DatagramInbox::Limits{};
    }
    class NativeStream;
    class NativeDatagram;

    class NativeConnection final : public std::enable_shared_from_this<NativeConnection>
    {
        friend class NativeStream;
        friend class NativeDatagram;
        friend class DatagramSendRegistration;
        friend struct StreamProviderCloseActionOwner;
        friend struct NativeConnectionDatagramTestAccess;
        friend struct NativeDatagramSendTestAccess;
        friend struct NativeReceiveTestAccess;
        friend struct NativePathTestAccess;
        friend struct StreamWriteOperation;

        class OperationReservation final
        {
        public:
            explicit OperationReservation(std::shared_ptr<NativeConnection> OwnerValue) noexcept;
            OperationReservation(const OperationReservation&) = delete;
            auto operator=(const OperationReservation&) -> OperationReservation& = delete;
            auto operator=(OperationReservation&&) -> OperationReservation& = delete;
            OperationReservation(OperationReservation&& Other) noexcept;
            ~OperationReservation() noexcept;

            [[nodiscard]] explicit operator bool() const noexcept;

        private:
            std::shared_ptr<NativeConnection> Owner_;
            bool Entered_{false};
        };

        /** @brief 防止用户回调在 ngtcp2 调用尚未返回时重入编码或释放连接。 */
        class NativeCallbackScope final
        {
        public:
            explicit NativeCallbackScope(NativeConnection& Owner) noexcept;
            ~NativeCallbackScope() noexcept;
            NativeCallbackScope(const NativeCallbackScope&) = delete;
            auto operator=(const NativeCallbackScope&) -> NativeCallbackScope& = delete;

        private:
            NativeConnection& Owner_;
        };

    public:
        enum class Role : std::uint8_t
        {
            Client,
            Server,
        };

        /** @brief 同步借用唯一 typed endpoint 配置并复制拥有值；服务端门面保活 TLS 原 owning 值。
         * @details Client/Server 的角色由配置类型在编译期决定，无位置参数包、协议查找或旧 overload。
         *          全部 I/O 在 Executor 串行执行；Close 取消，Drain 等实际循环完成，stream 支持半关闭。
         */
        template <typename EndpointOptions>
            requires(std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions> ||
                        std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        explicit NativeConnection(const EndpointOptions& Options)
            : Role_(
                  std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions> ? Role::Server : Role::Client),
              Executor_(Options.Executor),
              ProtocolExecutor_(Options.ProtocolExecutor ? Options.ProtocolExecutor : Options.Executor),
              Fatal_(Prism::Executor::FatalState::For(Executor_)), Socket_(Options.Socket),
              Random_(Options.Random), HandshakeTimeout_(Options.HandshakeTimeout),
              IdleTimeout_(Options.IdleTimeout), HandshakeNotify_(Executor_, 16),
              IncomingNotify_(Executor_, 1), IncomingUnidirectionalNotify_(Executor_, 1),
              ReceiveNotify_(Executor_, 1), ReceiveProducerNotify_(Executor_, 1), WritePermit_(Executor_, 1),
              ReceiptPermit_(Executor_, MaxOutboundReceipts),
              WriteProgressNotify_(Executor_, MaxPendingWriteWaiters),
              SendNotify_(Executor_, MaxPendingWriteWaiters), FlowNotify_(Executor_, MaxPendingWriteWaiters),
              PumpTimer_(Executor_), Datagram_(std::make_shared<DatagramState>(Executor_, ProtocolExecutor_,
                                         MakeDatagramLimits(Options))),
              DatagramHandle_(Datagram_), Loops_(Prism::Executor::ExecutorReclaimer::Create(Executor_))
        {
            if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ClientOptions>)
            {
                Peer_ = Options.Peer;
                ServerName_ = Options.ServerName;
                TlsContextOwner_ = Options.TlsContext;
                TlsContext_ = TlsContextOwner_ ? TlsContextOwner_->native_handle() : nullptr;
            }
            else
            {
                Sender_ = Options.Sender;
                TlsContextOwner_ = Options.TlsContext;
                TlsContext_ = TlsContextOwner_ ? TlsContextOwner_->native_handle() : nullptr;
                ExternalReceive_ = Options.ExternalReceive;
                ExpectedAlpn_ = Options.ExpectedAlpn;
                if (Options.LocalEndpoint.port() != 0U)
                    LocalEndpoint_ = Options.LocalEndpoint;
                ExpectedServerName_ = Options.ExpectedServerName;
                MaxActiveBidirectionalStreams_ = Options.MaxStreams;
                OnEstablished_ = Options.OnEstablished;
                OnStream_ = Options.OnStream;
                OnUnidirectional_ = Options.OnUnidirectional;
                OnDatagram_ = Options.OnDatagram;
                OnClosed_ = Options.OnClosed;
                OnExporter_ = Options.OnExporter;
                OnLifecycle_ = Options.OnLifecycle;
                OnPeerChange_ = Options.OnPeerChange;
                ConfigureLocalServerCid(Options);
            }
            (void)WritePermit_.try_send(boost::system::error_code{});
            for (std::size_t Index = 0; Index < MaxOutboundReceipts; ++Index)
                (void)ReceiptPermit_.try_send(boost::system::error_code{});
        }

        ~NativeConnection() noexcept = default;

        NativeConnection(const NativeConnection&) = delete;
        auto operator=(const NativeConnection&) -> NativeConnection& = delete;

        auto Start() -> void;
        auto Close() -> void;
        /** @brief 原 executor 等待 pump/receive 实际完成；ExternalReceive 不关闭共享 socket。 */
        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] auto IsRetired() const noexcept -> bool;

        /** @brief listener producer 复制 payload/peer 并入有界 ingress queue；不执行 ngtcp2。 */
        [[nodiscard]] auto ReceivePacket(const Udp::endpoint& From, std::span<const std::byte> Data) -> bool;

        [[nodiscard]] auto WaitHandshake() -> Net::awaitable<bool>;
        [[nodiscard]] auto MarkProtocolReady() -> Net::awaitable<bool>;
        [[nodiscard]] auto OpenBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        [[nodiscard]] auto OpenUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        [[nodiscard]] auto AcceptBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        [[nodiscard]] auto AcceptUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        [[nodiscard]] auto ExportKeyingMaterial(std::span<std::uint8_t> Output,
            std::span<const std::uint8_t> Label, std::string_view Context) const -> bool;
        [[nodiscard]] auto DatagramProvider() -> SharedDatagramProvider;
        [[nodiscard]] auto Health() const noexcept -> Prism::Quic::NativeConnectionHealth;
        [[nodiscard]] auto State() const noexcept -> Prism::Quic::NativeConnectionState;

        /**
         * @brief 移交 stream 数据；ngtcp2 接纳后由保留队列和连接级 send loop 继续发送。
         * @details 返回成功只表示数据已移交连接并保留至 ACK/reset，不等待对应 UDP completion。
         *          内核发送失败会异步关闭连接，并由后续写、连接状态或最终 drain 交付。
         */
        [[nodiscard]] auto WriteStream(std::int64_t StreamId, std::vector<std::byte> Data,
            std::error_code& ErrorCode) -> Net::awaitable<std::size_t>;
        /** @brief 借用数据报至操作完成；排队后的加密包由发送队列独立拥有。 */
        [[nodiscard]] auto WriteDatagram(std::span<const std::byte> Data, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;
        /** @brief 已由 tracked loop 持有连接生命周期时，复用同一 executor 的写路径。 */
        [[nodiscard]] auto WriteDatagramOnExecutor(std::span<const std::byte> Data,
            std::error_code& ErrorCode, DatagramSendScope Scope) -> Net::awaitable<std::size_t>;

        auto CloseStream(const std::shared_ptr<StreamState>& State) -> void;
        [[nodiscard]] auto ShutdownStreamWrite(std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        auto CloseDatagram(const std::shared_ptr<DatagramState>& State) -> void;
        auto CancelDatagram(const std::shared_ptr<DatagramState>& State) -> void;
        auto OnStreamReadConsumed(std::int64_t StreamId, std::size_t Bytes) -> void;
        auto OnStreamDataAcknowledged(std::int64_t StreamId, std::uint64_t Offset, std::uint64_t DataLength)
            -> void;
        auto OnStreamReset(std::int64_t StreamId, std::uint64_t FinalSize, std::uint64_t ApplicationErrorCode)
            -> void;
        auto OnPeerStopSending(std::int64_t StreamId, std::uint64_t ApplicationErrorCode) -> void;
        auto OnStreamMaxDataExtended(std::int64_t StreamId) -> int;

    private:
        /** @brief 与 ngtcp2 最大发送 UDP 载荷一致；接收侧仍接受完整 UDP 数据报。 */
        static constexpr std::size_t MaxTxPacketBytes{1472U};
        static constexpr std::size_t MaxOutboundDataPackets{64U}, MaxOutboundControlPackets{8U};
        static constexpr std::size_t MaxOutboundReceipts{64U};
        static constexpr std::size_t MaxPendingWriteWaiters{64U};
        static constexpr std::size_t MaxPendingReceiptWaiters{64U};

        /** @brief stream 已终止后仅归还仍存活连接的 MAX_DATA 信用。 */
        auto OnTerminalStreamReadConsumed(std::size_t Bytes) -> void;

        enum class DecodeResult : std::uint8_t
        {
            Accepted,
            Ignored,
            Fatal,
        };

        enum class FastDatagramWrite : std::uint8_t
        {
            Unavailable,
            Accepted,
            Failed,
        };

        enum class FinPacketAttempt : std::uint8_t
        {
            Submitted,
            FlowBlocked,
            Retry,
        };

        enum class LoopKind : std::uint8_t
        {
            Receive,
            IngressReceive,
            Pump,
            Send,
            DatagramWrite,
        };

        struct OutboundPacket
        {
            std::array<std::byte, MaxTxPacketBytes> Data{};
            std::size_t Length{0};
            Udp::endpoint Peer;
            std::weak_ptr<DatagramSendControl> Receipt;
            bool Control{false};
        };

        /** @brief 编码前占用一个有界发送槽，并直接使用 deque 的稳定尾部存储。 */
        class OutboundReservation final
        {
        public:
            OutboundReservation(NativeConnection& Owner, bool Control);
            ~OutboundReservation() noexcept;
            OutboundReservation(const OutboundReservation&) = delete;
            auto operator=(const OutboundReservation&) -> OutboundReservation& = delete;
            [[nodiscard]] auto Packet() noexcept -> OutboundPacket&;
            [[nodiscard]] auto Queue(std::size_t Length, const ngtcp2_path& Path)
                -> std::expected<void, Prism::Fault::Failure>;

        private:
            NativeConnection* Owner_;
            bool Control_;
            bool Queued_{false};
        };

        using NotifyChannel = Net::experimental::channel<void(boost::system::error_code)>;
        using HandshakeChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;

        class WritePermitRelease final
        {
        public:
            explicit WritePermitRelease(NotifyChannel& Permit) noexcept;
            ~WritePermitRelease() noexcept;

            WritePermitRelease(const WritePermitRelease&) = delete;
            auto operator=(const WritePermitRelease&) -> WritePermitRelease& = delete;

        private:
            NotifyChannel& Permit_;
        };

        /** @brief 等待节点退栈时归还单连接的待写额度。 */
        class WaiterReservation final
        {
        public:
            explicit WaiterReservation(std::size_t& Count) noexcept : Count_(Count)
            {
                ++Count_;
            }
            ~WaiterReservation() noexcept
            {
                --Count_;
            }
            WaiterReservation(const WaiterReservation&) = delete;
            auto operator=(const WaiterReservation&) -> WaiterReservation& = delete;

        private:
            std::size_t& Count_;
        };
        [[nodiscard]] auto InitializeClient() -> bool;
        [[nodiscard]] auto InitializeServer(const ngtcp2_version_cid& VersionCid) -> bool;
        auto ConfigureLocalServerCid(const Prism::Quic::ServerOptions& Options) -> void;
        /** @brief 缓存已绑定 socket 地址；未绑定地址在实际绑定后重新查询。 */
        [[nodiscard]] auto LocalEndpoint() -> Udp::endpoint;
        [[nodiscard]] auto InitializeTls(bool Server) -> bool;
        [[nodiscard]] auto FillRandom(std::uint8_t* Destination, std::size_t Length) const -> bool;
        [[nodiscard]] auto DecodeAndRead(const Udp::endpoint& From, std::span<const std::byte> Data)
            -> DecodeResult;
        [[nodiscard]] auto HasTransportCarrier() const noexcept -> bool;
        [[nodiscard]] auto RunTrackedLoop(LoopKind Kind) -> Net::awaitable<void>;
        [[nodiscard]] auto RunReceiveLoop() -> Net::awaitable<void>;
        [[nodiscard]] auto RunIngressReceiveLoop() -> Net::awaitable<void>;
        [[nodiscard]] auto RunSendLoop() -> Net::awaitable<void>;
        [[nodiscard]] auto RunPumpLoop() -> Net::awaitable<void>;
        [[nodiscard]] auto RunDatagramWriteLoop() -> Net::awaitable<void>;
        auto RefreshPumpTimer() -> void;
        auto AdvancePumpTimer(ngtcp2_tstamp Deadline) -> void;
        [[nodiscard]] auto WaitForSendDrain() -> Net::awaitable<bool>;
        [[nodiscard]] auto WaitForWritePermit(Net::cancellation_slot Slot)
            -> Net::awaitable<boost::system::error_code>;
        [[nodiscard]] auto WaitForOutboundSpace(std::shared_ptr<StreamState> State,
            Net::cancellation_slot Slot, const std::atomic<bool>* CancelRequested = nullptr)
            -> Net::awaitable<boost::system::error_code>;
        /** @brief 判断是否还有数据包发送额度。 */
        [[nodiscard]] auto HasOutboundSpace() const noexcept -> bool;
        [[nodiscard]] auto SubmitDatagramPacket(std::span<const std::byte> Data,
            OutboundReservation& Reservation, std::weak_ptr<DatagramSendControl> Receipt)
            -> std::expected<bool, std::error_code>;
        [[nodiscard]] auto TryWriteDatagramFast(std::span<const std::byte> Data, std::error_code& ErrorCode)
            -> FastDatagramWrite;
        [[nodiscard]] auto WaitForDatagramAdmission(DatagramSendRegistration& Registration,
            Net::cancellation_state Cancellation) -> Net::awaitable<std::error_code>;
        [[nodiscard]] auto QueueDatagram(std::span<const std::byte> Data,
            DatagramSendRegistration& Registration, Net::cancellation_state Cancellation)
            -> Net::awaitable<std::error_code>;
        [[nodiscard]] static auto ForwardDatagram(std::shared_ptr<NativeConnection> Owner,
            std::span<const std::byte> Data, std::error_code& ErrorCode) -> Net::awaitable<std::size_t>;
        static auto CompleteDatagramReceipt(const std::weak_ptr<DatagramSendControl>& Receipt,
            std::error_code Error) -> void;
        auto CompleteOutboundReceipts(std::error_code Error) -> void;
        auto ReleaseOutboundSlot(bool Control) noexcept -> void;
        auto WakeOutboundWriter() -> void;
        auto WakeWriteProgressWaiters() -> void;
        [[nodiscard]] auto WakeFlowWaiters() -> std::size_t;
        auto WakeDatagramRetries() noexcept -> void;
        auto FailOutbound(std::error_code Error) -> void;
        [[nodiscard]] auto TryQueueFinPacket(const std::shared_ptr<StreamState>& State)
            -> std::expected<FinPacketAttempt, Prism::Fault::Failure>;
        [[nodiscard]] auto QueueStreamFin(std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] auto QueueFinUntilAccepted(std::shared_ptr<StreamState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] static auto ForwardStreamShutdown(std::shared_ptr<NativeConnection> Owner,
            std::shared_ptr<StreamState> State) -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<NativeConnection> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] auto DrainOnExecutor() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        auto QueueFlush() -> void;
        [[nodiscard]] auto StartTrackedLoop(LoopKind Kind) -> bool;
        auto CompleteTrackedLoop(LoopKind Kind, std::exception_ptr Error) noexcept -> void;
        auto StartSendLoop() -> void;
        auto StartDatagramWriteLoop() -> void;
        auto RecordBoundedFailure(Prism::Fault::Failure Reason) noexcept -> void;
        auto StartOnExecutor() -> void;
        auto CloseOnExecutor() -> void;
        auto SealReceiveIngress() noexcept -> void;
        auto LeaveReceiveProducer() noexcept -> void;
        [[nodiscard]] auto DrainReceiveIngress()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        auto DeferCloseFromCallback() -> void;
        auto FinishDeferredCloseOnExecutor() noexcept -> void;
        auto SchedulePendingFlush() noexcept -> void;
        auto FinishCloseOnExecutor() -> void;
        auto RetireCallbackOwnersOnExecutor() noexcept -> void;
        auto SignalHandshake(bool Success) -> void;
        [[nodiscard]] auto AcceptsPacket(std::span<const std::byte> Data) const -> bool;
        [[nodiscard]] auto OpenStream(bool Unidirectional)
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        [[nodiscard]] auto AbandonOpenedStream(std::int64_t StreamId) -> std::optional<Prism::Fault::Failure>;
        [[nodiscard]] auto MakeStream(std::int64_t StreamId, bool Incoming, bool Unidirectional)
            -> std::expected<SharedStreamProvider, Prism::Fault::Failure>;
        auto OnStreamOpen(std::int64_t StreamId) -> int;
        auto OnStreamData(std::int64_t StreamId, std::uint32_t Flags, std::span<const std::byte> Data) -> int;
        auto OnStreamClose(std::int64_t StreamId, std::uint32_t Flags, std::uint64_t ApplicationErrorCode)
            -> void;
        auto OnDatagram(std::span<const std::byte> Data) -> void;
        auto OnHandshakeComplete() -> int;
        auto EmitLifecycle(Prism::Quic::ServerLifecycleStage Stage, std::int64_t Code = 0) noexcept -> void;
        static int BeginPathValidation(const ngtcp2_path* Path, const ngtcp2_path* FallbackPath,
            NativeConnection& Connection);
        static int PathValidation(const ngtcp2_path* Path, ngtcp2_path_validation_result Result,
            NativeConnection& Connection);

    public:
        [[nodiscard]] static auto MakeCallbacks(bool Server) -> ngtcp2_callbacks;
        static int SetReadSecret(SSL* Ssl, ssl_encryption_level_t Level, const SSL_CIPHER* Cipher,
            const std::uint8_t* Secret, std::size_t SecretLength);
        static int SetWriteSecret(SSL* Ssl, ssl_encryption_level_t Level, const SSL_CIPHER* Cipher,
            const std::uint8_t* Secret, std::size_t SecretLength);
        static int AddHandshakeData(SSL* Ssl, ssl_encryption_level_t Level, const std::uint8_t* Data,
            std::size_t Length);
        static int FlushFlight(SSL* Ssl);
        static int SendAlert(SSL* Ssl, ssl_encryption_level_t Level, std::uint8_t Alert);
        static int HandshakeCompleted(ngtcp2_conn* Conn, void* UserData);
        static int RecvCryptoData(ngtcp2_conn* Conn, ngtcp2_encryption_level Level, std::uint64_t Offset,
            const std::uint8_t* Data, std::size_t Length, void* UserData);
        static int RecvStreamData(ngtcp2_conn* Conn, std::uint32_t Flags, std::int64_t StreamId,
            std::uint64_t Offset, const std::uint8_t* Data, std::size_t Length, void* UserData,
            void* StreamUserData);
        static int StreamOpen(ngtcp2_conn* Conn, std::int64_t StreamId, void* UserData);
        static int StreamClose(ngtcp2_conn* Conn, std::uint32_t Flags, std::int64_t StreamId,
            std::uint64_t AppErrorCode, void* UserData, void* StreamUserData);
        static int RecvDatagram(ngtcp2_conn* Conn, std::uint32_t Flags, const std::uint8_t* Data,
            std::size_t Length, void* UserData);
        static int AckDatagram(ngtcp2_conn* Conn, std::uint64_t DatagramId, void* UserData);
        static int RecvRetry(ngtcp2_conn* Conn, const ngtcp2_pkt_hd* Header, void* UserData);
        static int VersionNegotiation(ngtcp2_conn* Conn, std::uint32_t Version, const ngtcp2_cid* ClientDcid,
            void* UserData);
        static auto Random(std::uint8_t* Destination, std::size_t Length, const ngtcp2_rand_ctx* Context)
            -> void;
        static int NewConnectionId(ngtcp2_conn* Conn, ngtcp2_cid* Cid, std::uint8_t* Token,
            std::size_t CidLength, void* UserData);
        static int PathChallenge(ngtcp2_conn* Conn, std::uint8_t* Data, void* UserData);
        [[nodiscard]] static auto MakePath(ngtcp2_path_storage& Storage, const Udp::endpoint& Local,
            const Udp::endpoint& Remote) -> ngtcp2_path*;

    private:
        Role Role_;
        Net::any_io_executor Executor_;
        Net::any_io_executor ProtocolExecutor_;
        std::shared_ptr<Prism::Executor::FatalState> Fatal_;
        std::shared_ptr<Udp::socket> Socket_;
        std::optional<Udp::endpoint> LocalEndpoint_;
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender_;
        Udp::endpoint Peer_;
        std::optional<PathCandidate> PathCandidate_;
        std::shared_ptr<Net::ssl::context> TlsContextOwner_;
        SSL_CTX* TlsContext_{nullptr};
        std::string ServerName_;
        ngtcp2_conn* Conn_{nullptr};
        SSL* Ssl_{nullptr};
        Prism::Quic::RandomSource Random_{};
        std::chrono::milliseconds HandshakeTimeout_;
        std::chrono::milliseconds IdleTimeout_;
        bool RandomFailed_{false};
        bool ExternalReceive_{false};
        std::string ExpectedAlpn_;
        std::string ExpectedServerName_;
        std::size_t MaxActiveBidirectionalStreams_{64};
        Prism::Quic::ServerOptions::EstablishedHandler OnEstablished_;
        Prism::Quic::ServerOptions::StreamHandler OnStream_;
        Prism::Quic::ServerOptions::UnidirectionalHandler OnUnidirectional_;
        Prism::Quic::ServerOptions::DatagramHandler OnDatagram_;
        Prism::Quic::ServerOptions::ClosedHandler OnClosed_;
        Prism::Quic::ServerOptions::ExporterHandler OnExporter_;
        Prism::Quic::ServerLifecycleHandler OnLifecycle_;
        Prism::Quic::ServerOptions::PeerChangeHandler OnPeerChange_;
        bool CloseNotified_{false};
        ngtcp2_cid LocalCid_{};
        ngtcp2_cid RemoteCid_{};
        bool Started_{false};
        bool Closed_{false};
        bool Closing_{false};
        bool CloseDeferred_{false};
        std::size_t NativeCallbackDepth_{0};
        bool HandshakeSignaled_{false};
        bool HandshakeResult_{false};
        bool Sending_{false};
        bool SendInFlight_{false};
        bool DatagramWriteStarted_{false};
        Prism::Fault::Failure SendFailure_{};
        bool ServerReady_{false};
        std::shared_ptr<SocketToken> SocketToken_;
        std::atomic<bool> SocketReadyAtomic_{false};
        std::atomic<bool> ReceiveLoopReadyAtomic_{false};
        std::atomic<bool> HandshakeReadyAtomic_{false};
        std::atomic<bool> ProtocolReadyAtomic_{false};
        std::atomic<bool> ClosedAtomic_{false};
        std::atomic<bool> NativeHandlesRetiredAtomic_{false};
        std::atomic<bool> CallbackOwnersRetiredAtomic_{false};
        /** @brief 保留 legacy boolean 写入点，同时发布 typed first failure。 */
        class BoundedFailureMarker final
        {
        public:
            std::atomic<bool> Value_{false};
            Prism::Fault::FailureState Failure_;
            auto store(const bool Failed, const std::memory_order Order) noexcept -> void
            {
                if (Failed)
                    Failure_.Record({Prism::Fault::Code::Blocked});
                Value_.store(Failed, Order);
            }
            [[nodiscard]] auto load(const std::memory_order Order) const noexcept -> bool
            {
                return Value_.load(Order);
            }
        };
        BoundedFailureMarker BoundedFailureAtomic_;
        std::atomic<std::uint64_t> DroppedDatagramsAtomic_{0};
        HandshakeChannel HandshakeNotify_;
        NotifyChannel IncomingNotify_;
        NotifyChannel IncomingUnidirectionalNotify_;
        Net::experimental::concurrent_channel<void(boost::system::error_code)> ReceiveNotify_;
        Net::experimental::concurrent_channel<void(boost::system::error_code)> ReceiveProducerNotify_;
        NotifyChannel WritePermit_;
        NotifyChannel ReceiptPermit_;
        NotifyChannel WriteProgressNotify_;
        NotifyChannel SendNotify_;
        NotifyChannel FlowNotify_;
        NotifyChannel OutboundSpaceNotify_{Executor_, 1};
        Net::steady_timer PumpTimer_;
        std::shared_ptr<Net::cancellation_signal> SendCancellation_;
        std::weak_ptr<DatagramSendControl> SendingReceipt_;
        DatagramSendControl* DatagramRetryWaiters_{nullptr};
        std::uint64_t DatagramRetryEpoch_{0};
        std::shared_ptr<DatagramState> Datagram_;
        std::weak_ptr<DatagramState> DatagramHandle_;
        PacketIngressQueue ReceiveIngress_;
        std::atomic<std::size_t> ReceiveProducers_{0};
        std::deque<std::shared_ptr<StreamState>> IncomingStreams_;
        std::deque<std::shared_ptr<StreamState>> IncomingUnidirectionalStreams_;
        std::deque<OutboundPacket> Outbound_;
        std::size_t OutboundDataPackets_{0};
        std::size_t OutboundControlPackets_{0};
        std::size_t OpenOutboundReservations_{0};
        std::size_t PendingWriteWaiters_{0U}, PendingWriteProgressWaiters_{0U}, PendingFlowWaiters_{0U};
        std::size_t PendingSendDrainWaiters_{0};
        std::size_t PendingOutboundSpaceWaiters_{0};
        std::size_t PendingReceiptWaiters_{0};
        bool FlushPending_{false};
        std::unordered_map<std::int64_t, std::shared_ptr<StreamState>> Streams_;
        Prism::Lifecycle::DrainBarrier Loops_;
    };
    inline const SSL_QUIC_METHOD QuicMethod = {
        &NativeConnection::SetReadSecret,
        &NativeConnection::SetWriteSecret,
        &NativeConnection::AddHandshakeData,
        &NativeConnection::FlushFlight,
        &NativeConnection::SendAlert,
    };
} // namespace Prism::Quic::Detail
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>
#include <Prism/Protocols/Quic/Native/Facades.hpp>
