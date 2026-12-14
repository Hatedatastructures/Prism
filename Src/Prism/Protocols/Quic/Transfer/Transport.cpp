/**
 * @file Transport.cpp
 * @brief 实现原生 QUIC 传输初始化、UDP 收发和定时驱动。
 */
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Protocols/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Quic/Session/Hooks.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>
#include <Prism/Protocols/Quic/Transfer/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#if defined(_WIN32)
#include <Mswsock.h>
#include <Windows.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    auto QuicCore::LocalEndpoint()
        -> Udp::endpoint
    {
        if (LocalEndpoint_)
            return *LocalEndpoint_;
        if (ExternalReceive_ || !Socket_)
            return {};
        auto Value = Socket_->local_endpoint();
        if (Value.port() != 0U)
            LocalEndpoint_ = Value;
        return Value;
    }

    auto QuicCore::HasTransportCarrier() const noexcept
        -> bool
    {
        if (!Socket_)
        {
            return false;
        }
        if (ExternalReceive_)
        {
            return LocalEndpoint_.has_value();
        }
        return Socket_->is_open();
    }

    namespace
    {
        /** @brief 判断短头是否完整包含本地 CID；其余格式仍由 ngtcp2 校验。 */
        [[nodiscard]] auto IsLocalShortPacket(const std::span<const std::byte> Data,
            const ngtcp2_cid& LocalCid) noexcept
            -> bool
        {
            if (Data.empty() || (std::to_integer<std::uint8_t>(Data.front()) & 0x80U) != 0U)
                return false;
            if (Data.size() < 1U + LocalCid.datalen)
                return false;
            return std::memcmp(Data.data() + 1U, LocalCid.data, LocalCid.datalen) == 0;
        }

        /**
         * @brief 将正的毫秒时长转换为 ngtcp2 纳秒时长。
         * @param Value 待转换的毫秒时长。
         * @return 时长为正且转换不溢出时返回结果，否则返回空值。
         */
        [[nodiscard]] auto NativeTimeout(const std::chrono::milliseconds Value)
            -> std::optional<ngtcp2_duration>
        {
            if (Value.count() <= 0)
            {
                return std::nullopt;
            }
            const auto Count = static_cast<ngtcp2_duration>(Value.count());
            if (Count > std::numeric_limits<ngtcp2_duration>::max() / NGTCP2_MILLISECONDS)
            {
                return std::nullopt;
            }
            return Count * NGTCP2_MILLISECONDS;
        }

        /** @brief 判断 QUIC 版本号是否为支持的长头版本（v1 或 v2）。 */
        [[nodiscard]] auto IsSupportedQuicVersion(const std::uint32_t Version) noexcept
            -> bool
        {
            return Version == NGTCP2_PROTO_VER_V1 || Version == NGTCP2_PROTO_VER_V2;
        }

        /** @brief 为原生 UDP 套接字配置非阻塞、大内核缓冲并屏蔽 Windows ICMP 重置。 */
        auto ConfigureNativeUdpSocket(Udp::socket& Socket) noexcept
            -> void
        {
            boost::system::error_code Ignored;
            Socket.non_blocking(true, Ignored);
#if defined(_WIN32)
            BOOL NewBehavior = FALSE;
            DWORD BytesReturned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_UDP_CONNRESET, &NewBehavior,
                sizeof(NewBehavior), nullptr, 0, &BytesReturned, nullptr, nullptr);
#endif
            constexpr std::array<int, 3> BufferSizes{4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024};
            for (const auto Bytes : BufferSizes)
            {
                boost::system::error_code BufferError;
                Socket.set_option(Net::socket_base::receive_buffer_size(Bytes), BufferError);
                if (!BufferError)
                {
                    break;
                }
            }
            for (const auto Bytes : BufferSizes)
            {
                boost::system::error_code BufferError;
                Socket.set_option(Net::socket_base::send_buffer_size(Bytes), BufferError);
                if (!BufferError)
                {
                    break;
                }
            }
        }
    } // namespace

    HighResPumpTimer::HighResPumpTimer(Net::any_io_executor Executor)
        : Executor_(std::move(Executor)), Steady_(Executor_)
    {
    }

    auto HighResPumpTimer::Initialize() noexcept
        -> void
    {
#if defined(_WIN32)
        if (HighRes_)
        {
            return;
        }
        const HANDLE Native = ::CreateWaitableTimerExW(nullptr, nullptr,
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
        if (Native == nullptr)
        {
            return;
        }
        try
        {
            HighRes_.emplace(Executor_, Native);
        }
        catch (...)
        {
            (void)::CloseHandle(Native);
            HighRes_.reset();
        }
#endif
    }

    auto HighResPumpTimer::Wait(const std::chrono::nanoseconds Delay)
        -> Net::awaitable<boost::system::error_code>
    {
        constexpr auto HighResThreshold = std::chrono::milliseconds{2};
        const auto BoundedDelay = (std::max)(Delay, std::chrono::nanoseconds{1});
        Expiry_ = std::chrono::steady_clock::now() + BoundedDelay;
        boost::system::error_code Error;
#if defined(_WIN32)
        if (BoundedDelay < HighResThreshold && HighRes_)
        {
            const auto DelayTicks = (std::max)(std::int64_t{1}, (BoundedDelay.count() + 99) / 100);
            LARGE_INTEGER Due{};
            Due.QuadPart = -DelayTicks;
            if (::SetWaitableTimerEx(HighRes_->native_handle(), &Due, 0, nullptr, nullptr, nullptr, 0) != 0)
            {
                Armed_ = true;
                UsingHighRes_ = true;
                co_await HighRes_->async_wait(Net::redirect_error(Net::use_awaitable, Error));
                UsingHighRes_ = false;
                Armed_ = false;
                co_return Error;
            }
        }
#endif
        Steady_.expires_at(Expiry_);
        Armed_ = true;
        UsingHighRes_ = false;
        co_await Steady_.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        Armed_ = false;
        co_return Error;
    }

    auto HighResPumpTimer::Advance(const std::chrono::steady_clock::time_point Deadline) noexcept
        -> void
    {
        if (!Armed_ || Deadline >= Expiry_)
        {
            return;
        }
        Expiry_ = Deadline;
#if defined(_WIN32)
        constexpr auto HighResThreshold = std::chrono::milliseconds{2};
        const auto Current = std::chrono::steady_clock::now();
        if (UsingHighRes_ && HighRes_)
        {
            std::int64_t DelayTicks = 1;
            if (Deadline > Current)
            {
                const auto RemainingNs =
                    std::chrono::duration_cast<std::chrono::nanoseconds>(Deadline - Current).count();
                DelayTicks = (std::max)(std::int64_t{1}, (RemainingNs + 99) / 100);
            }
            LARGE_INTEGER Due{};
            Due.QuadPart = -DelayTicks;
            (void)::SetWaitableTimerEx(HighRes_->native_handle(), &Due, 0, nullptr, nullptr, nullptr, 0);
            return;
        }
        if (HighRes_ && (Deadline <= Current || (Deadline - Current) < HighResThreshold))
        {
            try
            {
                (void)Steady_.cancel();
            }
            catch (...)
            {
            }
            return;
        }
#endif
        try
        {
            (void)Steady_.expires_at(Deadline);
        }
        catch (...)
        {
        }
    }

    auto HighResPumpTimer::Cancel() noexcept
        -> void
    {
        const bool WasHighRes = UsingHighRes_;
        Armed_ = false;
        UsingHighRes_ = false;
#if defined(_WIN32)
        if (WasHighRes && HighRes_)
        {
            (void)::CancelWaitableTimer(HighRes_->native_handle());
            boost::system::error_code Ignored;
            HighRes_->cancel(Ignored);
        }
#else
        (void)WasHighRes;
#endif
        try
        {
            (void)Steady_.cancel();
        }
        catch (...)
        {
        }
    }

    auto HighResPumpTimer::Reset() noexcept
        -> void
    {
        Cancel();
#if defined(_WIN32)
        if (HighRes_)
        {
            boost::system::error_code Ignored;
            HighRes_->close(Ignored);
            HighRes_.reset();
        }
#endif
    }

    auto QuicCore::FillRandom(std::uint8_t* Destination, const std::size_t Length) const
        -> bool
    {
        if (Length == 0)
        {
            return true;
        }
        if (!Destination || Length > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
        {
            return false;
        }
        int Result = 0;
        if (Random_)
        {
            try
            {
                Result = Random_(Destination, static_cast<int>(Length));
            }
            catch (...)
            {
                Fatal_->Publish(std::current_exception());
                return false;
            }
        }
        else
        {
            Result = RAND_bytes(Destination, static_cast<int>(Length));
        }
        return Result == 1;
    }

    auto QuicCore::ConfigureLocalServerCid(const Prism::Quic::ServerOptions& Options)
        -> void
    {
        const auto Configured = Options.ResolveServerConnectionId();
        if (!Configured)
        {
            return;
        }
        LocalCid_.datalen = Configured->size();
        std::memcpy(LocalCid_.data, Configured->data(), Configured->size());
    }

    auto QuicCore::InitializeClient()
        -> bool
    {
        const auto HandshakeTimeout = NativeTimeout(HandshakeTimeout_);
        const auto IdleTimeout = NativeTimeout(IdleTimeout_);
        if (!HandshakeTimeout || !IdleTimeout)
        {
            return false;
        }
        if (!FillRandom(LocalCid_.data, 8) || !FillRandom(RemoteCid_.data, 8))
        {
            return false;
        }
        LocalCid_.datalen = 8;
        RemoteCid_.datalen = 8;

        if (Socket_ && Socket_->is_open())
        {
            ConfigureNativeUdpSocket(*Socket_);
        }
        ngtcp2_settings Settings;
        ngtcp2_settings_default(&Settings);
        Settings.initial_ts = Now();
        Settings.handshake_timeout = *HandshakeTimeout;
        Settings.cc_algo = NGTCP2_CC_ALGO_BBR;
        Settings.initial_rtt = 50U * NGTCP2_MILLISECONDS;
        Settings.max_window = 64ULL << 20U;
        Settings.max_stream_window = 16ULL << 20U;
        Settings.max_tx_udp_payload_size = QuicLimits::MaxTxPacketBytes;
        auto* Owner = &Self();
        Settings.rand_ctx.native_handle = Owner;

        ngtcp2_transport_params Params;
        ngtcp2_transport_params_default(&Params);
        Params.max_idle_timeout = *IdleTimeout;
        Params.initial_max_stream_data_bidi_local = 2ULL << 20U;
        Params.initial_max_stream_data_bidi_remote = 2ULL << 20U;
        Params.initial_max_stream_data_uni = 1ULL << 20U;
        Params.initial_max_data = 16ULL << 20U;
        Params.initial_max_streams_bidi = 1024;
        Params.initial_max_streams_uni = 1024;
        Params.max_datagram_frame_size = 1400;
        Params.active_connection_id_limit = 4;

        ngtcp2_path_storage PathStorage{};
        auto Local = LocalEndpoint();
        auto* Path = MakePath(PathStorage, Local, Peer_);
        const auto Callbacks = QuicHooks::MakeCallbacks(false);
        const auto Result = ngtcp2_conn_client_new(&Conn_, &RemoteCid_, &LocalCid_, Path, NGTCP2_PROTO_VER_V1,
            &Callbacks, &Settings, &Params, nullptr, Owner);
        if (Closed_)
            CloseOnExecutor();
        return Result == 0 && !RandomFailed_ && !Closed_;
    }

    auto QuicCore::InitializeServer(const ngtcp2_version_cid& VersionCid)
        -> bool
    {
        const auto HandshakeTimeout = NativeTimeout(HandshakeTimeout_);
        const auto IdleTimeout = NativeTimeout(IdleTimeout_);
        if (!HandshakeTimeout || !IdleTimeout)
        {
            return false;
        }
        if (VersionCid.dcidlen < NGTCP2_MIN_INITIAL_DCIDLEN || VersionCid.dcidlen > NGTCP2_MAX_CIDLEN ||
            VersionCid.scidlen > NGTCP2_MAX_CIDLEN || !VersionCid.dcid || !VersionCid.scid)
        {
            return false;
        }
        RemoteCid_.datalen = VersionCid.scidlen;
        std::memcpy(RemoteCid_.data, VersionCid.scid, VersionCid.scidlen);
        if (LocalCid_.datalen == 0U)
        {
            LocalCid_.datalen = 8;
            if (!FillRandom(LocalCid_.data, LocalCid_.datalen))
            {
                return false;
            }
        }

        ngtcp2_cid OriginalDcid{};
        OriginalDcid.datalen = VersionCid.dcidlen;
        std::memcpy(OriginalDcid.data, VersionCid.dcid, VersionCid.dcidlen);

        ngtcp2_settings Settings;
        ngtcp2_settings_default(&Settings);
        Settings.initial_ts = Now();
        Settings.handshake_timeout = *HandshakeTimeout;
        Settings.cc_algo = NGTCP2_CC_ALGO_BBR;
        Settings.initial_rtt = 50U * NGTCP2_MILLISECONDS;
        Settings.max_window = 64ULL << 20U;
        Settings.max_stream_window = 16ULL << 20U;
        Settings.max_tx_udp_payload_size = QuicLimits::MaxTxPacketBytes;
        auto* Owner = &Self();
        Settings.rand_ctx.native_handle = Owner;

        ngtcp2_transport_params Params;
        ngtcp2_transport_params_default(&Params);
        Params.max_idle_timeout = *IdleTimeout;
        Params.initial_max_stream_data_bidi_local = 2ULL << 20U;
        Params.initial_max_stream_data_bidi_remote = 2ULL << 20U;
        Params.initial_max_stream_data_uni = 1ULL << 20U;
        Params.initial_max_data = 16ULL << 20U;
        Params.initial_max_streams_bidi = static_cast<std::uint64_t>(MaxActiveBidirectionalStreams_);
        Params.initial_max_streams_uni = 1024;
        Params.max_datagram_frame_size = 1400;
        Params.original_dcid = OriginalDcid;
        Params.original_dcid_present = 1;
        Params.active_connection_id_limit = 4;

        ngtcp2_path_storage PathStorage{};
        auto Local = LocalEndpoint();
        auto* Path = MakePath(PathStorage, Local, Peer_);
        const auto Callbacks = QuicHooks::MakeCallbacks(true);
        const auto Result = ngtcp2_conn_server_new(&Conn_, &RemoteCid_, &LocalCid_, Path, VersionCid.version,
            &Callbacks, &Settings, &Params, nullptr, Owner);
        if (Closed_)
            CloseOnExecutor();
        return Result == 0 && !RandomFailed_ && !Closed_;
    }

    auto QuicCore::InitializeTls(const bool Server)
        -> bool
    {
        Ssl_ = SSL_new(TlsContext_);
        if (!Ssl_ || SSL_set_quic_method(Ssl_, &QuicMethod) != 1)
        {
            return false;
        }
        SSL_set_app_data(Ssl_, &Self());
        if (SSL_set_min_proto_version(Ssl_, TLS1_3_VERSION) != 1 ||
            SSL_set_max_proto_version(Ssl_, TLS1_3_VERSION) != 1)
        {
            return false;
        }
        SSL_set_quic_use_legacy_codepoint(Ssl_, 0);
        if (Server)
        {
            SSL_set_accept_state(Ssl_);
        }
        else
        {
            SSL_set_connect_state(Ssl_);
            if (!ServerName_.empty() && SSL_set_tlsext_host_name(Ssl_, ServerName_.c_str()) != 1)
            {
                return false;
            }
        }

        Prism::Memory::Vector<std::uint8_t> TransportParams(512U, Prism::Memory::CurrentResource());
        const auto* LocalParams = ngtcp2_conn_get_local_transport_params2(Conn_);
        const auto TransportParamsLength =
            ngtcp2_transport_params_encode(TransportParams.data(), TransportParams.size(), LocalParams);
        if (TransportParamsLength < 0 ||
            SSL_set_quic_transport_params(Ssl_, TransportParams.data(),
                static_cast<std::size_t>(TransportParamsLength)) != 1)
        {
            return false;
        }

        ngtcp2_conn_set_tls_native_handle(Conn_, Ssl_);
        const auto Result = SSL_do_handshake(Ssl_);
        if (Result != 1)
        {
            const auto ErrorCode = SSL_get_error(Ssl_, Result);
            if (ErrorCode != SSL_ERROR_WANT_READ && ErrorCode != SSL_ERROR_WANT_WRITE)
            {
                return false;
            }
        }
        return true;
    }

    auto QuicCore::DecodeAndRead(const Udp::endpoint& From, const std::span<const std::byte> Data,
        const bool DeferFlush)
        -> DecodeResult
    {
        if (Closed_ || Data.empty())
        {
            return DecodeResult::Ignored;
        }
        bool InitializedServer = false;
        if (Role_ == EndpointRole::Server && !ServerReady_)
        {
            ngtcp2_version_cid VersionCid{};
            const auto Result = ngtcp2_pkt_decode_version_cid(&VersionCid,
                reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size(), NGTCP2_MAX_CIDLEN);
            if (Result < 0 || !IsSupportedQuicVersion(VersionCid.version))
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::InitialRejected, Result);
                return DecodeResult::Ignored;
            }
            Peer_ = From;
            if (!InitializeServer(VersionCid))
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::ServerInitializationFailed);
                return DecodeResult::Fatal;
            }
            EmitLifecycle(Prism::Quic::ServerLifecycleStage::ServerInitialized);
            if (!InitializeTls(true))
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::TlsInitializationFailed);
                return DecodeResult::Fatal;
            }
            EmitLifecycle(Prism::Quic::ServerLifecycleStage::TlsInitialized);
            ServerReady_ = true;
            InitializedServer = true;
        }
        if (!Conn_ || !Ssl_)
        {
            return DecodeResult::Fatal;
        }
        // Registry 已将该 Native server 绑定到唯一的 peer。握手期间客户端
        // 可能在 long/short header 之间轮换 destination CID；在握手完成前
        // 不能用最终 CID 白名单丢弃合法的后续 Initial/Handshake 包。
        if (ServerReady_ && !InitializedServer && HandshakeSignaled_ && !AcceptsPacket(Data))
        {
            return DecodeResult::Ignored;
        }

        ngtcp2_path_storage PathStorage{};
        auto Local = LocalEndpoint();
        auto* Path = MakePath(PathStorage, Local, From);
        ngtcp2_pkt_info PacketInfo{};
        const auto ConnectionFlowCredit = ngtcp2_conn_get_max_data_left2(Conn_);
        Paths_.Reading = true;
        const auto Result = ngtcp2_conn_read_pkt(Conn_, Path, &PacketInfo,
            reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size(), Now());
        Paths_.EndRead();
        if (Closed_)
        {
            CloseOnExecutor();
            return DecodeResult::Fatal;
        }
        if (Result != 0 || RandomFailed_)
        {
            // 部分 Mihomo/HTTP3 客户端会先发送仅填充的 Initial，再发送含 ClientHello 的 Initial。
            // 首包没有 CRYPTO 数据时 ngtcp2 返回 ERR_RETRY；保留服务端 owner 并等待后续 Initial，
            // 让 TLS 有机会开始握手。
            if (Result == NGTCP2_ERR_RETRY && Role_ == EndpointRole::Server)
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::PacketAccepted, Result);
                return DecodeResult::Accepted;
            }
            if (Result != NGTCP2_ERR_DRAINING && Result != NGTCP2_ERR_CLOSING &&
                Result != NGTCP2_ERR_DROP_CONN && !ngtcp2_err_is_fatal(Result) && !RandomFailed_)
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::PacketRejected, Result);
                return DecodeResult::Ignored;
            }
            EmitLifecycle(Prism::Quic::ServerLifecycleStage::PacketRejected, Result);
            return DecodeResult::Fatal;
        }
        // ngtcp2 可直接切回已验证历史路径，无需再调用 path_validation。
        const auto CanCheckPeer = Role_ == EndpointRole::Server && HandshakeResult_ && From != Peer_;
        const PathCandidate Received{Local, From};
        if (CanCheckPeer && Paths_.CanRestore(ngtcp2_conn_get_path2(Conn_), Received))
        {
            if (!CommitValidatedPath(Received))
                return DecodeResult::Fatal;
        }
        if (!DeferFlush || InitializedServer || !HandshakeSignaled_)
        {
            QueueFlush();
            if (Closed_)
                return DecodeResult::Fatal;
            WakeDatagramRetries();
            WakeWriteProgressWaiters();
            if (ngtcp2_conn_get_max_data_left2(Conn_) > ConnectionFlowCredit)
                (void)WakeFlowWaiters();
        }
        EmitLifecycle(Prism::Quic::ServerLifecycleStage::PacketAccepted, Result);
        return DecodeResult::Accepted;
    }

    auto QuicCore::FlushAfterReceiveBurst()
        -> void
    {
        if (Closed_ || !Conn_)
        {
            return;
        }
        QueueFlush();
        if (Closed_)
        {
            return;
        }
        WakeDatagramRetries();
        WakeWriteProgressWaiters();
        if (ngtcp2_conn_get_max_data_left2(Conn_) > 0U)
        {
            (void)WakeFlowWaiters();
        }
    }

    auto QuicCore::AcceptsPacket(const std::span<const std::byte> Data) const
        -> bool
    {
        if (!Conn_ || Data.empty())
        {
            return false;
        }

        ngtcp2_pkt_hd Header{};
        ngtcp2_ssize HeaderLength = -1;
        const auto First = std::to_integer<std::uint8_t>(Data.front());
        if (IsLocalShortPacket(Data, LocalCid_))
            return true;
        if ((First & 0x80U) != 0U)
        {
            HeaderLength = ngtcp2_pkt_decode_hd_long(&Header,
                reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size());
        }
        else
        {
            HeaderLength = ngtcp2_pkt_decode_hd_short(&Header,
                reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size(), LocalCid_.datalen);
        }
        if (HeaderLength < 0)
        {
            return false;
        }

        if (ngtcp2_cid_eq(&Header.dcid, &LocalCid_) != 0)
        {
            return true;
        }
        if (const auto* InitialCid = ngtcp2_conn_get_client_initial_dcid2(Conn_);
            InitialCid && ngtcp2_cid_eq(&Header.dcid, InitialCid) != 0)
        {
            return true;
        }

        constexpr std::size_t MaxTrackedCids = 8;
        std::array<ngtcp2_cid, MaxTrackedCids> Scids{};
        const auto Count = ngtcp2_conn_get_scid2(Conn_, nullptr);
        if (Count > Scids.size())
        {
            return false;
        }
        if (Count != 0U)
        {
            const auto Written = ngtcp2_conn_get_scid2(Conn_, Scids.data());
            for (std::size_t Index = 0; Index < Written; ++Index)
            {
                if (ngtcp2_cid_eq(&Header.dcid, &Scids[Index]) != 0)
                {
                    return true;
                }
            }
        }
        return false;
    }

    auto QuicCore::RunReceiveLoop()
        -> Net::awaitable<void>
    {
        if (Socket_ && Socket_->is_open())
        {
            ConfigureNativeUdpSocket(*Socket_);
        }
        std::array<std::byte, 65536> Buffer{};
        while (!Closed_ && Socket_ && Socket_->is_open())
        {
            Udp::endpoint From;
            boost::system::error_code ReceiveError;
            const auto Length = co_await Socket_->async_receive_from(Net::buffer(Buffer), From,
                Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                const bool IsTransientReceive = ReceiveError == Net::error::message_size ||
                    ReceiveError == Net::error::no_buffer_space || ReceiveError == Net::error::no_memory ||
                    ReceiveError == Net::error::would_block || ReceiveError == Net::error::try_again ||
                    ReceiveError == Net::error::interrupted || ReceiveError == Net::error::connection_reset ||
                    ReceiveError == Net::error::connection_refused ||
                    ReceiveError == Net::error::host_unreachable ||
                    ReceiveError == Net::error::network_unreachable;
                if (IsTransientReceive && !Closed_)
                {
                    continue;
                }
                break;
            }
            const bool BurstDefer = HandshakeSignaled_ && Socket_->non_blocking();
            const auto Result =
                DecodeAndRead(From, std::span<const std::byte>(Buffer.data(), Length), BurstDefer);
            if (Result == DecodeResult::Fatal)
            {
                SignalHandshake(false);
                CloseOnExecutor();
                break;
            }
            if (!BurstDefer)
            {
                continue;
            }
            constexpr std::size_t MaxSyncReceiveBurst = 31U;
            bool Fatal = false;
            for (std::size_t Extra = 0U; Extra < MaxSyncReceiveBurst && !Closed_ && Socket_ && Socket_->is_open();
                 ++Extra)
            {
                Udp::endpoint ExtraFrom;
                boost::system::error_code ExtraError;
                const auto ExtraLen = Socket_->receive_from(Net::buffer(Buffer), ExtraFrom, 0, ExtraError);
                if (ExtraError)
                {
                    break;
                }
                const auto ExtraResult =
                    DecodeAndRead(ExtraFrom, std::span<const std::byte>(Buffer.data(), ExtraLen), true);
                if (ExtraResult == DecodeResult::Fatal)
                {
                    Fatal = true;
                    break;
                }
            }
            if (Fatal)
            {
                SignalHandshake(false);
                CloseOnExecutor();
                break;
            }
            FlushAfterReceiveBurst();
        }
        if (!Closed_)
        {
            SignalHandshake(false);
            CloseOnExecutor();
        }
    }

    /** @brief 发送批次的槽位、回执提交与后续写入唤醒。 */
    struct SendLoopOperation final
    {
        [[nodiscard]] static auto CompleteBatch(QuicSession& Owner, const std::size_t BatchCount,
            const std::error_code& NativeError)
            -> std::weak_ptr<DatagramSendControl>
        {
            std::weak_ptr<DatagramSendControl> CompletedReceipt;
            for (std::size_t Index = 0; Index < BatchCount && !Owner.Outbound_.empty(); ++Index)
            {
                auto& Front = Owner.Outbound_.front();
                const auto Control = Front.Control;
                const auto Receipt = Front.Receipt;
                if (Index == 0)
                {
                    CompletedReceipt =
                        std::exchange(Owner.SendingReceipt_, std::weak_ptr<DatagramSendControl>{});
                    Owner.SendingReceipt_.reset();
                }
                Owner.ReleaseOutboundSlot(Control);
                const auto CurrentReceipt = [&]() -> std::weak_ptr<DatagramSendControl>
                {
                    if (Index == 0)
                    {
                        return CompletedReceipt;
                    }
                    return Receipt;
                }();
                if (!NativeError && Index + 1 < BatchCount)
                {
                    Owner.CompleteDatagramReceipt(CurrentReceipt, {});
                }
                else if (!NativeError && Index + 1 == BatchCount)
                {
                    Owner.CompleteDatagramReceipt(CurrentReceipt, {});
                }
                Owner.Outbound_.pop_front();
                if (NativeError)
                {
                    Owner.SendingReceipt_ = CurrentReceipt;
                    break;
                }
            }
            return CompletedReceipt;
        }

        /** @brief 结束在途发送并保留关闭或原生发送错误。 */
        [[nodiscard]] static auto FinishSend(QuicSession& Owner, const boost::system::error_code& SendError,
            std::error_code& NativeError)
            -> bool
        {
            Owner.SendInFlight_ = false;
            if (Owner.Closed_)
            {
                const auto ReceiptError = [&]() -> std::error_code
                {
                    if (Owner.SendFailure_.Failed())
                    {
                        return Prism::Fault::ToNative(Owner.SendFailure_);
                    }
                    return ToStdError(Prism::Error::BrokenPipe);
                }();
                Owner.CompleteOutboundReceipts(ReceiptError);
                return false;
            }
            if (!NativeError && SendError)
            {
                NativeError = static_cast<std::error_code>(SendError);
            }
            return true;
        }

        static auto WakeAfterSend(QuicSession& Owner)
            -> void
        {
            if (Owner.OpenOutboundReservations_ == 0)
                Owner.ClearRolledBackOutbound();
            Owner.WakeDatagramRetries();
            Owner.WakeOutboundWriter();
            if (Owner.FlushPending_ && Owner.OutboundControlPackets_ < QuicLimits::MaxOutboundControlPackets)
            {
                Owner.QueueFlush();
            }
        }
        /** @brief 客户端 UDP 非阻塞批量直发，内核缓冲满时回退单包异步发送。 */
        [[nodiscard]] static auto SendClientBurst(Udp::socket& Socket, const std::deque<QuicPacket>& Outbound,
            boost::system::error_code& SendError)
            -> Net::awaitable<std::size_t>
        {
            constexpr std::size_t MaxClientSyncBurst = 16U;
            std::size_t SyncSent = 0U;
            const bool NonBlocking = Socket.non_blocking();
            while (NonBlocking && SyncSent < MaxClientSyncBurst && SyncSent < Outbound.size())
            {
                const auto& Packet = Outbound[SyncSent];
                if (Packet.Length == 0U)
                {
                    break;
                }
                boost::system::error_code DirectError;
                const auto Sent =
                    Socket.send_to(Net::buffer(Packet.Data.data(), Packet.Length), Packet.Peer, 0, DirectError);
                if (!DirectError)
                {
                    if (Sent != Packet.Length)
                    {
                        if (SyncSent == 0U)
                        {
                            SendError = boost::system::errc::make_error_code(boost::system::errc::message_size);
                            co_return 1U;
                        }
                        break;
                    }
                    ++SyncSent;
                    continue;
                }
                if (DirectError == Net::error::would_block || DirectError == Net::error::try_again)
                {
                    break;
                }
                if (SyncSent == 0U)
                {
                    SendError = DirectError;
                    co_return 1U;
                }
                break;
            }
            if (SyncSent > 0U)
            {
                co_return SyncSent;
            }
            const auto& Packet = Outbound.front();
            const auto Sent = co_await Socket.async_send_to(Net::buffer(Packet.Data.data(), Packet.Length),
                Packet.Peer, Net::redirect_error(Net::use_awaitable, SendError));
            if (!SendError && Sent != Packet.Length)
            {
                SendError = boost::system::errc::make_error_code(boost::system::errc::message_size);
            }
            co_return 1U;
        }
    };

    auto QuicCore::RunSendLoop()
        -> Net::awaitable<void>
    {
        while (!Closed_ && OpenOutboundReservations_ == 0 && !Outbound_.empty())
        {
            boost::system::error_code SendError;
            std::error_code NativeError;
            SendInFlight_ = true;
            std::size_t BatchCount = 1;
            try
            {
                if (Role_ == EndpointRole::Server)
                {
                    const auto Peer = Outbound_.front().Peer;
                    std::array<std::span<const std::byte>, 128> BatchSpans{};
                    std::size_t Count = 0;
                    for (const auto& Pending : Outbound_)
                    {
                        if (Count >= BatchSpans.size() || Pending.Peer != Peer || Pending.Length == 0)
                        {
                            break;
                        }
                        BatchSpans[Count] = std::span<const std::byte>{Pending.Data.data(), Pending.Length};
                        ++Count;
                    }
                    BatchCount = Count;
                    const auto BatchResults = co_await Sender_->SendBatch(
                        std::span<const std::span<const std::byte>>{BatchSpans.data(), Count}, Peer);
                    for (const auto& Result : BatchResults)
                    {
                        if (Result)
                        {
                            SendError = Result;
                            break;
                        }
                    }
                    if (BatchResults.size() < BatchCount)
                    {
                        BatchCount = BatchResults.size();
                    }
                }
                else
                {
                    BatchCount = co_await SendLoopOperation::SendClientBurst(*Socket_, Outbound_, SendError);
                }
            }
            catch (const boost::system::system_error& Error)
            {
                SendError = Error.code();
            }
            catch (const std::system_error& Error)
            {
                NativeError = Error.code();
            }
            catch (...)
            {
                Fatal_->Publish(std::current_exception());
                RecordBoundedFailure({Prism::Fault::Code::Blocked});
                NativeError = ToStdError(Prism::Error::IoError);
            }
            if (!SendLoopOperation::FinishSend(Self(), SendError, NativeError))
                break;
            // 保留首包回执到本轮退栈，失败时由关闭路径统一回收。
            const auto CompletedReceipt = SendLoopOperation::CompleteBatch(Self(), BatchCount, NativeError);
            (void)CompletedReceipt;
            if (Closed_ &&
                (SendError == Net::error::operation_aborted ||
                    SendError == Net::experimental::error::channel_cancelled ||
                    NativeError == std::make_error_code(std::errc::operation_canceled)))
            {
                break;
            }
            if (NativeError)
            {
                const bool IsTransientSend = SendError == Net::error::message_size ||
                    SendError == Net::error::no_buffer_space || SendError == Net::error::no_memory ||
                    SendError == Net::error::would_block || SendError == Net::error::try_again ||
                    SendError == Net::error::interrupted || SendError == Net::error::host_unreachable ||
                    SendError == Net::error::network_unreachable ||
                    NativeError == std::make_error_code(std::errc::message_size) ||
                    NativeError == std::make_error_code(std::errc::no_buffer_space);
                if (IsTransientSend && !Closed_)
                {
                    SendLoopOperation::WakeAfterSend(Self());
                    continue;
                }
                if (!SendFailure_.Failed())
                {
                    SendFailure_ = Prism::Fault::FromNative(NativeError);
                }
                CloseOnExecutor();
                break;
            }
            if (!Closed_)
            {
                SendLoopOperation::WakeAfterSend(Self());
                if (Role_ != EndpointRole::Server && BatchCount >= 16U && !Outbound_.empty())
                {
                    co_await Net::post(Executor_, Net::use_awaitable);
                }
            }
        }
    }

    auto QuicCore::RunDatagramWriteLoop()
        -> Net::awaitable<void>
    {
        const auto Self = SharedOwner();
        while (!Closed_ && Datagram_ && !Datagram_->Closed)
        {
            boost::system::error_code ReceiveError;
            auto Data = co_await Datagram_->Outbound.async_receive(
                Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                if (ReceiveError == Net::experimental::error::channel_cancelled)
                {
                    if (!Closed_ && Datagram_ && !Datagram_->Closed)
                        continue;
                    co_return;
                }
                if (!Closed_)
                    FailOutbound(static_cast<std::error_code>(ReceiveError));
                co_return;
            }
            std::error_code WriteError;
            const auto Written =
                co_await Self->WriteDatagramOnExecutor(Data, WriteError, DatagramSendScope::AcceptedQueue);
            if (WriteError || Written != Data.size())
            {
                if (Datagram_ && Datagram_->Closed && WriteError == ToStdError(Prism::Error::BrokenPipe))
                    co_return;
                if (!WriteError)
                    WriteError = ToStdError(Prism::Error::IoError);
                FailOutbound(WriteError);
                co_return;
            }
        }
    }

    auto QuicCore::WaitForSendDrain()
        -> Net::awaitable<bool>
    {
        while (!Closed_ && (Sending_ || !Outbound_.empty()))
        {
            if (PendingSendDrainWaiters_ >= QuicLimits::MaxPendingWriteWaiters)
            {
                co_return false;
            }
            WaiterReservation Waiter{PendingSendDrainWaiters_};
            boost::system::error_code NotifyError;
            co_await SendNotify_.async_receive(Net::redirect_error(Net::use_awaitable, NotifyError));
            if (NotifyError)
            {
                co_return false;
            }
        }
        co_return !Closed_;
    }

    auto QuicCore::WaitForWritePermit(Net::cancellation_slot Slot)
        -> Net::awaitable<boost::system::error_code>
    {
        if (Closed_)
            co_return Net::error::operation_aborted;
        boost::system::error_code Error;
        const auto Acquired =
            WritePermit_.try_receive([&Error](const boost::system::error_code Value) { Error = Value; });
        if (Acquired)
            co_return Error;
        if (PendingWriteWaiters_ >= QuicLimits::MaxPendingWriteWaiters)
        {
            co_return Net::error::no_buffer_space;
        }
        WaiterReservation Waiter{PendingWriteWaiters_};
        co_await WritePermit_.async_receive(
            Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
        co_return Error;
    }

    auto QuicCore::WaitForOutboundSpace(std::shared_ptr<StreamState> State, Net::cancellation_slot Slot,
        const std::atomic<bool>* CancelRequested)
        -> Net::awaitable<boost::system::error_code>
    {
        /** @brief 判断本次调用者是否已请求取消，包括早于异步挂接到达的取消。 */
        const auto IsCancelRequested = [CancelRequested]() noexcept
        { return CancelRequested && CancelRequested->load(std::memory_order_acquire); };
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none || IsCancelRequested())
            co_return Net::error::operation_aborted;
        if (NativeCallbackDepth_ != 0)
        {
            co_await Net::post(Executor_, Net::use_awaitable);
        }
        while (!Closed_ && Conn_ && !HasOutboundSpace() &&
            (!State || (!State->Closed && !State->PeerStopSending)))
        {
            if (IsCancelRequested())
                co_return Net::error::operation_aborted;
            WaiterReservation Waiter{PendingOutboundSpaceWaiters_};
            boost::system::error_code Error;
            co_await OutboundSpaceNotify_.async_receive(
                Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
            if (Error)
            {
                co_return Error;
            }
        }
        if (Closed_ || !Conn_ || (State && (State->Closed || State->PeerStopSending)))
        {
            co_return Net::error::operation_aborted;
        }
        if (Cancellation.cancelled() != Net::cancellation_type::none || IsCancelRequested())
            co_return Net::error::operation_aborted;
        co_return boost::system::error_code{};
    }

    auto QuicCore::HasOutboundSpace() const noexcept
        -> bool
    {
        return OutboundDataPackets_ < QuicLimits::MaxOutboundDataPackets;
    }

    auto QuicCore::ReleaseOutboundSlot(const bool Control) noexcept
        -> void
    {
        auto& Count = [&]() -> std::size_t&
        {
            if (Control)
            {
                return OutboundControlPackets_;
            }
            return OutboundDataPackets_;
        }();
        if (Count == 0)
        {
            std::terminate();
        }
        --Count;
    }

    auto QuicCore::ClearRolledBackOutbound()
        -> void
    {
        if (RolledBackOutboundPackets_ == 0)
            return;
        if (OpenOutboundReservations_ != 0 || SendInFlight_)
            std::terminate();
        for (const auto& Packet : Outbound_)
        {
            if (Packet.Length == 0)
                ReleaseOutboundSlot(Packet.Control);
        }
        std::erase_if(Outbound_, [](const QuicPacket& Packet) { return Packet.Length == 0; });
        RolledBackOutboundPackets_ = 0;
    }

    auto QuicCore::RetireOutboundReservation()
        -> void
    {
        if (OpenOutboundReservations_ == 0)
            std::terminate();
        --OpenOutboundReservations_;
        if (OpenOutboundReservations_ == 0 && !SendInFlight_)
        {
            if (Closed_)
            {
                const auto Error = [&]() -> std::error_code
                {
                    if (SendFailure_.Failed())
                    {
                        return Prism::Fault::ToNative(SendFailure_);
                    }
                    return ToStdError(Prism::Error::BrokenPipe);
                }();
                CompleteOutboundReceipts(Error);
            }
            else if (RolledBackOutboundPackets_ != 0)
            {
                ClearRolledBackOutbound();
                WakeOutboundWriter();
            }
        }
        StartSendLoop();
        if (FlushPending_)
            QueueFlush();
    }

    auto QuicCore::WakeOutboundWriter(const bool All)
        -> void
    {
        const auto Available = QuicLimits::MaxOutboundDataPackets - OutboundDataPackets_;
        const auto Count = [&]() -> std::size_t
        {
            if (All)
            {
                return PendingOutboundSpaceWaiters_;
            }
            return (std::min)(PendingOutboundSpaceWaiters_, Available);
        }();
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!OutboundSpaceNotify_.try_send(boost::system::error_code{}))
                break;
        }
    }

    auto QuicCore::WakeWriteProgressWaiters()
        -> void
    {
        const boost::system::error_code Ready{};
        std::size_t Sent = 0U;
        while (Sent < PendingWriteProgressWaiters_ && WriteProgressNotify_.try_send(Ready))
            ++Sent;
    }

    auto QuicCore::WakeFlowWaiters()
        -> std::size_t
    {
        const boost::system::error_code Ready{};
        std::size_t Sent = 0U;
        while (Sent < PendingFlowWaiters_ && FlowNotify_.try_send(Ready))
            ++Sent;
        return Sent;
    }

    auto QuicCore::FailOutbound(const std::error_code Error)
        -> void
    {
        if (!SendFailure_.Failed())
            SendFailure_ = Prism::Fault::FromNative(Error);
        RecordBoundedFailure({Prism::Fault::Code::Blocked});
        CloseOnExecutor();
    }

    auto QuicCore::CompleteOutboundReceipts(const std::error_code Error)
        -> void
    {
        CompleteDatagramReceipt(SendingReceipt_, Error);
        SendingReceipt_.reset();
        if (SendInFlight_ || OpenOutboundReservations_ != 0)
        {
            // sender 或未提交预约仍借用队列项时，只交付回执，等借用退栈再释放存储。
            for (const auto& Packet : Outbound_)
            {
                if (Packet.Length != 0)
                    CompleteDatagramReceipt(Packet.Receipt, Error);
            }
            return;
        }
        for (const auto& Packet : Outbound_)
        {
            if (Packet.Length != 0)
                CompleteDatagramReceipt(Packet.Receipt, Error);
            ReleaseOutboundSlot(Packet.Control);
        }
        Outbound_.clear();
        RolledBackOutboundPackets_ = 0;
    }

    auto QuicCore::RunPumpLoop()
        -> Net::awaitable<void>
    {
        while (!Closed_ && !RandomFailed_)
        {
            if (FlushPending_ && OutboundControlPackets_ < QuicLimits::MaxOutboundControlPackets)
            {
                QueueFlush();
                if (Closed_ || RandomFailed_)
                    co_return;
            }
            // pacing/ expiry 必须保留亚毫秒精度：BBR/拥塞控制的 pacing 间隔典型为几十到几百微秒，
            // 旧实现向上取整到整毫秒并加 1ms 地板，把每个 pacing tick 放大到毫秒级，
            // 吞吐被硬性封顶且空转 CPU。空闲连接无近期 expiry 时采用 5s 上限，消除 10 次/秒空唤醒。
            auto Delay = std::chrono::nanoseconds(5LL * 1000LL * 1000LL * 1000LL);
            if (Conn_)
            {
                const auto Current = Now();
                const auto Expiry = ngtcp2_conn_get_expiry2(Conn_);
                if (Expiry != std::numeric_limits<ngtcp2_tstamp>::max())
                {
                    if (Expiry <= Current)
                    {
                        const auto Result = ngtcp2_conn_handle_expiry(Conn_, Current);
                        if (Result != 0 || RandomFailed_ || Closed_)
                        {
                            CloseOnExecutor();
                            co_return;
                        }
                        QueueFlush();
                        WakeDatagramRetries();
                        WakeWriteProgressWaiters();
                        continue;
                    }
                    const auto Remaining = Expiry - Current;
                    const auto MaxDelayTicks = static_cast<ngtcp2_duration>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(Delay).count());
                    if (Remaining < MaxDelayTicks)
                    {
                        Delay = std::chrono::nanoseconds(Remaining);
                    }
                    if (Delay <= std::chrono::nanoseconds::zero())
                    {
                        // 到期即跑，不再人为放大到毫秒。
                        Delay = std::chrono::nanoseconds(1);
                    }
                }
            }
            const auto TimerError = co_await PumpTimer_.Wait(Delay);
            if (Closed_)
            {
                co_return;
            }
            if (!TimerError && Conn_)
            {
                const auto Current = Now();
                if (ngtcp2_conn_get_expiry2(Conn_) <= Current)
                {
                    const auto Result = ngtcp2_conn_handle_expiry(Conn_, Current);
                    if (Result != 0 || RandomFailed_ || Closed_)
                    {
                        CloseOnExecutor();
                        co_return;
                    }
                    WakeDatagramRetries();
                }
                QueueFlush();
                WakeWriteProgressWaiters();
            }
        }
        if (RandomFailed_ && !Closed_)
        {
            CloseOnExecutor();
        }
    }

    auto QuicCore::RefreshPumpTimer()
        -> void
    {
        if (!Closed_ && Conn_)
        {
            AdvancePumpTimer(ngtcp2_conn_get_expiry2(Conn_));
        }
    }

    auto QuicCore::AdvancePumpTimer(const ngtcp2_tstamp Deadline)
        -> void
    {
        if (Deadline == std::numeric_limits<ngtcp2_tstamp>::max())
        {
            return;
        }
        const auto Next = std::chrono::steady_clock::time_point{
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::nanoseconds(static_cast<std::chrono::nanoseconds::rep>(Deadline)))};
        PumpTimer_.Advance(Next);
    }

    auto QuicCore::QueueFlush()
        -> void
    try
    {
        if (NativeCallbackDepth_ != 0)
        {
            FlushPending_ = true;
            return;
        }
        if (OpenOutboundReservations_ != 0)
        {
            FlushPending_ = true;
            return;
        }
        if (Closed_ || RandomFailed_ || !Conn_ || !HasTransportCarrier())
        {
            if ((RandomFailed_ && !Closed_) || (CloseDeferred_ && !Closing_))
            {
                CloseOnExecutor();
            }
            return;
        }
        FlushPending_ = false;
        for (std::size_t Count = 0; Count < 128; ++Count)
        {
            if (OutboundControlPackets_ >= QuicLimits::MaxOutboundControlPackets)
            {
                FlushPending_ = true;
                break;
            }
            OutboundReservation Reservation{Self(), true};
            auto& Packet = Reservation.Packet();
            ngtcp2_path_storage PathStorage{};
            auto Local = LocalEndpoint();
            auto* Path = MakePath(PathStorage, Local, Peer_);
            ngtcp2_pkt_info PacketInfo{};
            const auto Length = ngtcp2_conn_write_pkt(Conn_, Path, &PacketInfo,
                reinterpret_cast<std::uint8_t*>(Packet.Data.data()), Packet.Data.size(), Now());
            if (Closed_)
            {
                CloseOnExecutor();
                return;
            }
            if (RandomFailed_)
            {
                CloseOnExecutor();
                return;
            }
            if (Length < 0)
            {
                FailOutbound(std::error_code{static_cast<int>(Length), NgTcp2ErrorCategory()});
                return;
            }
            if (Length == 0)
            {
                break;
            }
            const auto Queued = Reservation.Queue(static_cast<std::size_t>(Length), *Path);
            if (!Queued)
            {
                RecordBoundedFailure(Queued.error());
                FailOutbound(ToStdError(Prism::Error::IoError));
                return;
            }
            if (Closed_ || !Conn_)
            {
                return;
            }
        }
        ngtcp2_conn_update_pkt_tx_time(Conn_, Now());
        RefreshPumpTimer();
    }
    catch (const boost::system::system_error& Error)
    {
        FailOutbound(static_cast<std::error_code>(Error.code()));
    }
    catch (const std::system_error& Error)
    {
        FailOutbound(Error.code());
    }
    catch (const std::bad_alloc&)
    {
        FailOutbound(std::make_error_code(std::errc::not_enough_memory));
    }
    catch (...)
    {
        Fatal_->Publish(std::current_exception());
        FailOutbound(ToStdError(Prism::Error::IoError));
    }

    auto QuicCore::RunTrackedLoop(const LoopKind Kind)
        -> Net::awaitable<void>
    {
        if (Kind == LoopKind::Receive)
        {
            co_await RunReceiveLoop();
        }
        else if (Kind == LoopKind::IngressReceive)
        {
            co_await RunIngressReceiveLoop();
        }
        else if (Kind == LoopKind::Pump)
        {
            co_await RunPumpLoop();
        }
        else if (Kind == LoopKind::Send)
        {
            co_await RunSendLoop();
        }
        else
        {
            co_await RunDatagramWriteLoop();
        }
    }

    auto QuicCore::StartTrackedLoop(const LoopKind Kind)
        -> bool
    {
        if (!Loops_.Enter())
        {
            return false;
        }
        const auto Self = SharedOwner();
        auto Work = [Self, Kind]() -> Net::awaitable<void> { co_await Self->RunTrackedLoop(Kind); };
        try
        {
            if (Kind == LoopKind::Send)
            {
                const auto Cancellation = std::make_shared<Net::cancellation_signal>();
                SendCancellation_ = Cancellation;
                auto Complete = [Self, Cancellation](std::exception_ptr Error)
                {
                    if (Self->SendCancellation_ == Cancellation)
                        Self->SendCancellation_.reset();
                    Self->CompleteTrackedLoop(LoopKind::Send, std::move(Error));
                };
                Net::co_spawn(Executor_, std::move(Work),
                    Net::bind_cancellation_slot(Cancellation->slot(), std::move(Complete)));
            }
            else
            {
                auto Complete = [Self, Kind](std::exception_ptr Error)
                { Self->CompleteTrackedLoop(Kind, std::move(Error)); };
                Net::co_spawn(Executor_, std::move(Work), std::move(Complete));
            }
        }
        catch (...)
        {
            const auto Failure = std::current_exception();
            if (Kind == LoopKind::Send && !SendFailure_.Failed())
            {
                try
                {
                    std::rethrow_exception(Failure);
                }
                catch (const boost::system::system_error& Error)
                {
                    SendFailure_ = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
                }
                catch (const std::system_error& Error)
                {
                    SendFailure_ = Prism::Fault::FromNative(Error.code());
                }
                catch (const std::bad_alloc&)
                {
                    SendFailure_ =
                        Prism::Fault::FromNative(std::make_error_code(std::errc::not_enough_memory));
                }
                catch (...)
                {
                    SendFailure_ = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                }
            }
            if (Kind == LoopKind::Send)
                SendCancellation_.reset();
            Fatal_->Publish(Failure);
            Loops_.Leave();
            return false;
        }
        return true;
    }

    auto QuicCore::CompleteTrackedLoop(const LoopKind Kind, std::exception_ptr Error) noexcept
        -> void
    {
        if (Error)
        {
            Fatal_->Publish(std::move(Error));
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
        }
        else if (Kind != LoopKind::Send && Kind != LoopKind::DatagramWrite && !Closed_)
        {
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
        }
        if (Kind == LoopKind::Send)
        {
            Sending_ = false;
            if (!Closed_ && !Outbound_.empty())
            {
                StartSendLoop();
            }
            if (!Sending_)
            {
                for (std::size_t Index = 0; Index < PendingSendDrainWaiters_; ++Index)
                {
                    if (!SendNotify_.try_send(boost::system::error_code{}))
                        break;
                }
            }
        }
        Loops_.Leave();
    }

    auto QuicCore::StartSendLoop()
        -> void
    {
        if (Sending_ || Closed_ || OpenOutboundReservations_ != 0 || Outbound_.empty())
        {
            return;
        }
        Sending_ = true;
        if (!StartTrackedLoop(LoopKind::Send))
        {
            Sending_ = false;
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
        }
    }

} // namespace Prism::Quic::Detail
