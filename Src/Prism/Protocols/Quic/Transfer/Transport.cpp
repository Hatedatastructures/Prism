/**
 * @file Transport.cpp
 * @brief 实现原生 QUIC 传输初始化、TLS 装配与 UDP 接收循环。
 */
#include <Prism/Protocols/Quic/Engine/Connection.hpp>

#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Protocols/Quic/Session/Hooks.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>
#include <Prism/Protocols/Quic/Transfer/Admission.hpp>
#include <Prism/Protocols/Quic/Transfer/UdpUro.hpp>

#if defined(_WIN32)
#include <Mswsock.h>
#include <Windows.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#endif

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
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

        /** @brief 判断接收错误是否属于可继续接收的瞬态 UDP 错误。 */
        [[nodiscard]] auto IsTransientUdpReceiveError(const boost::system::error_code Error) noexcept
            -> bool
        {
            return Error == Net::error::message_size || Error == Net::error::no_buffer_space ||
                Error == Net::error::no_memory || Error == Net::error::would_block ||
                Error == Net::error::try_again || Error == Net::error::interrupted ||
                Error == Net::error::connection_reset || Error == Net::error::connection_refused ||
                Error == Net::error::host_unreachable || Error == Net::error::network_unreachable;
        }

        /** @brief 仅在允许批内延后冲刷时采样共享时间戳，避免未握手阶段时间戳倒退。 */
        [[nodiscard]] auto BurstSampleTime(const bool DeferFlush) noexcept
            -> ngtcp2_tstamp
        {
            if (!DeferFlush)
                return 0;
            return Now();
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
                    break;
            }
            for (const auto Bytes : BufferSizes)
            {
                boost::system::error_code BufferError;
                Socket.set_option(Net::socket_base::send_buffer_size(Bytes), BufferError);
                if (!BufferError)
                    break;
            }
        }
    } // namespace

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
        const DecodeReadOptions Options)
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
        auto SampleTime = Options.Timestamp;
        if (SampleTime == 0 || InitializedServer || !Options.DeferFlush || !HandshakeSignaled_)
            SampleTime = Now();
        Paths_.Reading = true;
        const auto Result = ngtcp2_conn_read_pkt(Conn_, Path, &PacketInfo,
            reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size(), SampleTime);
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
        if (!Options.DeferFlush || InitializedServer || !HandshakeSignaled_)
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
        auto Coalesced = std::make_shared<CoalescedUdpReceiver>();
        if (Socket_ && Socket_->is_open() && Socket_->non_blocking() && Coalesced->Enable(*Socket_))
        {
            while (!Closed_ && Socket_ && Socket_->is_open())
            {
                const auto First = co_await CoalescedUdpReceiver::AsyncReceive(*Socket_, Coalesced);
                if (First.Error)
                {
                    if (IsTransientUdpReceiveError(First.Error) && !Closed_)
                        continue;
                    break;
                }
                const bool BurstDefer = HandshakeSignaled_;
                const auto BurstTime = BurstSampleTime(BurstDefer);
                std::size_t DecodedPackets = 0U;
                bool Fatal = false;
                auto Current = First;
                constexpr std::size_t MaxBurstPackets = 128U;
                while (true)
                {
                    const auto Peer = Coalesced->ExtractEndpoint();
                    const auto Stride = Current.SegmentSize;
                    for (std::size_t Offset = 0U; Offset < Current.TotalBytes && !Closed_; Offset += Stride)
                    {
                        const auto Len = (std::min)(Stride, Current.TotalBytes - Offset);
                        if (DecodeAndRead(Peer,
                                std::span<const std::byte>(Coalesced->Data.data() + Offset, Len),
                                DecodeReadOptions{BurstDefer, BurstTime}) == DecodeResult::Fatal)
                        {
                            Fatal = true;
                            break;
                        }
                        ++DecodedPackets;
                    }
                    if (Fatal || !BurstDefer || DecodedPackets >= MaxBurstPackets || Closed_ || !Socket_ ||
                        !Socket_->is_open())
                        break;
                    Current = Coalesced->TryReceiveSync(*Socket_);
                    if (Current.Error)
                        break;
                }
                if (Fatal)
                {
                    SignalHandshake(false);
                    CloseOnExecutor();
                    break;
                }
                if (BurstDefer)
                    FlushAfterReceiveBurst();
            }
            if (!Closed_)
            {
                SignalHandshake(false);
                CloseOnExecutor();
            }
            co_return;
        }
        std::vector<std::byte> Buffer(65536U);
        while (!Closed_ && Socket_ && Socket_->is_open())
        {
            Udp::endpoint From;
            boost::system::error_code ReceiveError;
            const auto Length = co_await Socket_->async_receive_from(Net::buffer(Buffer), From,
                Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                if (IsTransientUdpReceiveError(ReceiveError) && !Closed_)
                    continue;
                break;
            }
            const bool BurstDefer = HandshakeSignaled_ && Socket_->non_blocking();
            const auto BurstTime = BurstSampleTime(BurstDefer);
            if (DecodeAndRead(From, std::span<const std::byte>(Buffer.data(), Length),
                    DecodeReadOptions{BurstDefer, BurstTime}) == DecodeResult::Fatal)
            {
                SignalHandshake(false);
                CloseOnExecutor();
                break;
            }
            if (!BurstDefer)
                continue;
            constexpr std::size_t MaxSyncReceiveBurst = 127U;
            bool Fatal = false;
            for (std::size_t Extra = 0U; Extra < MaxSyncReceiveBurst && !Closed_ && Socket_ && Socket_->is_open();
                 ++Extra)
            {
                Udp::endpoint ExtraFrom;
                boost::system::error_code ExtraError;
                const auto ExtraLen = Socket_->receive_from(Net::buffer(Buffer), ExtraFrom, 0, ExtraError);
                if (ExtraError)
                    break;
                if (DecodeAndRead(ExtraFrom, std::span<const std::byte>(Buffer.data(), ExtraLen),
                        DecodeReadOptions{true, BurstTime}) == DecodeResult::Fatal)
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

} // namespace Prism::Quic::Detail
