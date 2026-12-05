/** @file LiveTls.hpp @brief 真实 TLS 适配器测试场景的内联实现。 */
#pragma once

#include "LiveDecl.hpp"

namespace Prism::Test::H6aProductionAdapter
{
    inline SharedTlsContexts::SharedTlsContexts()
        : Server(std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server)),
          Client(std::make_shared<Net::ssl::context>(Net::ssl::context::tls_client))
    {
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        const auto Certificate = (Repository / "cert.pem").generic_string();
        const auto PrivateKey = (Repository / "key.pem").generic_string();
        Server->use_certificate_chain_file(Certificate);
        Server->use_private_key_file(PrivateKey, Net::ssl::context::pem);
        Client->load_verify_file(Certificate);
        Client->set_verify_mode(Net::ssl::verify_peer);
        for (auto* Context : {Server.get(), Client.get()})
        {
            if (SSL_CTX_set_min_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                throw std::runtime_error("could not freeze H6a TLS 1.3 context");
        }
        if (SSL_CTX_set_num_tickets(Server->native_handle(), 0) != 1)
            throw std::runtime_error("could not disable H6a server tickets");
        (void)SSL_CTX_set_session_cache_mode(Server->native_handle(), SSL_SESS_CACHE_OFF);
    }

    inline ProductionSession::ProductionSession(Net::any_io_executor Executor, SharedTlsContexts& Contexts,
                                                ArmKind Arm)
        : Executor_(std::move(Executor)), Arm_(Arm), ServerContext_(Contexts.Server),
          ClientContext_(Contexts.Client)
    {
        auto Pair = Cost::ConnectLoopback(Executor_);
        const auto ServerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Server);
        const auto PeerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Peer);
        SocketOptions_ = Cost::DescribeSocketOptions(ServerOptions, PeerOptions);
        ServerCarrier_ = std::make_shared<Transport::Reliable>(std::move(Pair.Server));
        Client_ =
            std::make_shared<Net::ssl::stream<Net::ip::tcp::socket>>(std::move(Pair.Peer), *ClientContext_);
        if (SSL_set1_host(Client_->native_handle(), "localhost") != 1)
            throw std::runtime_error("could not configure H6a raw TLS hostname");
        WriteBuffer_.resize(ProductionRequestBytes);
        ReadBuffer_.resize(LogicalBlockBytes);
        ChunkTemplate_ = Cost::MakeChunkTemplate(0x76A1ULL);
        Expected_ = ChunkTemplate_;
    }

    inline auto ProductionSession::Handshake()
        -> Net::awaitable<void>
    {
        OperationScope Operation(*this);
        const auto Start = std::chrono::steady_clock::now();
        auto Upgrade = Transport::UpgradeNativeTls(Transport::NativeTlsRequest{
            std::static_pointer_cast<Prism::IoCarrier>(ServerCarrier_), ServerContext_,
            std::chrono::seconds(30), Prism::Testing::MakeTransportBytes()});
        auto ClientHandshake = [this]() -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Client_->async_handshake(Net::ssl::stream_base::client,
                                              Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        };
        auto [TlsResult, ClientError] = co_await (std::move(Upgrade) && ClientHandshake());
        HandshakeNs_ = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - Start)
                .count());
        if (TlsResult.Failure.Failed() || !TlsResult.Transport || !TlsResult.Attempted || ClientError)
            throw std::runtime_error(
                "H6a UpgradeNativeTls handshake failed: " + std::string(TlsResult.Failure.Native.message()) +
                "; client=" + ClientError.message());
        Encrypted_ = std::move(TlsResult.Transport);
        EncryptedOwner_ = std::dynamic_pointer_cast<Transport::Encrypted>(Encrypted_);
        if (!EncryptedOwner_)
            throw std::runtime_error("H6a upgrade did not return Encrypted");
        const auto& Next = EncryptedOwner_->Stream().next_layer();
        PreviewPresent_ = dynamic_cast<Transport::PreviewIo*>(&Next.Carrier()) != nullptr;
        if (!PreviewPresent_)
            throw std::runtime_error("H6a production root is missing PreviewIo");
        Metadata_ = Cost::InspectTls(Client_->native_handle());
        if (!Metadata_.PeerVerified)
            throw std::runtime_error("H6a raw TLS client did not verify its peer");
        if (TlsSessionReused())
            throw std::runtime_error("H6a TLS session unexpectedly reused");
    }

    inline auto ProductionSession::PrepareArm()
        -> Net::awaitable<void>
    {
        OperationScope Operation(*this);
        if (Arm_ != ArmKind::AttachedPreview)
            co_return;
        AttachedSession_ = co_await Transport::RelaySess::Open(Encrypted_, Executor_);
        if (!AttachedSession_)
            throw std::runtime_error("H6a RelaySess::Open failed");
        if (!AttachedSession_->HasTls())
            throw std::runtime_error("H6a RelaySess did not reserve a TLS stream");
        if (!(co_await AttachedSession_->ActivateTls()))
            throw std::runtime_error("H6a TLS activation failed");
        Lifetime_ = std::make_shared<Transport::ConnLife>(Executor_);
        const auto Prepared = AttachedSession_->PrepareStream(Lifetime_);
        if (!Prepared)
            throw std::runtime_error("H6a RelaySess::PrepareStream failed");
        auto Committed = AttachedSession_->CommitStream();
        if (!Committed)
            throw std::runtime_error("H6a RelaySess::CommitStream failed");
        Attached_ = std::move(*Committed);
        AttachedCommitted_ = Attached_ != nullptr && AttachedSession_->HasTls();
        if (!AttachedCommitted_)
            throw std::runtime_error("H6a RelaySess did not commit the TLS stream");
    }

    inline auto ProductionSession::WriteData(std::size_t Bytes, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        const auto RequestBytes = this->RequestBytes();
        for (std::size_t Offset = 0; Offset < Bytes; Offset += RequestBytes)
        {
            const auto Size = (std::min)(RequestBytes, Bytes - Offset);
            FillWriteBuffer(Offset, Size);
            std::size_t Written = 0;
            while (Written < Size)
            {
                if (Stopping_)
                    throw std::runtime_error("H6a write canceled");
                ++Counters.WriteAttempts;
                const auto Remaining = Size - Written;
                std::size_t Count = 0;
                if (Arm_ == ArmKind::AsioFacade)
                {
                    const auto [Error, BytesWritten] = co_await EncryptedOwner_->Stream().async_write_some(
                        Net::buffer(WriteBuffer_.data() + Written, Remaining),
                        Net::as_tuple(Net::use_awaitable));
                    if (Error || BytesWritten == 0)
                        throw std::runtime_error("H6a AsioFacade write failed");
                    Count = BytesWritten;
                }
                else if (Arm_ == ArmKind::RelayPreview)
                {
                    const auto Part = co_await EncryptedOwner_->StreamOwner()->WriteRelay(
                        std::span<const std::byte>(WriteBuffer_.data() + Written, Remaining));
                    if (Part.Failure.Failed() || Part.Bytes == 0)
                        throw std::runtime_error("H6a RelayPreview write failed");
                    Count = Part.Bytes;
                }
                else
                {
                    if (!Attached_)
                        throw std::runtime_error("H6a AttachedPreview stream is absent");
                    const auto Part = co_await Attached_->WriteSome(
                        std::span<const std::byte>(WriteBuffer_.data() + Written, Remaining));
                    if (Part.Failure.Failed() || Part.Bytes == 0)
                        throw std::runtime_error("H6a AttachedPreview write failed");
                    Count = Part.Bytes;
                }
                if (Count > Remaining)
                    throw std::runtime_error("H6a write returned more than requested");
                if (Count < Remaining)
                    ++Counters.WritePartials;
                Written += Count;
            }
            Counters.LogicalChunks += Size / LogicalBlockBytes;
        }
    }

    inline auto ProductionSession::FillWriteBuffer(std::size_t Offset, std::size_t Bytes) noexcept
        -> void
    {
        for (std::size_t Index = 0; Index < Bytes; Index += LogicalBlockBytes)
        {
            const auto CopyBytes = (std::min)(LogicalBlockBytes, Bytes - Index);
            std::memcpy(WriteBuffer_.data() + Index, ChunkTemplate_.data(), CopyBytes);
            const auto AbsoluteOffset = static_cast<std::uint64_t>(Offset + Index);
            std::memcpy(WriteBuffer_.data() + Index, &AbsoluteOffset, sizeof(AbsoluteOffset));
        }
    }

    inline auto ProductionSession::ReadData(std::size_t Bytes, bool FullVerify, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        for (std::size_t Offset = 0; Offset < Bytes; Offset += LogicalBlockBytes)
        {
            std::size_t Read = 0;
            while (Read < LogicalBlockBytes)
            {
                if (Stopping_)
                    throw std::runtime_error("H6a read canceled");
                ++Counters.ReadAttempts;
                boost::system::error_code Error;
                const auto Remaining = LogicalBlockBytes - Read;
                const auto Count =
                    co_await Client_->async_read_some(Net::buffer(ReadBuffer_.data() + Read, Remaining),
                                                      Net::redirect_error(Net::use_awaitable, Error));
                if (Error || Count == 0)
                    throw std::runtime_error("H6a raw TLS read failed");
                if (Count > Remaining)
                    throw std::runtime_error("H6a read returned more than requested");
                if (Count < Remaining)
                    ++Counters.ReadPartials;
                Read += Count;
            }
            Cost::SetChunkOffset(Expected_, Offset);
            if (FullVerify || (Offset / LogicalBlockBytes) % FullCheckEveryChunks == 0)
            {
                if (!Cost::MatchesChunk(Expected_, ReadBuffer_))
                    throw std::runtime_error("H6a peer plaintext mismatch");
            }
            else if (!Cost::MatchesChunkHeader(ReadBuffer_, Offset))
            {
                throw std::runtime_error("H6a peer offset mismatch");
            }
            Counters.Bytes += LogicalBlockBytes;
        }
    }

    inline auto ProductionSession::Transfer(TransferPlan Plan, TransferCounters& Counters)
        -> Net::awaitable<TransferObservation>
    {
        OperationScope Operation(*this);
        if (!Plan.Timed)
        {
            co_await (WriteData(Plan.Bytes, Counters) && ReadData(Plan.Bytes, Plan.FullVerify, Counters));
            co_return TransferObservation{};
        }
        const auto CpuStart = Cost::ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        co_await (WriteData(Plan.Bytes, Counters) && ReadData(Plan.Bytes, Plan.FullVerify, Counters));
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = Cost::ProcessCpuNanoseconds();
        std::uint64_t CpuElapsed = 0;
        const bool HasCpuSample = CpuStart != 0 && CpuEnd >= CpuStart;
        if (HasCpuSample)
        {
            CpuElapsed = CpuEnd - CpuStart;
        }
        co_return TransferObservation{
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuElapsed};
    }

    inline auto ProductionSession::Warmup()
        -> Net::awaitable<void>
    {
        const auto Start = std::chrono::steady_clock::now();
        Counters = {};
        co_await Transfer({WarmupBytes, false, false}, Counters);
        WarmupNs_ = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - Start)
                .count());
    }

    inline auto ProductionSession::CorrectnessPass()
        -> Net::awaitable<void>
    {
        Counters = {};
        co_await Transfer({256U * 1024U, false, true}, Counters);
    }

    inline auto ProductionSession::Measure(TransferCounters& Counters)
        -> Net::awaitable<TransferObservation>
    {
        co_return co_await Transfer({PayloadBytes, true, false}, Counters);
    }

    inline auto ProductionSession::IsSettled() const noexcept
        -> bool
    {
        if (!EncryptedOwner_ || !ServerCarrier_)
            return false;
        const auto Stream = EncryptedOwner_->StreamOwner();
        const auto Activity = EncryptedOwner_->Prism::IoCarrier::Activity();
        const auto* Io = dynamic_cast<const Transport::Detail::IoActivity*>(Activity.get());
        bool CarrierReady = false;
        if (AttachedCommitted_)
        {
            CarrierReady = AttachedSession_ && AttachedSession_->HasTls() &&
                AttachedSession_->HasPendingRetirement();
        }
        else
        {
            CarrierReady = Io && Io->IsIdle();
        }
        const bool HasAttached = AttachedCommitted_ && static_cast<bool>(Attached_);
        bool DirectReady = true;
        if (!HasAttached)
        {
            DirectReady = !ServerCarrier_->HasActiveDirectOperation();
        }
        return Stream && CarrierReady && Stream->IsIdle() && Operations_ == 0U && DirectReady;
    }

    inline auto ProductionSession::Settle()
        -> Net::awaitable<void>
    {
        if (!EncryptedOwner_ || !EncryptedOwner_->StreamOwner())
            throw std::runtime_error("H6a TLS stream is absent during settle");
        const auto Activity = EncryptedOwner_->StreamOwner()->Activity();
        auto* Io = dynamic_cast<Transport::Detail::IoActivity*>(Activity.get());
        if (!Io)
            throw std::runtime_error("H6a TLS activity has an unexpected type");
        co_await Net::post(Executor_, Net::use_awaitable);
        if (!(co_await Io->WaitReturned()) || !IsSettled())
            throw std::runtime_error("H6a session did not settle");
    }

    inline auto ProductionSession::RecordFailure(std::exception_ptr& Failure,
                                                 std::exception_ptr Current) const noexcept
        -> void
    {
        if (!Failure)
            Failure = std::move(Current);
    }

    inline auto ProductionSession::RequestCancellation() noexcept
        -> void
    {
        Stopping_ = true;
        if (Retirement_.Stage == RetirementStage::Released)
            return;
        if (Retirement_.Stage == RetirementStage::Running)
            Retirement_.Stage = RetirementStage::CancelRequested;
        if (Lifetime_)
            Lifetime_->Cancel();
        // NativeSocket 只在本夹具尚拥有且未移交 socket 时访问；Lifetime 信号不代替 native cancel。
        if (ServerCarrier_ && ServerCarrier_->IsOpen())
            ServerCarrier_->NativeSocket().cancel(Retirement_.ServerCancel);
        if (Client_)
            Client_->next_layer().cancel(Retirement_.ClientCancel);
    }

    /**
     * @brief 用场景种子构造采样身份和请求规模。
     * @param Seed 指定路径、区块、位置、重复次数及会话的种子。
     * @return 已填入身份、路径和对应请求字节数的采样记录。
     */
    inline auto MakeSampleIdentity(SampleSeed Seed)
        -> Sample
    {
        Sample Result;
        Result.Arm = ArmName(Seed.Arm);
        Result.Kind = Seed.Arm;
        Result.BlockId = Seed.BlockId;
        Result.Position = Seed.Position;
        Result.Repeat = Seed.Repeat;
        Result.SessionId = Seed.SessionId;
        Result.RequestBytes = ProductionRequestBytes;
        if (Seed.Arm == ArmKind::AsioFacade)
        {
            Result.RequestBytes = LogicalBlockBytes;
        }
        Result.ShapeMixed = true;
        return Result;
    }

} // namespace Prism::Test::H6aProductionAdapter
