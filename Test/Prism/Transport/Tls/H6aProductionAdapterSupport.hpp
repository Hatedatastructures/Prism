/** @file H6aProductionAdapterSupport.hpp @brief T76a production TLS adapter screen 的测试夹具。 */
#pragma once

#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/NativeTls.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../Core/Resources.hpp"
#include "TlsRetirementSupport.hpp"
#include "TlsFixture.hpp"

namespace Prism::Test::H6aProductionAdapter
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    namespace Cost = Prism::Test::TlsFixture;
    using Net::experimental::awaitable_operators::operator&&;

    constexpr std::size_t Blocks = 4;
    constexpr std::size_t PositionsPerBlock = 6;
    constexpr std::size_t SamplesPerArm = 8;
    constexpr std::size_t MeasuredSamples = 24;
    constexpr std::size_t WarmupBytes = Cost::WarmupBytes;
    constexpr std::size_t PayloadBytes = Cost::PayloadBytes;
    constexpr std::size_t LogicalBlockBytes = Cost::WriteBytes;
    constexpr std::size_t ProductionRequestBytes = 64U * 1024U;
    constexpr std::size_t FullCheckEveryChunks = 256;
    constexpr std::string_view Schema = "h6a-production-adapter/1";
    constexpr std::string_view TestPath = "Test/Prism/Transport/Tls/TlsSessionRetirementTest.cpp";
    constexpr std::string_view SupportPath = "Test/Prism/Transport/Tls/H6aProductionAdapterSupport.hpp";
    constexpr std::string_view DesignText = "three-server-adapters-same-upgrade-native-tls-root";
    constexpr std::string_view VerificationText =
        "offset-header-each-16KiB; full-body-every-256-chunks-in-measured-window; "
        "separate-64MiB-full-body-correctness-pass";

    /** @brief 三个 arm 的固定 JSON 名称。 */
    [[nodiscard]] inline auto ArmName(const ArmKind Arm) noexcept -> const char*
    {
        switch (Arm)
        {
        case ArmKind::AsioFacade:
            return "AsioFacade";
        case ArmKind::RelayPreview:
            return "RelayPreview";
        case ArmKind::AttachedPreview:
            return "AttachedPreview";
        }
        return "Unknown";
    }

    /** @brief 返回冻结的六个位置 block 顺序。 */
    [[nodiscard]] inline auto BuildOrder() -> std::vector<ArmKind>
    {
        return {ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::AttachedPreview,
            ArmKind::AttachedPreview, ArmKind::RelayPreview, ArmKind::AsioFacade, ArmKind::AsioFacade,
            ArmKind::AttachedPreview, ArmKind::RelayPreview, ArmKind::RelayPreview, ArmKind::AttachedPreview,
            ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::AsioFacade, ArmKind::AttachedPreview,
            ArmKind::AttachedPreview, ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::AttachedPreview,
            ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::RelayPreview, ArmKind::AsioFacade,
            ArmKind::AttachedPreview};
    }

    /** @brief 返回冻结顺序的紧凑文本。 */
    [[nodiscard]] inline auto OrderText(const std::vector<ArmKind>& Order) -> std::string
    {
        std::string Result;
        for (const auto Arm : Order)
        {
            if (!Result.empty())
                Result.push_back(',');
            Result += ArmName(Arm);
        }
        return Result;
    }

    /** @brief 从冻结 TLS 支持复制证书和 TLS 1.3 配置，供 NativeTls shared context 使用。 */
    class SharedTlsContexts final
    {
    public:
        SharedTlsContexts();
        SharedTlsContexts(const SharedTlsContexts&) = delete;
        auto operator=(const SharedTlsContexts&) -> SharedTlsContexts& = delete;

        std::shared_ptr<Net::ssl::context> Server;
        std::shared_ptr<Net::ssl::context> Client;
    };

    class ProductionSession;
    using RunOwner = H6aRunOwner<ProductionSession, SharedTlsContexts>;

    /** @brief 真实 UpgradeNativeTls 根上的 fresh server session；只改变 server 操作入口。 */
    class ProductionSession final
    {
    public:
        ProductionSession(Net::any_io_executor Executor, SharedTlsContexts& Contexts, ArmKind Arm);
        ProductionSession(const ProductionSession&) = delete;
        auto operator=(const ProductionSession&) -> ProductionSession& = delete;

        [[nodiscard]] auto Handshake() -> Net::awaitable<void>;
        [[nodiscard]] auto PrepareArm() -> Net::awaitable<void>;
        [[nodiscard]] auto Warmup() -> Net::awaitable<void>;
        [[nodiscard]] auto CorrectnessPass() -> Net::awaitable<void>;
        [[nodiscard]] auto Measure(TransferCounters& Counters) -> Net::awaitable<TransferObservation>;
        [[nodiscard]] auto Settle() -> Net::awaitable<void>;
        [[nodiscard]] auto Finish() -> Net::awaitable<void>;
        auto RequestCancellation() noexcept -> void;
        auto PreserveFailure(std::exception_ptr Failure) noexcept -> void
        {
            Retirement_.Preserve(Failure);
        }
        [[nodiscard]] auto Retirement() const noexcept -> const RetirementResult&
        {
            return Retirement_;
        }
        TransferCounters Counters;

        /** @brief 仅供失败分支验收；不改变生产投递和数值 gate。 */
        bool RejectUnwindForTest{false};
        bool BlockReservationForTest{false};

        [[nodiscard]] auto Metadata() const noexcept -> const Cost::TlsMetadata&
        {
            return Metadata_;
        }
        [[nodiscard]] auto SocketOptions() const noexcept -> const std::string&
        {
            return SocketOptions_;
        }
        [[nodiscard]] auto PreviewPresent() const noexcept -> bool
        {
            return PreviewPresent_;
        }
        [[nodiscard]] auto TlsSessionReused() const noexcept -> bool
        {
            return Client_ && SSL_session_reused(Client_->native_handle()) != 0;
        }
        [[nodiscard]] auto HasTls() const noexcept -> bool
        {
            return EncryptedOwner_ != nullptr;
        }
        [[nodiscard]] auto AttachedCommitted() const noexcept -> bool
        {
            return AttachedCommitted_;
        }
        /** @brief 暴露测试根载体的独立退休回执。 */
        [[nodiscard]] auto RootActivity() const noexcept -> std::shared_ptr<Prism::Contract::CarrierActivity>;
        /** @brief 关闭测试客户端 socket，返回实际关闭错误。 */
        [[nodiscard]] auto CloseClientForTest() noexcept -> boost::system::error_code;
        [[nodiscard]] auto RequestBytes() const noexcept -> std::size_t
        {
            return Arm_ == ArmKind::AsioFacade ? LogicalBlockBytes : ProductionRequestBytes;
        }
        [[nodiscard]] auto HandshakeNs() const noexcept -> std::uint64_t
        {
            return HandshakeNs_;
        }
        [[nodiscard]] auto WarmupNs() const noexcept -> std::uint64_t
        {
            return WarmupNs_;
        }
        [[nodiscard]] auto CloseNs() const noexcept -> std::uint64_t
        {
            return CloseNs_;
        }

    private:
        [[nodiscard]] auto Transfer(TransferPlan Plan, TransferCounters& Counters)
            -> Net::awaitable<TransferObservation>;
        [[nodiscard]] auto WriteData(std::size_t Bytes, TransferCounters& Counters) -> Net::awaitable<void>;
        [[nodiscard]] auto ReadData(std::size_t Bytes, bool FullVerify, TransferCounters& Counters)
            -> Net::awaitable<void>;
        auto FillWriteBuffer(std::size_t Offset, std::size_t Bytes) noexcept -> void;
        [[nodiscard]] auto IsSettled() const noexcept -> bool;
        auto RecordFailure(std::exception_ptr& Failure, std::exception_ptr Current) const noexcept -> void;

        Net::any_io_executor Executor_;
        ArmKind Arm_;
        std::shared_ptr<Net::ssl::context> ServerContext_;
        std::shared_ptr<Net::ssl::context> ClientContext_;
        std::shared_ptr<Transport::Reliable> ServerCarrier_;
        std::shared_ptr<Net::ssl::stream<Net::ip::tcp::socket>> Client_;
        Prism::SharedTransmission Encrypted_;
        std::shared_ptr<Transport::Encrypted> EncryptedOwner_;
        std::shared_ptr<Transport::ConnectionLifetime> Lifetime_;
        std::unique_ptr<Transport::RelaySession> AttachedSession_;
        std::unique_ptr<Transport::IByteStream> Attached_;
        Cost::TlsMetadata Metadata_;
        std::string SocketOptions_;
        std::vector<std::byte> WriteBuffer_;
        std::vector<std::byte> ReadBuffer_;
        std::vector<std::byte> Expected_;
        std::vector<std::byte> ChunkTemplate_;
        bool PreviewPresent_{false};
        bool AttachedCommitted_{false};
        RetirementResult Retirement_;
        bool Finishing_{false};
        bool Stopping_{false};
        std::size_t Operations_{0};
        /** @brief && 的两个子操作交付后才归还一次测试操作计数。 */
        struct OperationScope final
        {
            ProductionSession& Owner;
            explicit OperationScope(ProductionSession& Value) : Owner(Value)
            {
                if (Owner.Stopping_)
                    throw std::runtime_error("H6a session stopped accepting work");
                ++Owner.Operations_;
            }
            ~OperationScope()
            {
                --Owner.Operations_;
            }
        };
        std::uint64_t HandshakeNs_{0};
        std::uint64_t WarmupNs_{0};
        std::uint64_t CloseNs_{0};
    };

    [[nodiscard]] inline auto ExceptionText(const std::exception_ptr& Failure) -> std::string
    {
        if (!Failure) return {};
        try { std::rethrow_exception(Failure); }
        catch (const std::exception& Error) { return Error.what(); }
        catch (...) { return "non-standard exception"; }
    }
    [[nodiscard]] auto MakeSampleIdentity(SampleSeed Seed) -> Sample;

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

    inline auto ProductionSession::Handshake() -> Net::awaitable<void>
    {
        OperationScope Operation(*this);
        const auto Start = std::chrono::steady_clock::now();
        auto Upgrade = Transport::UpgradeNativeTls(
            Transport::NativeTlsRequest{std::static_pointer_cast<Prism::Transmission>(ServerCarrier_),
                ServerContext_, std::chrono::seconds(30), Prism::Testing::MakeTransportBytes()});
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
            throw std::runtime_error("H6a UpgradeNativeTls handshake failed: " +
                std::string(TlsResult.Failure.Native.message()) + "; client=" + ClientError.message());
        Encrypted_ = std::move(TlsResult.Transport);
        EncryptedOwner_ = std::dynamic_pointer_cast<Transport::Encrypted>(Encrypted_);
        if (!EncryptedOwner_)
            throw std::runtime_error("H6a upgrade did not return Encrypted");
        const auto& Next = EncryptedOwner_->Stream().next_layer();
        PreviewPresent_ = dynamic_cast<Transport::PreviewTransport*>(&Next.Transmission()) != nullptr;
        if (!PreviewPresent_)
            throw std::runtime_error("H6a production root is missing PreviewTransport");
        Metadata_ = Cost::InspectTls(Client_->native_handle());
        if (!Metadata_.PeerVerified)
            throw std::runtime_error("H6a raw TLS client did not verify its peer");
        if (TlsSessionReused())
            throw std::runtime_error("H6a TLS session unexpectedly reused");
    }

    inline auto ProductionSession::PrepareArm() -> Net::awaitable<void>
    {
        OperationScope Operation(*this);
        if (Arm_ != ArmKind::AttachedPreview)
            co_return;
        AttachedSession_ = co_await Transport::RelaySession::Open(Encrypted_, Executor_);
        if (!AttachedSession_)
            throw std::runtime_error("H6a RelaySession::Open failed");
        if (!AttachedSession_->HasTls())
            throw std::runtime_error("H6a RelaySession did not reserve a TLS stream");
        if (!(co_await AttachedSession_->ActivateTls()))
            throw std::runtime_error("H6a TLS activation failed");
        Lifetime_ = std::make_shared<Transport::ConnectionLifetime>(Executor_);
        const auto Prepared = AttachedSession_->PrepareStream(Lifetime_);
        if (!Prepared)
            throw std::runtime_error("H6a RelaySession::PrepareStream failed");
        auto Committed = AttachedSession_->CommitStream();
        if (!Committed)
            throw std::runtime_error("H6a RelaySession::CommitStream failed");
        Attached_ = std::move(*Committed);
        AttachedCommitted_ = Attached_ != nullptr && AttachedSession_->HasTls();
        if (!AttachedCommitted_)
            throw std::runtime_error("H6a RelaySession did not commit AttachedTlsByteStream");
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

    inline auto ProductionSession::FillWriteBuffer(std::size_t Offset, std::size_t Bytes) noexcept -> void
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
        co_return TransferObservation{
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuStart != 0 && CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0};
    }

    inline auto ProductionSession::Warmup() -> Net::awaitable<void>
    {
        const auto Start = std::chrono::steady_clock::now();
        Counters = {};
        co_await Transfer({WarmupBytes, false, false}, Counters);
        WarmupNs_ = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - Start)
                .count());
    }

    inline auto ProductionSession::CorrectnessPass() -> Net::awaitable<void>
    {
        Counters = {};
        co_await Transfer({256U * 1024U, false, true}, Counters);
    }

    inline auto ProductionSession::Measure(TransferCounters& Counters) -> Net::awaitable<TransferObservation>
    {
        co_return co_await Transfer({PayloadBytes, true, false}, Counters);
    }

    inline auto ProductionSession::IsSettled() const noexcept -> bool
    {
        if (!EncryptedOwner_ || !ServerCarrier_)
            return false;
        const auto Stream = EncryptedOwner_->StreamOwner();
        const auto Activity = EncryptedOwner_->Prism::Transmission::Activity();
        const auto* Io = dynamic_cast<const Transport::Detail::IoActivity*>(Activity.get());
        const auto CarrierReady = AttachedCommitted_
            ? AttachedSession_ && AttachedSession_->HasTls() && AttachedSession_->HasPendingRetirement()
            : Io && Io->IsIdle();
        const bool DirectReady = AttachedCommitted_ && Attached_
            ? true : !ServerCarrier_->HasActiveDirectOperation();
        return Stream && CarrierReady && Stream->IsIdle() && Operations_ == 0U && DirectReady;
    }

    inline auto ProductionSession::Settle() -> Net::awaitable<void>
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
        std::exception_ptr Current) const noexcept -> void
    {
        if (!Failure)
            Failure = std::move(Current);
    }

    inline auto ProductionSession::RequestCancellation() noexcept -> void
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

    inline auto MakeSampleIdentity(SampleSeed Seed) -> Sample
    {
        Sample Result;
        Result.Arm = ArmName(Seed.Arm);
        Result.Kind = Seed.Arm;
        Result.BlockId = Seed.BlockId;
        Result.Position = Seed.Position;
        Result.Repeat = Seed.Repeat;
        Result.SessionId = Seed.SessionId;
        Result.RequestBytes = Seed.Arm == ArmKind::AsioFacade ? LogicalBlockBytes : ProductionRequestBytes;
        Result.ShapeMixed = true;
        return Result;
    }

} // namespace Prism::Test::H6aProductionAdapter
