/** @file TlsPathCostRawAsioTest.cpp @brief T75c raw Asio 与 TlsStream Asio facade 的同进程 ABBA 对照。 */
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../Core/Resources.hpp"
#include "TlsPathCostRawAsioSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    namespace Cost = Prism::Test::TlsPathCost;
    namespace Harness = Prism::Test::TlsPathCostRawAsio;
    using Net::experimental::awaitable_operators::operator&&;
    using Net::experimental::awaitable_operators::operator||;
    using Harness::ArmKind;
    using Harness::BlockRecord;
    using Harness::Sample;
    using Harness::SuiteIdentity;
    using Harness::SuiteResult;
    using Harness::TransferCounters;
    using Harness::TransferObservation;
    using Harness::TransferPlan;
    using Harness::TransferRequest;
    using Harness::TransferSome;

    constexpr std::string_view BuiltTestSha{T75C_RAW_ASIO_TEST_SHA256};
    constexpr std::string_view BuiltSupportSha{T75C_RAW_ASIO_SUPPORT_SHA256};

    auto WaitActivityReturned(const std::shared_ptr<Prism::Contract::CarrierActivity>& Activity,
        const char* Label) -> Net::awaitable<void>
    {
        auto* Io = dynamic_cast<Transport::Detail::IoActivity*>(Activity.get());
        if (!Io)
            throw std::runtime_error(std::string("T75c activity is not IoActivity: ") + Label);
        for (std::size_t Attempt = 0; Attempt < 16U; ++Attempt)
        {
            if (co_await Io->WaitReturned())
                co_return;
            co_await Net::post(Io->Executor(), Net::use_awaitable);
        }
        throw std::runtime_error(std::string("T75c activity did not return: ") + Label);
    }

    class RawAsioSession final
    {
    public:
        using Stream = Net::ssl::stream<Net::ip::tcp::socket>;

        RawAsioSession(const Net::any_io_executor Executor, Cost::TlsContexts& Contexts,
            const std::size_t SessionId)
            : Executor_(Executor), SessionId_(SessionId)
        {
            auto Pair = Cost::ConnectLoopback(Executor_);
            const auto ServerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Server);
            const auto PeerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Peer);
            SocketOptions_ = Cost::DescribeSocketOptions(ServerOptions, PeerOptions);
            Server_ = std::make_shared<Stream>(std::move(Pair.Server), Contexts.Server);
            Peer_ = std::make_shared<Stream>(std::move(Pair.Peer), Contexts.Client);
            if (SSL_set1_host(Peer_->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure raw Asio TLS hostname");
        }

        RawAsioSession(const RawAsioSession&) = delete;
        auto operator=(const RawAsioSession&) -> RawAsioSession& = delete;

        ~RawAsioSession()
        {
            if (Server_)
            {
                boost::system::error_code Error;
                Server_->next_layer().close(Error);
            }
            if (Peer_)
            {
                boost::system::error_code Error;
                Peer_->next_layer().close(Error);
            }
        }

        [[nodiscard]] auto SessionId() const noexcept -> std::size_t
        {
            return SessionId_;
        }
        [[nodiscard]] auto Metadata() const noexcept -> const Cost::TlsMetadata&
        {
            return Metadata_;
        }
        [[nodiscard]] auto SocketOptions() const noexcept -> const std::string&
        {
            return SocketOptions_;
        }

        [[nodiscard]] auto Handshake() -> Net::awaitable<void>
        {
            co_await (Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            Metadata_ = Cost::InspectTls(Peer_->native_handle());
            if (!Metadata_.PeerVerified)
                throw std::runtime_error("raw Asio TLS client did not verify its peer");
        }

        [[nodiscard]] auto Transfer(const TransferRequest Request, TransferCounters& Counters)
            -> Net::awaitable<TransferObservation>
        {
            auto Observation = co_await TransferSome(Harness::TransferStreams{*Server_, *Peer_},
                TransferPlan{Request, "RawAsioSsl"}, Counters);
            co_return Observation;
        }

        [[nodiscard]] auto Settle() -> Net::awaitable<void>
        {
            co_await Net::post(Executor_, Net::use_awaitable);
        }

        [[nodiscard]] auto Finish() -> Net::awaitable<void>
        {
            std::exception_ptr Failure;
            auto Timer = std::make_shared<Net::steady_timer>(Executor_);
            Timer->expires_after(std::chrono::seconds(5));
            auto Shutdown = [this]() -> Net::awaitable<void>
            {
                co_await (
                    Server_->async_shutdown(Net::use_awaitable) && Peer_->async_shutdown(Net::use_awaitable));
            };
            auto Timeout = [this, Timer]() -> Net::awaitable<void>
            {
                const auto [Error] = co_await Timer->async_wait(Net::as_tuple(Net::use_awaitable));
                if (Error)
                    co_return;
                boost::system::error_code Ignore;
                Server_->next_layer().close(Ignore);
                Peer_->next_layer().close(Ignore);
                throw std::runtime_error("raw Asio shutdown timed out");
            };
            try
            {
                co_await (Shutdown() || Timeout());
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
            (void)Timer->cancel();
            boost::system::error_code Error;
            Server_->next_layer().close(Error);
            Peer_->next_layer().close(Error);
            if (Failure)
                std::rethrow_exception(Failure);
        }

    private:
        Net::any_io_executor Executor_;
        std::size_t SessionId_{0};
        std::shared_ptr<Stream> Server_;
        std::shared_ptr<Stream> Peer_;
        Cost::TlsMetadata Metadata_;
        std::string SocketOptions_;
    };

    class TlsFacadeSession final
    {
    public:
        TlsFacadeSession(const Net::any_io_executor Executor, Cost::TlsContexts& Contexts,
            const std::size_t SessionId)
            : Executor_(Executor), SessionId_(SessionId)
        {
            auto Pair = Cost::ConnectLoopback(Executor_);
            const auto ServerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Server);
            const auto PeerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Peer);
            SocketOptions_ = Cost::DescribeSocketOptions(ServerOptions, PeerOptions);
            ServerCarrier_ = std::make_shared<Transport::Reliable>(std::move(Pair.Server));
            PeerCarrier_ = std::make_shared<Transport::Reliable>(std::move(Pair.Peer));
            Peer_ =
                std::make_shared<Transport::TlsStream>(Transport::Connector(PeerCarrier_), Contexts.Client);
            Server_ =
                std::make_shared<Transport::TlsStream>(Transport::Connector(ServerCarrier_), Contexts.Server);
            if (SSL_set1_host(Peer_->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure TlsStream Asio hostname");
        }

        TlsFacadeSession(const TlsFacadeSession&) = delete;
        auto operator=(const TlsFacadeSession&) -> TlsFacadeSession& = delete;

        [[nodiscard]] auto SessionId() const noexcept -> std::size_t
        {
            return SessionId_;
        }
        [[nodiscard]] auto Metadata() const noexcept -> const Cost::TlsMetadata&
        {
            return Metadata_;
        }
        [[nodiscard]] auto SocketOptions() const noexcept -> const std::string&
        {
            return SocketOptions_;
        }

        [[nodiscard]] auto Handshake() -> Net::awaitable<void>
        {
            co_await (Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            Metadata_ = Cost::InspectTls(Peer_->native_handle());
            if (!Metadata_.PeerVerified)
                throw std::runtime_error("TlsStream Asio facade client did not verify its peer");
        }

        [[nodiscard]] auto Transfer(const TransferRequest Request, TransferCounters& Counters)
            -> Net::awaitable<TransferObservation>
        {
            auto Observation = co_await TransferSome(Harness::TransferStreams{*Server_, *Peer_},
                TransferPlan{Request, "TlsStreamAsioFacadeMixed"}, Counters);
            co_return Observation;
        }

        [[nodiscard]] auto Settle() -> Net::awaitable<void>
        {
            co_await WaitActivityReturned(Server_->Activity(), "server TLS");
            co_await WaitActivityReturned(Peer_->Activity(), "peer TLS");
            for (std::size_t Attempt = 0; Attempt < 8U; ++Attempt)
            {
                co_await Net::post(Executor_, Net::use_awaitable);
                if (IsSettled())
                    co_return;
            }
            throw std::runtime_error("TlsStreamAsioFacadeMixed left TLS/direct activity active");
        }

        [[nodiscard]] auto Finish() -> Net::awaitable<void>
        {
            std::exception_ptr Failure;
            const auto Record = [&Failure](const std::exception_ptr& Error)
            {
                if (!Failure && Error)
                    Failure = Error;
            };
            try
            {
                const auto Shutdown = co_await Server_->WriteShutdownRelay();
                if (!Shutdown)
                    throw std::runtime_error("TlsStreamAsioFacadeMixed server shutdown failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
            try
            {
                const auto Shutdown = co_await Peer_->WriteShutdownRelay();
                if (!Shutdown)
                    throw std::runtime_error("TlsStreamAsioFacadeMixed peer shutdown failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
            for (const auto& Stream : {Server_, Peer_})
            {
                try
                {
                    const auto Drained = co_await Stream->Activity()->Drain();
                    if (!Drained)
                        throw std::runtime_error("TlsStreamAsioFacadeMixed activity drain failed");
                }
                catch (...)
                {
                    Record(std::current_exception());
                }
            }
            Server_.reset();
            Peer_.reset();
            for (const auto& Carrier : {ServerCarrier_, PeerCarrier_})
            {
                try
                {
                    const auto Receipt = co_await Prism::Testing::CloseFixture(Carrier);
                    if (!Receipt.Succeeded())
                        throw std::runtime_error("TlsStreamAsioFacadeMixed Reliable close failed");
                }
                catch (...)
                {
                    Record(std::current_exception());
                }
            }
            if (Failure)
                std::rethrow_exception(Failure);
        }

    private:
        [[nodiscard]] auto IsSettled() const noexcept -> bool
        {
            return Server_ && Peer_ && ServerCarrier_ && PeerCarrier_ && Server_->IsIdle() &&
                Peer_->IsIdle() && !ServerCarrier_->HasActiveDirectOperation() &&
                !PeerCarrier_->HasActiveDirectOperation();
        }

        Net::any_io_executor Executor_;
        std::size_t SessionId_{0};
        std::shared_ptr<Transport::Reliable> ServerCarrier_;
        std::shared_ptr<Transport::Reliable> PeerCarrier_;
        std::shared_ptr<Transport::TlsStream> Server_;
        std::shared_ptr<Transport::TlsStream> Peer_;
        Cost::TlsMetadata Metadata_;
        std::string SocketOptions_;
    };

    struct BlockRun final
    {
        BlockRecord Record;
        std::vector<Sample> Samples;
        std::string Failure;
    };

    struct SessionSet final
    {
        RawAsioSession& Raw;
        TlsFacadeSession& Tls;
    };

    struct BlockPlan final
    {
        Net::any_io_executor Executor;
        Cost::TlsContexts& Contexts;
        std::size_t BlockId{0};
        const std::vector<ArmKind>& Order;
        std::array<std::size_t, 2>& Repeats;
        std::vector<std::size_t>& SeenSessions;
    };

    [[nodiscard]] auto IsFreshPair(const BlockRecord& Record, const std::vector<std::size_t>& Seen) -> bool
    {
        if (Record.RawSessionId == 0 || Record.TlsSessionId == 0 ||
            Record.RawSessionId == Record.TlsSessionId)
            return false;
        return std::find(Seen.begin(), Seen.end(), Record.RawSessionId) == Seen.end() &&
            std::find(Seen.begin(), Seen.end(), Record.TlsSessionId) == Seen.end();
    }

    [[nodiscard]] auto PrepareSessions(BlockRun& Result, SessionSet Sessions, const BlockPlan& Plan)
        -> Net::awaitable<void>
    {
        const auto RawHandshakeStart = std::chrono::steady_clock::now();
        co_await Sessions.Raw.Handshake();
        Result.Record.RawHandshakeNs =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - RawHandshakeStart)
                    .count());
        const auto TlsHandshakeStart = std::chrono::steady_clock::now();
        co_await Sessions.Tls.Handshake();
        Result.Record.TlsHandshakeNs =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - TlsHandshakeStart)
                    .count());
        Result.Record.HandshakeNs = Result.Record.RawHandshakeNs + Result.Record.TlsHandshakeNs;

        TransferCounters RawWarmupCounters;
        const auto RawWarmupStart = std::chrono::steady_clock::now();
        const auto RawWarmup =
            co_await Sessions.Raw.Transfer({Cost::WarmupBytes, true, false}, RawWarmupCounters);
        co_await Sessions.Raw.Settle();
        Result.Record.RawWarmupNs =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - RawWarmupStart)
                    .count());
        Result.Record.RawWarmupBytes = RawWarmupCounters.Bytes;
        Result.Samples.push_back(Harness::MakeSample({
            .Arm = ArmKind::RawAsioSsl,
            .Phase = "warmup",
            .BlockId = Plan.BlockId,
            .SessionId = Result.Record.RawSessionId,
            .SessionReuse = 1U,
            .Counters = RawWarmupCounters,
            .Observation = RawWarmup,
            .Metadata = Sessions.Raw.Metadata(),
            .SocketOptions = Sessions.Raw.SocketOptions(),
            .Settled = true,
            .Valid = RawWarmupCounters.Bytes == Cost::WarmupBytes,
        }));

        TransferCounters TlsWarmupCounters;
        const auto TlsWarmupStart = std::chrono::steady_clock::now();
        const auto TlsWarmup =
            co_await Sessions.Tls.Transfer({Cost::WarmupBytes, true, false}, TlsWarmupCounters);
        co_await Sessions.Tls.Settle();
        Result.Record.TlsWarmupNs =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - TlsWarmupStart)
                    .count());
        Result.Record.TlsWarmupBytes = TlsWarmupCounters.Bytes;
        Result.Samples.push_back(Harness::MakeSample({
            .Arm = ArmKind::TlsStreamAsioFacade,
            .Phase = "warmup",
            .BlockId = Plan.BlockId,
            .SessionId = Result.Record.TlsSessionId,
            .SessionReuse = 1U,
            .Counters = TlsWarmupCounters,
            .Observation = TlsWarmup,
            .Metadata = Sessions.Tls.Metadata(),
            .SocketOptions = Sessions.Tls.SocketOptions(),
            .Settled = true,
            .Valid = TlsWarmupCounters.Bytes == Cost::WarmupBytes,
        }));
    }

    [[nodiscard]] auto RunMeasured(BlockRun& Result, SessionSet Sessions, const BlockPlan& Plan)
        -> Net::awaitable<void>
    {
        std::array<std::size_t, 2> Uses{1U, 1U};
        for (std::size_t Position = 0; Position < 4U; ++Position)
        {
            const auto Kind = Plan.Order[Plan.BlockId * 4U + Position];
            const auto SessionReuse = ++Uses[Harness::ArmIndex(Kind)];
            TransferCounters Counters;
            TransferObservation Observation;
            try
            {
                if (Kind == ArmKind::RawAsioSsl)
                {
                    Observation = co_await Sessions.Raw.Transfer({Cost::PayloadBytes, false, true}, Counters);
                    co_await Sessions.Raw.Settle();
                }
                else
                {
                    Observation = co_await Sessions.Tls.Transfer({Cost::PayloadBytes, false, true}, Counters);
                    co_await Sessions.Tls.Settle();
                }
                Harness::SampleSpec Spec;
                Spec.Arm = Kind;
                Spec.Phase = "measured";
                Spec.BlockId = Plan.BlockId;
                Spec.Position = Position;
                Spec.PairIndex = Position / 2U;
                Spec.Repeat = Plan.Repeats[Harness::ArmIndex(Kind)]++;
                Spec.OrderIndex = Plan.BlockId * 4U + Position;
                Spec.SessionId =
                    Kind == ArmKind::RawAsioSsl ? Result.Record.RawSessionId : Result.Record.TlsSessionId;
                Spec.SessionReuse = SessionReuse;
                Spec.Counters = Counters;
                Spec.Observation = Observation;
                Spec.Metadata =
                    Kind == ArmKind::RawAsioSsl ? Sessions.Raw.Metadata() : Sessions.Tls.Metadata();
                Spec.SocketOptions =
                    Kind == ArmKind::RawAsioSsl ? Sessions.Raw.SocketOptions() : Sessions.Tls.SocketOptions();
                Spec.Settled = true;
                Spec.Valid =
                    Harness::IsMeasurementValid(Counters, {Observation, Spec.Metadata, Spec.SocketOptions});
                Result.Samples.push_back(Harness::MakeSample(Spec));
            }
            catch (...)
            {
                Result.Failure = Harness::ExceptionText(std::current_exception());
                break;
            }
        }
    }

    [[nodiscard]] auto CloseSessions(BlockRun& Result, RawAsioSession* Raw, TlsFacadeSession* Tls)
        -> Net::awaitable<void>
    {
        if (Raw)
        {
            const auto CloseStart = std::chrono::steady_clock::now();
            try
            {
                co_await Raw->Finish();
            }
            catch (...)
            {
                if (Result.Failure.empty())
                    Result.Failure = "raw close: " + Harness::ExceptionText(std::current_exception());
            }
            Result.Record.RawCloseNs =
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - CloseStart)
                        .count());
        }
        if (Tls)
        {
            const auto CloseStart = std::chrono::steady_clock::now();
            try
            {
                co_await Tls->Finish();
            }
            catch (...)
            {
                if (Result.Failure.empty())
                    Result.Failure = "facade close: " + Harness::ExceptionText(std::current_exception());
            }
            Result.Record.TlsCloseNs =
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - CloseStart)
                        .count());
        }
        Result.Record.CloseNs = Result.Record.RawCloseNs + Result.Record.TlsCloseNs;
    }

    auto FinalizeBlock(BlockRun& Result) -> void
    {
        Result.Record.MeasuredSamples = 0;
        Result.Record.ValidSamples = 0;
        for (const auto& Item : Result.Samples)
        {
            if (Item.Phase != "measured")
                continue;
            ++Result.Record.MeasuredSamples;
            if (Item.Valid)
                ++Result.Record.ValidSamples;
        }
        Result.Record.Failure = Result.Failure;
        Result.Record.Completed = Result.Failure.empty() && Result.Record.FreshPair &&
            Result.Record.RawWarmupBytes == Cost::WarmupBytes &&
            Result.Record.TlsWarmupBytes == Cost::WarmupBytes && Result.Record.MeasuredSamples == 4U &&
            Result.Record.ValidSamples == 4U;
    }

    [[nodiscard]] auto RunBlock(BlockPlan Plan) -> Net::awaitable<BlockRun>
    {
        BlockRun Result;
        Result.Record.BlockId = Plan.BlockId;
        std::unique_ptr<RawAsioSession> Raw;
        std::unique_ptr<TlsFacadeSession> Tls;
        try
        {
            Raw = std::make_unique<RawAsioSession>(Plan.Executor, Plan.Contexts, Plan.BlockId * 2U + 1U);
            Tls = std::make_unique<TlsFacadeSession>(Plan.Executor, Plan.Contexts, Plan.BlockId * 2U + 2U);
            Result.Record.RawSessionId = Raw->SessionId();
            Result.Record.TlsSessionId = Tls->SessionId();
            Result.Record.FreshPair = IsFreshPair(Result.Record, Plan.SeenSessions);
            if (!Result.Record.FreshPair)
                throw std::runtime_error("session pair was not fresh in this block");
            Plan.SeenSessions.push_back(Result.Record.RawSessionId);
            Plan.SeenSessions.push_back(Result.Record.TlsSessionId);
            co_await PrepareSessions(Result, SessionSet{*Raw, *Tls}, Plan);
            co_await RunMeasured(Result, SessionSet{*Raw, *Tls}, Plan);
        }
        catch (...)
        {
            Result.Failure = Harness::ExceptionText(std::current_exception());
        }
        co_await CloseSessions(Result, Raw.get(), Tls.get());
        FinalizeBlock(Result);
        co_return Result;
    }

    auto FinalizeSuite(SuiteResult& Result) -> void
    {
        std::array<std::size_t, 2> Valid{};
        for (const auto& Item : Result.Samples)
            if (Item.Phase == "measured" && Item.Valid)
                ++Valid[Harness::ArmIndex(Item.Arm)];
        bool BlocksComplete = true;
        bool WarmupsComplete = true;
        for (const auto& Block : Result.Blocks)
        {
            BlocksComplete = BlocksComplete && Block.Completed;
            WarmupsComplete = WarmupsComplete && Block.RawWarmupBytes == Cost::WarmupBytes &&
                Block.TlsWarmupBytes == Cost::WarmupBytes;
        }
        Result.Completed = Result.Failure.empty() && Result.Blocks.size() == Harness::AbbaBlocks &&
            BlocksComplete && WarmupsComplete && Result.Samples.size() == Harness::AbbaBlocks * 6U &&
            Valid[0] == Harness::SamplesPerArm && Valid[1] == Harness::SamplesPerArm;
    }

    struct SuiteInput final
    {
        std::shared_ptr<SuiteResult> Result;
        Cost::TlsContexts& Contexts;
        Net::any_io_executor Executor;
        std::vector<ArmKind> Order;
    };

    auto RunSuite(SuiteInput Input) -> Net::awaitable<void>
    {
        std::array<std::size_t, 2> Repeats{};
        std::vector<std::size_t> SeenSessions;
        try
        {
            for (std::size_t Block = 0; Block < Harness::AbbaBlocks; ++Block)
            {
                auto Run = co_await RunBlock(
                    BlockPlan{Input.Executor, Input.Contexts, Block, Input.Order, Repeats, SeenSessions});
                for (auto& Item : Run.Samples)
                    Input.Result->Samples.push_back(std::move(Item));
                Input.Result->Blocks.push_back(Run.Record);
                if (!Run.Failure.empty())
                {
                    Input.Result->Failure = Run.Failure;
                    break;
                }
            }
        }
        catch (...)
        {
            Input.Result->Failure = Harness::ExceptionText(std::current_exception());
        }
        FinalizeSuite(*Input.Result);
    }

    auto CheckCompiledIdentity(const SuiteIdentity& Identity) -> std::string
    {
        const auto SourceNow = Harness::FileSha256(
            std::filesystem::path{PRISM_TEST_REPO_ROOT} / std::string{Harness::SourcePath});
        const auto SupportNow = Harness::FileSha256(
            std::filesystem::path{PRISM_TEST_REPO_ROOT} / std::string{Harness::SupportPath});
        if (SourceNow != Identity.SourceSha)
            return "compiled test source hash differs from current source";
        if (SupportNow != Identity.SupportSha)
            return "compiled support hash differs from current support";
        return {};
    }

    auto CheckIdentitySafely(const SuiteIdentity& Identity) -> std::string
    {
        try
        {
            return CheckCompiledIdentity(Identity);
        }
        catch (...)
        {
            return "identity check failed: " + Harness::ExceptionText(std::current_exception());
        }
    }

    auto WritePreflightFailure(Harness::JsonlOutput& Jsonl, const SuiteIdentity& Identity,
        SuiteResult& Result) -> void
    {
        if (Result.Failure.empty())
            Result.Failure = "preflight failed";
        Jsonl.WriteSuite(Identity, Result);
        Jsonl.WriteFailure(Identity, Result, Result.Failure);
        Jsonl.Flush();
    }

    auto WriteRunEvidence(Harness::JsonlOutput& Jsonl, const SuiteIdentity& Identity, SuiteResult& Result)
        -> void
    {
        if (!Result.Completed && Result.Failure.empty())
            Result.Failure = "incomplete suite";
        Jsonl.WriteSuite(Identity, Result);
        for (const auto& Block : Result.Blocks)
            Jsonl.WriteBlock(Block);
        for (const auto& Item : Result.Samples)
            Jsonl.WriteSample(Item);
        if (!Result.Failure.empty())
        {
            Jsonl.WriteFailure(Identity, Result, Result.Failure);
            Jsonl.Flush();
        }
        if (!Result.Completed || !Result.Failure.empty())
        {
            Jsonl.Flush();
            return;
        }
        try
        {
            Jsonl.WriteSummary(
                Harness::SummaryRequest{Identity, ArmKind::RawAsioSsl, Result.Samples, Result.Blocks});
            Jsonl.WriteSummary(Harness::SummaryRequest{Identity, ArmKind::TlsStreamAsioFacade, Result.Samples,
                Result.Blocks});
        }
        catch (...)
        {
            const auto SummaryFailure = Harness::ExceptionText(std::current_exception());
            Result.Failure =
                Result.Failure.empty() ? SummaryFailure : Result.Failure + "; summary: " + SummaryFailure;
            Jsonl.WriteFailure(Identity, Result, Result.Failure);
            Jsonl.Flush();
            return;
        }
        Jsonl.Flush();
    }
} // namespace

TEST(TlsPathCostRawAsioPerf, SameProcessFreshSessionPairs)
{
    ASSERT_TRUE(Harness::ClearDiagnosticEnvironment());
    auto Output = Harness::OutputDirectory();
    Output += ".run-" + std::to_string(Harness::ProcessId()) + "-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    try
    {
        Harness::RequireFreshOutputDirectory(Output);
    }
    catch (const std::exception& Error)
    {
        FAIL() << Error.what();
        return;
    }
    const auto Order = Harness::BuildOrder(Harness::AbbaBlocks);
    SuiteIdentity Identity;
    Identity.SourceSha = std::string{BuiltTestSha};
    Identity.SupportSha = std::string{BuiltSupportSha};
    Identity.ExeSha = Harness::FileSha256(Harness::ExecutablePath());
    Identity.Pid = Harness::ProcessId();
    const auto Affinity = Harness::ReadAffinity();
    Identity.AffinityMask = Affinity.Mask;
    Identity.ProcessorCount = Affinity.ProcessorCount;
    Identity.Order = Harness::OrderText(Order);
    Identity.Blocks = Harness::AbbaBlocks;
    Identity.SamplesPerArm = Harness::SamplesPerArm;

    auto Result = std::make_shared<SuiteResult>();
    const auto IdentityFailure = CheckIdentitySafely(Identity);
    Result->IdentityPreflightOk = IdentityFailure.empty();
    if (!IdentityFailure.empty())
    {
        Result->Failure = IdentityFailure;
        Harness::JsonlOutput Jsonl(Output);
        WritePreflightFailure(Jsonl, Identity, *Result);
        FAIL() << IdentityFailure;
        return;
    }

    Cost::TlsContexts Contexts;
    Net::io_context Context;
    const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
    auto Deadline = std::make_shared<Net::steady_timer>(Strand);
    Deadline->expires_after(Harness::ArmDeadline);
    Deadline->async_wait(
        [Result, &Context](const boost::system::error_code Error)
        {
            if (Error || Result->Completed || Result->Finished)
                return;
            Result->TimedOut = true;
            if (Result->Failure.empty())
                Result->Failure = "raw Asio suite timed out";
            Context.stop();
        });
    Net::co_spawn(Strand, RunSuite(SuiteInput{Result, Contexts, Strand, Order}),
        [Result, Deadline](const std::exception_ptr& Error)
        {
            if (Error && Result->Failure.empty())
                Result->Failure = Harness::ExceptionText(Error);
            Result->Finished = true;
            (void)Deadline->cancel();
        });
    Context.run();
    if (Result->TimedOut && Result->Failure.empty())
        Result->Failure = "raw Asio suite timed out";
    if (!Result->Finished && Result->Failure.empty())
        Result->Failure = "raw Asio suite did not finish";
    const auto PostflightFailure = CheckIdentitySafely(Identity);
    Result->IdentityPostflightOk = PostflightFailure.empty();
    if (!PostflightFailure.empty())
        Result->Failure = Result->Failure.empty() ? PostflightFailure
                                                  : Result->Failure + "; postflight: " + PostflightFailure;
    Result->Completed = Result->Completed && Result->IdentityPreflightOk && Result->IdentityPostflightOk &&
        Result->Finished && !Result->TimedOut && Result->Failure.empty();

    Harness::JsonlOutput Jsonl(Output);
    WriteRunEvidence(Jsonl, Identity, *Result);

    EXPECT_TRUE(Result->Finished) << Result->Failure;
    EXPECT_FALSE(Result->TimedOut) << Result->Failure;
    EXPECT_TRUE(Result->Failure.empty()) << Result->Failure;
    EXPECT_TRUE(Result->Completed) << Result->Failure;
    EXPECT_EQ(Result->Blocks.size(), Harness::AbbaBlocks);
    EXPECT_EQ(Result->Samples.size(), Harness::AbbaBlocks * 6U);
    for (std::size_t Block = 0; Block < Result->Blocks.size(); ++Block)
    {
        EXPECT_TRUE(Result->Blocks[Block].FreshPair);
        EXPECT_TRUE(Result->Blocks[Block].Completed) << Result->Blocks[Block].Failure;
        EXPECT_EQ(Result->Blocks[Block].MeasuredSamples, 4U);
        EXPECT_EQ(Result->Blocks[Block].ValidSamples, 4U);
    }
}
