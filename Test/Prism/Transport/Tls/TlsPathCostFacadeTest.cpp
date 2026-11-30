/** @file TlsPathCostFacadeTest.cpp @brief T74 在同一 TlsStream 上比较 relay API 与 Asio facade 的 TLS 成本。 */
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "../Core/Resources.hpp"
#include "TlsPathCostFacadeSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    namespace Cost = Prism::Test::TlsPathCost;
    namespace Harness = Prism::Test::TlsPathCostFacade;
    using Net::experimental::awaitable_operators::operator&&;
    using Harness::ArmDeadline;
    using Harness::ArmName;
    using Harness::AwaitReadSome;
    using Harness::AwaitWriteSome;
    using Harness::BuildOrder;
    using Harness::EnsureOutputDirectory;
    using Harness::ExceptionText;
    using Harness::ExecutablePath;
    using Harness::FacadeKind;
    using Harness::FacadeName;
    using Harness::FacadeSample;
    using Harness::FacadeState;
    using Harness::FacadeSupportPath;
    using Harness::FileSha256;
    using Harness::FullCheckEveryChunks;
    using Harness::GetAbbaBlocks;
    using Harness::Jsonl;
    using Harness::LedgerPath;
    using Harness::OrderText;
    using Harness::ReadWitness;
    using Harness::RunRequest;
    using Harness::SetEnvironment;
    using Harness::SuiteIdentity;
    using Harness::SupportPath;
    using Harness::TransferCounters;
    using Harness::TransferObservation;
    using Harness::TransferRequest;
    using Harness::Witness;

    constexpr auto WitnessDeadline = std::chrono::seconds(60);

    /** @brief 任何异常路径都清除逐操作诊断环境，避免 measured session 继承诊断文件。 */
    struct DiagnosticEnvironmentGuard final
    {
        ~DiagnosticEnvironmentGuard()
        {
            (void)Cost::ClearMeasurementEnvironment();
        }
    };

    /**
     * @brief 等待 TlsEngine 已受理操作真实返回，但不 Seal；Drain 会封止后续 arm。
     * @details IoActivity::Drain 在 Src/Prism/Transport/IoActivity.cpp:481 调 Seal，故同一 session
     *          的逐臂结算只能使用公开的 WaitReturned + post + IsIdle/active-token 检查。
     */
    auto WaitActivityReturned(const std::shared_ptr<Prism::Contract::CarrierActivity>& Activity,
        const char* Label) -> Net::awaitable<void>
    {
        auto* Io = dynamic_cast<Prism::Transport::Detail::IoActivity*>(Activity.get());
        if (!Io)
            throw std::runtime_error(std::string("T74 activity is not IoActivity: ") + Label);
        for (std::size_t Attempt = 0; Attempt < 16U; ++Attempt)
        {
            if (co_await Io->WaitReturned())
                co_return;
            co_await Net::post(Io->Executor(), Net::use_awaitable);
        }
        throw std::runtime_error(std::string("T74 activity did not return: ") + Label);
    }

    class FacadeSession final
    {
    public:
        FacadeSession(Net::any_io_executor Executor, Cost::TlsContexts& Contexts)
            : Executor_(std::move(Executor))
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
                throw std::runtime_error("could not configure Prism TLS hostname");
        }

        FacadeSession(const FacadeSession&) = delete;
        auto operator=(const FacadeSession&) -> FacadeSession& = delete;

        [[nodiscard]] auto Handshake() -> Net::awaitable<void>
        {
            co_await (Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            Metadata_ = Cost::InspectTls(Peer_->native_handle());
            if (!Metadata_.PeerVerified)
                throw std::runtime_error("T74 TLS client did not verify its peer");
        }

        [[nodiscard]] auto Transfer(const TransferRequest Request, TransferCounters& Counters)
            -> Net::awaitable<TransferObservation>
        {
            const auto& Writer = Request.Reverse ? Peer_ : Server_;
            const auto& Reader = Request.Reverse ? Server_ : Peer_;
            auto Chunk = Cost::MakeChunkTemplate(0x74A1ULL);
            auto Expected = Chunk;
            std::vector<std::byte> Received(Cost::WriteBytes);
            auto Write = [&]() -> Net::awaitable<void>
            {
                for (std::size_t Offset = 0; Offset < Request.Bytes; Offset += Cost::WriteBytes)
                {
                    Cost::SetChunkOffset(Chunk, Offset);
                    std::size_t Written = 0;
                    while (Written != Chunk.size())
                    {
                        const auto Remaining = Chunk.size() - Written;
                        std::size_t Count = 0;
                        ++Counters.WriteAttempts;
                        if (Request.Kind == FacadeKind::RelayApi)
                        {
                            const auto Part = co_await Writer->WriteRelay(
                                std::span<const std::byte>(Chunk.data() + Written, Remaining));
                            if (Part.Failure.Failed() || Part.Bytes == 0)
                                throw std::runtime_error("RelayApi WriteRelay failed");
                            Count = Part.Bytes;
                        }
                        else
                        {
                            const auto [Error, Bytes] = co_await AwaitWriteSome(Writer,
                                std::span<const std::byte>(Chunk.data() + Written, Remaining),
                                Net::as_tuple(Net::use_awaitable));
                            if (Error || Bytes == 0)
                                throw std::runtime_error("AsioFacade WriteSome failed");
                            Count = Bytes;
                        }
                        if (Count > Remaining)
                            throw std::runtime_error("T74 write returned more than requested");
                        if (Count < Remaining)
                            ++Counters.WritePartials;
                        Written += Count;
                    }
                    ++Counters.LogicalChunks;
                }
            };
            auto Read = [&]() -> Net::awaitable<void>
            {
                for (std::size_t Offset = 0; Offset < Request.Bytes; Offset += Cost::WriteBytes)
                {
                    std::size_t ReadBytes = 0;
                    while (ReadBytes != Received.size())
                    {
                        const auto Remaining = Received.size() - ReadBytes;
                        std::size_t Count = 0;
                        ++Counters.ReadAttempts;
                        if (Request.Kind == FacadeKind::RelayApi)
                        {
                            const auto Part = co_await Reader->ReadRelay(
                                std::span<std::byte>(Received.data() + ReadBytes, Remaining));
                            if (Part.Failure.Failed() || Part.Bytes == 0)
                                throw std::runtime_error("RelayApi ReadRelay failed");
                            Count = Part.Bytes;
                        }
                        else
                        {
                            const auto [Error, Bytes] = co_await AwaitReadSome(Reader,
                                std::span<std::byte>(Received.data() + ReadBytes, Remaining),
                                Net::as_tuple(Net::use_awaitable));
                            if (Error || Bytes == 0)
                                throw std::runtime_error("AsioFacade ReadSome failed");
                            Count = Bytes;
                        }
                        if (Count > Remaining)
                            throw std::runtime_error("T74 read returned more than requested");
                        if (Count < Remaining)
                            ++Counters.ReadPartials;
                        ReadBytes += Count;
                    }
                    if (Request.FullVerify || (Offset / Cost::WriteBytes) % FullCheckEveryChunks == 0)
                    {
                        Cost::SetChunkOffset(Expected, Offset);
                        if (!Cost::MatchesChunk(Expected, Received))
                            throw std::runtime_error("T74 peer plaintext mismatch");
                    }
                    else if (!Cost::MatchesChunkHeader(Received, Offset))
                    {
                        throw std::runtime_error("T74 peer offset mismatch");
                    }
                    Counters.Bytes += Cost::WriteBytes;
                }
            };
            if (!Request.Timed)
            {
                co_await (Write() && Read());
                co_return TransferObservation{};
            }
            const auto CpuStart = Cost::ProcessCpuNanoseconds();
            const auto WallStart = std::chrono::steady_clock::now();
            co_await (Write() && Read());
            const auto WallEnd = std::chrono::steady_clock::now();
            const auto CpuEnd = Cost::ProcessCpuNanoseconds();
            const auto CpuDelta = CpuStart != 0 && CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0;
            co_return TransferObservation{
                static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
                CpuDelta};
        }

        /**
         * @brief 确认本 arm 的 TLS engine 与叶 direct operation 都已退栈。
         * @details 不调用 Activity()->Drain()：Drain 会 Seal IoActivity，后续 arm 将无法再预约。
         */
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
            throw std::runtime_error("T74 facade arm left TLS/direct activity active");
        }

        [[nodiscard]] auto Finish() -> Net::awaitable<void>
        {
            std::exception_ptr Failure;
            const auto Record = [&Failure](std::exception_ptr Error)
            {
                if (!Failure && Error)
                    Failure = std::move(Error);
            };
            if (Server_)
            {
                try
                {
                    const auto Result = co_await Server_->WriteShutdownRelay();
                    if (!Result)
                        throw std::runtime_error("T74 server shutdown failed");
                }
                catch (...)
                {
                    Record(std::current_exception());
                }
            }
            if (Peer_)
            {
                try
                {
                    const auto Result = co_await Peer_->WriteShutdownRelay();
                    if (!Result)
                        throw std::runtime_error("T74 peer shutdown failed");
                }
                catch (...)
                {
                    Record(std::current_exception());
                }
            }
            if (Server_)
            {
                try
                {
                    const auto Result = co_await Server_->Activity()->Drain();
                    if (!Result)
                        throw std::runtime_error("T74 server Activity drain failed");
                }
                catch (...)
                {
                    Record(std::current_exception());
                }
            }
            if (Peer_)
            {
                try
                {
                    const auto Result = co_await Peer_->Activity()->Drain();
                    if (!Result)
                        throw std::runtime_error("T74 peer Activity drain failed");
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
                if (!Carrier)
                    continue;
                try
                {
                    const auto Receipt = co_await Prism::Testing::CloseFixture(Carrier);
                    if (!Receipt.Succeeded())
                        throw std::runtime_error("T74 Reliable close/drain failed");
                }
                catch (...)
                {
                    Record(std::current_exception());
                }
            }
            if (Failure)
                std::rethrow_exception(Failure);
        }

        [[nodiscard]] auto Metadata() const noexcept -> const Cost::TlsMetadata&
        {
            return Metadata_;
        }

        [[nodiscard]] auto SocketOptions() const noexcept -> const std::string&
        {
            return SocketOptions_;
        }

    private:
        [[nodiscard]] auto IsSettled() const noexcept -> bool
        {
            return Server_ && Peer_ && ServerCarrier_ && PeerCarrier_ && Server_->IsIdle() &&
                Peer_->IsIdle() && !ServerCarrier_->HasActiveDirectOperation() &&
                !PeerCarrier_->HasActiveDirectOperation();
        }

        Net::any_io_executor Executor_;
        std::shared_ptr<Transport::Reliable> ServerCarrier_;
        std::shared_ptr<Transport::Reliable> PeerCarrier_;
        std::shared_ptr<Transport::TlsStream> Server_;
        std::shared_ptr<Transport::TlsStream> Peer_;
        Cost::TlsMetadata Metadata_;
        std::string SocketOptions_;
    };

    auto RunMeasuredSession(const std::shared_ptr<FacadeState> State, Cost::TlsContexts& Contexts,
        const Net::any_io_executor Executor, const RunRequest Request) -> Net::awaitable<void>
    {
        std::unique_ptr<FacadeSession> Session;
        std::exception_ptr Failure;
        try
        {
            Session = std::make_unique<FacadeSession>(Executor, Contexts);
            co_await Session->Handshake();
            State->Metadata = Session->Metadata();
            State->SocketOptions = Session->SocketOptions();
            for (const auto Kind : {FacadeKind::RelayApi, FacadeKind::AsioFacade})
            {
                TransferCounters Counters;
                const auto Observation =
                    co_await Session->Transfer({Kind, Cost::WarmupBytes, true, true}, Counters);
                co_await Session->Settle();
                if (Counters.Bytes != Cost::WarmupBytes ||
                    Counters.LogicalChunks != Cost::WarmupBytes / Cost::WriteBytes)
                    throw std::runtime_error("T74 warmup byte count mismatch");
                const auto Arm = Kind == FacadeKind::RelayApi ? Request.RelayArm : Request.AsioArm;
                State->Samples.push_back({Arm, FacadeName(Kind), "warmup", 0, 0, 0, 0, 0, Observation.WallNs,
                    Observation.CpuNs, Counters.Bytes, Counters.LogicalChunks, Counters.WriteAttempts,
                    Counters.WritePartials, Counters.ReadAttempts, Counters.ReadPartials, true, true, {}});
            }
            std::array<std::size_t, 2> Repeats{};
            for (std::size_t OrderIndex = 0; OrderIndex < Request.Order.size(); ++OrderIndex)
            {
                const auto Kind = Request.Order[OrderIndex];
                TransferCounters Counters;
                const auto Arm = Kind == FacadeKind::RelayApi ? Request.RelayArm : Request.AsioArm;
                const auto Position = OrderIndex % 4U;
                FacadeSample Sample{Arm, FacadeName(Kind), "measured", OrderIndex, OrderIndex / 4U, Position,
                    Position / 2U, Repeats[static_cast<std::size_t>(Kind)]++, 0, 0, 0, 0, 0, 0, 0, 0, false,
                    false, {}};
                try
                {
                    const auto Observation =
                        co_await Session->Transfer({Kind, Cost::PayloadBytes, false, true}, Counters);
                    co_await Session->Settle();
                    Sample.Settled = true;
                    Sample.WallNs = Observation.WallNs;
                    Sample.CpuNs = Observation.CpuNs;
                    Sample.Bytes = Counters.Bytes;
                    Sample.LogicalChunks = Counters.LogicalChunks;
                    Sample.WriteAttempts = Counters.WriteAttempts;
                    Sample.WritePartials = Counters.WritePartials;
                    Sample.ReadAttempts = Counters.ReadAttempts;
                    Sample.ReadPartials = Counters.ReadPartials;
                    Sample.Valid = Observation.WallNs != 0 && Observation.CpuNs != 0 &&
                        Counters.Bytes == Cost::PayloadBytes &&
                        Counters.LogicalChunks == Cost::PayloadBytes / Cost::WriteBytes &&
                        Counters.WriteAttempts >= Counters.LogicalChunks &&
                        Counters.ReadAttempts >= Counters.LogicalChunks;
                    if (!Sample.Valid)
                        Sample.Failure = "invalid wall/cpu/bytes/chunk/attempt count";
                }
                catch (...)
                {
                    Sample.Failure = ExceptionText(std::current_exception());
                }
                State->Samples.push_back(std::move(Sample));
                if (!State->Samples.back().Valid)
                {
                    Failure = std::make_exception_ptr(
                        std::runtime_error("T74 measured sample invalid: " + State->Samples.back().Failure));
                    break;
                }
            }
            if (!Failure)
            {
                for (const auto Kind : {FacadeKind::RelayApi, FacadeKind::AsioFacade})
                {
                    TransferCounters Counters;
                    (void)co_await Session->Transfer({Kind, Cost::WarmupBytes, true, false}, Counters);
                    co_await Session->Settle();
                    if (Counters.Bytes != Cost::WarmupBytes)
                        throw std::runtime_error("T74 correctness pass byte count mismatch");
                    TransferCounters Reverse;
                    (void)co_await Session->Transfer({Kind, Cost::WarmupBytes, true, false, true}, Reverse);
                    co_await Session->Settle();
                    if (Reverse.Bytes != Cost::WarmupBytes)
                        throw std::runtime_error("T74 reverse correctness pass byte count mismatch");
                }
                State->CorrectnessPassed = true;
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        if (Session)
        {
            try
            {
                co_await Session->Finish();
            }
            catch (...)
            {
                if (!Failure)
                    Failure = std::current_exception();
            }
        }
        if (Failure && !State->Failure)
            State->Failure = Failure;
        State->Completed = !State->Failure && State->CorrectnessPassed && !State->TimedOut;
    }

    auto RunMeasured(const std::shared_ptr<FacadeState> State, Cost::TlsContexts& Contexts,
        const RunRequest Request) -> void
    {
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        auto Deadline = std::make_shared<Net::steady_timer>(Strand);
        Deadline->expires_after(ArmDeadline);
        Deadline->async_wait(
            [State, &Context](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                Context.stop();
            });
        Net::co_spawn(Strand, RunMeasuredSession(State, Contexts, Strand, std::move(Request)),
            [State, Deadline](std::exception_ptr Failure)
            {
                if (Failure && !State->Failure)
                    State->Failure = std::move(Failure);
                State->Finished = true;
                (void)Deadline->cancel();
            });
        Context.run();
        if (State->TimedOut && !State->Failure)
            State->Failure = std::make_exception_ptr(std::runtime_error("T74 measured session timed out"));
        if (!State->Finished && !State->Failure)
            State->Failure =
                std::make_exception_ptr(std::runtime_error("T74 measured session did not finish"));
    }

    auto RunWitnessSession(const std::shared_ptr<FacadeState> State, Cost::TlsContexts& Contexts,
        const Net::any_io_executor Executor, const FacadeKind Kind) -> Net::awaitable<void>
    {
        std::unique_ptr<FacadeSession> Session;
        std::exception_ptr Failure;
        try
        {
            Session = std::make_unique<FacadeSession>(Executor, Contexts);
            co_await Session->Handshake();
            TransferCounters Forward;
            (void)co_await Session->Transfer({Kind, Cost::WarmupBytes, true, false, false}, Forward);
            co_await Session->Settle();
            TransferCounters Reverse;
            (void)co_await Session->Transfer({Kind, Cost::WarmupBytes, true, false, true}, Reverse);
            co_await Session->Settle();
            if (Forward.Bytes != Cost::WarmupBytes || Reverse.Bytes != Cost::WarmupBytes)
                throw std::runtime_error("T74 witness transfer byte count mismatch");
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        if (Session)
        {
            try
            {
                co_await Session->Finish();
            }
            catch (...)
            {
                if (!Failure)
                    Failure = std::current_exception();
            }
        }
        if (Failure && !State->Failure)
            State->Failure = Failure;
    }

    [[nodiscard]] auto RunWitness(Cost::TlsContexts& Contexts, const std::filesystem::path& Path,
        const FacadeKind Kind) -> Witness
    {
        std::error_code Error;
        std::filesystem::remove(Path, Error);
        if (Error)
        {
            Witness Result;
            Result.Detail = "could not remove stale witness file";
            return Result;
        }
        if (!SetEnvironment("PRISM_TLS_LEAF_DIAGNOSTICS", Path.generic_string()))
        {
            Witness Result;
            Result.Detail = "could not set leaf diagnostic environment";
            return Result;
        }
        [[maybe_unused]] DiagnosticEnvironmentGuard Guard;
        auto State = std::make_shared<FacadeState>();
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        auto Deadline = std::make_shared<Net::steady_timer>(Strand);
        Deadline->expires_after(WitnessDeadline);
        Deadline->async_wait(
            [State, &Context](const boost::system::error_code WaitError)
            {
                if (WaitError)
                    return;
                State->TimedOut = true;
                if (!State->Failure)
                    State->Failure =
                        std::make_exception_ptr(std::runtime_error("T74 witness session timed out"));
                Context.stop();
            });
        std::exception_ptr RunFailure;
        try
        {
            Net::co_spawn(Strand, RunWitnessSession(State, Contexts, Strand, Kind),
                [State, Deadline](std::exception_ptr Failure)
                {
                    if (Failure && !State->Failure)
                        State->Failure = std::move(Failure);
                    State->Finished = true;
                    (void)Deadline->cancel();
                });
            Context.run();
        }
        catch (...)
        {
            RunFailure = std::current_exception();
        }
        const auto Cleared = Cost::ClearMeasurementEnvironment();
        auto Result = ReadWitness(Path);
        if (RunFailure && !State->Failure)
            State->Failure = RunFailure;
        if (!Cleared)
            Result.Detail = "could not clear leaf diagnostic environment; " + Result.Detail;
        if (!State->Finished && !State->Failure)
            State->Failure =
                std::make_exception_ptr(std::runtime_error("T74 witness session did not finish"));
        if (State->TimedOut && !State->Failure)
            State->Failure = std::make_exception_ptr(std::runtime_error("T74 witness session timed out"));
        if (State->Failure)
            Result.Detail = ExceptionText(State->Failure) + "; " + Result.Detail;
        Result.Confirmed = Result.Confirmed && Cleared && !State->TimedOut && !State->Failure;
        return Result;
    }
} // namespace

TEST(TlsPathCostFacadePerf, SameReliableRelayApiVsAsioFacade)
{
    ASSERT_TRUE(Cost::ClearMeasurementEnvironment());
    const auto Output = Cost::OutputDirectory();
    ASSERT_NO_THROW(EnsureOutputDirectory(Output));
    auto AbbaBlocks = std::size_t{0};
    ASSERT_NO_THROW(AbbaBlocks = GetAbbaBlocks());
    const auto Order = BuildOrder(AbbaBlocks);
    SuiteIdentity Identity;
    Identity.SourceSha = FileSha256(std::filesystem::path{PRISM_TEST_REPO_ROOT} / std::string{LedgerPath});
    Identity.SupportSha = FileSha256(std::filesystem::path{PRISM_TEST_REPO_ROOT} / std::string{SupportPath});
    Identity.FacadeSupportSha =
        FileSha256(std::filesystem::path{PRISM_TEST_REPO_ROOT} / std::string{FacadeSupportPath});
    Identity.ExeSha = FileSha256(ExecutablePath());
#ifdef _WIN32
    Identity.Pid = static_cast<unsigned long>(::_getpid());
#else
    Identity.Pid = static_cast<unsigned long>(::getpid());
#endif
    Identity.Order = OrderText(Order);
    Identity.AbbaBlocks = AbbaBlocks;
    Identity.SamplesPerArm = AbbaBlocks * 2U;

    Cost::TlsContexts Contexts;
    Jsonl OutputJsonl(Output);
    OutputJsonl.WriteSuite(Identity);
    Witness RelayWitness;
    Witness AsioWitness;
    const auto RelayWitnessPath = Output / "leaf-witness-relay.jsonl";
    const auto AsioWitnessPath = Output / "leaf-witness-asio.jsonl";
    const auto DiagnosticEnvironmentAbsent = []()
    {
        return std::getenv("PRISM_TLS_LEAF_DIAGNOSTICS") == nullptr &&
            std::getenv("PRISM_RELAY_DIAGNOSTICS") == nullptr &&
            std::getenv("PRISM_RELAY_IO_COUNT_FILE") == nullptr;
    };
    try
    {
        RelayWitness = RunWitness(Contexts, RelayWitnessPath, FacadeKind::RelayApi);
    }
    catch (...)
    {
        RelayWitness.Detail = ExceptionText(std::current_exception());
    }
    const auto RelayEnvCleared = Cost::ClearMeasurementEnvironment();
    const auto RelayEnvAbsent = DiagnosticEnvironmentAbsent();
    try
    {
        AsioWitness = RunWitness(Contexts, AsioWitnessPath, FacadeKind::AsioFacade);
    }
    catch (...)
    {
        AsioWitness.Detail = ExceptionText(std::current_exception());
    }
    const auto AsioEnvCleared = Cost::ClearMeasurementEnvironment();
    const auto AsioEnvAbsent = DiagnosticEnvironmentAbsent();
    OutputJsonl.WriteWitness("relay", RelayWitness, RelayWitnessPath);
    OutputJsonl.WriteWitness("asio", AsioWitness, AsioWitnessPath);
    if (!RelayEnvCleared || !AsioEnvCleared || !RelayEnvAbsent || !AsioEnvAbsent)
    {
        OutputJsonl.WriteFailure(Identity, "leaf diagnostic environment cleanup failed");
        OutputJsonl.Flush();
        ASSERT_TRUE(RelayEnvCleared);
        ASSERT_TRUE(AsioEnvCleared);
        ASSERT_TRUE(RelayEnvAbsent);
        ASSERT_TRUE(AsioEnvAbsent);
        return;
    }
    const auto RelayArm = ArmName(FacadeKind::RelayApi, RelayWitness.Confirmed);
    const auto AsioArm = ArmName(FacadeKind::AsioFacade, AsioWitness.Confirmed);
    if (!RelayWitness.Confirmed || !AsioWitness.Confirmed)
    {
        OutputJsonl.WriteFailure(Identity,
            "direct witness failed: relay=" + RelayWitness.Detail + "; asio=" + AsioWitness.Detail);
        OutputJsonl.Flush();
        EXPECT_TRUE(RelayWitness.Confirmed) << RelayWitness.Detail;
        EXPECT_TRUE(AsioWitness.Confirmed) << AsioWitness.Detail;
        return;
    }

    auto State = std::make_shared<FacadeState>();
    try
    {
        RunMeasured(State, Contexts, {Order, RelayArm, AsioArm});
    }
    catch (...)
    {
        if (!State->Failure)
            State->Failure = std::current_exception();
    }
    for (const auto& Sample : State->Samples)
        OutputJsonl.WriteSample(Sample, State->Metadata, State->SocketOptions);
    OutputJsonl.WriteSummary(Identity, *State, RelayArm, RelayWitness.Confirmed,
        "separate-witness-session-per-facade");
    OutputJsonl.WriteSummary(Identity, *State, AsioArm, AsioWitness.Confirmed,
        "separate-witness-session-per-facade");
    OutputJsonl.WriteContrast(Identity, *State, RelayArm, AsioArm);
    if (!State->Completed)
        OutputJsonl.WriteFailure(Identity, ExceptionText(State->Failure));
    OutputJsonl.Flush();

    EXPECT_TRUE(RelayWitness.Confirmed) << RelayWitness.Detail;
    EXPECT_TRUE(AsioWitness.Confirmed) << AsioWitness.Detail;
    EXPECT_TRUE(State->Completed) << ExceptionText(State->Failure);
    EXPECT_TRUE(State->CorrectnessPassed) << ExceptionText(State->Failure);
    const auto ExpectedChunks = Cost::PayloadBytes / Cost::WriteBytes;
    std::size_t RelaySamples = 0;
    std::size_t AsioSamples = 0;
    std::set<std::size_t> OrderIndices;
    std::set<std::pair<std::size_t, std::size_t>> ArmRepeats;
    std::vector<std::array<std::string, 4>> BlockArms(AbbaBlocks);
    for (const auto& Sample : State->Samples)
    {
        if (Sample.Phase == "warmup")
        {
            EXPECT_EQ(Sample.Bytes, Cost::WarmupBytes);
            continue;
        }
        EXPECT_TRUE(Sample.Arm == RelayArm || Sample.Arm == AsioArm) << Sample.Arm;
        if (Sample.Arm == RelayArm)
            ++RelaySamples;
        if (Sample.Arm == AsioArm)
            ++AsioSamples;
        EXPECT_TRUE(OrderIndices.insert(Sample.OrderIndex).second) << Sample.OrderIndex;
        const auto ArmIndex = Sample.Arm == RelayArm ? 0U : 1U;
        EXPECT_TRUE(ArmRepeats.insert({ArmIndex, Sample.Repeat}).second)
            << Sample.Arm << '/' << Sample.Repeat;
        EXPECT_LT(Sample.BlockId, AbbaBlocks);
        EXPECT_LT(Sample.Position, 4U);
        EXPECT_EQ(Sample.PairIndex, Sample.Position / 2U);
        EXPECT_EQ(Sample.BlockId, Sample.OrderIndex / 4U);
        EXPECT_EQ(Sample.Position, Sample.OrderIndex % 4U);
        if (Sample.BlockId < BlockArms.size() && Sample.Position < 4U)
            BlockArms[Sample.BlockId][Sample.Position] = Sample.Arm;
        EXPECT_TRUE(Sample.Settled) << Sample.Arm;
        EXPECT_TRUE(Sample.Valid) << Sample.Arm << ": " << Sample.Failure;
        EXPECT_GT(Sample.WallNs, 0U) << Sample.Arm;
        EXPECT_GT(Sample.CpuNs, 0U) << Sample.Arm;
        EXPECT_EQ(Sample.Bytes, Cost::PayloadBytes) << Sample.Arm;
        EXPECT_EQ(Sample.LogicalChunks, ExpectedChunks) << Sample.Arm;
        EXPECT_GE(Sample.WriteAttempts, Sample.LogicalChunks) << Sample.Arm;
        EXPECT_GE(Sample.ReadAttempts, Sample.LogicalChunks) << Sample.Arm;
        EXPECT_LE(Sample.WritePartials, Sample.WriteAttempts) << Sample.Arm;
        EXPECT_LE(Sample.ReadPartials, Sample.ReadAttempts) << Sample.Arm;
    }
    EXPECT_EQ(RelaySamples, Identity.SamplesPerArm);
    EXPECT_EQ(AsioSamples, Identity.SamplesPerArm);
    for (std::size_t Block = 0; Block < BlockArms.size(); ++Block)
    {
        const auto& Arms = BlockArms[Block];
        const auto& First = Block % 2U == 0U ? RelayArm : AsioArm;
        const auto& Second = Block % 2U == 0U ? AsioArm : RelayArm;
        for (const auto& Arm : Arms)
            EXPECT_FALSE(Arm.empty());
        EXPECT_NE(Arms[0], Arms[1]);
        EXPECT_NE(Arms[2], Arms[3]);
        EXPECT_EQ(Arms[0], Arms[3]);
        EXPECT_EQ(Arms[1], Arms[2]);
        EXPECT_EQ(Arms[0], First);
        EXPECT_EQ(Arms[1], Second);
        EXPECT_EQ(Arms[2], Second);
        EXPECT_EQ(Arms[3], First);
    }
    EXPECT_EQ(OrderIndices.size(), AbbaBlocks * 4U);
    EXPECT_EQ(ArmRepeats.size(), AbbaBlocks * 4U);
    std::array<std::array<std::size_t, 2>, 4> PositionCounts{};
    for (const auto& Arms : BlockArms)
    {
        for (std::size_t Position = 0; Position < Arms.size(); ++Position)
            ++PositionCounts[Position][Arms[Position] == RelayArm ? 0U : 1U];
    }
    for (const auto& Counts : PositionCounts)
    {
        EXPECT_EQ(Counts[0], 2U);
        EXPECT_EQ(Counts[1], 2U);
    }
}
