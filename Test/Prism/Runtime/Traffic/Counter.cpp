/**
 * @file Counter.cpp
 * @brief 流量统计聚合、容量及会话回执。
 */

#include <gtest/gtest.h>
#include <TestSupport/Prism/ProvBind.hpp>
#include <TestSupport/Fixtures/StreamFact.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>

#include <array>
#include <chrono>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Memory/PoolModels.hpp>
#include <Prism/Net/Dialer/Stream.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/SessCtrl.hpp>
#include <Prism/Runtime/TrafficCnt.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::SharedIoCarrier;

    using Prism::Testing::RunCoro; // 公共样板（见 <TestSupport/Fixtures/RunHelp.hpp>）

    using Net::experimental::awaitable_operators::operator&&;
    constexpr std::string_view Greeting{"\x05\x01\x00", 3};

    /** @brief 回显完整数据，接到 EOF 后关闭本端写向。 */
    auto EchoUpstream(SharedIoCarrier Peer)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 4096> Buffer{};
        for (;;)
        {
            const auto Read = co_await Peer->ReadSome(Buffer);
            if (Read.Bytes != 0)
            {
                const auto Write = co_await Peer->WriteExact(std::span(Buffer).first(Read.Bytes));
                EXPECT_EQ(Write.Bytes, Read.Bytes);
                if (Write.Failure.Failed())
                {
                    EXPECT_TRUE(Peer->Close());
                    co_return;
                }
            }
            if (Read.Failure.Code == Prism::Fault::Code::Eof)
            {
                EXPECT_TRUE((co_await Peer->WriteShutdown()).has_value());
                co_return;
            }
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                ADD_FAILURE() << "unexpected echo read result";
                EXPECT_TRUE(Peer->Close());
                co_return;
            }
        }
    }

    /** @brief 建立会话两端各自成对的内存载体。 */
    auto MakePair(Net::io_context& Io)
        -> std::pair<SharedIoCarrier, SharedIoCarrier>
    {
        auto [First, Second] = MakeMemoryPair(Io.get_executor());
        return {std::make_shared<MemStream>(std::move(First)),
                std::make_shared<MemStream>(std::move(Second))};
    }

    /**
     * @brief 完成集成测试的认证和 typed stream data-plane 装配。
     */
    auto RunSessionAcceptOutcome(Prism::SharedAuthenticator Authenticator,
                                 Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Input.Inbound)};
        [[maybe_unused]] auto Metadata = std::move(Input.Metadata);
        Plane.Target.Route = Prism::Network::RouteKind::Forward;
        auto Credential = Prism::Account::Credential::Password("pw");
        auto Authentication = Authenticator->Authenticate(
            Prism::AuthenticationRequest{.Identity = "alice", .Credential = Credential.View(), .Rate = {}});
        if (!Authentication)
        {
            co_return std::unexpected(Authentication.error());
        }
        Plane.AccountId = Authentication->AccountId();
        Plane.Identity = std::string(Authentication->Identity());
        Plane.DisplayIdentity = std::string(Authentication->DisplayIdentity());
        Plane.AccountLease = std::move(*Authentication);
        Plane.ProtocolAuthenticated = true;
        co_return Plane;
    }

    /** @brief 通过半关闭完成一次往返，验证首包和 EOF。 */
    auto ExchangeTraffic(SharedIoCarrier Client)
        -> Net::awaitable<void>
    {
        const auto Payload = std::as_bytes(std::span(Greeting));
        const auto Written = co_await Client->WriteExact(Payload);
        EXPECT_EQ(Written.Bytes, Payload.size());
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_TRUE((co_await Client->WriteShutdown()).has_value());
        std::array<std::byte, Greeting.size()> Buffer{};
        const auto Read = co_await Client->ReadExact(Buffer);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Buffer.data()), Buffer.size()), Greeting);
        std::array<std::byte, 1> End{};
        const auto Eof = co_await Client->ReadSome(End);
        EXPECT_EQ(Eof.Bytes, 0U);
        EXPECT_EQ(Eof.Failure.Code, Prism::Fault::Code::Eof);
    }

    /** @brief 等待真实会话和回显两向退出，再关闭测试持有的对端。 */
    auto RunTrafficSession(Prism::Runtime::Session& Session,
                           std::pair<SharedIoCarrier, SharedIoCarrier> Client,
                           std::pair<SharedIoCarrier, SharedIoCarrier> Upstream)
        -> Net::awaitable<void>
    {
        const auto Result = co_await (Session.Run(Client.second) && EchoUpstream(Upstream.second) &&
                                      ExchangeTraffic(Client.first));
        EXPECT_TRUE(Result.Succeeded());
        EXPECT_TRUE(Session.IsDrained());
        EXPECT_FALSE(Client.second->IsOpen());
        EXPECT_FALSE(Upstream.first->IsOpen());
        for (auto& Peer : {Client.first, Upstream.second})
        {
            EXPECT_TRUE(Peer->Close());
            EXPECT_TRUE((co_await Peer->Activity()->Drain()).has_value());
        }
    }

    TEST(TrafficCounter, AggregateByNumericAccount)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt counter({.Process = Prism::ProcessId{1},
                                                .Generation = Prism::GenerationId{1},
                                                .Workers = 1,
                                                .MaxCounterEntries = 256},
                                               ControlIo.get_executor());
        counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{0},
                        .Account = Prism::AccountId{1},
                        .Up = 10,
                        .Down = 20});
        counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{0},
                        .Account = Prism::AccountId{1},
                        .Up = 5,
                        .Down = 7});
        counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{0},
                        .Account = Prism::AccountId{2},
                        .Up = 100,
                        .Down = 1});
        counter.Flush();

        const auto a = counter.Value(Prism::Statistics::Scope::Account, 1);
        EXPECT_EQ(a.UpBytes, 15);
        EXPECT_EQ(a.DownBytes, 27);
        const auto b = counter.Value(Prism::Statistics::Scope::Account, 2);
        EXPECT_EQ(b.UpBytes, 100);
        EXPECT_EQ(b.DownBytes, 1);
        EXPECT_EQ(counter.Accepted(), 3U);
        EXPECT_EQ(counter.ConsumedObservations(), 3U);
    }

    TEST(TrafficCounter, AcceptsMultipleNumericAccountsWithinCounterCapacity)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt counter({.Process = Prism::ProcessId{1},
                                                .Generation = Prism::GenerationId{1},
                                                .Workers = 1,
                                                .MaxCounterEntries = 32},
                                               ControlIo.get_executor());
        counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{0},
                        .Account = Prism::AccountId{1},
                        .Up = 10,
                        .Down = 20});
        counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{0},
                        .Account = Prism::AccountId{2},
                        .Up = 30,
                        .Down = 40});
        counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{0},
                        .Account = Prism::AccountId{1},
                        .Up = 1,
                        .Down = 2});
        counter.Flush();

        EXPECT_EQ(counter.Value(Prism::Statistics::Scope::Account, 1).UpBytes, 11u);
        EXPECT_EQ(counter.Value(Prism::Statistics::Scope::Account, 2).UpBytes, 30u);
        EXPECT_EQ(counter.Dropped(), 0U);
    }

    TEST(TrafficCounter, UnknownNumericAccountIsZero)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt counter({.Process = Prism::ProcessId{1},
                                                .Generation = Prism::GenerationId{1},
                                                .Workers = 1,
                                                .MaxCounterEntries = 256},
                                               ControlIo.get_executor());
        const auto e = counter.Value(Prism::Statistics::Scope::Account, 99);
        EXPECT_EQ(e.UpBytes, 0);
        EXPECT_EQ(e.DownBytes, 0);
        EXPECT_EQ(counter.Accepted(), 0U);
    }

    TEST(TrafficCounter, SessionRelayReportsTraffic)
    {
        Net::io_context ioc;
        auto Client = MakePair(ioc);
        auto Upstream = MakePair(ioc);

        auto CounterOwner = std::make_shared<Prism::Runtime::TrafficCnt>(
            Prism::Runtime::TrafficCnt::Options{.Process = Prism::ProcessId{1},
                                                    .Generation = Prism::GenerationId{1},
                                                    .Workers = 1,
                                                    .MaxCounterEntries = 256},
            ioc.get_executor());
        auto& counter = *CounterOwner;
        Prism::Runtime::SessionOptions opts;
        auto Control = std::make_shared<Prism::Runtime::SessCtrl>();
        Control->SetIdentity(Prism::Lifecycle::TaskIdentity{.TaskId = Prism::TaskId{1},
                                                            .SessionId = Prism::SessionId{1},
                                                            .WorkerId = Prism::WorkerId{1},
                                                            .Generation = Prism::GenerationId{1}});
        opts.Control = Control;
        auto Authenticator = Prism::Testing::ProviderAccount(Prism::Testing::ProviderAccountInput{
                                                                 Prism::AccountId{1U},
                                                                 Prism::Account::Credential::Password("pw"),
                                                                 "alice",
                                                                 "alice",
                                                                 {}})
                                 ->Authenticator;
        opts.Services->Traffic = CounterOwner;
        opts.Services->Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8U});
        opts.Services->RelayIdleTimeout = std::chrono::milliseconds(0);
        opts.Services->AcceptProtocol = std::make_shared<Prism::Testing::StreamFact>(
            [Authenticator](Prism::Contract::StreamAcceptInput Input)
            { return RunSessionAcceptOutcome(std::move(Authenticator), std::move(Input)); });
        opts.Services->Dial = [Outbound = Upstream.first](const Prism::Network::Target&)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
        { co_return Prism::Network::DialStream{Outbound}; };
        Prism::Runtime::Session Session(opts);

        RunCoro(ioc, RunTrafficSession(Session, std::move(Client), std::move(Upstream)));

        counter.Flush();
        const auto a = counter.Value(Prism::Statistics::Scope::Session, 1);
        EXPECT_EQ(a.UpBytes, Greeting.size());
        EXPECT_EQ(a.DownBytes, Greeting.size());
        EXPECT_GE(counter.Accepted(), 3U);
        EXPECT_EQ(a.Events, 1U);
    }

    TEST(TrafficCounter, ScopedNumericBytesHaveOneControlOwner)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{9}, .Generation = Prism::GenerationId{3}, .Workers = 2},
            ControlIo.get_executor());
        Counter.Report({.Generation = Prism::GenerationId{3},
                        .Worker = Prism::WorkerId{2},
                        .Session = Prism::SessionId{23},
                        .Stream = Prism::StreamId{31},
                        .Task = Prism::TaskId{47},
                        .Account = Prism::AccountId{11},
                        .Up = 37,
                        .Down = 41});
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 0U);
        Counter.Flush();
        const std::array Owners{std::pair{Prism::Statistics::Scope::Process, 9U},
                                std::pair{Prism::Statistics::Scope::Worker, 2U},
                                std::pair{Prism::Statistics::Scope::Account, 11U},
                                std::pair{Prism::Statistics::Scope::Session, 23U},
                                std::pair{Prism::Statistics::Scope::Task, 47U}};
        for (const auto& [Scope, Id] : Owners)
        {
            const auto Value = Counter.Value(Scope, Id);
            EXPECT_EQ(Value.UpBytes, 37U);
            EXPECT_EQ(Value.DownBytes, 41U);
            EXPECT_EQ(Value.Events, 1U);
        }
        EXPECT_EQ(Counter.StreamValue(Prism::SessionId{23}, Prism::StreamId{31}).UpBytes, 37U);
        EXPECT_EQ(Counter.StreamValue(Prism::SessionId{23}, Prism::StreamId{31}).Events, 1U);
        const auto Snapshot = Counter.Value(Prism::Statistics::Scope::Account, 11);
        Counter.Report({.Generation = Prism::GenerationId{3}, .Account = Prism::AccountId{11}, .Up = 13});
        Counter.Flush();
        EXPECT_EQ(Snapshot.UpBytes, 37U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 50U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Worker, 1).UpBytes, 0U);
    }

    TEST(TrafficCounter, QueueFullDropsBelongToTheirActualWorker)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{1}, .Workers = 2},
            ControlIo.get_executor());
        for (std::size_t Index = 0; Index < 769U; ++Index)
            Counter.Report({.Generation = Prism::GenerationId{1},
                            .Worker = Prism::WorkerId{1},
                            .Account = Prism::AccountId{11},
                            .Up = 3,
                            .Down = 5,
                            .Kind = Prism::Foundation::TrafficEventKind::Bytes});
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{2},
                        .Account = Prism::AccountId{12},
                        .Up = 7,
                        .Down = 11,
                        .Kind = Prism::Foundation::TrafficEventKind::Bytes});
        EXPECT_EQ(Counter.Accepted(), 769U);
        EXPECT_EQ(Counter.Dropped(), 1U);
        EXPECT_EQ(Counter.Dropped(Prism::WorkerId{1}), 1U);
        EXPECT_EQ(Counter.Dropped(Prism::WorkerId{2}), 0U);
        Counter.Flush();
        EXPECT_EQ(Counter.ConsumedObservations(), 769U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 2304U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 12).DownBytes, 11U);
        Counter.Flush();
        EXPECT_EQ(Counter.ConsumedObservations(), 769U);
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 13,
                        .Kind = Prism::Foundation::TrafficEventKind::Bytes});
        Counter.Flush();
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 2317U);
    }

    TEST(TrafficCounter, CompletedLaneSurvivesBulkEventSaturation)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{1}, .Workers = 1},
            ControlIo.get_executor());
        for (std::size_t Index = 0; Index < 768U; ++Index)
            Counter.Report({.Generation = Prism::GenerationId{1},
                            .Worker = Prism::WorkerId{1},
                            .Account = Prism::AccountId{11},
                            .Up = 1,
                            .Kind = Prism::Foundation::TrafficEventKind::Bytes});
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Session = Prism::SessionId{31},
                        .Account = Prism::AccountId{12},
                        .Up = 7,
                        .Down = 11,
                        .Kind = Prism::Foundation::TrafficEventKind::Completed});

        EXPECT_EQ(Counter.Accepted(), 769U);
        EXPECT_EQ(Counter.TerminalDropped(), 0U);
        Counter.Flush();
        const auto Completed = Counter.Value(Prism::Statistics::Scope::Session, 31);
        EXPECT_EQ(Completed.UpBytes, 7U);
        EXPECT_EQ(Completed.DownBytes, 11U);
        EXPECT_EQ(Completed.Events, 1U);
    }

    TEST(TrafficCounter, CompletedLaneDropIsObservable)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{1}, .Workers = 1},
            ControlIo.get_executor());
        for (std::size_t Index = 0; Index < 257U; ++Index)
            Counter.Report({.Generation = Prism::GenerationId{1},
                            .Worker = Prism::WorkerId{1},
                            .Account = Prism::AccountId{11},
                            .Kind = Prism::Foundation::TrafficEventKind::Completed});

        EXPECT_EQ(Counter.Accepted(), 256U);
        EXPECT_EQ(Counter.Dropped(), 1U);
        EXPECT_EQ(Counter.TerminalDropped(), 1U);
        EXPECT_EQ(Counter.TerminalDropped(Prism::WorkerId{1}), 1U);
        Counter.Flush();
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).Events, 256U);
    }

    TEST(TrafficCounter, SameWireStreamIdInDifferentRootsHasDistinctTraffic)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{1}, .Workers = 1},
            ControlIo.get_executor());
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Session = Prism::SessionId{23},
                        .Stream = Prism::StreamId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 37,
                        .Down = 41});
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Session = Prism::SessionId{24},
                        .Stream = Prism::StreamId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 13,
                        .Down = 17});
        Counter.Flush();
        EXPECT_EQ(Counter.StreamValue(Prism::SessionId{23}, Prism::StreamId{1}).UpBytes, 37U);
        EXPECT_EQ(Counter.StreamValue(Prism::SessionId{24}, Prism::StreamId{1}).DownBytes, 17U);
        EXPECT_EQ(Counter.StreamValue(Prism::SessionId{25}, Prism::StreamId{1}).Events, 0U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 50U);
    }

    TEST(TrafficCounter, SharedWorkerQueueSupportsRealConcurrentProducersWithoutLoss)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{1}, .Workers = 1},
            ControlIo.get_executor());
        std::array<std::thread, 4> Producers;
        for (std::size_t Producer = 0; Producer < Producers.size(); ++Producer)
        {
            Producers[Producer] = std::thread(
                [&Counter, Producer]
                {
                    for (std::size_t Index = 0; Index < 150U; ++Index)
                        Counter.Report({.Generation = Prism::GenerationId{1},
                                        .Worker = Prism::WorkerId{1},
                                        .Account = Prism::AccountId{Producer + 1U},
                                        .Up = 3,
                                        .Down = 5,
                                        .Kind = Prism::Foundation::TrafficEventKind::Bytes});
                });
        }
        for (auto& Producer : Producers)
            Producer.join();
        EXPECT_EQ(Counter.Accepted(), 600U);
        EXPECT_EQ(Counter.Dropped(), 0U);
        Counter.Finish();
        EXPECT_EQ(Counter.ConsumedObservations(), 600U);
        for (std::uint64_t Account = 1; Account <= 4U; ++Account)
        {
            EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, Account).UpBytes, 450U);
            EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, Account).DownBytes, 750U);
        }
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Worker, 1).UpBytes, 1800U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Process, 1).DownBytes, 3000U);
    }

    TEST(TrafficCounter, CapacityFailureRejectsWholeEventAndCountsItOnce)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter({.Process = Prism::ProcessId{1},
                                                .Generation = Prism::GenerationId{1},
                                                .Workers = 1,
                                                .MaxCounterEntries = 8},
                                               ControlIo.get_executor());
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 37,
                        .Down = 41});
        Counter.Flush();
        EXPECT_EQ(Counter.Accepted(), 1U);
        EXPECT_EQ(Counter.ConsumedObservations(), 1U);
        EXPECT_EQ(Counter.Dropped(), 0U);
        EXPECT_EQ(Counter.AggregationFailures(), 1U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Process, 1).UpBytes, 0U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Worker, 1).DownBytes, 0U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).Events, 0U);
        Counter.Flush();
        EXPECT_EQ(Counter.AggregationFailures(), 1U);
        Counter.Report(
            {.Generation = Prism::GenerationId{1}, .Account = Prism::AccountId{11}, .Up = 13, .Down = 17});
        Counter.Flush();
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 13U);
        EXPECT_EQ(Counter.AggregationFailures(), 1U);
    }

    TEST(TrafficCounter, StaleEpochAndUnassignedWorkerCannotPolluteCounters)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{3}, .Workers = 1},
            ControlIo.get_executor());
        Counter.Report({.Generation = Prism::GenerationId{2},
                        .Worker = Prism::WorkerId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 37});
        Counter.Report({.Generation = Prism::GenerationId{3},
                        .Worker = Prism::WorkerId{2},
                        .Account = Prism::AccountId{11},
                        .Up = 41});
        Counter.Flush();
        EXPECT_EQ(Counter.Accepted(), 0U);
        EXPECT_EQ(Counter.ConsumedObservations(), 0U);
        EXPECT_EQ(Counter.Dropped(), 2U);
        EXPECT_EQ(Counter.Dropped(Prism::WorkerId{1}), 1U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 0U);
    }

    TEST(TrafficCounter, FinishIsFinalExactlyOnceAndLateReportsAreObservableDrops)
    {
        Net::io_context ControlIo;
        Prism::Runtime::TrafficCnt Counter(
            {.Process = Prism::ProcessId{1}, .Generation = Prism::GenerationId{1}, .Workers = 1},
            ControlIo.get_executor());
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 37,
                        .Down = 41});
        Counter.Finish();
        Counter.Finish();
        Counter.Report({.Generation = Prism::GenerationId{1},
                        .Worker = Prism::WorkerId{1},
                        .Account = Prism::AccountId{11},
                        .Up = 13,
                        .Down = 17});
        Counter.Finish();
        EXPECT_TRUE(Counter.IsSealed());
        EXPECT_EQ(Counter.Accepted(), 1U);
        EXPECT_EQ(Counter.ConsumedObservations(), 1U);
        EXPECT_EQ(Counter.Dropped(), 1U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).UpBytes, 37U);
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Account, 11).Events, 1U);
    }

} // namespace
