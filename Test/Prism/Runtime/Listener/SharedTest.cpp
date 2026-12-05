/**
 * @file SharedTest.cpp
 * @brief 验证多个 TCP listener 共享 Registry、全局 quota 与统一关闭顺序。
 */
#include <Prism/Net/Services/DialEgress.hpp>
#include <Prism/Runtime/TcpRes.hpp>

#include <boost/asio/steady_timer.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <utility>

#include "ListenHelp.hpp"

namespace
{
    /** @brief 保存共享资源测试中的两个监听器及借用的运行时。 */
    struct SharedListenerRuntime final
    {
        Net::io_context& Io;
        Prism::Runtime::Process& ProcessValue;
        std::shared_ptr<Prism::Runtime::GenPublish> Publication;
        std::shared_ptr<Prism::Runtime::TcpRes> Resources;
        std::atomic<std::size_t>& FactoryCalls;
        std::shared_ptr<Prism::Runtime::TcpListen> First;
        std::shared_ptr<Prism::Runtime::TcpListen> Second;
    };

    auto WaitForClientClose(Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        std::array<std::byte, 1> Buffer{};
        (void)co_await Inbound->ReadExact(Buffer);
        co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::Canceled));
    }

    /** @brief 为共享资源测试创建会话并记录工厂调用。 */
    struct SharedSessionFactory final
    {
        Prism::Runtime::WorkGroup* Workers{nullptr};
        std::atomic<std::size_t>* FactoryCalls{nullptr};

        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            FactoryCalls->fetch_add(1U, std::memory_order_relaxed);
            Prism::Runtime::SessionOptions Options;
            Options.SourceIp = std::move(Admission.SourceIp);
            Options.Services->Generation = Admission.Generation;
            Options.Services->Bytes =
                RequireWorkerBytePool(Workers, static_cast<std::size_t>(Admission.Worker.Value() - 1U));
            Options.Services->AcceptProtocol = std::make_shared<Prism::Testing::StreamFact>(
                [](Prism::Contract::StreamAcceptInput Input)
                { return WaitForClientClose(std::move(Input.Inbound)); });
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    auto MakeListenerOptions(SharedListenerRuntime& Runtime)
        -> Prism::Runtime::TcpListen::Options
    {
        Prism::Runtime::TcpListen::Options Options;
        Options.Executor = Runtime.Io.get_executor();
        Options.Workers = &Runtime.ProcessValue.Workers();
        Options.Publication = Runtime.Publication;
        Options.Factory = SharedSessionFactory{&Runtime.ProcessValue.Workers(), &Runtime.FactoryCalls};
        Options.Resources = Runtime.Resources;
        return Options;
    }

    auto MakeListeners(SharedListenerRuntime& Runtime)
        -> void
    {
        Runtime.First = std::make_shared<Prism::Runtime::TcpListen>(MakeListenerOptions(Runtime));
        Runtime.Second = std::make_shared<Prism::Runtime::TcpListen>(MakeListenerOptions(Runtime));
    }

    /** @brief 记录两个监听器的启动结果。 */
    struct ListenerStartResult final
    {
        Prism::Fault::Code First{Prism::Fault::Code::GenericError};
        Prism::Fault::Code Second{Prism::Fault::Code::GenericError};
    };

    [[nodiscard]] auto DidStartListeners(const ListenerStartResult& Result) noexcept
        -> bool
    {
        return Result.First == Prism::Fault::Code::Success && Result.Second == Prism::Fault::Code::Success;
    }

    [[nodiscard]] auto HasRequestedCounts(SharedListenerRuntime& Runtime, const std::size_t FactoryCalls,
                                          const std::size_t Sessions) noexcept
        -> bool
    {
        return Runtime.FactoryCalls.load(std::memory_order_acquire) >= FactoryCalls &&
            Runtime.Resources->Registry().Size() >= Sessions;
    }

    auto StartListeners(SharedListenerRuntime& Runtime)
        -> Net::awaitable<ListenerStartResult>
    {
        ListenerStartResult Result;
        Result.First = co_await Runtime.First->Start(Tcp::endpoint(Tcp::v4(), 0));
        if (Result.First != Prism::Fault::Code::Success)
        {
            co_return Result;
        }
        Result.Second = co_await Runtime.Second->Start(Tcp::endpoint(Tcp::v4(), 0));
        co_return Result;
    }

    auto WaitForCounts(SharedListenerRuntime& Runtime, const std::size_t FactoryCalls,
                       const std::size_t Sessions)
        -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (HasRequestedCounts(Runtime, FactoryCalls, Sessions))
            {
                co_return true;
            }
            Net::steady_timer Tick(Runtime.Io);
            Tick.expires_after(std::chrono::milliseconds(5));
            co_await Tick.async_wait(Net::use_awaitable);
        }
        co_return HasRequestedCounts(Runtime, FactoryCalls, Sessions);
    }

    auto DialListener(Net::any_io_executor Executor, const std::uint16_t Port)
        -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
    {
        Prism::Network::DialEgress Dialer({std::move(Executor), {}, std::chrono::seconds(10)});
        const auto Host = Prism::Network::ParseHost("127.0.0.1");
        if (!Host)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        co_return co_await Dialer.Connect({*Host, Port});
    }

    auto FinishSharedRuntime(SharedListenerRuntime& Runtime)
        -> Net::awaitable<void>
    {
        Runtime.First->Stop();
        Runtime.First->Stop();
        Runtime.Second->Stop();
        Runtime.Second->Stop();
        const auto First = co_await Runtime.First->Shutdown();
        const auto Second = co_await Runtime.Second->Shutdown();
        const auto Drain = co_await Runtime.Resources->Shutdown();
        EXPECT_TRUE(First);
        EXPECT_TRUE(Second);
        EXPECT_TRUE(Drain);
    }

    auto ShutdownDefaultListeners(Prism::Runtime::TcpListen& First, Prism::Runtime::TcpListen& Second)
        -> Net::awaitable<void>
    {
        First.Stop();
        First.Stop();
        Second.Stop();
        Second.Stop();
        const auto FirstShutdown = co_await First.Shutdown();
        const auto FirstShutdownAgain = co_await First.Shutdown();
        const auto SecondShutdown = co_await Second.Shutdown();
        const auto SecondShutdownAgain = co_await Second.Shutdown();
        EXPECT_TRUE(FirstShutdown);
        EXPECT_TRUE(FirstShutdownAgain);
        EXPECT_TRUE(SecondShutdown);
        EXPECT_TRUE(SecondShutdownAgain);
    }

    auto RunGlobalLimitScenario(SharedListenerRuntime& Runtime)
        -> Net::awaitable<void>
    {
        const auto Started = co_await StartListeners(Runtime);
        EXPECT_EQ(Started.First, Prism::Fault::Code::Success);
        EXPECT_EQ(Started.Second, Prism::Fault::Code::Success);
        if (!DidStartListeners(Started))
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }

        EXPECT_EQ(&Runtime.First->Registry(), &Runtime.Second->Registry());
        EXPECT_EQ(Runtime.First->MaxConnections(), std::size_t{1});
        EXPECT_EQ(Runtime.Second->MaxConnections(), std::size_t{1});
        auto FirstClientResult =
            co_await DialListener(Runtime.Io.get_executor(), Runtime.First->LocalEndpoint().port());
        EXPECT_TRUE(FirstClientResult);
        if (!FirstClientResult)
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }
        auto FirstClient = std::move(*FirstClientResult);
        const auto FirstAdmitted = co_await WaitForCounts(Runtime, 1U, 1U);
        EXPECT_TRUE(FirstAdmitted);
        if (!FirstAdmitted)
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }

        auto Overflow =
            co_await DialListener(Runtime.Io.get_executor(), Runtime.Second->LocalEndpoint().port());
        EXPECT_TRUE(Overflow);
        if (Overflow)
            (void)(*Overflow)->Close();
        Net::steady_timer Settle(Runtime.Io);
        Settle.expires_after(std::chrono::milliseconds(150));
        co_await Settle.async_wait(Net::use_awaitable);
        EXPECT_EQ(Runtime.FactoryCalls.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(Runtime.Resources->Registry().Size(), 1U);

        co_await FinishSharedRuntime(Runtime);
        const auto RepeatedDrain = co_await Runtime.Resources->Shutdown();
        EXPECT_TRUE(RepeatedDrain);
        EXPECT_EQ(Runtime.Resources->Registry().Size(), 0U);
        (void)FirstClient->Close();
    }

    auto RunShutdownOrderScenario(SharedListenerRuntime& Runtime)
        -> Net::awaitable<void>
    {
        const auto Started = co_await StartListeners(Runtime);
        EXPECT_EQ(Started.First, Prism::Fault::Code::Success);
        EXPECT_EQ(Started.Second, Prism::Fault::Code::Success);
        if (!DidStartListeners(Started))
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }
        EXPECT_EQ(&Runtime.First->Registry(), &Runtime.Second->Registry());

        auto FirstClientResult =
            co_await DialListener(Runtime.Io.get_executor(), Runtime.First->LocalEndpoint().port());
        EXPECT_TRUE(FirstClientResult);
        if (!FirstClientResult)
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }
        auto FirstClient = std::move(*FirstClientResult);
        const auto FirstAdmitted = co_await WaitForCounts(Runtime, 1U, 1U);
        EXPECT_TRUE(FirstAdmitted);
        if (!FirstAdmitted)
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }

        Runtime.First->Stop();
        Runtime.First->Stop();
        const auto FirstShutdown = co_await Runtime.First->Shutdown();
        const auto FirstShutdownAgain = co_await Runtime.First->Shutdown();
        EXPECT_TRUE(FirstShutdown);
        EXPECT_TRUE(FirstShutdownAgain);
        EXPECT_EQ(Runtime.Resources->Registry().Size(), 1U);

        auto SecondClientResult =
            co_await DialListener(Runtime.Io.get_executor(), Runtime.Second->LocalEndpoint().port());
        EXPECT_TRUE(SecondClientResult);
        if (!SecondClientResult)
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }
        auto SecondClient = std::move(*SecondClientResult);
        const auto SecondAdmitted = co_await WaitForCounts(Runtime, 2U, 2U);
        EXPECT_TRUE(SecondAdmitted);
        if (!SecondAdmitted)
        {
            co_await FinishSharedRuntime(Runtime);
            co_return;
        }

        Runtime.Second->Stop();
        Runtime.Second->Stop();
        const auto SecondShutdown = co_await Runtime.Second->Shutdown();
        const auto SecondShutdownAgain = co_await Runtime.Second->Shutdown();
        EXPECT_TRUE(SecondShutdown);
        EXPECT_TRUE(SecondShutdownAgain);
        EXPECT_EQ(Runtime.Resources->Registry().Size(), 2U);
        const auto Drain = co_await Runtime.Resources->Shutdown();
        EXPECT_TRUE(Drain);
        EXPECT_EQ(Runtime.Resources->Registry().Size(), 0U);
        const auto RepeatedDrain = co_await Runtime.Resources->Shutdown();
        EXPECT_TRUE(RepeatedDrain);
        (void)FirstClient->Close();
        (void)SecondClient->Close();
    }
} // namespace

TEST(TcpListenerResources, DefaultListenersKeepExclusiveResources)
{
    Net::io_context Io;
    Prism::Runtime::TcpListen::Options FirstOptions;
    FirstOptions.Executor = Io.get_executor();
    FirstOptions.MaxConnections = 3U;
    Prism::Runtime::TcpListen First(std::move(FirstOptions));
    Prism::Runtime::TcpListen::Options SecondOptions;
    SecondOptions.Executor = Io.get_executor();
    SecondOptions.MaxConnections = 5U;
    Prism::Runtime::TcpListen Second(std::move(SecondOptions));

    EXPECT_NE(&First.Registry(), &Second.Registry());
    EXPECT_EQ(First.MaxConnections(), 3U);
    EXPECT_EQ(Second.MaxConnections(), 5U);
    RunCoro(Io, ShutdownDefaultListeners(First, Second));
}

TEST(TcpListenerResources, SharesRegistryAndGlobalMaxConnections)
{
    Net::io_context Io;
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{761};
    ProcessOptions.Generation = Prism::GenerationId{771};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    WorkerGroupRunner WorkerRunner(ProcessValue.Workers());
    auto Resources = std::make_shared<Prism::Runtime::TcpRes>(Io.get_executor(), 1U);
    std::atomic<std::size_t> FactoryCalls{0};
    SharedListenerRuntime Runtime{Io, ProcessValue, ProcessOptions.Publication, Resources, FactoryCalls, {},
                                  {}};
    MakeListeners(Runtime);

    RunCoro(Io, RunGlobalLimitScenario(Runtime));
}

TEST(TcpListenerResources, ListenerShutdownDefersSharedDrainToOwner)
{
    Net::io_context Io;
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{762};
    ProcessOptions.Generation = Prism::GenerationId{772};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    WorkerGroupRunner WorkerRunner(ProcessValue.Workers());
    auto Resources = std::make_shared<Prism::Runtime::TcpRes>(Io.get_executor(), 0U);
    std::atomic<std::size_t> FactoryCalls{0};
    SharedListenerRuntime Runtime{Io, ProcessValue, ProcessOptions.Publication, Resources, FactoryCalls, {},
                                  {}};
    MakeListeners(Runtime);

    RunCoro(Io, RunShutdownOrderScenario(Runtime));
}
