/** @file GenBpTest.cpp @brief 真实监听器背压期间的代次 pin 和活动预约。 */
#include "ListenHelp.hpp"

#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <utility>

namespace
{
    /** @brief 保存代次切换与背压测试的连接、事件和预约状态。 */
    struct GenerationBackpressureState final
    {
        explicit GenerationBackpressureState(Net::io_context& Io)
            : First(Io), Second(Io), Watchdog(Io),
              OldAcquired(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              Entered(std::make_shared<ListenerTestEvents>(Io.get_executor(), 2)),
              RetirementFence(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              WatchdogDone(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              OldUse(std::make_shared<Prism::Foundation::GenerationUseState>()),
              NewUse(std::make_shared<Prism::Foundation::GenerationUseState>())
        {
        }

        Tcp::socket First;
        Tcp::socket Second;
        Net::steady_timer Watchdog;
        std::shared_ptr<ListenerTestEvents> OldAcquired;
        std::shared_ptr<ListenerTestEvents> Entered;
        std::shared_ptr<ListenerTestEvents> RetirementFence;
        std::shared_ptr<ListenerTestEvents> WatchdogDone;
        std::shared_ptr<Prism::Foundation::GenerationUseState> OldUse;
        std::shared_ptr<Prism::Foundation::GenerationUseState> NewUse;
        std::shared_ptr<Prism::Runtime::GenPublish> Publication;
        std::weak_ptr<const Prism::Foundation::GenerationLifetime> OldGeneration;
        Prism::Runtime::WorkGroup* Workers{nullptr};
        Prism::Runtime::Worker* Worker{nullptr};
        std::array<std::atomic<std::uint64_t>, 2> Generations{};
        std::array<std::atomic<bool>, 2> Reserved{};
        std::atomic<std::size_t> FactoryCalls{0};
        bool TimedOut{false};
    };

    /** @brief 为代次背压测试启动保持在途的准入操作。 */
    struct GenerationBackpressureAccept final
    {
        std::shared_ptr<ListenerTestEvents> Entered;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AwaitHeldAdmission(std::move(Input.Inbound), Entered);
        }
    };

    /** @brief 记录代次预约并为背压测试创建会话。 */
    struct GenerationBackpressureFactory final
    {
        std::shared_ptr<GenerationBackpressureState> State;

        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            const auto Index = State->FactoryCalls.fetch_add(1U, std::memory_order_relaxed);
            if (Index < State->Generations.size())
            {
                std::uint64_t AcceptedGeneration = 0U;
                if (Admission.Generation)
                {
                    AcceptedGeneration = Admission.Generation->Id().Value();
                }
                State->Generations[Index].store(AcceptedGeneration, std::memory_order_release);
                State->Reserved[Index].store(Admission.GenerationUseReserved, std::memory_order_release);
            }
            const auto WorkerIndex = static_cast<std::size_t>(Admission.Worker.Value() - 1U);
            auto Options = MakeListenerWorkerSessionOptions(State->Workers, WorkerIndex);
            Options.Services->Generation = Admission.Generation;
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(GenerationBackpressureAccept{State->Entered});
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    [[nodiscard]] auto
    AcquireBackpressureGeneration(const std::shared_ptr<GenerationBackpressureState>& State,
                                  const Prism::Foundation::GenerationPin& Pin)
        -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>
    {
        if (!Pin)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (Pin->Id() == Prism::GenerationId{91})
        {
            auto Result = State->OldUse->Acquire();
            if (Result)
                (void)State->OldAcquired->try_send(boost::system::error_code{});
            return Result;
        }
        if (Pin->Id() == Prism::GenerationId{92})
            return State->NewUse->Acquire();
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
    }

    [[nodiscard]] auto
    PublishBackpressureGeneration(const std::shared_ptr<GenerationBackpressureState>& State)
        -> bool
    {
        auto Old = State->Publication->Current();
        auto Candidate =
            std::make_shared<const Prism::Testing::Runtime::ListenGen>(Prism::GenerationId{92});
        auto Prepared = State->Publication->Prepare(Old, std::move(Candidate), {});
        if (!Prepared)
            return false;
        return static_cast<bool>(State->Publication->Publish(*Prepared));
    }

    [[nodiscard]] auto
    RunGenerationBackpressureScenario(const std::shared_ptr<GenerationBackpressureState>& State,
                                      const std::shared_ptr<Prism::Runtime::TcpListen>& Listener,
                                      std::unique_ptr<WorkerGroupRunner>& Runner)
        -> Net::awaitable<void>
    {
        const auto Started = co_await Listener->Start(Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        EXPECT_EQ(Started, Prism::Fault::Code::Success);
        if (Started != Prism::Fault::Code::Success)
            co_return;
        boost::system::error_code Error;
        co_await State->First.async_connect(Listener->LocalEndpoint(),
                                            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        if (Error || !co_await ReceiveListenerTestEvent(*State->OldAcquired))
            co_return;
        const auto Executor = co_await Net::this_coro::executor;
        co_await Net::post(Executor, Net::use_awaitable);
        const auto Snapshot = State->Worker->Snapshot();
        EXPECT_EQ(Snapshot.MailboxCapacity, 1U);
        EXPECT_EQ(Snapshot.MailboxSize, 1U);
        EXPECT_GE(Snapshot.DispatchFull, 2U);
        EXPECT_EQ(State->FactoryCalls.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(State->OldUse->Outstanding(), 1U);
        EXPECT_EQ(State->NewUse->Outstanding(), 0U);
        EXPECT_TRUE(Listener->IsReady());

        // worker 尚未运行；这里验证同一生产 publication CAS，不冒充应用的 worker prepare。
        const bool Published = PublishBackpressureGeneration(State);
        EXPECT_TRUE(Published);
        if (!Published)
            co_return;
        EXPECT_EQ(State->Publication->Current()->Id(), Prism::GenerationId{92});
        EXPECT_TRUE(State->Publication->Contains(Prism::GenerationId{91}));
        EXPECT_FALSE(State->OldGeneration.expired());
        Runner = std::make_unique<WorkerGroupRunner>(*State->Workers);
        if (!co_await ReceiveListenerTestEvent(*State->Entered))
            co_return;
        EXPECT_EQ(State->FactoryCalls.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(State->Generations[0].load(std::memory_order_acquire), 91U);
        EXPECT_TRUE(State->Reserved[0].load(std::memory_order_acquire));
        EXPECT_EQ(State->OldUse->Outstanding(), 1U);
        EXPECT_FALSE(State->OldGeneration.expired());

        Error.clear();
        co_await State->Second.async_connect(Listener->LocalEndpoint(),
                                             Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        if (Error || !co_await ReceiveListenerTestEvent(*State->Entered))
            co_return;
        EXPECT_EQ(State->FactoryCalls.load(std::memory_order_acquire), 2U);
        EXPECT_EQ(State->Generations[1].load(std::memory_order_acquire), 92U);
        EXPECT_TRUE(State->Reserved[1].load(std::memory_order_acquire));
        EXPECT_EQ(State->OldUse->Outstanding(), 1U);
        EXPECT_EQ(State->NewUse->Outstanding(), 1U);
    }

    auto RunGenerationBackpressureProbe(const std::shared_ptr<GenerationBackpressureState>& State,
                                        const std::shared_ptr<Prism::Runtime::TcpListen>& Listener,
                                        std::unique_ptr<WorkerGroupRunner>& Runner)
        -> Net::awaitable<void>
    {
        co_await RunGenerationBackpressureScenario(State, Listener, Runner);
        if (!Runner)
            Runner = std::make_unique<WorkerGroupRunner>(*State->Workers);
        boost::system::error_code Error;
        State->First.close(Error);
        State->Second.close(Error);
        const auto Shutdown = co_await Listener->Shutdown();
        EXPECT_TRUE(Shutdown);
        const auto WorkersShutdown = co_await State->Workers->Shutdown(State->Watchdog.expiry());
        EXPECT_TRUE(WorkersShutdown);
        // quota 的唤醒早于 lease 归还；屏障在原 worker executor 上等待完整回执退栈。
        Net::post(State->Worker->Executor(),
                  [Fence = State->RetirementFence] { (void)Fence->try_send(boost::system::error_code{}); });
        EXPECT_TRUE(co_await ReceiveListenerTestEvent(*State->RetirementFence));
        EXPECT_EQ(State->OldUse->Outstanding(), 0U);
        EXPECT_EQ(State->NewUse->Outstanding(), 0U);
        EXPECT_TRUE(State->OldGeneration.expired());
        const auto FinalSnapshot = State->Worker->Snapshot();
        EXPECT_EQ(FinalSnapshot.MailboxSize, 0U);
        EXPECT_EQ(FinalSnapshot.ActiveTasks, 0U);
        State->Watchdog.cancel();
        (void)co_await ReceiveListenerTestEvent(*State->WatchdogDone);
    }

    auto AbortBackpressureProbe(GenerationBackpressureState& State,
                                const std::weak_ptr<Prism::Runtime::TcpListen>& Listener)
        -> void
    {
        State.TimedOut = true;
        State.OldAcquired->close();
        State.Entered->close();
        State.RetirementFence->close();
        boost::system::error_code Ignored;
        State.First.close(Ignored);
        State.Second.close(Ignored);
        if (const auto Owner = Listener.lock())
            Owner->Stop();
    }

    auto ArmBackpressureWatchdog(const std::shared_ptr<GenerationBackpressureState>& State,
                                 const std::shared_ptr<Prism::Runtime::TcpListen>& Listener)
        -> void
    {
        const std::weak_ptr<Prism::Runtime::TcpListen> Weak = Listener;
        State->Watchdog.expires_after(std::chrono::seconds(5));
        State->Watchdog.async_wait(
            [State, Weak](const boost::system::error_code Error)
            {
                if (!Error)
                    AbortBackpressureProbe(*State, Weak);
                (void)State->WatchdogDone->try_send(boost::system::error_code{});
            });
    }
}

TEST(TcpListener, BackpressureKeepsAcceptedGenerationAcrossPublication)
{
    Net::io_context Io;
    auto State = std::make_shared<GenerationBackpressureState>(Io);
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{90};
    ProcessOptions.Generation = Prism::GenerationId{91};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    ProcessOptions.MailboxCapacity = 1;
    ProcessOptions.Storage = std::make_shared<Prism::Executor::CloseStore>();
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    std::unique_ptr<WorkerGroupRunner> Runner;
    State->Workers = &ProcessValue.Workers();
    State->Worker = State->Workers->Find(Prism::WorkerId{1});
    ASSERT_NE(State->Worker, nullptr);
    State->Publication = ProcessOptions.Publication;
    State->OldGeneration = State->Publication->Current();
    ASSERT_EQ(State->Worker->Dispatch(Prism::GenerationId{91}, [] {}),
              Prism::Runtime::WorkerDispatchResult::Accepted);
    ASSERT_EQ(State->Worker->Dispatch(Prism::GenerationId{91}, [] {}),
              Prism::Runtime::WorkerDispatchResult::Full);

    Prism::Runtime::TcpListen::Options Options;
    Options.Executor = Io.get_executor();
    Options.Workers = State->Workers;
    Options.Publication = State->Publication;
    Options.MaxConnections = 2;
    Options.Factory = GenerationBackpressureFactory{State};
    Options.AcquireGenerationUse = [State](const Prism::Foundation::GenerationPin& Pin)
    { return AcquireBackpressureGeneration(State, Pin); };
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(Options));
    ArmBackpressureWatchdog(State, Listener);
    RunCoro(Io, RunGenerationBackpressureProbe(State, Listener, Runner));
    Runner.reset();
    EXPECT_FALSE(State->TimedOut);
}
