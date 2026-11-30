/**
 * @file LifecycleFailureTest.cpp
 * @brief QUIC lifecycle 并发关闭提交与 traffic retirement 首因测试。
 */

#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Protocols/Quic/QuicConnectionLifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <latch>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <TestSupport/Prism/QuicFactory.hpp>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    using CloseResult = std::expected<void, Prism::Fault::Failure>;
    using DrainResult = std::expected<void, Prism::Fault::Failure>;
    constexpr auto WaitTimeout = std::chrono::seconds{5};

    class ContextThread final
    {
    public:
        explicit ContextThread(Net::io_context& Io)
            : Io_(Io), Work_(Net::make_work_guard(Io)), Thread_([&Io] { Io.run(); })
        {
        }

        ~ContextThread()
        {
            Work_.reset();
            Thread_.request_stop();
            Io_.stop();
            Thread_.join();
        }

    private:
        Net::io_context& Io_;
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        std::jthread Thread_;
    };

    struct DrainObservation final
    {
        std::exception_ptr Exception;
        std::optional<DrainResult> Result;
    };

    [[nodiscard]] auto RunDrain(Net::io_context& Io,
        std::shared_ptr<Prism::Contract::QuicConnectionOwner> Owner) -> DrainObservation
    {
        DrainObservation Observation;
        Net::co_spawn(Io, Owner->Drain(),
            [&Observation](std::exception_ptr Error, DrainResult Result)
            {
                Observation.Exception = std::move(Error);
                Observation.Result.emplace(std::move(Result));
            });
        Io.run();
        return Observation;
    }

    class ProbeLifecycle : public Prism::Protocols::QuicConnectionLifecycle
    {
    public:
        explicit ProbeLifecycle(Prism::Protocols::QuicConnectionPreparation Input)
            : Prism::Protocols::QuicConnectionLifecycle(std::move(Input))
        {
        }

        [[nodiscard]] auto CloseCalls() const noexcept -> std::size_t
        {
            return CloseCalls_;
        }

        [[nodiscard]] auto DrainCalls() const noexcept -> std::size_t
        {
            return DrainCalls_;
        }

        auto InstallNativeServerForTest() -> void
        {
            Install(Options());
        }

        [[nodiscard]] auto HasNativeServer() const -> bool
        {
            return static_cast<bool>(NativeServer());
        }

        [[nodiscard]] auto NativeServerIsRetired() const -> bool
        {
            const auto Server = NativeServer();
            return Server && Server->IsRetired();
        }

    protected:
        auto CloseProtocol() -> void override
        {
            CloseCalls_.fetch_add(1);
        }

        [[nodiscard]] auto DrainProtocol() -> Net::awaitable<DrainResult> override
        {
            DrainCalls_.fetch_add(1);
            co_return DrainResult{};
        }

    private:
        std::atomic<std::size_t> CloseCalls_{0};
        std::atomic<std::size_t> DrainCalls_{0};
    };

    struct SubmissionGate final
    {
        SubmissionGate() : Release(1)
        {
        }

        std::promise<void> Entered;
        std::latch Release;
    };

    class SubmissionRelease final
    {
    public:
        explicit SubmissionRelease(std::shared_ptr<SubmissionGate> Gate) : Gate_(std::move(Gate))
        {
        }

        ~SubmissionRelease()
        {
            if (Gate_)
            {
                Gate_->Release.count_down();
            }
        }

        auto Now() noexcept -> void
        {
            if (const auto Gate = std::exchange(Gate_, {}))
            {
                Gate->Release.count_down();
            }
        }

    private:
        std::shared_ptr<SubmissionGate> Gate_;
    };

    class GatedSubmissionLifecycle final : public ProbeLifecycle
    {
    public:
        GatedSubmissionLifecycle(Prism::Protocols::QuicConnectionPreparation Input,
            std::shared_ptr<SubmissionGate> Gate)
            : ProbeLifecycle(std::move(Input)), Gate_(std::move(Gate))
        {
        }

    protected:
        [[nodiscard]] auto PostCloseFinalizer() -> CloseResult override
        {
            Gate_->Entered.set_value();
            Gate_->Release.wait();
            return ProbeLifecycle::PostCloseFinalizer();
        }

    private:
        std::shared_ptr<SubmissionGate> Gate_;
    };

    struct StateDrainGate final
    {
        StateDrainGate() : Release(1)
        {
        }

        std::promise<void> Entered;
        std::latch Release;
    };

    class StateReadLifecycle final : public ProbeLifecycle
    {
    public:
        StateReadLifecycle(Prism::Protocols::QuicConnectionPreparation Input,
            std::shared_ptr<StateDrainGate> Gate)
            : ProbeLifecycle(std::move(Input)), Gate_(std::move(Gate))
        {
        }

    protected:
        [[nodiscard]] auto DrainProtocol() -> Net::awaitable<DrainResult> override
        {
            Gate_->Entered.set_value();
            Gate_->Release.wait();
            co_return co_await ProbeLifecycle::DrainProtocol();
        }

    private:
        std::shared_ptr<StateDrainGate> Gate_;
    };

    class StateDrainRelease final
    {
    public:
        explicit StateDrainRelease(std::shared_ptr<StateDrainGate> Gate) : Gate_(std::move(Gate))
        {
        }

        ~StateDrainRelease()
        {
            if (Gate_)
            {
                Gate_->Release.count_down();
            }
        }

        auto Now() noexcept -> void
        {
            if (const auto Gate = std::exchange(Gate_, {}))
            {
                Gate->Release.count_down();
            }
        }

    private:
        std::shared_ptr<StateDrainGate> Gate_;
    };

    struct StateReadObservation final
    {
        std::shared_ptr<std::atomic<bool>> Stop;
        std::shared_ptr<std::atomic<bool>> ObserveClosed;
        std::shared_ptr<std::atomic<std::size_t>> ObservedReads;
        std::shared_ptr<std::atomic<std::size_t>> StateFailures;
        std::shared_ptr<std::promise<void>> FirstRead;
        std::shared_ptr<std::atomic<bool>> FirstReadClaimed;
    };

    auto RunStateReader(std::shared_ptr<StateReadLifecycle> Owner,
        std::shared_ptr<StateReadObservation> Observation) -> void
    {
        while (!Observation->Stop->load(std::memory_order_acquire))
        {
            if (!Observation->ObserveClosed->load(std::memory_order_acquire))
            {
                std::this_thread::yield();
                continue;
            }
            const auto State = Owner->State();
            Observation->ObservedReads->fetch_add(1, std::memory_order_relaxed);
            if (!State.Closed)
            {
                Observation->StateFailures->fetch_add(1, std::memory_order_relaxed);
            }
            if (!Observation->FirstReadClaimed->exchange(true, std::memory_order_acq_rel))
            {
                Observation->FirstRead->set_value();
            }
            std::this_thread::yield();
        }
    }

    class StateReaders final
    {
    public:
        StateReaders(std::vector<std::jthread>& Threads, std::shared_ptr<std::atomic<bool>> Stop)
            : Threads_(Threads), Stop_(std::move(Stop))
        {
        }

        ~StateReaders()
        {
            JoinNow();
        }

        auto JoinNow() -> void
        {
            if (Joined_)
            {
                return;
            }
            Stop_->store(true, std::memory_order_release);
            for (auto& Thread : Threads_)
            {
                Thread.join();
            }
            Joined_ = true;
        }

    private:
        std::vector<std::jthread>& Threads_;
        std::shared_ptr<std::atomic<bool>> Stop_;
        bool Joined_{false};
    };

    class RetryingSubmissionLifecycle final : public ProbeLifecycle
    {
    public:
        explicit RetryingSubmissionLifecycle(Prism::Protocols::QuicConnectionPreparation Input)
            : ProbeLifecycle(std::move(Input))
        {
        }

    protected:
        [[nodiscard]] auto PostCloseFinalizer() -> CloseResult override
        {
            if (PostAttempts_.fetch_add(1) == 0U)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            return ProbeLifecycle::PostCloseFinalizer();
        }

    private:
        std::atomic<std::size_t> PostAttempts_{0};
    };

    class FailingProtocolDrainLifecycle final : public ProbeLifecycle
    {
    public:
        explicit FailingProtocolDrainLifecycle(Prism::Protocols::QuicConnectionPreparation Input)
            : ProbeLifecycle(std::move(Input))
        {
        }

        [[nodiscard]] auto FailureDrainCalls() const noexcept -> std::size_t
        {
            return FailureDrainCalls_;
        }

    protected:
        [[nodiscard]] auto DrainProtocol() -> Net::awaitable<DrainResult> override
        {
            FailureDrainCalls_.fetch_add(1);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
        }

    private:
        std::atomic<std::size_t> FailureDrainCalls_{0};
    };

    class FailingTrafficSink final : public Prism::Foundation::TrafficSink
    {
    public:
        auto Report(Prism::Foundation::TrafficEvent) noexcept -> void override
        {
        }

        auto Retire(Prism::Foundation::TrafficRetirement) -> Net::awaitable<DrainResult> override
        {
            RetireCalls_.fetch_add(1);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
        }

        [[nodiscard]] auto RetireCalls() const noexcept -> std::size_t
        {
            return RetireCalls_;
        }

    private:
        std::atomic<std::size_t> RetireCalls_{0};
    };

    struct PreparationPorts final
    {
        Prism::Contract::QuicListenerResources Listener;
        Prism::Contract::QuicAcceptRequest Request;
        std::shared_ptr<Prism::Foundation::TrafficSink> Traffic;
    };

    [[nodiscard]] auto MakePreparation(Prism::Protocols::QuicConnectionPreparation Input,
        PreparationPorts Ports) -> Prism::Protocols::QuicConnectionPreparation
    {
        Input.Listener = std::move(Ports.Listener);
        Input.Request = std::move(Ports.Request);
        Input.Traffic = std::move(Ports.Traffic);
        return Input;
    }
} // namespace

TEST(QuicLifecycleFailure, ConcurrentSubmittingReturnsWouldBlockAndClosesOnce)
{
    Net::io_context ControlIo;
    Net::io_context FirstCallerIo;
    Net::io_context SecondCallerIo;
    const auto ControlExecutor = Net::any_io_executor(ControlIo.get_executor());
    const auto FirstCaller = Net::any_io_executor(FirstCallerIo.get_executor());
    const auto SecondCaller = Net::any_io_executor(SecondCallerIo.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{81}, "quic-lifecycle-submit");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Gate = std::make_shared<SubmissionGate>();
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(ControlExecutor);
    auto ClosedCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Owner = std::make_shared<GatedSubmissionLifecycle>(
        MakePreparation(
            Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
            PreparationPorts{Prism::Contract::QuicListenerResources{ControlExecutor, {}, {}, {}, {}},
                Prism::Contract::QuicAcceptRequest{{}, {}, [ClosedCalls] { ClosedCalls->fetch_add(1); },
                    Ingress->Metadata(), std::move(*GenerationUse)},
                {}}),
        Gate);
    ASSERT_TRUE(Lifetime->Track(Owner));

    ContextThread ControlRunner(ControlIo);
    ContextThread FirstRunner(FirstCallerIo);
    ContextThread SecondRunner(SecondCallerIo);
    SubmissionRelease ReleaseGate(Gate);
    std::promise<CloseResult> FirstResult;
    std::promise<CloseResult> SecondResult;
    auto FirstFuture = FirstResult.get_future();
    auto SecondFuture = SecondResult.get_future();
    std::atomic<bool> FirstReturned{false};
    std::atomic<bool> SecondReturned{false};
    std::promise<void> SecondEntered;
    auto SecondEnteredFuture = SecondEntered.get_future();

    Net::post(FirstCaller,
        [Owner, &FirstResult, &FirstReturned]
        {
            const auto Result = Owner->RequestClose();
            FirstReturned.store(true);
            FirstResult.set_value(Result);
        });
    ASSERT_EQ(Gate->Entered.get_future().wait_for(WaitTimeout), std::future_status::ready);
    Net::post(SecondCaller,
        [Owner, &SecondResult, &SecondReturned, &SecondEntered]
        {
            SecondEntered.set_value();
            const auto Result = Owner->RequestClose();
            SecondReturned.store(true);
            SecondResult.set_value(Result);
        });
    ASSERT_EQ(SecondEnteredFuture.wait_for(WaitTimeout), std::future_status::ready);
    ASSERT_EQ(SecondFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_FALSE(FirstReturned.load());
    EXPECT_TRUE(SecondReturned.load());
    const auto SecondClose = SecondFuture.get();
    ASSERT_FALSE(SecondClose);
    EXPECT_EQ(SecondClose.error().Code, Prism::Fault::Code::WouldBlock);

    std::promise<DrainResult> BindingDone;
    auto BindingFuture = BindingDone.get_future();
    std::atomic<bool> BindingReturned{false};
    Net::co_spawn(ControlExecutor, Lifetime->Drain(),
        [&BindingDone, &BindingReturned](std::exception_ptr Error, DrainResult Result)
        {
            EXPECT_FALSE(Error);
            BindingReturned.store(true);
            BindingDone.set_value(std::move(Result));
        });
    std::promise<void> BindingObserved;
    auto BindingObservedFuture = BindingObserved.get_future();
    Net::post(ControlExecutor, [&BindingObserved] { BindingObserved.set_value(); });
    ASSERT_EQ(BindingObservedFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_FALSE(BindingReturned.load());
    EXPECT_FALSE(Lifetime->PendingCloseFailure());

    ReleaseGate.Now();
    ASSERT_EQ(FirstFuture.wait_for(WaitTimeout), std::future_status::ready);
    ASSERT_EQ(BindingFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_TRUE(FirstFuture.get());
    EXPECT_TRUE(BindingFuture.get());
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    EXPECT_EQ(ClosedCalls->load(), 1U);
    EXPECT_TRUE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicLifecycleFailure, ConcurrentSubmittingDoesNotBlockUniqueControlExecutor)
{
    Net::io_context ControlIo;
    Net::io_context FirstCallerIo;
    const auto ControlExecutor = Net::any_io_executor(ControlIo.get_executor());
    const auto FirstCaller = Net::any_io_executor(FirstCallerIo.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{84}, "quic-lifecycle-control");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Gate = std::make_shared<SubmissionGate>();
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(ControlExecutor);
    auto ClosedCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Owner = std::make_shared<GatedSubmissionLifecycle>(
        MakePreparation(
            Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
            PreparationPorts{Prism::Contract::QuicListenerResources{ControlExecutor, {}, {}, {}, {}},
                Prism::Contract::QuicAcceptRequest{{}, {}, [ClosedCalls] { ClosedCalls->fetch_add(1); },
                    Ingress->Metadata(), std::move(*GenerationUse)},
                {}}),
        Gate);
    ASSERT_TRUE(Lifetime->Track(Owner));

    ContextThread ControlRunner(ControlIo);
    ContextThread FirstRunner(FirstCallerIo);
    SubmissionRelease ReleaseGate(Gate);
    auto FirstResult = std::make_shared<std::promise<CloseResult>>();
    auto FirstFuture = FirstResult->get_future();
    auto FirstReturned = std::make_shared<std::atomic<bool>>(false);
    Net::post(FirstCaller,
        [Owner, FirstResult, FirstReturned]
        {
            const auto Result = Owner->RequestClose();
            FirstReturned->store(true);
            FirstResult->set_value(Result);
        });
    ASSERT_EQ(Gate->Entered.get_future().wait_for(WaitTimeout), std::future_status::ready);

    auto SecondResult = std::make_shared<std::promise<CloseResult>>();
    auto SecondFuture = SecondResult->get_future();
    auto SecondReturned = std::make_shared<std::atomic<bool>>(false);
    auto ControlMarker = std::make_shared<std::promise<void>>();
    auto ControlMarkerFuture = ControlMarker->get_future();
    Net::post(ControlExecutor,
        [Owner, SecondResult, SecondReturned, ControlMarker]
        {
            const auto Result = Owner->RequestClose();
            SecondReturned->store(true);
            SecondResult->set_value(Result);
            ControlMarker->set_value();
        });
    ASSERT_EQ(ControlMarkerFuture.wait_for(WaitTimeout), std::future_status::ready);
    ASSERT_EQ(SecondFuture.wait_for(WaitTimeout), std::future_status::ready);

    EXPECT_FALSE(FirstReturned->load());
    EXPECT_TRUE(SecondReturned->load());
    const auto SecondClose = SecondFuture.get();
    ASSERT_FALSE(SecondClose);
    EXPECT_EQ(SecondClose.error().Code, Prism::Fault::Code::WouldBlock);

    auto DrainDone = std::make_shared<std::promise<DrainResult>>();
    auto DrainFuture = DrainDone->get_future();
    auto DrainReturned = std::make_shared<std::atomic<bool>>(false);
    Net::co_spawn(ControlExecutor, Owner->Drain(),
        [DrainDone, DrainReturned](std::exception_ptr Error, DrainResult Result)
        {
            EXPECT_FALSE(Error);
            DrainReturned->store(true);
            DrainDone->set_value(std::move(Result));
        });
    auto DrainMarker = std::make_shared<std::promise<void>>();
    auto DrainMarkerFuture = DrainMarker->get_future();
    Net::post(ControlExecutor, [DrainMarker] { DrainMarker->set_value(); });
    ASSERT_EQ(DrainMarkerFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_FALSE(DrainReturned->load());

    ReleaseGate.Now();
    ASSERT_EQ(FirstFuture.wait_for(WaitTimeout), std::future_status::ready);
    ASSERT_EQ(DrainFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_TRUE(FirstFuture.get());
    EXPECT_TRUE(DrainFuture.get());
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    EXPECT_EQ(ClosedCalls->load(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicLifecycleFailure, PostFailureIsTypedAndRetriable)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{82}, "quic-lifecycle-retry");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Owner = std::make_shared<RetryingSubmissionLifecycle>(MakePreparation(
        Prism::Protocols::QuicConnectionPreparation{{}, {}, {}, Ingress->GenerationOwner(), {}},
        PreparationPorts{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, {}, Ingress->Metadata(), std::move(*GenerationUse)},
            {}}));

    const auto Rejected = Owner->RequestClose();
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(Owner->CloseCalls(), 0U);
    ASSERT_TRUE(Owner->RequestClose());

    const auto Observation = RunDrain(Io, Owner);
    EXPECT_FALSE(Observation.Exception);
    ASSERT_TRUE(Observation.Result);
    EXPECT_TRUE(*Observation.Result);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
}

TEST(QuicLifecycleFailure, ObserverFailureIsFirstFailureAndKeepsResources)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{85}, "quic-observer-failure");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(Executor);
    auto ObserverCalls = std::make_shared<std::atomic<std::size_t>>(0);
    const auto ObserverNative = std::make_error_code(std::errc::bad_file_descriptor);
    const Prism::Fault::Failure ObserverFailure{Prism::Fault::Code::IoError, ObserverNative};
    auto Owner = std::make_shared<ProbeLifecycle>(MakePreparation(
        Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
        PreparationPorts{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {},
                [ObserverCalls, ObserverFailure]
                {
                    ObserverCalls->fetch_add(1);
                    throw ObserverFailure;
                },
                Ingress->Metadata(), std::move(*GenerationUse)},
            {}}));
    ASSERT_TRUE(Lifetime->Track(Owner));
    Lifetime->Close();

    const auto Observation = RunDrain(Io, Owner);
    EXPECT_FALSE(Observation.Exception);
    ASSERT_TRUE(Observation.Result);
    ASSERT_FALSE(*Observation.Result);
    EXPECT_EQ(Observation.Result->error().Code, ObserverFailure.Code);
    EXPECT_EQ(Observation.Result->error().Native, ObserverFailure.Native);
    EXPECT_EQ(ObserverCalls->load(), 1U);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    EXPECT_FALSE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);

    const auto RepeatedClose = Owner->RequestClose();
    ASSERT_FALSE(RepeatedClose);
    EXPECT_EQ(RepeatedClose.error().Code, ObserverFailure.Code);
    EXPECT_EQ(RepeatedClose.error().Native, ObserverFailure.Native);
    EXPECT_EQ(ObserverCalls->load(), 1U);
}

TEST(QuicLifecycleFailure, ObserverSuccessRetiresNormally)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{86}, "quic-observer-success");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(Executor);
    auto ObserverCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Owner = std::make_shared<ProbeLifecycle>(MakePreparation(
        Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
        PreparationPorts{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, [ObserverCalls] { ObserverCalls->fetch_add(1); },
                Ingress->Metadata(), std::move(*GenerationUse)},
            {}}));
    ASSERT_TRUE(Lifetime->Track(Owner));
    Lifetime->Close();

    const auto Observation = RunDrain(Io, Owner);
    EXPECT_FALSE(Observation.Exception);
    ASSERT_TRUE(Observation.Result);
    EXPECT_TRUE(*Observation.Result);
    EXPECT_EQ(ObserverCalls->load(), 1U);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    EXPECT_TRUE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicLifecycleFailure, ServerFacadeRemainsStableAcrossConcurrentStateReads)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress = Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{87}, "quic-server-facade");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(Executor);
    auto DrainGate = std::make_shared<StateDrainGate>();
    auto ObserverCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Owner = std::make_shared<StateReadLifecycle>(
        MakePreparation(
            Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
            PreparationPorts{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
                Prism::Contract::QuicAcceptRequest{{}, {}, [ObserverCalls] { ObserverCalls->fetch_add(1); },
                    Ingress->Metadata(), std::move(*GenerationUse)},
                {}}),
        DrainGate);
    Owner->InstallNativeServerForTest();
    ASSERT_TRUE(Owner->HasNativeServer());
    ASSERT_TRUE(Lifetime->Track(Owner));

    ContextThread ControlRunner(Io);
    StateDrainRelease ReleaseDrain(DrainGate);
    auto Observation = std::make_shared<StateReadObservation>(StateReadObservation{
        std::make_shared<std::atomic<bool>>(false), std::make_shared<std::atomic<bool>>(false),
        std::make_shared<std::atomic<std::size_t>>(0), std::make_shared<std::atomic<std::size_t>>(0),
        std::make_shared<std::promise<void>>(), std::make_shared<std::atomic<bool>>(false)});
    auto FirstReadFuture = Observation->FirstRead->get_future();
    std::vector<std::jthread> ReaderThreads;
    for (std::size_t Index = 0; Index < 4; ++Index)
    {
        ReaderThreads.emplace_back([Owner, Observation] { RunStateReader(Owner, Observation); });
    }
    StateReaders Readers{ReaderThreads, Observation->Stop};
    Lifetime->Close();

    auto DrainDone = std::make_shared<std::promise<DrainResult>>();
    auto DrainFuture = DrainDone->get_future();
    Net::co_spawn(Executor, Owner->Drain(),
        [DrainDone](std::exception_ptr Error, DrainResult Result)
        {
            EXPECT_FALSE(Error);
            DrainDone->set_value(std::move(Result));
        });
    ASSERT_EQ(DrainGate->Entered.get_future().wait_for(WaitTimeout), std::future_status::ready);
    Observation->ObserveClosed->store(true, std::memory_order_release);
    ASSERT_EQ(FirstReadFuture.wait_for(WaitTimeout), std::future_status::ready);
    ReleaseDrain.Now();
    ASSERT_EQ(DrainFuture.wait_for(WaitTimeout), std::future_status::ready);
    Readers.JoinNow();

    const auto Result = DrainFuture.get();
    EXPECT_TRUE(Result);
    EXPECT_EQ(Observation->StateFailures->load(std::memory_order_relaxed), 0U);
    EXPECT_GT(Observation->ObservedReads->load(std::memory_order_relaxed), 0U);
    EXPECT_EQ(ObserverCalls->load(), 1U);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(Owner->DrainCalls(), 1U);
    const auto FinalState = Owner->State();
    EXPECT_TRUE(FinalState.Closed);
    EXPECT_TRUE(Owner->HasNativeServer());
    EXPECT_TRUE(Owner->NativeServerIsRetired());
    EXPECT_TRUE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicLifecycleFailure, ProtocolDrainFailureIsFirstFailureAndPreventsRetirement)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{88}, "quic-protocol-drain");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(Executor);
    auto ObserverCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Owner = std::make_shared<FailingProtocolDrainLifecycle>(MakePreparation(
        Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
        PreparationPorts{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, [ObserverCalls] { ObserverCalls->fetch_add(1); },
                Ingress->Metadata(), std::move(*GenerationUse)},
            {}}));
    ASSERT_TRUE(Lifetime->Track(Owner));
    Lifetime->Close();

    const auto Observation = RunDrain(Io, Owner);
    EXPECT_FALSE(Observation.Exception);
    EXPECT_EQ(Owner->FailureDrainCalls(), 1U);
    ASSERT_TRUE(Observation.Result);
    ASSERT_FALSE(*Observation.Result);
    EXPECT_EQ(Observation.Result->error().Code, Prism::Fault::Code::Timeout);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(ObserverCalls->load(), 0U);
    EXPECT_FALSE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);

    const auto RepeatedClose = Owner->RequestClose();
    ASSERT_FALSE(RepeatedClose);
    EXPECT_EQ(RepeatedClose.error().Code, Prism::Fault::Code::Timeout);
}

TEST(QuicLifecycleFailure, TrafficRetireFailurePreventsRetirement)
{
    Net::io_context Io;
    const auto Executor = Net::any_io_executor(Io.get_executor());
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{83}, "quic-lifecycle-traffic");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Lifetime = std::make_shared<Prism::Protocols::QuicBindingState>(Executor);
    auto Traffic = std::make_shared<FailingTrafficSink>();
    auto ClosedCalls = std::make_shared<std::atomic<std::size_t>>(0);
    auto Metadata = Ingress->Metadata();
    Metadata.TaskIdentity.WorkerId = Prism::WorkerId{7};
    Metadata.TaskIdentity.SessionId = Prism::SessionId{19};
    auto Owner = std::make_shared<ProbeLifecycle>(MakePreparation(
        Prism::Protocols::QuicConnectionPreparation{{}, {}, Lifetime, Ingress->GenerationOwner(), {}},
        PreparationPorts{Prism::Contract::QuicListenerResources{Executor, {}, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, [ClosedCalls] { ClosedCalls->fetch_add(1); },
                std::move(Metadata), std::move(*GenerationUse)},
            Traffic}));
    ASSERT_TRUE(Lifetime->Track(Owner));
    Lifetime->Close();

    const auto Observation = RunDrain(Io, Owner);
    EXPECT_FALSE(Observation.Exception);
    ASSERT_TRUE(Observation.Result);
    ASSERT_FALSE(*Observation.Result);
    EXPECT_EQ(Observation.Result->error().Code, Prism::Fault::Code::Timeout);
    EXPECT_EQ(Traffic->RetireCalls(), 1U);
    EXPECT_EQ(Owner->CloseCalls(), 1U);
    EXPECT_EQ(ClosedCalls->load(), 0U);
    EXPECT_FALSE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    const auto RepeatedClose = Owner->RequestClose();
    ASSERT_FALSE(RepeatedClose);
    EXPECT_EQ(RepeatedClose.error().Code, Prism::Fault::Code::Timeout);
}
