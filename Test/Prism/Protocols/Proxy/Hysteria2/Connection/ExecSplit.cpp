/**
 * @file ExecSplit.cpp
 * @brief Hysteria2 control/protocol executor 与最终化退休屏障测试。
 */

#include <Prism/Account/Account.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/QuicState.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/QuicSession.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Transport/Quic/Lifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <future>
#include <latch>
#include <limits>
#include <memory>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <thread>
#include <utility>

#include "../../../../Application/Composition/Provider/Factories/QuicFix.hpp"

namespace Prism::Hysteria2::Detail
{
    /** @brief 为测试访问原生会话的退休预约。 */
    struct NativeSessionTestAccess final
    {
        [[nodiscard]] static auto ReserveRetirement(QuicSession& Owner)
            -> std::expected<std::shared_ptr<ProtocolRetirementGuard>, Prism::Fault::Failure>
        {
            return Owner.ReserveProtocolRetirement();
        }

        [[nodiscard]] static auto DrainProtocol(QuicSession& Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Owner.DrainProtocol();
        }

        [[nodiscard]] static auto StartHttp3(QuicSession& Owner)
            -> std::expected<void, Prism::Fault::Failure>
        {
            return Owner.StartHttp3();
        }

        static auto CloseProtocol(QuicSession& Owner)
            -> void
        {
            Owner.CloseProtocol();
        }

        [[nodiscard]] static auto ProtocolExecutor(const QuicSession& Owner)
            -> boost::asio::any_io_executor
        {
            return Owner.ProtocolExecutor();
        }

        static auto SetTestHooks(QuicSession& Owner,
            std::shared_ptr<const NativeSessionTestHooks> Hooks) noexcept
            -> void
        {
            Owner.TestHooks_ = std::move(Hooks);
        }

        [[nodiscard]] static auto WorkerId(const QuicSession& Owner)
            -> Prism::WorkerId
        {
            return Owner.Metadata().TaskIdentity.WorkerId;
        }
    };
} // namespace Prism::Hysteria2::Detail

namespace
{
    namespace Net = boost::asio;
    namespace Provider = Prism::Composition::Provider;

    using DrainResult = std::expected<void, Prism::Fault::Failure>;
    constexpr auto WaitTimeout = std::chrono::seconds{5};

    TEST(Hysteria2ExecutorSplit, ExpectedConnectionCloseClassification)
    {
        using Prism::Fault::Code;
        const auto ChannelCancelled = static_cast<std::error_code>(
            boost::system::error_code{boost::asio::experimental::error::channel_cancelled});
        const auto BrokenPipe = std::make_error_code(std::errc::broken_pipe);
        const auto ProtocolBrokenPipe =
            static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe));

        EXPECT_TRUE(
            Prism::Hysteria2::Detail::IsExpectedConnectionClose(Prism::Fault::Failure{Code::Canceled, {}}));
        EXPECT_TRUE(Prism::Hysteria2::Detail::IsExpectedConnectionClose(
            Prism::Fault::Failure{Code::Canceled, ChannelCancelled}));
        EXPECT_TRUE(Prism::Hysteria2::Detail::IsExpectedConnectionClose(
            Prism::Fault::Failure{Code::IoError, BrokenPipe}));
        EXPECT_TRUE(Prism::Hysteria2::Detail::IsExpectedConnectionClose(
            Prism::Fault::Failure{Code::IoError, ProtocolBrokenPipe}));
        EXPECT_FALSE(Prism::Hysteria2::Detail::IsExpectedConnectionClose(
            Prism::Fault::Failure{Code::Canceled, std::make_error_code(std::errc::connection_aborted)}));
        EXPECT_FALSE(Prism::Hysteria2::Detail::IsExpectedConnectionClose(
            Prism::Fault::Failure{Code::IoError, ChannelCancelled}));
        EXPECT_FALSE(Prism::Hysteria2::Detail::IsExpectedConnectionClose(
            Prism::Fault::Failure{Code::IoError, std::make_error_code(std::errc::connection_aborted)}));
    }

    /** @brief 记录收尾各阶段运行的执行域。 */
    struct FinalizationObservation final
    {
        std::atomic<bool> CloseOnControl{false};
        std::atomic<bool> DrainStartedOnProtocol{false};
        std::atomic<bool> GateResumedOnProtocol{false};
        std::atomic<bool> OnClosedOnControl{false};
        std::atomic<std::size_t> OnClosedCalls{0};
        std::promise<void> CloseCalled;
        std::promise<void> DrainStarted;
        std::promise<void> GateResumed;
    };

    /** @brief 保存收尾测试使用的协议执行器和门控。 */
    struct FinalizationRuntime final
    {
        explicit FinalizationRuntime(Net::any_io_executor Executor)
            : ProtocolExecutor(std::move(Executor)), Gate(ProtocolExecutor)
        {
            Gate.expires_at((std::chrono::steady_clock::time_point::max)());
        }

        Net::any_io_executor ProtocolExecutor;
        Net::steady_timer Gate;
        FinalizationObservation Observation;
        std::thread::id ControlThread;
        std::thread::id ProtocolThread;
    };

    /** @brief 记录报告对象销毁时的活动计数。 */
    struct ReportDestructionObservation final
    {
        std::atomic<std::size_t> ActiveDuringDestruction{(std::numeric_limits<std::size_t>::max)()};
    };

    /** @brief 在销毁时观察活动屏障的测试状态。 */
    struct ReportDestructionState final
    {
        std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier;
        std::shared_ptr<ReportDestructionObservation> Observation;

        ~ReportDestructionState()
        {
            Observation->ActiveDuringDestruction.store(Barrier->Active());
        }
    };

    [[nodiscard]] auto DrainOnProtocol(FinalizationRuntime& Runtime)
        -> Net::awaitable<DrainResult>
    {
        auto& Observation = Runtime.Observation;
        Observation.DrainStartedOnProtocol.store(std::this_thread::get_id() == Runtime.ProtocolThread);
        Observation.DrainStarted.set_value();
        boost::system::error_code Error;
        co_await Runtime.Gate.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        Observation.GateResumedOnProtocol.store(std::this_thread::get_id() == Runtime.ProtocolThread);
        Observation.GateResumed.set_value();
        co_return DrainResult{};
    }

    /** @brief 通过门控控制收尾进度的测试会话。 */
    class GatedFinalizationSession final : public Prism::Protocols::QuicLife
    {
    public:
        GatedFinalizationSession(Prism::Protocols::QuicPrep Input, FinalizationRuntime& Runtime)
            : Prism::Protocols::QuicLife(std::move(Input)), Runtime_(Runtime)
        {
        }

    protected:
        auto CloseProtocol()
            -> void override
        {
            auto& Observation = Runtime_.Observation;
            Observation.CloseOnControl.store(std::this_thread::get_id() == Runtime_.ControlThread);
            Observation.CloseCalled.set_value();
        }

        [[nodiscard]] auto DrainProtocol()
            -> Net::awaitable<DrainResult> override
        {
            co_return co_await Net::co_spawn(
                Runtime_.ProtocolExecutor, [&Runtime = Runtime_]() -> Net::awaitable<DrainResult>
                { co_return co_await DrainOnProtocol(Runtime); }, Net::use_awaitable);
        }

    private:
        FinalizationRuntime& Runtime_;
    };

    /** @brief 驱动控制和协议事件循环的测试线程。 */
    class ContextRunners final
    {
    public:
        explicit ContextRunners(Net::io_context& Control, Net::io_context& Protocol)
            : Control_(Control), Protocol_(Protocol), ControlWork_(Net::make_work_guard(Control)),
              ProtocolWork_(Net::make_work_guard(Protocol)), ControlThread_([&Control] { Control.run(); }),
              ProtocolThread_([&Protocol] { Protocol.run(); })
        {
        }

        ~ContextRunners()
        {
            ControlWork_.reset();
            ProtocolWork_.reset();
            ControlThread_.request_stop();
            ProtocolThread_.request_stop();
            Control_.stop();
            Protocol_.stop();
            ControlThread_.join();
            ProtocolThread_.join();
        }

    private:
        Net::io_context& Control_;
        Net::io_context& Protocol_;
        Net::executor_work_guard<Net::io_context::executor_type> ControlWork_;
        Net::executor_work_guard<Net::io_context::executor_type> ProtocolWork_;
        std::jthread ControlThread_;
        std::jthread ProtocolThread_;
    };

    /** @brief 记录协议执行域交接的阶段与同步信号。 */
    struct ProtocolHandoffObservation final
    {
        std::atomic<bool> StartOnProtocol{false};
        std::atomic<bool> CloseOnProtocol{false};
        std::atomic<bool> DrainOnProtocol{false};
        std::latch ReleaseStart{1};
        std::promise<void> StartEntered;
        std::promise<void> CloseEntered;
        std::promise<void> DrainEntered;
    };

    /** @brief 保存原生会话屏障测试的执行器和结果位置。 */
    struct NativeBarrierProbe final
    {
        Prism::Hysteria2::QuicSession* Owner{};
        Net::any_io_executor Control;
        Net::any_io_executor Protocol;
        std::promise<DrainResult>* Result{};
        std::promise<std::exception_ptr>* Error{};
        std::atomic<bool>* Returned{};
        std::promise<void>* Marker{};
        std::promise<void>* ReservationQueued{};
        std::shared_ptr<Prism::Hysteria2::Detail::ProtocolRetirementGuard> Reservation;
    };

    /** @brief 在作用域结束时释放测试闩锁。 */
    class LatchRelease final
    {
    public:
        explicit LatchRelease(std::latch& Value) noexcept : Value_(&Value)
        {
        }

        ~LatchRelease()
        {
            Now();
        }

        auto Now() noexcept
            -> void
        {
            if (auto* Value = std::exchange(Value_, nullptr))
                Value->count_down();
        }

    private:
        std::latch* Value_;
    };

    auto QueueReservationRelease(NativeBarrierProbe Probe)
        -> void
    {
        const auto Executor = Probe.Protocol;
        Net::post(Executor,
            [Probe = std::move(Probe)]() mutable
            {
                Probe.Reservation.reset();
                Probe.ReservationQueued->set_value();
            });
        Probe.Marker->set_value();
    }

    auto StartNativeBarrierProbe(NativeBarrierProbe Probe)
        -> void
    {
        const auto Executor = Probe.Control;
        Net::co_spawn(Executor,
            Prism::Hysteria2::Detail::NativeSessionTestAccess::DrainProtocol(*Probe.Owner),
            [ResultPromise = Probe.Result, ErrorPromise = Probe.Error,
                Returned = Probe.Returned](std::exception_ptr Error, DrainResult Result) mutable
            {
                Returned->store(true);
                ErrorPromise->set_value(std::move(Error));
                ResultPromise->set_value(std::move(Result));
            });
        Net::post(Executor,
            [Probe = std::move(Probe)]() mutable { QueueReservationRelease(std::move(Probe)); });
    }

    auto QueueNativeBarrierProbe(NativeBarrierProbe Probe)
        -> void
    {
        const auto Executor = Probe.Control;
        Net::post(Executor,
            [Probe = std::move(Probe)]() mutable { StartNativeBarrierProbe(std::move(Probe)); });
    }
} // namespace

TEST(Hysteria2ExecutorSplit, FinalizationReturnsToControlBeforeRetirement)
{
    Net::io_context ControlIo;
    Net::io_context ProtocolIo;
    const auto ControlExecutor = Net::any_io_executor(Net::make_strand(ControlIo));
    const auto ProtocolExecutor = Net::any_io_executor(Net::make_strand(ProtocolIo));
    FinalizationRuntime Runtime(ProtocolExecutor);
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{71}, "hysteria-executor-split");
    auto Lifetime = std::make_shared<Prism::Protocols::QuicState>(ControlExecutor);

    ContextRunners Runners(ControlIo, ProtocolIo);
    std::promise<void> ControlReady;
    std::promise<void> ProtocolReady;
    auto ControlReadyFuture = ControlReady.get_future();
    auto ProtocolReadyFuture = ProtocolReady.get_future();
    Net::post(ControlExecutor,
        [&Runtime, &ControlReady]
        {
            Runtime.ControlThread = std::this_thread::get_id();
            ControlReady.set_value();
        });
    Net::post(ProtocolExecutor,
        [&Runtime, &ProtocolReady]
        {
            Runtime.ProtocolThread = std::this_thread::get_id();
            ProtocolReady.set_value();
        });
    ControlReadyFuture.get();
    ProtocolReadyFuture.get();

    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Owner = std::make_shared<GatedFinalizationSession>(
        Prism::Protocols::QuicPrep{
            Prism::Contract::QuicListenerResources{ControlExecutor, ProtocolExecutor, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {},
                [&Runtime]
                {
                    Runtime.Observation.OnClosedOnControl.store(
                        std::this_thread::get_id() == Runtime.ControlThread);
                    Runtime.Observation.OnClosedCalls.fetch_add(1);
                },
                Ingress->Metadata(), std::move(*GenerationUse)},
            Lifetime, Ingress->GenerationOwner(), {}},
        Runtime);
    ASSERT_TRUE(Lifetime->Track(Owner));

    Lifetime->Close();
    auto ClosedFuture = Runtime.Observation.CloseCalled.get_future();
    auto StartedFuture = Runtime.Observation.DrainStarted.get_future();
    auto ResumedFuture = Runtime.Observation.GateResumed.get_future();
    std::promise<DrainResult> ResultPromise;
    std::promise<std::exception_ptr> ErrorPromise;
    auto ResultFuture = ResultPromise.get_future();
    auto ErrorFuture = ErrorPromise.get_future();
    Net::co_spawn(ControlExecutor, Owner->Drain(),
        [&ResultPromise, &ErrorPromise](std::exception_ptr Error, DrainResult Result) mutable
        {
            ErrorPromise.set_value(std::move(Error));
            ResultPromise.set_value(std::move(Result));
        });

    ClosedFuture.get();
    StartedFuture.get();
    EXPECT_TRUE(Runtime.Observation.CloseOnControl.load());
    EXPECT_TRUE(Runtime.Observation.DrainStartedOnProtocol.load());
    EXPECT_EQ(Runtime.Observation.OnClosedCalls.load(), 0U);
    EXPECT_FALSE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);

    std::promise<void> Released;
    auto ReleasedFuture = Released.get_future();
    Net::post(ProtocolExecutor,
        [&Runtime, &Released]
        {
            Runtime.Gate.cancel();
            Released.set_value();
        });
    ReleasedFuture.get();
    ResumedFuture.get();
    EXPECT_TRUE(Runtime.Observation.GateResumedOnProtocol.load());
    EXPECT_FALSE(ErrorFuture.get());
    EXPECT_TRUE(ResultFuture.get());
    EXPECT_TRUE(Runtime.Observation.OnClosedOnControl.load());
    EXPECT_EQ(Runtime.Observation.OnClosedCalls.load(), 1U);
    EXPECT_TRUE(Lifetime->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(Hysteria2ExecutorSplit, AdmissionDeleterRetiresAfterDestruction)
{
    Net::io_context ControlIo;
    Net::io_context ProtocolIo;
    const auto ControlExecutor = Net::any_io_executor(Net::make_strand(ControlIo));
    const auto ProtocolExecutor = Net::any_io_executor(Net::make_strand(ProtocolIo));
    auto Retirement = std::make_shared<Prism::Lifecycle::DrainFence>(
        Prism::Executor::ExecutorReaper::Create(ProtocolExecutor));
    ASSERT_TRUE(Retirement->Enter());
    auto Guard = std::make_shared<Prism::Hysteria2::Detail::ProtocolRetirementGuard>(Retirement);
    auto Observation = std::make_shared<ReportDestructionObservation>();
    auto DestructionState =
        std::make_shared<ReportDestructionState>(ReportDestructionState{Retirement, Observation});
    auto Auth = std::make_shared<Prism::Hysteria2::Http3Auth>(
        Prism::Hysteria2::Http3AuthSessionOptions{ProtocolExecutor, {}});
    Prism::Hysteria2::AdmissionServices Services;
    Services.ReportDatagram = Prism::Hysteria2::Detail::AdmissionServiceFinalization{
        [DestructionState = std::move(DestructionState)](Prism::Hysteria2::DatagramSessionReport) {},
        std::move(Guard)};
    auto Created = Prism::Hysteria2::ConnAdmit::Create(
        Prism::Hysteria2::AdmissionOptions{ProtocolExecutor, Auth, 4, 1, {}, {}}, std::move(Services));
    ASSERT_TRUE(Created);
    auto Admission = std::move(*Created);

    ContextRunners Runners(ControlIo, ProtocolIo);
    std::promise<std::exception_ptr> Finished;
    auto FinishedFuture = Finished.get_future();
    Net::co_spawn(
        ControlExecutor,
        [&]() -> Net::awaitable<void>
        {
            Admission->Close();
            EXPECT_TRUE(co_await Admission->Drain());
            Admission.reset();
            EXPECT_TRUE(co_await Retirement->Drain());
        },
        [&Finished](std::exception_ptr Error) { Finished.set_value(std::move(Error)); });
    EXPECT_FALSE(FinishedFuture.get());
    EXPECT_EQ(Observation->ActiveDuringDestruction.load(), 1U);
    EXPECT_EQ(Retirement->Active(), 0U);
}

TEST(Hysteria2ExecutorSplit, NativeDrainWaitsForProtocolRetirementReservation)
{
    Net::io_context ControlIo;
    Net::io_context ProtocolIo;
    const auto ControlExecutor = Net::any_io_executor(Net::make_strand(ControlIo));
    const auto ProtocolExecutor = Net::any_io_executor(Net::make_strand(ProtocolIo));
    auto Ingress =
        Prism::Testing::Quic::MakeGenerationIngress(Prism::GenerationId{72}, "hysteria-native-barrier");
    auto GenerationUse = Ingress->AcquireUse();
    ASSERT_TRUE(GenerationUse);
    auto Lifetime = std::make_shared<Prism::Protocols::QuicState>(ControlExecutor);
    auto Owner = std::make_shared<Prism::Hysteria2::QuicSession>(nullptr,
        Prism::Protocols::QuicPrep{
            Prism::Contract::QuicListenerResources{ControlExecutor, ProtocolExecutor, {}, {}, {}},
            Prism::Contract::QuicAcceptRequest{{}, {}, {}, Ingress->Metadata(), std::move(*GenerationUse)},
            Lifetime, Ingress->GenerationOwner(), {}});
    ASSERT_TRUE(Lifetime->Track(Owner));
    auto Retirement = Prism::Hysteria2::Detail::NativeSessionTestAccess::ReserveRetirement(*Owner);
    ASSERT_TRUE(Retirement);

    ContextRunners Runners(ControlIo, ProtocolIo);
    std::latch ProtocolRelease(1);
    LatchRelease ReleaseProtocol(ProtocolRelease);
    std::promise<void> ProtocolBlocked;
    auto ProtocolBlockedFuture = ProtocolBlocked.get_future();
    ASSERT_NO_THROW(Net::post(ProtocolExecutor,
        [&ProtocolRelease, &ProtocolBlocked]
        {
            ProtocolBlocked.set_value();
            ProtocolRelease.wait();
        }))
        << "failed to post protocol latch gate";
    if (ProtocolBlockedFuture.wait_for(WaitTimeout) != std::future_status::ready)
    {
        FAIL() << "protocol executor did not enter the latch gate";
    }
    ProtocolBlockedFuture.get();

    std::atomic<bool> DrainReturned{false};
    std::promise<DrainResult> ResultPromise;
    std::promise<std::exception_ptr> ErrorPromise;
    auto ResultFuture = ResultPromise.get_future();
    auto ErrorFuture = ErrorPromise.get_future();
    std::promise<void> MarkerReached;
    auto MarkerReachedFuture = MarkerReached.get_future();
    std::promise<void> ReservationQueued;
    auto ReservationQueuedFuture = ReservationQueued.get_future();
    auto Reservation = std::move(*Retirement);
    ASSERT_NO_THROW(QueueNativeBarrierProbe({Owner.get(), ControlExecutor, ProtocolExecutor, &ResultPromise,
        &ErrorPromise, &DrainReturned, &MarkerReached, &ReservationQueued, std::move(Reservation)}))
        << "failed to queue native barrier probe";
    ASSERT_EQ(MarkerReachedFuture.wait_for(WaitTimeout), std::future_status::ready);
    MarkerReachedFuture.get();
    EXPECT_FALSE(DrainReturned.load());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    ReleaseProtocol.Now();
    ASSERT_EQ(ReservationQueuedFuture.wait_for(WaitTimeout), std::future_status::ready);
    ReservationQueuedFuture.get();
    ASSERT_EQ(ErrorFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_FALSE(ErrorFuture.get());
    ASSERT_EQ(ResultFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_TRUE(ResultFuture.get());

    std::promise<std::exception_ptr> OwnerRetired;
    auto OwnerRetiredFuture = OwnerRetired.get_future();
    Net::co_spawn(
        ControlExecutor,
        [&]() -> Net::awaitable<void>
        {
            EXPECT_TRUE(co_await Owner->Drain());
            Lifetime->Close();
            EXPECT_TRUE(co_await Lifetime->Drain());
        },
        [&OwnerRetired](std::exception_ptr Error) { OwnerRetired.set_value(std::move(Error)); });
    ASSERT_EQ(OwnerRetiredFuture.wait_for(WaitTimeout), std::future_status::ready);
    EXPECT_FALSE(OwnerRetiredFuture.get());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_TRUE(Lifetime->IsRetired());
}

TEST(Hysteria2ExecutorSplit, CloseSerializesWithInFlightStartHttp3)
{
    ProviderTesting::QuicFix Fixture;
    Net::io_context ProtocolIo;
    const Net::any_io_executor ControlExecutor = Fixture.Io.get_executor();
    const Net::any_io_executor ProtocolExecutor = Net::make_strand(ProtocolIo);
    ContextRunners Runners(Fixture.Io, ProtocolIo);

    auto Services = Fixture.Services();
    Services.Quic.Listener.Executor = ControlExecutor;
    Services.Quic.Listener.ProtocolExecutor = ProtocolExecutor;
    auto Prepared = Provider::ProviderCatalog::Prepare(Fixture.Input("hysteria2"), std::move(Services));
    ASSERT_TRUE(Prepared) << Prepared.error().Path;
    auto Frozen = Prepared->Freeze();
    ASSERT_TRUE(Frozen);
    auto Bound = Frozen->Bind({});
    ASSERT_TRUE(Bound);
    const auto Factory = Bound->Find("quic-instance")->Quic();
    ASSERT_TRUE(Factory);

    auto Request = Prism::Testing::Quic::MakeRequest({Factory, Fixture.Pin->Id(), "quic-instance",
        {std::byte{0x01}}, {Net::ip::address_v4::loopback(), 4433}, {}, nullptr});
    auto Accepted = Factory->Create(std::move(Request));
    ASSERT_TRUE(Accepted) << Accepted.error().Path;
    const auto Native = std::dynamic_pointer_cast<Prism::Hysteria2::QuicSession>(Accepted->SharedOwner());
    ASSERT_TRUE(Native);

    const auto OwnerProtocol = Prism::Hysteria2::Detail::NativeSessionTestAccess::ProtocolExecutor(*Native);
    std::promise<std::thread::id> ProtocolReady;
    auto ProtocolReadyFuture = ProtocolReady.get_future();
    Net::post(OwnerProtocol, [&ProtocolReady] { ProtocolReady.set_value(std::this_thread::get_id()); });
    const auto ProtocolThread = ProtocolReadyFuture.get();
    auto Observation = std::make_shared<ProtocolHandoffObservation>();
    auto StartEnteredFuture = Observation->StartEntered.get_future();
    auto CloseEnteredFuture = Observation->CloseEntered.get_future();
    auto DrainEnteredFuture = Observation->DrainEntered.get_future();
    auto Hooks = std::make_shared<Prism::Hysteria2::Detail::NativeSessionTestHooks>();
    Hooks->AfterAdmission = [Observation, ProtocolThread]
    {
        Observation->StartOnProtocol.store(std::this_thread::get_id() == ProtocolThread);
        Observation->StartEntered.set_value();
        Observation->ReleaseStart.wait();
    };
    Hooks->CloseEntered = [Observation, ProtocolThread]
    {
        Observation->CloseOnProtocol.store(std::this_thread::get_id() == ProtocolThread);
        Observation->CloseEntered.set_value();
    };
    Hooks->DrainEntered = [Observation, ProtocolThread]
    {
        Observation->DrainOnProtocol.store(std::this_thread::get_id() == ProtocolThread);
        Observation->DrainEntered.set_value();
    };
    Prism::Hysteria2::Detail::NativeSessionTestAccess::SetTestHooks(*Native, Hooks);

    std::atomic<bool> StartSucceeded{false};
    std::promise<std::exception_ptr> StartDone;
    auto StartDoneFuture = StartDone.get_future();
    Net::co_spawn(
        OwnerProtocol,
        [Native, &StartSucceeded]() -> Net::awaitable<void>
        {
            StartSucceeded.store(
                Prism::Hysteria2::Detail::NativeSessionTestAccess::StartHttp3(*Native).has_value());
            co_return;
        },
        [&StartDone](std::exception_ptr Error) { StartDone.set_value(std::move(Error)); });
    StartEnteredFuture.get();
    EXPECT_TRUE(Observation->StartOnProtocol.load());

    std::promise<void> CloseSubmitted;
    auto CloseSubmittedFuture = CloseSubmitted.get_future();
    Net::post(ControlExecutor,
        [Native, &CloseSubmitted]
        {
            Prism::Hysteria2::Detail::NativeSessionTestAccess::CloseProtocol(*Native);
            CloseSubmitted.set_value();
        });
    CloseSubmittedFuture.get();
    EXPECT_EQ(CloseEnteredFuture.wait_for(std::chrono::milliseconds(0)), std::future_status::timeout);

    Observation->ReleaseStart.count_down();
    EXPECT_FALSE(StartDoneFuture.get());
    EXPECT_TRUE(StartSucceeded.load());
    CloseEnteredFuture.get();
    EXPECT_TRUE(Observation->CloseOnProtocol.load());

    std::promise<DrainResult> DrainDone;
    std::promise<std::exception_ptr> DrainError;
    auto DrainDoneFuture = DrainDone.get_future();
    auto DrainErrorFuture = DrainError.get_future();
    Net::co_spawn(ControlExecutor, Native->Drain(),
        [&DrainDone, &DrainError](std::exception_ptr Error, DrainResult Result) mutable
        {
            DrainError.set_value(std::move(Error));
            DrainDone.set_value(std::move(Result));
        });
    EXPECT_FALSE(DrainErrorFuture.get());
    const auto NativeDrain = DrainDoneFuture.get();
    ASSERT_TRUE(NativeDrain) << "code=" << static_cast<int>(NativeDrain.error().Code)
                             << " native=" << NativeDrain.error().Native.value();
    DrainEnteredFuture.get();
    EXPECT_TRUE(Observation->DrainOnProtocol.load());

    std::promise<DrainResult> BoundDone;
    std::promise<std::exception_ptr> BoundError;
    auto BoundDoneFuture = BoundDone.get_future();
    auto BoundErrorFuture = BoundError.get_future();
    Net::co_spawn(ControlExecutor, Bound->Drain(),
        [&BoundDone, &BoundError](std::exception_ptr Error, DrainResult Result) mutable
        {
            BoundError.set_value(std::move(Error));
            BoundDone.set_value(std::move(Result));
        });
    EXPECT_FALSE(BoundErrorFuture.get());
    const auto BindingDrain = BoundDoneFuture.get();
    ASSERT_TRUE(BindingDrain) << "code=" << static_cast<int>(BindingDrain.error().Code)
                              << " native=" << BindingDrain.error().Native.value();
}

TEST(Hysteria2ExecutorSplit, BindingClearsWorkerIdWhenPlacementFallsBack)
{
    ProviderTesting::QuicFix Fixture;
    auto Prepared = Provider::ProviderCatalog::Prepare(Fixture.Input("hysteria2"), Fixture.Services());
    ASSERT_TRUE(Prepared) << Prepared.error().Path;
    auto Frozen = Prepared->Freeze();
    ASSERT_TRUE(Frozen);
    auto Bound = Frozen->Bind({});
    ASSERT_TRUE(Bound);
    auto Factory = Bound->Find("quic-instance")->Quic();
    ASSERT_TRUE(Factory);

    auto Request = Prism::Testing::Quic::MakeRequest({Factory, Fixture.Pin->Id(), "quic-instance",
        {std::byte{0x01}}, {Net::ip::address_v4::loopback(), 4433}, {}, nullptr});
    Request.Metadata.TaskIdentity.WorkerId = Prism::WorkerId{91};
    auto Accepted = Factory->Create(std::move(Request));
    ASSERT_TRUE(Accepted) << Accepted.error().Path;
    auto Native = std::dynamic_pointer_cast<Prism::Hysteria2::QuicSession>(Accepted->SharedOwner());
    ASSERT_TRUE(Native);
    EXPECT_FALSE(Prism::Hysteria2::Detail::NativeSessionTestAccess::WorkerId(*Native));

    std::promise<void> Drained;
    auto DrainedFuture = Drained.get_future();
    Net::co_spawn(
        Fixture.Io,
        [&]() -> Net::awaitable<void>
        {
            EXPECT_TRUE(co_await Accepted->Drain());
            EXPECT_TRUE(co_await Bound->Drain());
            Drained.set_value();
        },
        [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
    Fixture.Io.run();
    DrainedFuture.get();
}
