/**
 * @file PostTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include "LifeHelp.hpp"
#include <Prism/Net/Target.hpp>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <boost/asio/this_coro.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>

namespace
{
    /** @brief 记录投递后隔离测试的完成、确认和错误结果。 */
    struct PostThenQuarantineResult final
    {
        bool DoneObserved{false};
        bool Ack{true};
        bool TimedOut{false};
        int CompletionCalls{0};
        std::exception_ptr Failure;
        Prism::Fault::Code DeliveryFailure{Prism::Fault::Code::Success};
    };

    /** @brief 保存投递后隔离测试的执行上下文和通知状态。 */
    struct PostThenQuarantineState final
    {
        Net::io_context Caller;
        Net::io_context Worker;
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer;
        std::shared_ptr<ConcurrentSignal> Done;
        bool Ack{true};
        bool DoneObserved{false};
        std::atomic<int> CompletionCalls{0};
        std::atomic<bool> TimedOut{false};
        std::exception_ptr Failure;
        Prism::Fault::Code DeliveryFailure{Prism::Fault::Code::Success};
        std::thread WorkerThread;

        PostThenQuarantineState()
            : Reclaimer(Prism::Executor::ExecReaper::Create(Worker.get_executor())),
              Done(MakeConcurrentSignal(Caller.get_executor()))
        {
        }
    };

    auto RunPostThenQuarantineCaller(std::shared_ptr<PostThenQuarantineState> State)
        -> Net::awaitable<void>
    {
        auto Delivery = std::make_shared<Prism::Runtime::Delivery>(State->Reclaimer);
        Net::co_spawn(State->Caller, Delivery->Await(),
                      [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Delivered)
                      {
                          State->CompletionCalls.fetch_add(1, std::memory_order_acq_rel);
                          State->Failure = std::move(Error);
                          State->Ack = Delivered.has_value();
                          if (!Delivered)
                              State->DeliveryFailure = Delivered.error().Code;
                          (void)State->Done->try_send(boost::system::error_code{});
                      });
        co_await Net::post(State->Caller, Net::use_awaitable);
        EXPECT_GT(State->Reclaimer->Pending(), 0U);
        State->Reclaimer->Quarantine();
        State->WorkerThread = std::thread([State] { State->Worker.run(); });
        State->DoneObserved = co_await WaitForSignalOrTimeout(State->Done, State->Caller);
        if (!State->DoneObserved)
        {
            State->TimedOut.store(true, std::memory_order_release);
            State->Caller.stop();
            State->Worker.stop();
        }
    }

    auto RunPostThenQuarantine()
        -> PostThenQuarantineResult
    {
        auto State = std::make_shared<PostThenQuarantineState>();
        auto WorkerWork = Net::make_work_guard(State->Worker);
        Net::co_spawn(State->Caller, RunPostThenQuarantineCaller(State),
                      [State](std::exception_ptr Error)
                      {
                          if (Error)
                          {
                              State->Failure = std::move(Error);
                          }
                          State->Caller.stop();
                      });
        std::thread CallerThread([State] { State->Caller.run(); });
        CallerThread.join();
        WorkerWork.reset();
        if (State->WorkerThread.joinable())
        {
            State->WorkerThread.join();
        }
        return PostThenQuarantineResult{State->DoneObserved,
                                        State->Ack,
                                        State->TimedOut.load(std::memory_order_acquire),
                                        State->CompletionCalls.load(std::memory_order_acquire),
                                        State->Failure,
                                        State->DeliveryFailure};
    }

    /** @brief 记录排队投递丢失测试的完成和交付状态。 */
    struct QueuedDropProbe final
    {
        std::atomic<bool> Pending{false};
        std::atomic<bool> Delivered{false};
        std::atomic<int> CompletionCalls{0};
    };

    /** @brief 保存排队投递丢失测试的上下文、回收器和同步状态。 */
    struct QueuedDropState final
    {
        std::unique_ptr<Net::io_context> Caller{std::make_unique<Net::io_context>()};
        Net::io_context Owner;
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer;
        std::shared_ptr<std::promise<void>> ReadyPromise{std::make_shared<std::promise<void>>()};
        std::shared_ptr<QueuedDropProbe> Result{std::make_shared<QueuedDropProbe>()};
        std::thread CallerThread;

        QueuedDropState() : Reclaimer(Prism::Executor::ExecReaper::Create(Owner.get_executor()))
        {
        }
    };

    auto RunQueuedDropCaller(std::shared_ptr<QueuedDropState> State)
        -> Net::awaitable<void>
    {
        auto Delivery = std::make_shared<Prism::Runtime::Delivery>(State->Reclaimer);
        Net::co_spawn(
            *State->Caller, Delivery->Await(),
            [Result = State->Result](std::exception_ptr, std::expected<void, Prism::Fault::Failure> Delivered)
            {
                Result->CompletionCalls.fetch_add(1, std::memory_order_acq_rel);
                Result->Delivered.store(Delivered.has_value(), std::memory_order_release);
            });
        co_await Net::post(*State->Caller, Net::use_awaitable);
        State->Result->Pending.store(State->Reclaimer->Pending() > 0U, std::memory_order_release);
        State->ReadyPromise->set_value();
    }

    auto RunQueuedDropGuard()
        -> std::shared_ptr<QueuedDropProbe>
    {
        auto State = std::make_shared<QueuedDropState>();
        auto ReadyFuture = State->ReadyPromise->get_future();
        Net::co_spawn(*State->Caller, RunQueuedDropCaller(State),
                      [State](std::exception_ptr Error)
                      {
                          if (Error)
                          {
                              State->Caller->stop();
                          }
                      });
        State->CallerThread = std::thread([State] { State->Caller->run(); });
        const auto Ready = ReadyFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            State->Caller->stop();
            State->CallerThread.join();
            State->Caller.reset();
            return State->Result;
        }
        EXPECT_TRUE(State->Result->Pending.load(std::memory_order_acquire));
        State->Caller->stop();
        State->CallerThread.join();
        State->Caller.reset();
        State->Reclaimer->Quarantine();
        std::thread OwnerThread([State] { State->Owner.run(); });
        OwnerThread.join();
        EXPECT_EQ(State->Reclaimer->Pending(), 0U);
        EXPECT_EQ(State->Reclaimer->QuarantinedCount(), 1U);
        return State->Result;
    }

    auto AcceptAfterRelease(std::shared_ptr<ByteChannel> Release, std::shared_ptr<ByteChannel> Started,
                            Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Input.Inbound)};
        Plane.Target =
            Prism::Network::Target{Prism::Network::Host{Prism::Network::Ipv4Bytes{{127U, 0U, 0U, 1U}}}, 443U};
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        EXPECT_TRUE(Started->try_send(boost::system::error_code{}));
        co_await WaitForRelease(Release);
        co_return Plane;
    }

    /** @brief 创建由测试通道控制释放时机的入站准入操作。 */
    struct ReleaseAcceptFactory final
    {
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AcceptAfterRelease(Release, Started, std::move(Input));
        }
    };

    /** @brief 为投递测试创建由通道控制释放时机的会话。 */
    struct ReleaseSessionFactory final
    {
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;

        auto operator()(Prism::Runtime::SessionAdmission) const
            -> std::shared_ptr<Prism::Runtime::Session>
        {
            Prism::Runtime::SessionOptions Options;
            Options.Services->Bytes = Prism::Testing::Runtime::MakeListenerTestBytePool();
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(ReleaseAcceptFactory{Release, Started});
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    /** @brief 持有监听器内存拨号测试使用的流对。 */
    struct ListenerMemoryDialState final
    {
        explicit ListenerMemoryDialState(Net::any_io_executor Executor)
            : Streams(Prism::MakeMemoryPair(std::move(Executor)))
        {
        }

        std::pair<Prism::MemStream, Prism::MemStream> Streams;
    };

    auto RunListenerMemoryDial(const std::shared_ptr<ListenerMemoryDialState>& State,
                               const Prism::Network::Target& Target)
        -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
    {
        (void)Target;
        const auto Shutdown = co_await State->Streams.second.WriteShutdown();
        if (!Shutdown)
            co_return std::unexpected(Shutdown.error());
        Prism::SharedIoCarrier Outbound =
            std::make_shared<Prism::MemStream>(std::move(State->Streams.first));
        co_return Outbound;
    }

    /** @brief 在会话流量退休时通知测试并返回可配置的错误。 */
    class SessionCompletionTrafficSink final : public Prism::Foundation::FlowSink
    {
    public:
        explicit SessionCompletionTrafficSink(std::shared_ptr<ByteChannel> Value,
                                              Prism::Fault::Failure RetirementFailure = {})
            : Finished_(std::move(Value)), RetirementFailure_(RetirementFailure)
        {
        }

        auto Report(Prism::Foundation::TrafficEvent) noexcept
            -> void override
        {
        }

        auto Retire(Prism::Foundation::TrafficRetirement)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Finished_->try_send(boost::system::error_code{}))
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (RetirementFailure_.Failed())
                co_return std::unexpected(RetirementFailure_);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        std::shared_ptr<ByteChannel> Finished_;
        Prism::Fault::Failure RetirementFailure_;
    };

    /** @brief 创建可控制释放并观察会话完成和错误的测试会话。 */
    struct ControlledReleaseSessionFactory final
    {
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;
        std::shared_ptr<ByteChannel> Finished;
        std::shared_ptr<std::shared_ptr<Prism::Runtime::SessCtrl>> ActiveControl;
        std::shared_ptr<ByteChannel> ErrorReady{};
        std::shared_ptr<std::optional<Prism::Fault::Failure>> ObservedFailure{};
        std::shared_ptr<Prism::Fault::Failure> RetirementFailure{};
        std::shared_ptr<ListenerMemoryDialState> MemoryDial{};
        std::shared_ptr<std::weak_ptr<Prism::Runtime::Session>> ActiveSession{};

        auto operator()(Prism::Runtime::SessionAdmission) const
            -> std::shared_ptr<Prism::Runtime::Session>
        {
            auto Control = std::make_shared<Prism::Runtime::SessCtrl>();
            *ActiveControl = Control;
            if (ErrorReady && ObservedFailure)
            {
                Control->SetErrorHook(Prism::Runtime::SessCtrl::IdentityErrorHook{
                    [ErrorReady = ErrorReady, ObservedFailure = ObservedFailure](
                        const Prism::Lifecycle::TaskIdentity&, const Prism::Fault::Failure Failure)
                    {
                        *ObservedFailure = Failure;
                        (void)ErrorReady->try_send(boost::system::error_code{});
                    }});
            }
            Prism::Runtime::SessionOptions Options;
            Options.Control = Control;
            Options.Services->Bytes = Prism::Testing::Runtime::MakeListenerTestBytePool();
            Prism::Fault::Failure RetirementFailureValue;
            if (RetirementFailure)
            {
                RetirementFailureValue = *RetirementFailure;
            }
            Options.Services->Traffic = std::make_shared<SessionCompletionTrafficSink>(
                Finished, RetirementFailureValue);
            if (MemoryDial)
            {
                Options.Services->Dial = [MemoryDial = MemoryDial](const Prism::Network::Target& Target)
                    -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
                {
                    auto Dialed = co_await RunListenerMemoryDial(MemoryDial, Target);
                    if (!Dialed)
                        co_return std::unexpected(Dialed.error());
                    co_return Prism::Network::DialStream{std::move(*Dialed)};
                };
            }
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(ReleaseAcceptFactory{Release, Started});
            auto SessionOwner = std::make_shared<Prism::Runtime::Session>(std::move(Options));
            if (ActiveSession)
                *ActiveSession = SessionOwner;
            return SessionOwner;
        }
    };

    auto WaitForAcceptStarted(const std::shared_ptr<ByteChannel>& Started)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await Started->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
    }

    auto AwaitListenerShutdown(std::shared_ptr<Prism::Runtime::TcpListen> Listener,
                               std::shared_ptr<bool> Completed, std::shared_ptr<ByteChannel> Started)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(Started->try_send(boost::system::error_code{}));
        const auto Result = co_await Listener->Shutdown();
        EXPECT_TRUE(Result);
        if (Result)
            *Completed = true;
    }

    /** @brief 持有监听器停机测试的监听器和同步通道。 */
    struct ListenerShutdownRequest final
    {
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        Net::any_io_executor Executor;
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;
        std::shared_ptr<bool> ShutdownCompleted;
    };

    auto RunListenerShutdown(ListenerShutdownRequest Request)
        -> Net::awaitable<void>
    {
        EXPECT_EQ(co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0)),
                  Prism::Fault::Code::Success);
        const auto Port = Request.Listener->LocalEndpoint().port();
        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        std::error_code ErrorCode;
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Port});
        Prism::SharedIoCarrier Client;
        if (Dialed)
        {
            Client = std::move(*Dialed);
            ErrorCode.clear();
        }
        else
        {
            ErrorCode = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(ErrorCode);
        const bool ClientReady = Client != nullptr;
        EXPECT_TRUE(ClientReady);
        if (!ClientReady)
        {
            Request.Listener->Stop();
            co_return;
        }

        const std::string Greeting("\x05\x01\x00", 3);
        const auto Write = co_await Client->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        EXPECT_FALSE(ErrorCode);
        if (ErrorCode)
        {
            Request.Listener->Stop();
            co_await Request.Listener->Shutdown();
            co_return;
        }
        co_await WaitForAcceptStarted(Request.Started);
        EXPECT_EQ(Request.Listener->Registry().Size(), 1U);

        Request.Listener->Stop();
        EXPECT_EQ(Request.Listener->Registry().Size(), 1U);
        auto ShutdownStarted = MakeReleaseChannel(Request.Executor);
        auto ShutdownFinished = MakeReleaseChannel(Request.Executor);
        std::exception_ptr ShutdownException;
        Net::co_spawn(Request.Executor,
                      AwaitListenerShutdown(Request.Listener, Request.ShutdownCompleted, ShutdownStarted),
                      [ShutdownFinished, &ShutdownException](std::exception_ptr Error)
                      {
                          ShutdownException = std::move(Error);
                          (void)ShutdownFinished->try_send(boost::system::error_code{});
                      });
        co_await WaitForRelease(ShutdownStarted);
        EXPECT_FALSE(*Request.ShutdownCompleted);
        const auto Concurrent = co_await Request.Listener->Shutdown();
        EXPECT_FALSE(Concurrent);
        if (!Concurrent)
            EXPECT_EQ(Concurrent.error().Code, Prism::Fault::Code::WouldBlock);
        (void)Request.Release->try_send(boost::system::error_code{});
        co_await WaitForRelease(ShutdownFinished);
        EXPECT_FALSE(ShutdownException);
        EXPECT_TRUE(*Request.ShutdownCompleted);
        EXPECT_TRUE(co_await Request.Listener->Shutdown());
        (void)Client->Close();
    }

    /** @brief 持有监听器析构测试的监听器和同步通道。 */
    struct ListenerDestructorRequest final
    {
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        Net::any_io_executor Executor;
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;
        std::shared_ptr<ByteChannel> Finished;
        std::shared_ptr<std::shared_ptr<Prism::Runtime::SessCtrl>> ActiveControl;
        std::shared_ptr<std::weak_ptr<Prism::Runtime::Session>> SessionOwner;
        std::shared_ptr<Prism::SharedIoCarrier> Client;
    };

    /** @brief 持有监听器自身停机测试的监听器和同步通道。 */
    struct ListenerOwnedShutdownRequest final
    {
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;
    };

    auto RunListenerOwnedShutdown(ListenerOwnedShutdownRequest Request)
        -> Net::awaitable<void>
    {
        EXPECT_EQ(co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0)),
                  Prism::Fault::Code::Success);
        Prism::Network::DialEgress Dialer(
            {co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto Dialed =
            co_await Dialer.Connect({Prism::Network::Host{Prism::Network::Ipv4Bytes{{127U, 0U, 0U, 1U}}},
                                     Request.Listener->LocalEndpoint().port()});
        EXPECT_TRUE(Dialed);
        if (!Dialed)
            co_return;
        auto Client = std::move(*Dialed);
        constexpr std::array<std::byte, 3> Greeting{std::byte{0x05}, std::byte{0x01}, std::byte{0x00}};
        EXPECT_TRUE((co_await Client->WriteSome(Greeting)).Failure.Succeeded());
        co_await WaitForAcceptStarted(Request.Started);
        auto Operation = Request.Listener->Shutdown();
        Request.Listener.reset();
        Net::steady_timer Tick(co_await Net::this_coro::executor);
        Tick.expires_after(std::chrono::milliseconds(1));
        co_await Tick.async_wait(Net::use_awaitable);
        EXPECT_TRUE(Request.Release->try_send(boost::system::error_code{}));
        const auto Shutdown = co_await std::move(Operation);
        EXPECT_TRUE(Shutdown);
        (void)Client->Close();
    }

    auto RunListenerDestructorProbe(ListenerDestructorRequest Request)
        -> Net::awaitable<void>
    {
        EXPECT_EQ(co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0)),
                  Prism::Fault::Code::Success);
        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        std::error_code ErrorCode;
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.Listener->LocalEndpoint().port()});
        if (Dialed)
        {
            *Request.Client = std::move(*Dialed);
            ErrorCode.clear();
        }
        else
        {
            ErrorCode = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(ErrorCode);
        const bool ClientReady = *Request.Client != nullptr;
        EXPECT_TRUE(ClientReady);
        if (!ClientReady)
        {
            co_return;
        }

        const std::string Greeting("\x05\x01\x00", 3);
        const auto Write = co_await (*Request.Client)
                               ->WriteSome(std::span<const std::byte>(
                                   reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        EXPECT_FALSE(ErrorCode);
        if (ErrorCode)
        {
            Request.Listener->Stop();
            co_return;
        }
        co_await WaitForAcceptStarted(Request.Started);
        EXPECT_NE(*Request.ActiveControl, nullptr);
        if (*Request.ActiveControl)
        {
            EXPECT_EQ(Request.Listener->Registry().Size(), 1U);
        }
    }

    auto AwaitListenerCompletionAndDrain(std::shared_ptr<ByteChannel> Finished,
                                         std::shared_ptr<Prism::Runtime::SessCtrl> Control,
                                         std::weak_ptr<Prism::Runtime::Session> SessionOwner)
        -> Net::awaitable<void>
    {
        co_await WaitForRelease(Finished);
        for (std::size_t Attempt = 0;
             Attempt < 100U && (!SessionOwner.expired() || Control->Metrics().Active != 0U); ++Attempt)
        {
            Net::steady_timer Tick(co_await Net::this_coro::executor);
            Tick.expires_after(std::chrono::milliseconds(1));
            co_await Tick.async_wait(Net::use_awaitable);
        }
        EXPECT_TRUE(SessionOwner.expired());
        const auto Drained = co_await Control->Drain();
        EXPECT_TRUE(Drained);
    }

    /** @brief 提供监听器流量退休失败测试的上下文和同步资源。 */
    struct ListenerTrafficRetirementFailureRequest final
    {
        Net::io_context& Ioc;
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        std::shared_ptr<ByteChannel> Release;
        std::shared_ptr<ByteChannel> Started;
        std::shared_ptr<ByteChannel> Finished;
        std::shared_ptr<ByteChannel> ErrorReady;
    };

    auto RunListenerTrafficRetirementFailureProbe(ListenerTrafficRetirementFailureRequest Request)
        -> Net::awaitable<void>
    {
        const auto StartResult =
            co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartResult, Prism::Fault::Code::Success);
        if (StartResult != Prism::Fault::Code::Success)
            co_return;

        Prism::Network::DialEgress Dialer({Request.Ioc.get_executor(), {}, std::chrono::seconds(10)});
        auto Dialed =
            co_await Dialer.Connect({Prism::Network::Host{Prism::Network::Ipv4Bytes{{127U, 0U, 0U, 1U}}},
                                     Request.Listener->LocalEndpoint().port()});
        EXPECT_TRUE(Dialed);
        if (!Dialed)
        {
            (void)co_await Request.Listener->Shutdown();
            co_return;
        }
        Prism::SharedIoCarrier Client = std::move(*Dialed);
        constexpr std::array<std::byte, 3> Greeting{std::byte{0x05}, std::byte{0x01}, std::byte{0x00}};
        const auto Written = co_await Client->WriteSome(Greeting);
        EXPECT_TRUE(Written.Failure.Succeeded());
        if (Written.Failure.Failed())
        {
            (void)co_await Request.Listener->Shutdown();
            co_return;
        }

        const bool AcceptStarted = co_await WaitForSignalOrTimeout(Request.Started, Request.Ioc);
        EXPECT_TRUE(AcceptStarted);
        if (!AcceptStarted)
        {
            (void)Client->Close();
            (void)co_await Request.Listener->Shutdown();
            co_return;
        }
        const auto HalfClosed = co_await Client->WriteShutdown();
        EXPECT_TRUE(HalfClosed);
        if (!HalfClosed)
        {
            (void)Client->Close();
            (void)co_await Request.Listener->Shutdown();
            co_return;
        }
        EXPECT_TRUE(Request.Release->try_send(boost::system::error_code{}));

        const bool TrafficRetirementCompleted =
            co_await WaitForSignalOrTimeout(Request.Finished, Request.Ioc);
        EXPECT_TRUE(TrafficRetirementCompleted);
        if (!TrafficRetirementCompleted)
        {
            (void)Client->Close();
            (void)co_await Request.Listener->Shutdown();
            co_return;
        }
        const bool FailureReported = co_await WaitForSignalOrTimeout(Request.ErrorReady, Request.Ioc);
        EXPECT_TRUE(FailureReported);
        (void)Client->Close();
        const auto Shutdown = co_await Request.Listener->Shutdown();
        EXPECT_TRUE(Shutdown);
    }
}

TEST(SessionDeliveryLifecycle, PostThenQuarantineReturnsFalseWithoutHanging)
{
    const auto Result = RunPostThenQuarantine();
    EXPECT_FALSE(Result.TimedOut);
    EXPECT_TRUE(Result.DoneObserved);
    EXPECT_FALSE(Result.Ack);
    EXPECT_EQ(Result.CompletionCalls, 1);
    EXPECT_EQ(Result.Failure, nullptr);
    EXPECT_EQ(Result.DeliveryFailure, Prism::Fault::Code::Blocked);
}

TEST(SessionDeliveryLifecycle, QueuedDropGuardSurvivesCallerIoDestruction)
{
    const auto Result = RunQueuedDropGuard();
    EXPECT_TRUE(Result->Pending.load(std::memory_order_acquire));
    EXPECT_FALSE(Result->Delivered.load(std::memory_order_acquire));
    EXPECT_LE(Result->CompletionCalls.load(std::memory_order_acquire), 1);
}

TEST(TcpListenerLifecycle, StopOnlyStopsAcceptAndControllerShutdownDrainsSessions)
{
    Net::io_context Ioc;
    auto Release = MakeReleaseChannel(Ioc.get_executor());
    auto Started = MakeReleaseChannel(Ioc.get_executor());
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(Prism::Runtime::TcpListen::Options{
        .Executor = Ioc.get_executor(),
        .Factory = ReleaseSessionFactory{Release, Started},
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{1})});
    auto ShutdownCompleted = std::make_shared<bool>(false);

    RunCoro(Ioc,
            RunListenerShutdown(
                ListenerShutdownRequest{Listener, Ioc.get_executor(), Release, Started, ShutdownCompleted}));
}

TEST(TcpListenerLifecycle, DestructorRequestsCancellationWithoutWaitingForDrain)
{
    Net::io_context Ioc;
    auto Release = MakeReleaseChannel(Ioc.get_executor());
    auto Started = MakeReleaseChannel(Ioc.get_executor());
    auto Finished = MakeReleaseChannel(Ioc.get_executor());
    auto ActiveControl = std::make_shared<std::shared_ptr<Prism::Runtime::SessCtrl>>();
    auto SessionOwner = std::make_shared<std::weak_ptr<Prism::Runtime::Session>>();
    auto Client = std::make_shared<Prism::SharedIoCarrier>();
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(Prism::Runtime::TcpListen::Options{
        .Executor = Ioc.get_executor(),
        .Factory = ControlledReleaseSessionFactory{Release,
                                                   Started,
                                                   Finished,
                                                   ActiveControl,
                                                   {},
                                                   {},
                                                   {},
                                                   {},
                                                   SessionOwner},
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{1})});

    RunCoro(
        Ioc,
        RunListenerDestructorProbe(ListenerDestructorRequest{Listener, Ioc.get_executor(), Release, Started,
                                                             Finished, ActiveControl, SessionOwner, Client}));

    ASSERT_NE(*ActiveControl, nullptr);
    ASSERT_FALSE(SessionOwner->expired());
    auto Control = *ActiveControl;
    Ioc.restart();
    Listener.reset();
    EXPECT_TRUE(Control->IsCancelled());
    EXPECT_EQ(Control->CancellationReason(), Prism::Runtime::SessionCancellationReason::Shutdown);
    EXPECT_FALSE(Control->IsClosed());
    EXPECT_FALSE(SessionOwner->expired());

    Release->try_send(boost::system::error_code{});
    if (*Client)
    {
        (void)(*Client)->Close();
    }
    RunCoro(Ioc, AwaitListenerCompletionAndDrain(Finished, Control, *SessionOwner));
    EXPECT_TRUE(SessionOwner->expired());
    EXPECT_EQ(Control->Metrics().Active, 0U);
    EXPECT_TRUE(Control->IsClosed());
}

TEST(TcpListenerLifecycle, ShutdownOwnsLifetimeAcrossListenerDestruction)
{
    Net::io_context Ioc;
    auto Release = MakeReleaseChannel(Ioc.get_executor());
    auto Started = MakeReleaseChannel(Ioc.get_executor());
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(Prism::Runtime::TcpListen::Options{
        .Executor = Ioc.get_executor(),
        .Factory = ReleaseSessionFactory{Release, Started},
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{1})});

    RunCoro(Ioc, RunListenerOwnedShutdown(ListenerOwnedShutdownRequest{Listener, Release, Started}));
}

TEST(TcpListenerLifecycle, TrafficRetirementFailureIsReportedAfterNetworkDrain)
{
    Net::io_context Ioc;
    auto Release = MakeReleaseChannel(Ioc.get_executor());
    auto Started = MakeReleaseChannel(Ioc.get_executor());
    auto Finished = MakeReleaseChannel(Ioc.get_executor());
    auto ErrorReady = MakeReleaseChannel(Ioc.get_executor());
    auto ActiveControl = std::make_shared<std::shared_ptr<Prism::Runtime::SessCtrl>>();
    auto ObservedFailure = std::make_shared<std::optional<Prism::Fault::Failure>>();
    auto RetirementFailure = std::make_shared<Prism::Fault::Failure>(Prism::Fault::Code::ResourceUnavailable);
    auto MemoryDial = std::make_shared<ListenerMemoryDialState>(Ioc.get_executor());
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(Prism::Runtime::TcpListen::Options{
        .Executor = Ioc.get_executor(),
        .Factory = ControlledReleaseSessionFactory{Release,
                                                   Started,
                                                   Finished,
                                                   ActiveControl,
                                                   ErrorReady,
                                                   ObservedFailure,
                                                   RetirementFailure,
                                                   MemoryDial,
                                                   {}},
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{1})});

    RunCoro(Ioc,
            RunListenerTrafficRetirementFailureProbe(ListenerTrafficRetirementFailureRequest{
                Ioc, Listener, Release, Started, Finished, ErrorReady}));

    ASSERT_NE(*ActiveControl, nullptr);
    ASSERT_TRUE(ObservedFailure->has_value());
    EXPECT_EQ((*ObservedFailure)->Code, Prism::Fault::Code::ResourceUnavailable);
}
