/** @file RetireAck.cpp @brief 退休回执的取消和跨执行域生命周期。 */
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <future>
#include <memory>
#include <optional>
#include <stdexcept>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    using Tcp = Net::ip::tcp;

    /** @brief 持有退休测试的执行器、载体和退休 owner。 */
    struct OwnerProbe final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Transport::Reliable> Carrier;
        std::shared_ptr<Transport::RelaySessionRetirement> Owner;
    };

    /**
     * @brief 打开 relay session，创建并启用退休 owner。
     * @param Probe 共享持有的载体、执行器和结果槽位。
     * @return 等待准备结束；打开、创建或启用失败时抛出异常。
     */
    auto PrepareOwner(std::shared_ptr<OwnerProbe> Probe)
        -> Net::awaitable<void>
    {
        auto Session = co_await Transport::RelaySession::Open(Probe->Carrier, Probe->Executor);
        if (!Session)
            throw std::runtime_error("relay session was not opened");
        auto Created = Transport::RelaySessionRetirement::Create(Session);
        if (!Created)
            throw std::runtime_error("retirement owner was not created");
        Probe->Owner = std::move(*Created);
        if (!Probe->Owner->Arm())
            throw std::runtime_error("retirement owner was not armed");
    }

    [[nodiscard]] auto RetireOnRawWorker(std::shared_ptr<OwnerProbe> Probe)
        -> Net::awaitable<Transport::RelaySessionRetirementResult>
    {
        co_await PrepareOwner(Probe);
        const auto Result = co_await Probe->Owner->Retire();
        if (!Result.Retired)
            Probe->Owner->RequestRetirement();
        co_return Result;
    }

    /** @brief 保存直接和排队退休结果及载体排空状态。 */
    struct QueuedRetirementOutcome final
    {
        Transport::RelaySessionRetirementResult Direct;
        Transport::RelaySessionRetirementResult Queued;
        bool CarrierDrained{false};
    };

    [[nodiscard]] auto RetireQueuedOnRawWorker(std::shared_ptr<OwnerProbe> Probe)
        -> Net::awaitable<QueuedRetirementOutcome>
    {
        co_await PrepareOwner(Probe);
        const auto Attempt = Probe->Owner->RequestRetirementReceipt();
        if (!Attempt)
            throw std::runtime_error("retirement request was rejected");
        const auto Direct = co_await Probe->Owner->Retire();
        const auto Queued = co_await Transport::RelaySessionRetirement::AwaitRetirement(*Attempt);
        const auto Drained = co_await Probe->Carrier->Activity()->Drain();
        co_return QueuedRetirementOutcome{Direct, Queued, Drained.has_value()};
    }

    /** @brief 保存退休回执等待的异常和结果。 */
    struct WaitOutcome final
    {
        std::exception_ptr Error;
        Transport::RelaySessionRetirementResult Value;
    };

    [[nodiscard]] auto BeforeWaitCanceled(std::shared_ptr<Transport::RelaySessionRetirementAttempt> Attempt,
        std::shared_ptr<Net::cancellation_signal> Signal)
        -> Net::awaitable<Transport::RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Signal->emit(Net::cancellation_type::terminal);
        co_return co_await Transport::RelaySessionRetirement::AwaitRetirement(std::move(Attempt));
    }

    [[nodiscard]] auto LaunchWait(const Net::any_io_executor& Executor,
        Net::awaitable<Transport::RelaySessionRetirementResult> Work,
        const std::shared_ptr<Net::cancellation_signal>& Signal)
        -> std::future<WaitOutcome>
    {
        auto Done = std::make_shared<std::promise<WaitOutcome>>();
        auto Future = Done->get_future();
        Net::co_spawn(Executor, std::move(Work),
            Net::bind_cancellation_slot(Signal->slot(),
                [Done, Signal](std::exception_ptr Error, Transport::RelaySessionRetirementResult Value)
                {
                    (void)Signal;
                    Done->set_value(WaitOutcome{std::move(Error), Value});
                }));
        return Future;
    }

    /**
     * @brief 驱动事件循环并等待退休回执；超时则停止循环。
     * @param Io 借用的事件循环，须存活至工作线程退出。
     * @param Future 借用的结果 future，须存活至等待结束。
     * @return 两秒内就绪时交付结果，否则返回空值。
     */
    [[nodiscard]] auto WaitForResult(Net::io_context& Io, std::future<WaitOutcome>& Future)
        -> std::optional<WaitOutcome>
    {
        std::thread Runner([&Io] { Io.run(); });
        const bool Completed = Future.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        if (!Completed)
            Io.stop();
        Runner.join();
        if (!Completed)
            return {};
        return Future.get();
    }

    [[nodiscard]] auto CancelRegisteredWait(
        const std::shared_ptr<Transport::RelaySessionRetirementAttempt>& Attempt,
        const std::shared_ptr<Prism::Executor::IoContextOwner>& Context)
        -> std::optional<WaitOutcome>
    {
        const auto Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto Signal = std::make_shared<Net::cancellation_signal>();
        auto Future =
            LaunchWait(Executor, Transport::RelaySessionRetirement::AwaitRetirement(Attempt), Signal);
        auto Ready = std::make_shared<std::promise<void>>();
        auto ReadyFuture = Ready->get_future();
        Net::post(Executor, [Ready] { Ready->set_value(); });
        std::thread Runner([Context] { Context->Io.run(); });
        const bool Started = ReadyFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        if (Started)
            Net::post(Executor, [Signal] { Signal->emit(Net::cancellation_type::terminal); });
        const bool Completed =
            Started && Future.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        if (!Completed)
            Context->Io.stop();
        Runner.join();
        if (!Completed)
            return {};
        return Future.get();
    }

    [[nodiscard]] auto WaitOnUnregisteredContext(
        const std::shared_ptr<Transport::RelaySessionRetirementAttempt>& Attempt)
        -> std::optional<WaitOutcome>
    {
        Net::io_context External;
        const auto Executor = Net::make_strand(Net::any_io_executor(External.get_executor()));
        auto Signal = std::make_shared<Net::cancellation_signal>();
        auto Future =
            LaunchWait(Executor, Transport::RelaySessionRetirement::AwaitRetirement(Attempt), Signal);
        return WaitForResult(External, Future);
    }

    [[nodiscard]] auto CompleteOnOwnedContext(
        const std::shared_ptr<Transport::RelaySessionRetirementAttempt>& Attempt,
        const std::shared_ptr<Prism::Executor::IoContextOwner>& Worker)
        -> std::optional<WaitOutcome>
    {
        auto Caller = Prism::Executor::IoContextOwner::Create();
        const auto Executor = Net::make_strand(Net::any_io_executor(Caller->Io.get_executor()));
        auto Signal = std::make_shared<Net::cancellation_signal>();
        auto Future =
            LaunchWait(Executor, Transport::RelaySessionRetirement::AwaitRetirement(Attempt), Signal);
        auto Ready = std::make_shared<std::promise<void>>();
        auto ReadyFuture = Ready->get_future();
        Net::post(Executor, [Ready] { Ready->set_value(); });
        std::thread Runner([Caller] { Caller->Io.run(); });
        const bool Started = ReadyFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        auto WorkerDone = std::make_shared<std::promise<std::exception_ptr>>();
        auto WorkerFuture = WorkerDone->get_future();
        std::thread WorkerRunner(
            [Worker, WorkerDone]
            {
                try
                {
                    Worker->Io.run();
                    WorkerDone->set_value(std::exception_ptr{});
                }
                catch (...)
                {
                    WorkerDone->set_value(std::current_exception());
                }
            });
        const bool Completed =
            Started && Future.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        const bool WorkerFinished =
            WorkerFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        if (!Completed)
            Caller->Io.stop();
        if (!WorkerFinished)
            Worker->Io.stop();
        WorkerRunner.join();
        Runner.join();
        if (!Completed || !WorkerFinished)
            return {};
        if (const auto Error = WorkerFuture.get())
            std::rethrow_exception(Error);
        return Future.get();
    }

    [[nodiscard]] auto StopRegisteredWait(
        const std::shared_ptr<Transport::RelaySessionRetirementAttempt>& Attempt,
        const std::shared_ptr<Prism::Executor::IoContextOwner>& Context)
        -> bool
    {
        const auto Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        auto Signal = std::make_shared<Net::cancellation_signal>();
        auto Future =
            LaunchWait(Executor, Transport::RelaySessionRetirement::AwaitRetirement(Attempt), Signal);
        auto Ready = std::make_shared<std::promise<void>>();
        auto ReadyFuture = Ready->get_future();
        Net::post(Executor, [Ready] { Ready->set_value(); });
        std::thread Runner([Context] { Context->Io.run(); });
        const bool Started = ReadyFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        const bool Pending = Future.wait_for(std::chrono::seconds(0)) == std::future_status::timeout;
        Context->Io.stop();
        Runner.join();
        return Started && Pending;
    }

    TEST(StreamRelayCancellation, RawWorkerExecutesRetirementWithoutCrossDomainWait)
    {
        auto Storage = Prism::Executor::CloseStore::ProcessStorage();
        const auto InitialPending = Storage->Pending();
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        auto Probe = std::make_shared<OwnerProbe>();
        Probe->Executor = Executor;
        Probe->Carrier = std::make_shared<Transport::Reliable>(Acceptor.accept());
        std::exception_ptr Error;
        std::optional<Transport::RelaySessionRetirementResult> Outcome;
        Net::co_spawn(Executor, RetireOnRawWorker(Probe),
            [&Error, &Outcome](std::exception_ptr Exception, Transport::RelaySessionRetirementResult Result)
            {
                Error = std::move(Exception);
                Outcome = Result;
            });
        Io.run();
        boost::system::error_code CloseError;
        Peer.close(CloseError);
        Acceptor.close(CloseError);
        Storage->Collect();
        ASSERT_FALSE(Error);
        ASSERT_TRUE(Outcome);
        EXPECT_TRUE(Outcome->Retired);
        EXPECT_TRUE(Outcome->Failure.Succeeded());
        EXPECT_TRUE(Probe->Owner->IsRetired());
        EXPECT_EQ(Storage->Pending(), InitialPending);
    }

    TEST(StreamRelayCancellation, RawWorkerJoinsQueuedRetirementBeforeDelivery)
    {
        auto Storage = Prism::Executor::CloseStore::ProcessStorage();
        const auto InitialPending = Storage->Pending();
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        auto Probe = std::make_shared<OwnerProbe>();
        Probe->Executor = Executor;
        Probe->Carrier = std::make_shared<Transport::Reliable>(Acceptor.accept());
        std::exception_ptr Error;
        std::optional<QueuedRetirementOutcome> Outcome;
        Net::co_spawn(Executor, RetireQueuedOnRawWorker(Probe),
            [&Error, &Outcome](std::exception_ptr Exception, QueuedRetirementOutcome Result)
            {
                Error = std::move(Exception);
                Outcome = Result;
            });
        Io.run();
        boost::system::error_code CloseError;
        Peer.close(CloseError);
        Acceptor.close(CloseError);
        Storage->Collect();
        ASSERT_FALSE(Error);
        ASSERT_TRUE(Outcome);
        EXPECT_TRUE(Outcome->Direct.Retired);
        EXPECT_TRUE(Outcome->Direct.Failure.Succeeded());
        EXPECT_TRUE(Outcome->Queued.Retired);
        EXPECT_TRUE(Outcome->Queued.Failure.Succeeded());
        EXPECT_TRUE(Outcome->CarrierDrained);
        EXPECT_TRUE(Probe->Owner->IsRetired());
        EXPECT_EQ(Storage->Pending(), InitialPending);
    }

    TEST(StreamRelayCancellation, ProcessStorageRetriesRetirementOnOriginalWorker)
    {
        auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const std::weak_ptr<Prism::Executor::CloseStore> WeakStorage = Storage;
        auto Worker = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Net::make_strand(Net::any_io_executor(Worker->Io.get_executor()));
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        auto Probe = std::make_shared<OwnerProbe>();
        Probe->Executor = Executor;
        Probe->Carrier = std::make_shared<Transport::Reliable>(Acceptor.accept());
        std::exception_ptr PrepareError;
        Net::co_spawn(Executor, PrepareOwner(Probe),
            [&PrepareError, Worker](std::exception_ptr Error)
            {
                PrepareError = std::move(Error);
                Worker->Io.stop();
            });
        Worker->Io.run();
        ASSERT_FALSE(PrepareError);
        ASSERT_TRUE(Probe->Owner);
        EXPECT_GT(ProcessStorage->Pending(), InitialProcessPending);

        Storage.reset();
        EXPECT_FALSE(WeakStorage.expired());
        ProcessStorage->Retry();
        EXPECT_FALSE(Probe->Owner->IsRetired());
        EXPECT_TRUE(Probe->Carrier->IsOpen());
        EXPECT_EQ(Probe->Owner->Failure().Code, Prism::Fault::Code::Blocked);

        Worker->Io.restart();
        ProcessStorage->Retry();
        Worker->Io.run();
        EXPECT_TRUE(Probe->Owner->IsRetired());
        EXPECT_EQ(Probe->Owner->Failure().Code, Prism::Fault::Code::Blocked);
        EXPECT_FALSE(Probe->Carrier->IsOpen());
        EXPECT_TRUE(Probe->Carrier->Activity()->IsRetired());
        Probe->Carrier.reset();
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
        EXPECT_TRUE(WeakStorage.expired());
    }

    TEST(StreamRelayCancellation, CanceledAndDestroyedWaitersLeaveRetirementOwnerRetryable)
    {
        auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
        const auto InitialProcessPending = ProcessStorage->Pending();
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Worker = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Net::make_strand(Net::any_io_executor(Worker->Io.get_executor()));
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        auto Probe = std::make_shared<OwnerProbe>();
        Probe->Executor = Executor;
        Probe->Carrier = std::make_shared<Transport::Reliable>(Acceptor.accept());
        std::exception_ptr PrepareError;
        Net::co_spawn(Executor, PrepareOwner(Probe),
            [&PrepareError, Worker](std::exception_ptr Error)
            {
                PrepareError = std::move(Error);
                // 已预约的载体保持 tracked work；暂停只用于观察准备完成后的在途回执。
                Worker->Io.stop();
            });
        Worker->Io.run();
        ASSERT_FALSE(PrepareError);
        ASSERT_TRUE(Probe->Owner);
        Worker->Io.restart();
        const auto Attempt = Probe->Owner->RequestRetirementReceipt();
        ASSERT_TRUE(Attempt);

        std::optional<WaitOutcome> PreCanceled;
        {
            auto Caller = Prism::Executor::IoContextOwner::Create();
            const auto CallerExecutor = Net::make_strand(Net::any_io_executor(Caller->Io.get_executor()));
            auto Signal = std::make_shared<Net::cancellation_signal>();
            auto Future = LaunchWait(CallerExecutor, BeforeWaitCanceled(*Attempt, Signal), Signal);
            PreCanceled = WaitForResult(Caller->Io, Future);
        }
        EXPECT_FALSE(Probe->Owner->IsRetired());
        EXPECT_NE(Storage->Pending(), 0U);

        auto Caller = Prism::Executor::IoContextOwner::Create();
        const std::weak_ptr<Prism::Executor::IoContextOwner> WeakCaller = Caller;
        const auto Canceled = CancelRegisteredWait(*Attempt, Caller);
        Caller.reset();
        const bool CallerDestroyed = WeakCaller.expired();

        auto ShutdownCaller = Prism::Executor::IoContextOwner::Create();
        const std::weak_ptr<Prism::Executor::IoContextOwner> WeakShutdownCaller = ShutdownCaller;
        const bool WaitWasPending = StopRegisteredWait(*Attempt, ShutdownCaller);
        ShutdownCaller.reset();
        const bool ShutdownCallerDestroyed = WeakShutdownCaller.expired();

        const auto Unregistered = WaitOnUnregisteredContext(*Attempt);
        const auto Completed = CompleteOnOwnedContext(*Attempt, Worker);
        boost::system::error_code Error;
        Peer.close(Error);
        Acceptor.close(Error);
        Storage->Collect();
        ProcessStorage->Collect();
        ASSERT_TRUE(PreCanceled);
        EXPECT_FALSE(PreCanceled->Error);
        EXPECT_EQ(PreCanceled->Value.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(PreCanceled->Value.Retired);
        ASSERT_TRUE(Canceled);
        EXPECT_FALSE(Canceled->Error);
        EXPECT_EQ(Canceled->Value.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Canceled->Value.Retired);
        EXPECT_TRUE(CallerDestroyed);
        EXPECT_TRUE(WaitWasPending);
        EXPECT_TRUE(ShutdownCallerDestroyed);
        ASSERT_TRUE(Unregistered);
        EXPECT_FALSE(Unregistered->Error);
        EXPECT_EQ(Unregistered->Value.Failure.Code, Prism::Fault::Code::Blocked);
        EXPECT_FALSE(Unregistered->Value.Retired);
        ASSERT_TRUE(Completed);
        EXPECT_FALSE(Completed->Error);
        EXPECT_TRUE(Completed->Value.Retired);
        EXPECT_TRUE(Completed->Value.Failure.Succeeded());
        EXPECT_TRUE(Probe->Owner->IsRetired());
        EXPECT_TRUE(Probe->Carrier->Activity()->IsRetired());
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
    }
} // namespace
