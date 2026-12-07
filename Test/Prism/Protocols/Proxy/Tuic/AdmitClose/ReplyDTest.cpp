/** @file ReplyDTest.cpp @brief TUIC 回包积压时关闭并归还所有关联预算。 */
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <span>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicMemDgram.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../AdmitFlow/AdmitHelp.hpp"

namespace
{
    using Udp = Net::ip::udp;

    /** @brief 暂停回包发送，直到释放或取消后报告取消。 */
    class HeldReplyProvider final : public Prism::Quic::DatagramProvider
    {
        std::shared_ptr<Prism::Testing::MemDgram> Inner_;

    public:
        HeldReplyProvider(std::shared_ptr<Prism::Testing::MemDgram> Inner, Net::any_io_executor Executor)
            : Inner_(std::move(Inner)), Started(Executor, 1), Release(Executor, 1)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Receive(std::span<std::byte> Data, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            return Inner_->Receive(Data, Error);
        }

        [[nodiscard]] auto Send(std::span<const std::byte>, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            (void)Started.try_send(boost::system::error_code{});
            boost::system::error_code WaitError;
            co_await Release.async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
            Error = std::make_error_code(std::errc::operation_canceled);
            co_return 0U;
        }

        auto Close()
            -> void override
        {
            Release.close();
            Inner_->Close();
        }

        auto Cancel()
            -> void override
        {
            Release.cancel();
            Inner_->Cancel();
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Inner_->IsClosed();
        }

        Gate Started;
        Gate Release;
    };

    /** @brief 保存回包积压关闭用例的资源和观测结果。 */
    struct ReplyDrainScenario final
    {
        explicit ReplyDrainScenario(Net::io_context& Context)
            : Io(Context), Queued(Context.get_executor(), 1), Watchdog(Context)
        {
        }

        Net::io_context& Io;
        Gate Queued;
        Net::steady_timer Watchdog;
        std::shared_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Prism::Tuic::Dgram<>> Client;
        std::shared_ptr<Prism::Quic::DgramLink> Adapter;
        std::shared_ptr<HeldReplyProvider> Provider;
        std::shared_ptr<Prism::Testing::TuicAssociation::Probe> Probe;
        Prism::Tuic::DatagramSessionReport Report;
        std::size_t ReceiveCalls{0};
        bool TimedOut{false};
    };

    auto ExerciseQueuedReplyClose(std::shared_ptr<ReplyDrainScenario> Value)
        -> Net::awaitable<void>
    {
        const Prism::Tuic::Address Target{Prism::Tuic::AddressType::Ipv4, "203.0.113.7", 53U};
        Prism::Tuic::DatagramSendRequest Request{17U, Target, Prism::Tuic::DatagramPayload{0x41U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Request))).Succeeded());
        co_await Value->Provider->Started.async_receive(Net::use_awaitable);
        co_await Value->Queued.async_receive(Net::use_awaitable);
        Value->Admission->Close();
        Value->Admission->OnClosed();
        EXPECT_TRUE(co_await Value->Admission->Drain());
        EXPECT_TRUE(Value->Client->Close());
        EXPECT_TRUE(co_await Value->Client->Activity()->Drain());
        EXPECT_TRUE(co_await Value->Adapter->Activity()->Drain());
        (void)Value->Watchdog.cancel();
    }

    TEST(TuicReplyDrain, QueuedRepliesReleaseBudgetWhenCarrierCloses)
    {
        Net::io_context Io;
        AdmissionHarness Harness(Io);
        const auto Value = std::make_shared<ReplyDrainScenario>(Io);
        Value->Probe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
        const auto Weak = std::weak_ptr<ReplyDrainScenario>(Value);
        Value->Probe->OnReceive = [Weak]
        {
            if (const auto State = Weak.lock(); State && ++State->ReceiveCalls == 9U)
                (void)State->Queued.try_send(boost::system::error_code{});
        };
        Value->Probe->MakeReplies = [](const Udp::endpoint& Source, std::span<const std::uint8_t>)
        {
            std::vector<Prism::Testing::TuicAssociation::Reply> Replies;
            for (std::uint8_t Index = 0; Index < 8U; ++Index)
                Replies.push_back({Source, {Index}});
            return Replies;
        };
        Prism::Tuic::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(Value->Probe);
        Services.ReportDatagramSession = [Weak](Prism::Tuic::DatagramSessionReport Report)
        {
            if (const auto State = Weak.lock();
                State && Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
                State->Report = std::move(Report);
        };
        Harness.Install(std::move(Services));
        Value->Admission = Harness.Admission();
        auto [ClientProvider, ServerProvider] = Prism::Testing::MemDgram::MakePair(Io.get_executor());
        Value->Adapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
        Value->Client = std::make_shared<Prism::Tuic::Dgram<>>(Value->Adapter);
        Value->Provider = std::make_shared<HeldReplyProvider>(ServerProvider, Io.get_executor());
        Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
        Harness.SubmitExporter(TestExporter);
        Harness.SubmitDatagram(Value->Provider);
        Value->Watchdog.expires_after(std::chrono::seconds(5));
        Value->Watchdog.async_wait(
            [Value](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    Value->TimedOut = true;
                    Value->Admission->Close();
                    Value->Io.stop();
                }
            });
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseQueuedReplyClose(Value),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Value->TimedOut);
        EXPECT_FALSE(Failure);
        if (Value->TimedOut || Failure)
            return;
        EXPECT_EQ(Value->Probe->Opened, 1U);
        EXPECT_EQ(Value->Probe->Closed, 1U);
        EXPECT_EQ(Value->Probe->Drained, 1U);
        EXPECT_EQ(Value->Probe->Active, 0U);
        EXPECT_GE(Value->Report.DroppedDatagrams, 7U);
        Harness.CloseAndDrain();
    }

    using ConcurrentGate = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 保存跨执行器关闭重试用例的资源和观测结果。 */
    struct RetryDrainScenario final
    {
        RetryDrainScenario(Net::io_context& RootValue, Net::io_context& ChildValue)
            : Root(RootValue), Child(ChildValue), Queued(Root.get_executor(), 1),
              Attempts(Root.get_executor(), 32), Released(Root.get_executor(), 1),
              Closed(Root.get_executor(), 1), Watchdog(Root)
        {
        }

        Net::io_context& Root;
        Net::io_context& Child;
        ConcurrentGate Queued;
        ConcurrentGate Attempts;
        ConcurrentGate Released;
        ConcurrentGate Closed;
        Net::steady_timer Watchdog;
        std::shared_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Prism::Tuic::Dgram<>> Client;
        std::shared_ptr<Prism::Quic::DgramLink> Adapter;
        std::shared_ptr<HeldReplyProvider> Provider;
        std::shared_ptr<Prism::Testing::TuicAssociation::Probe> Probe;
        Prism::Tuic::DatagramSessionReport Report;
        std::thread::id Worker;
        std::size_t ReceiveCalls{0};
        std::size_t WrongExecutor{0};
        const char* WaitingFor{"start"};
        bool TimedOut{false};
    };

    [[nodiscard]] auto SelectRetryGate(RetryDrainScenario& State, const bool Closed)
        -> ConcurrentGate&
    {
        if (Closed)
        {
            return State.Closed;
        }
        return State.Attempts;
    }

    auto NotifyRetryGate(Net::any_io_executor Executor, std::weak_ptr<RetryDrainScenario> Weak,
        const bool Closed)
        -> void
    {
        Net::post(Executor,
            [Weak, Closed]
            {
                if (const auto State = Weak.lock())
                    (void)SelectRetryGate(*State, Closed).try_send(boost::system::error_code{});
            });
    }

    auto RunRetryWorker(const std::shared_ptr<RetryDrainScenario>& Value, std::promise<void>& Started,
        std::exception_ptr& Error)
        -> void
    {
        Value->Worker = std::this_thread::get_id();
        Started.set_value();
        try
        {
            Value->Child.run();
        }
        catch (...)
        {
            Error = std::current_exception();
        }
    }

    [[nodiscard]] auto IsRetryable(const std::expected<void, Prism::Fault::Failure>& Result)
        -> bool
    {
        if (Result)
            return false;
        const auto Code = Result.error().Code;
        return Code == Prism::Fault::Code::Blocked || Code == Prism::Fault::Code::WouldBlock;
    }

    auto ExerciseCancellationRetry(std::shared_ptr<RetryDrainScenario> Value,
        Net::any_io_executor ChildExecutor)
        -> Net::awaitable<void>
    {
        const Prism::Tuic::Address Target{Prism::Tuic::AddressType::Ipv4, "203.0.113.7", 53U};
        Prism::Tuic::DatagramSendRequest Request{17U, Target, Prism::Tuic::DatagramPayload{0x41U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Request))).Succeeded());
        Value->WaitingFor = "first provider send";
        co_await Value->Provider->Started.async_receive(Net::use_awaitable);
        Value->WaitingFor = "queued replies";
        co_await Value->Queued.async_receive(Net::use_awaitable);
        Value->Admission->Close();
        Value->Admission->OnClosed();
        Value->WaitingFor = "first close attempt";
        co_await Value->Attempts.async_receive(Net::use_awaitable);
        Value->WaitingFor = "first admission drain";
        const auto First = co_await Value->Admission->Drain();
        EXPECT_FALSE(First);
        EXPECT_TRUE(IsRetryable(First));
        Value->WaitingFor = "second close attempt";
        co_await Value->Attempts.async_receive(Net::use_awaitable);
        Net::post(ChildExecutor,
            [Value]
            {
                Value->Probe->CloseFailures = 0U;
                (void)Value->Released.try_send(boost::system::error_code{});
            });
        Value->WaitingFor = "child release";
        co_await Value->Released.async_receive(Net::use_awaitable);
        Value->WaitingFor = "second admission drain";
        const auto Second = co_await Value->Admission->Drain();
        if (IsRetryable(Second))
        {
            Value->WaitingFor = "child close";
            co_await Value->Closed.async_receive(Net::use_awaitable);
            Value->WaitingFor = "final admission drain";
            const auto Final = co_await Value->Admission->Drain();
            if (!Final)
                EXPECT_EQ(Final.error().Native, std::make_error_code(std::errc::permission_denied));
        }
        else if (!Second)
            EXPECT_EQ(Second.error().Native, std::make_error_code(std::errc::permission_denied));
        EXPECT_TRUE(Value->Client->Close());
        Value->WaitingFor = "client drain";
        EXPECT_TRUE(co_await Value->Client->Activity()->Drain());
        Value->WaitingFor = "adapter drain";
        EXPECT_TRUE(co_await Value->Adapter->Activity()->Drain());
        (void)Value->Watchdog.cancel();
    }

    TEST(TuicReplyDrain, FailedCloseRetriesOnChildAndReturnsQueuedCredits)
    {
        Net::io_context Root;
        Net::io_context Child;
        AdmissionHarness Harness(Root);
        const auto Value = std::make_shared<RetryDrainScenario>(Root, Child);
        const auto ChildExecutor = Net::any_io_executor(Net::make_strand(Child));
        Value->Probe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
        Value->Probe->IgnoreReceiveCancellation = true;
        Value->Probe->CloseFailures = 100U;
        Value->Probe->CloseFailure =
            Prism::Fault::FromNative(std::make_error_code(std::errc::permission_denied));
        const auto Weak = std::weak_ptr<RetryDrainScenario>(Value);
        Value->Probe->OnReceive = [Weak]
        {
            if (const auto State = Weak.lock(); State && ++State->ReceiveCalls == 9U)
                (void)State->Queued.try_send(boost::system::error_code{});
        };
        Value->Probe->OnCloseAttempt = [Weak, ChildExecutor]
        {
            if (const auto State = Weak.lock())
                State->WrongExecutor += std::this_thread::get_id() != State->Worker;
            NotifyRetryGate(ChildExecutor, Weak, false);
        };
        Value->Probe->OnClosed = [Weak, ChildExecutor]
        {
            if (const auto State = Weak.lock())
                State->WrongExecutor += std::this_thread::get_id() != State->Worker;
            NotifyRetryGate(ChildExecutor, Weak, true);
        };
        Value->Probe->OnDrained = [Weak]
        {
            if (const auto State = Weak.lock())
                State->WrongExecutor += std::this_thread::get_id() != State->Worker;
        };
        Value->Probe->MakeReplies = [](const Udp::endpoint& Source, std::span<const std::uint8_t>)
        {
            std::vector<Prism::Testing::TuicAssociation::Reply> Replies;
            for (std::uint8_t Index = 0; Index < 8U; ++Index)
                Replies.push_back({Source, {Index}});
            return Replies;
        };
        Prism::Tuic::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(Value->Probe);
        Services.AssociationExecutors = std::make_shared<const Prism::Contract::QuicExecutorPool>(
            Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, ChildExecutor}});
        Services.ReportDatagramSession = [Weak](Prism::Tuic::DatagramSessionReport Report)
        {
            if (const auto State = Weak.lock();
                State && Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
                State->Report = std::move(Report);
        };
        Harness.Install(std::move(Services));
        Value->Admission = Harness.Admission();
        auto [ClientProvider, ServerProvider] = Prism::Testing::MemDgram::MakePair(Root.get_executor());
        Value->Adapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
        Value->Client = std::make_shared<Prism::Tuic::Dgram<>>(Value->Adapter);
        Value->Provider = std::make_shared<HeldReplyProvider>(ServerProvider, Root.get_executor());
        Harness.SubmitUnidirectional(MakeScriptedStream(Root.get_executor(), MakeAuthWire()).Provider);
        Harness.SubmitExporter(TestExporter);
        Harness.SubmitDatagram(Value->Provider);
        Value->Watchdog.expires_after(std::chrono::seconds(5));
        Value->Watchdog.async_wait(
            [Value](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    Value->TimedOut = true;
                    Value->Root.stop();
                    Value->Child.stop();
                }
            });
        auto Work = Net::make_work_guard(Child);
        std::promise<void> Started;
        std::exception_ptr WorkerError;
        std::thread Worker{RunRetryWorker, Value, std::ref(Started), std::ref(WorkerError)};
        Started.get_future().wait();
        std::exception_ptr Failure;
        Net::co_spawn(Root, ExerciseCancellationRetry(Value, ChildExecutor),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        std::exception_ptr RootError;
        try
        {
            Root.run();
        }
        catch (...)
        {
            RootError = std::current_exception();
            Child.stop();
        }
        Work.reset();
        Worker.join();
        EXPECT_FALSE(Value->TimedOut) << Value->WaitingFor << ", receives=" << Value->ReceiveCalls
                                      << ", remaining close failures=" << Value->Probe->CloseFailures;
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(WorkerError);
        EXPECT_FALSE(RootError);
        EXPECT_EQ(Value->WrongExecutor, 0U);
        EXPECT_EQ(Value->Probe->Opened, 1U);
        EXPECT_EQ(Value->Probe->Closed, 1U);
        EXPECT_EQ(Value->Probe->Drained, 1U);
        EXPECT_EQ(Value->Probe->Active, 0U);
        EXPECT_GE(Value->Report.DroppedDatagrams, 7U);
        EXPECT_EQ(Value->Report.Failure.Native, std::make_error_code(std::errc::permission_denied));
        EXPECT_EQ(Harness.Record()->Runtime()->ActiveConnections(), 0U);
        EXPECT_EQ(Harness.Record()->Runtime()->ActiveStreams(), 0U);
        Value->Admission.reset();
        auto Admission = Harness.TakeAdmission();
        Admission.reset();
    }
} // namespace
