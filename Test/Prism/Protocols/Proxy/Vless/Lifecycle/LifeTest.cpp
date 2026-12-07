/** @file LifeTest.cpp @brief XUDP 任务、取消与跨执行器退休测试。 */
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Assoc.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/RootSession.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Xudp = Prism::Vless::Xudp;
    using CancelSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存任务失败和排空后的退休状态。 */
    struct TaskDrainProbe final
    {
        bool Submitted{false};
        bool DrainSucceeded{false};
        bool PhysicallyRetired{false};
        Prism::Fault::Failure FirstFailure{};
        Prism::Lifecycle::TaskStats Stats{};
    };

    auto FailTrackedTask()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return std::unexpected(
            Prism::Fault::Failure{Prism::Fault::Code::IoError, std::make_error_code(std::errc::io_error)});
    }

    auto ProbeCompletedTaskFailure(Net::any_io_executor Executor)
        -> Net::awaitable<TaskDrainProbe>
    {
        auto Failure = std::make_shared<Prism::Vless::Xudp::RunFailureState>();
        auto Registry = std::make_shared<Prism::Lifecycle::TaskRegistry>(std::move(Executor),
            Prism::Vless::Xudp::MakeRunFailureHandler(Failure));
        Prism::Lifecycle::TaskRequest Request{.Context = {}, .StartOnSubmit = true};
        const auto Submitted = Registry->SpawnTracked(std::move(Request), FailTrackedTask());
        const auto Drained = co_await Registry->Drain();
        const auto Stats = Registry->Stats();
        co_return TaskDrainProbe{static_cast<bool>(Submitted), static_cast<bool>(Drained),
            Prism::Vless::Xudp::TaskScopePhysicallyRetired(Stats), Failure->First, Stats};
    }

    /** @brief 保存关联取消失败及重试过程中的状态。 */
    struct AssociationCancelProbe final
    {
        std::size_t SignalCalls{0U};
        std::size_t CallsAfterFirst{0U};
        std::size_t ActiveBefore{0U};
        std::size_t ActiveAfter{0U};
        bool TaskSubmitted{false};
        bool SocketOpened{false};
        bool SocketClosed{false};
        bool QueuesClosed{false};
        bool TimerCanceled{false};
        bool ScopeCancelRequested{false};
        bool SignalDeliveredBeforeRetry{false};
        bool SignalDeliveredAfterRetry{false};
        bool RetiredBeforeRetry{false};
        bool ScopeDrained{false};
        bool RetiredAfterRetry{false};
        boost::system::error_code TimerError;
        Prism::Fault::Failure FirstFailure;
    };

    auto ThrowFirstCancellation(const std::shared_ptr<AssociationCancelProbe>& Probe)
        -> void
    {
        ++Probe->SignalCalls;
        if (Probe->SignalCalls == 1U)
            throw std::system_error(std::make_error_code(std::errc::permission_denied));
    }

    auto WaitAssociationTimer(std::shared_ptr<Xudp::Association> Value,
        std::shared_ptr<AssociationCancelProbe> Probe, std::shared_ptr<CancelSignal> Started)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        (void)Started->try_send(boost::system::error_code{});
        co_await Value->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Probe->TimerError));
    }

    auto ProbeAssociationCancellation(std::shared_ptr<Xudp::Association> Value,
        std::shared_ptr<AssociationCancelProbe> Probe)
        -> Net::awaitable<void>
    {
        auto Started = std::make_shared<CancelSignal>(Value->Tasks->Executor(), 1);
        boost::system::error_code OpenError;
        Value->Socket.open(Net::ip::udp::v4(), OpenError);
        Probe->SocketOpened = !OpenError;
        if (OpenError)
            throw boost::system::system_error(OpenError);
        Value->Cancellation.slot().assign(
            [Probe](Net::cancellation_type_t) { ThrowFirstCancellation(Probe); });
        Value->Deadline.expires_after(std::chrono::seconds(5));
        Prism::Lifecycle::TaskRequest Request{.Context = {}, .StartOnSubmit = true};
        const auto Task =
            Value->Tasks->SpawnTracked(std::move(Request), WaitAssociationTimer(Value, Probe, Started));
        Probe->TaskSubmitted = Task.has_value();
        if (!Task)
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
        co_await Started->async_receive(Net::use_awaitable);
        Probe->ActiveBefore = Value->Tasks->Stats().Active;

        Value->Cancel();
        Probe->CallsAfterFirst = Probe->SignalCalls;
        Probe->SocketClosed = !Value->Socket.is_open();
        Probe->QueuesClosed = !Value->Incoming.is_open() && !Value->Ready.is_open();
        Probe->TimerCanceled = Value->DeadlineCanceled;
        Probe->ScopeCancelRequested = Value->Tasks->Domain()->IsCancellationRequested();
        Probe->SignalDeliveredBeforeRetry = Value->CancellationDelivered;
        Probe->RetiredBeforeRetry = Xudp::AssociationPhysicallyRetired(Value);
        Value->Cancel();
        Probe->SignalDeliveredAfterRetry = Value->CancellationDelivered;
        Value->Cancel();
        Probe->ScopeDrained = (co_await Value->Tasks->Drain()).has_value();
        // 计时器取消回执是投递完成的：Drain 见证任务退栈后再补一轮清理，
        // 此时 Active 归零，队列排空与退休判据才会全部满足。
        Value->Cancel();
        Probe->ActiveAfter = Value->Tasks->Stats().Active;
        Probe->RetiredAfterRetry = Xudp::AssociationPhysicallyRetired(Value);
        Probe->FirstFailure = Value->Failure->First;
    }

    /** @brief 保存取消信号失败后的关联退休观测值。 */
    struct FailedSignalRetirement final
    {
        std::size_t SignalCalls{0U};
        std::size_t ActiveAfter{0U};
        std::size_t BytesAfter{0U};
        bool SocketOpened{false};
        bool Enqueued{false};
        bool ReadyEnqueued{false};
        bool Submitted{false};
        bool RetiredBefore{false};
        bool Drained{false};
        bool RetiredAfter{false};
        bool IncomingEmpty{false};
        bool ReadyEmpty{false};
        bool SocketClosed{false};
        bool SignalDelivered{false};
        bool QueuesDrained{false};
        bool BlockedAfter{false};
        bool OwnersRetired{false};
        bool AssociationsEmpty{false};
        bool CarrierDrained{false};
        boost::system::error_code TimerError;
        Prism::Fault::Failure FirstFailure;
    };

    auto WaitFailedSignalTimer(std::shared_ptr<Xudp::Association> Value,
        std::shared_ptr<FailedSignalRetirement> Probe, std::shared_ptr<CancelSignal> Started)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        (void)Started->try_send(boost::system::error_code{});
        co_await Value->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Probe->TimerError));
    }

    auto ProbeFailedSignalRetirement(std::shared_ptr<Xudp::State> Root,
        std::shared_ptr<FailedSignalRetirement> Probe)
        -> Net::awaitable<void>
    {
        const auto Value = Root->Associations.at(7U);
        auto Started = std::make_shared<CancelSignal>(Value->Tasks->Executor(), 1);
        boost::system::error_code OpenError;
        Value->Socket.open(Net::ip::udp::v4(), OpenError);
        Probe->SocketOpened = !OpenError;
        if (OpenError)
            throw boost::system::system_error(OpenError);
        Value->Cancellation.slot().assign(
            [Probe](Net::cancellation_type_t)
            {
                ++Probe->SignalCalls;
                throw std::system_error(std::make_error_code(std::errc::permission_denied));
            });
        Xudp::Frame Packet;
        Packet.Payload.assign(3U, 0x42U);
        Value->IncomingBytes = Packet.Payload.size();
        Probe->Enqueued = Value->Incoming.try_send(boost::system::error_code{}, std::move(Packet));
        Probe->ReadyEnqueued = Value->Ready.try_send(boost::system::error_code{});
        Value->Deadline.expires_after(std::chrono::hours(1));
        Prism::Lifecycle::TaskRequest Request{.Context = {}, .StartOnSubmit = true};
        const auto Task =
            Value->Tasks->SpawnTracked(std::move(Request), WaitFailedSignalTimer(Value, Probe, Started));
        Probe->Submitted = Task.has_value();
        if (!Task)
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
        co_await Started->async_receive(Net::use_awaitable);
        Value->Cancel();
        Probe->RetiredBefore = Xudp::AssociationPhysicallyRetired(Value);
        Probe->Drained = (co_await Value->Tasks->Drain()).has_value();
        // 模拟历史计时取消回执丢失；计时任务已经真实退栈。
        Value->DeadlineCanceled = false;
        Probe->OwnersRetired = co_await Xudp::RetireAssociationOwners(Root);
        Probe->AssociationsEmpty = Root->Associations.empty();
        const auto Stats = Value->Tasks->Stats();
        Probe->ActiveAfter = Stats.Active;
        Probe->BlockedAfter = Stats.DrainBlocked;
        Probe->BytesAfter = Value->IncomingBytes;
        Probe->QueuesDrained = Value->QueuesDrained;
        Probe->IncomingEmpty = !Value->Incoming.try_receive([](boost::system::error_code, Xudp::Frame) {});
        Probe->ReadyEmpty = !Value->Ready.try_receive([](boost::system::error_code) {});
        Probe->SocketClosed = !Value->Socket.is_open();
        Probe->SignalDelivered = Value->CancellationDelivered;
        Probe->RetiredAfter = Xudp::AssociationPhysicallyRetired(Value);
        Probe->FirstFailure = Value->Failure->First;
        Root->Stop();
        Probe->CarrierDrained = (co_await Root->Inbound->Activity()->Drain()).has_value();
    }

    /** @brief 记录排空协程挂起前后的执行器。 */
    struct ExecutorObservation final
    {
        Net::any_io_executor Expected;
        bool BeforeSuspend{false};
        bool AfterSuspend{false};
        std::size_t Calls{0U};
    };

    /** @brief 转发活动操作，并记录排空时的执行器。 */
    class ObservedActivity final : public Prism::Contract::TransportAction
    {
    public:
        ObservedActivity(std::shared_ptr<Prism::Contract::TransportAction> Inner,
            std::shared_ptr<ExecutorObservation> Observation)
            : Inner_(std::move(Inner)), Observation_(std::move(Observation))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Inner_->Seal();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Inner_->IsRetired();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<Xudp::RunResult> override
        {
            ++Observation_->Calls;
            Observation_->BeforeSuspend = (co_await Net::this_coro::executor) == Observation_->Expected;
            co_await Net::post(Net::use_awaitable);
            Observation_->AfterSuspend = (co_await Net::this_coro::executor) == Observation_->Expected;
            co_return co_await Inner_->Drain();
        }

    private:
        std::shared_ptr<Prism::Contract::TransportAction> Inner_;
        std::shared_ptr<ExecutorObservation> Observation_;
    };

    /** @brief 记录调用方取消信号及取消前的代次使用状态。 */
    struct CallerCancellation final
    {
        explicit CallerCancellation(Net::any_io_executor Value) : Executor(std::move(Value))
        {
        }

        Net::any_io_executor Executor;
        Net::cancellation_signal Signal;
        std::shared_ptr<Prism::Foundation::GenerationUseState> Generation;
        std::uint64_t OutstandingBeforeCancellation{0U};
        bool Emitted{false};
    };

    /** @brief 读取时交付 EOF，可在交付前触发调用方取消。 */
    class EofTransmission final : public Prism::IoTransport
    {
    public:
        EofTransmission(Net::any_io_executor Executor, std::shared_ptr<ExecutorObservation> Observation,
            std::shared_ptr<CallerCancellation> Cancellation = {})
            : Prism::IoTransport(std::move(Executor)),
              Observed_(
                  std::make_shared<ObservedActivity>(Prism::IoTransport::Activity(), std::move(Observation))),
              Cancellation_(std::move(Cancellation))
        {
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Observed_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            if (!Cancellation_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    {0U, {Prism::Fault::Code::Eof}});
                return;
            }
            const auto ExecutorValue = Executor();
            const auto Cancellation = Cancellation_;
            Net::post(Cancellation->Executor,
                [Cancellation, ExecutorValue, Handler = std::move(Handler)]() mutable
                {
                    Cancellation->OutstandingBeforeCancellation = Cancellation->Generation->Outstanding();
                    Cancellation->Signal.emit(Net::cancellation_type::all);
                    Cancellation->Emitted = true;
                    Prism::IoTransport::PostResult(ExecutorValue, std::move(Handler),
                        {0U, {Prism::Fault::Code::Eof}});
                });
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::shared_ptr<ObservedActivity> Observed_;
        std::shared_ptr<CallerCancellation> Cancellation_;
    };

    /** @brief 记录跨执行器运行和排空后的退休结果。 */
    struct ExecutorRetirement final
    {
        std::shared_ptr<ExecutorObservation> Run = std::make_shared<ExecutorObservation>();
        std::shared_ptr<ExecutorObservation> Drain = std::make_shared<ExecutorObservation>();
        bool RunSucceeded{false};
        bool RunRetired{false};
        bool RunCarrierRetired{false};
        bool ActivityDestroyedBeforeAwait{false};
        bool DrainSucceeded{false};
        bool DrainCarrierRetired{false};
        std::uint64_t GenerationUsesAfterRun{0U};
    };

    auto DriveDifferentExecutors(Net::any_io_executor OwnerExecutor,
        std::shared_ptr<ExecutorRetirement> Result, std::shared_ptr<CallerCancellation> Cancellation)
        -> Net::awaitable<void>
    {
        auto Generation = std::make_shared<Prism::Foundation::GenerationUseState>();
        Cancellation->Generation = Generation;
        auto Carrier = std::make_shared<EofTransmission>(OwnerExecutor, Result->Run, std::move(Cancellation));
        auto Root =
            std::make_shared<Xudp::RootSession>(Carrier, Prism::Protocols::DatagramBinding{}, Generation);
        Result->Run->Expected = Root->Activity()->Executor();
        Prism::Contract::MuxRootRequest Request;
        Request.GenerationUseState = Generation;
        Result->RunSucceeded = (co_await Root->Run(std::move(Request))).has_value();
        Result->RunRetired = Root->IsRetired();
        Result->RunCarrierRetired = Carrier->Activity()->IsRetired();
        Result->GenerationUsesAfterRun = Generation->Outstanding();
        Root.reset();
        Carrier.reset();

        auto DrainCarrier = std::make_shared<EofTransmission>(OwnerExecutor, Result->Drain);
        auto DrainRoot = std::make_shared<Xudp::RootSession>(DrainCarrier,
            Prism::Protocols::DatagramBinding{}, Generation);
        auto Activity = DrainRoot->Activity();
        Result->Drain->Expected = Activity->Executor();
        const auto WeakActivity = std::weak_ptr<Prism::Contract::TransportAction>(Activity);
        auto Pending = Activity->Drain();
        Activity.reset();
        DrainRoot.reset();
        Result->ActivityDestroyedBeforeAwait = WeakActivity.expired();
        Result->DrainSucceeded = (co_await std::move(Pending)).has_value();
        Result->DrainCarrierRetired = DrainCarrier->Activity()->IsRetired();
    }
} // namespace

TEST(XudpSessionOwner, CompletedTaskFailureDoesNotBlockPhysicalRetirementProof)
{
    Net::io_context Io;
    std::optional<TaskDrainProbe> Actual;
    std::exception_ptr Failure;
    Net::co_spawn(Io, ProbeCompletedTaskFailure(Io.get_executor()),
        [&Actual, &Failure](std::exception_ptr Error, TaskDrainProbe Value)
        {
            Failure = std::move(Error);
            Actual = std::move(Value);
        });
    Io.run();
    ASSERT_FALSE(Failure);
    ASSERT_TRUE(Actual);
    EXPECT_TRUE(Actual->Submitted);
    EXPECT_TRUE(Actual->DrainSucceeded);
    EXPECT_EQ(Actual->Stats.Failed, 1U);
    EXPECT_EQ(Actual->Stats.Active, 0U);
    EXPECT_FALSE(Actual->Stats.DrainBlocked);
    EXPECT_TRUE(Actual->PhysicallyRetired);
    EXPECT_TRUE(Actual->FirstFailure.Failed());
    EXPECT_EQ(Actual->FirstFailure.Native, std::make_error_code(std::errc::io_error));
}

TEST(XudpSessionOwner, FailedCancellationDoesNotRetainACompletedAssociation)
{
    Net::io_context Io;
    auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("xudp-retirement"),
        Prism::AccountId{4402}, {.MaxConnections = 1, .MaxStreams = 1});
    auto Account = Accounts->Credentials.TryAcquire(
        {.Credential = Prism::Account::CredentialView::Token("xudp-retirement")});
    ASSERT_TRUE(Account);
    auto Stream = Account->TryAcquireStream();
    ASSERT_TRUE(Stream);
    const auto Binding = Account->Binding();
    ASSERT_TRUE(Binding);
    ASSERT_EQ(Binding->Runtime()->ActiveStreams(), 1U);

    auto Carrier =
        std::make_shared<EofTransmission>(Io.get_executor(), std::make_shared<ExecutorObservation>());
    auto Root = std::make_shared<Xudp::State>(Carrier, Prism::Protocols::DatagramBinding{}, nullptr);
    auto Tasks = Root->Children->CreateChild(Xudp::MakeRunFailureHandler(Root->Failure));
    auto Value = std::make_shared<Xudp::Association>(Root->Executor, Tasks, Root->Failure);
    Value->Id = 7U;
    Value->Lease = std::move(*Stream);
    Root->Associations.emplace(Value->Id, Value);
    auto Probe = std::make_shared<FailedSignalRetirement>();
    std::exception_ptr Exception;
    Net::co_spawn(Root->Executor, ProbeFailedSignalRetirement(Root, Probe),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();

    ASSERT_FALSE(Exception);
    EXPECT_TRUE(Probe->SocketOpened);
    EXPECT_TRUE(Probe->Enqueued);
    EXPECT_TRUE(Probe->ReadyEnqueued);
    EXPECT_TRUE(Probe->Submitted);
    EXPECT_FALSE(Probe->RetiredBefore);
    EXPECT_TRUE(Probe->Drained);
    EXPECT_EQ(Probe->ActiveAfter, 0U);
    EXPECT_FALSE(Probe->BlockedAfter);
    EXPECT_EQ(Probe->TimerError, Net::error::operation_aborted);
    EXPECT_EQ(Probe->SignalCalls, 1U);
    EXPECT_FALSE(Probe->SignalDelivered);
    EXPECT_TRUE(Probe->SocketClosed);
    EXPECT_TRUE(Probe->QueuesDrained);
    EXPECT_TRUE(Probe->IncomingEmpty);
    EXPECT_TRUE(Probe->ReadyEmpty);
    EXPECT_EQ(Probe->BytesAfter, 0U);
    EXPECT_TRUE(Probe->RetiredAfter);
    EXPECT_TRUE(Probe->OwnersRetired);
    EXPECT_TRUE(Probe->AssociationsEmpty);
    EXPECT_TRUE(Probe->CarrierDrained);
    EXPECT_EQ(Binding->Runtime()->ActiveStreams(), 0U);
    EXPECT_EQ(Probe->FirstFailure.Native, std::make_error_code(std::errc::permission_denied));
    Account->Release();
    EXPECT_EQ(Binding->Runtime()->ActiveConnections(), 0U);
}

TEST(XudpSessionOwner, RunAndDrainStayOnOwnerAcrossDifferentExecutors)
{
    Net::io_context Caller;
    Net::io_context Owner;
    auto CallerWork = Net::make_work_guard(Caller);
    auto OwnerWork = Net::make_work_guard(Owner);
    auto Result = std::make_shared<ExecutorRetirement>();
    auto Cancellation = std::make_shared<CallerCancellation>(Caller.get_executor());
    std::exception_ptr CompletionError;
    std::exception_ptr CallerError;
    std::exception_ptr OwnerError;
    Net::co_spawn(Caller, DriveDifferentExecutors(Owner.get_executor(), Result, Cancellation),
        Net::bind_cancellation_slot(Cancellation->Signal.slot(),
            [&CompletionError, &CallerWork, &OwnerWork](std::exception_ptr Error)
            {
                CompletionError = std::move(Error);
                CallerWork.reset();
                OwnerWork.reset();
            }));
    std::thread CallerWorker(
        [&]
        {
            try
            {
                Caller.run();
            }
            catch (...)
            {
                CallerError = std::current_exception();
                Owner.stop();
            }
        });
    std::thread OwnerWorker(
        [&]
        {
            try
            {
                Owner.run();
            }
            catch (...)
            {
                OwnerError = std::current_exception();
                Caller.stop();
            }
        });
    CallerWorker.join();
    OwnerWorker.join();

    ASSERT_FALSE(CallerError);
    ASSERT_FALSE(OwnerError);
    ASSERT_FALSE(CompletionError);
    EXPECT_TRUE(Cancellation->Emitted);
    EXPECT_EQ(Cancellation->OutstandingBeforeCancellation, 1U);
    EXPECT_TRUE(Result->RunSucceeded);
    EXPECT_TRUE(Result->RunRetired);
    EXPECT_TRUE(Result->RunCarrierRetired);
    EXPECT_EQ(Result->GenerationUsesAfterRun, 0U);
    EXPECT_GE(Result->Run->Calls, 1U);
    EXPECT_TRUE(Result->Run->BeforeSuspend);
    EXPECT_TRUE(Result->Run->AfterSuspend);
    EXPECT_TRUE(Result->ActivityDestroyedBeforeAwait);
    EXPECT_TRUE(Result->DrainSucceeded);
    EXPECT_TRUE(Result->DrainCarrierRetired);
    EXPECT_GE(Result->Drain->Calls, 1U);
    EXPECT_TRUE(Result->Drain->BeforeSuspend);
    EXPECT_TRUE(Result->Drain->AfterSuspend);
}

TEST(XudpSessionOwner, CancelContinuesCleanupAfterSignalFailureAndRetries)
{
    Net::io_context Io;
    auto Failure = std::make_shared<Xudp::RunFailureState>();
    auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor(),
        Xudp::MakeRunFailureHandler(Failure));
    auto Value = std::make_shared<Xudp::Association>(Tasks->Executor(), Tasks, Failure);
    auto Probe = std::make_shared<AssociationCancelProbe>();
    std::exception_ptr Exception;
    Net::co_spawn(Tasks->Executor(), ProbeAssociationCancellation(Value, Probe),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    ASSERT_FALSE(Exception);
    EXPECT_TRUE(Probe->SocketOpened);
    EXPECT_TRUE(Probe->TaskSubmitted);
    EXPECT_EQ(Probe->ActiveBefore, 1U);
    EXPECT_EQ(Probe->CallsAfterFirst, 1U);
    EXPECT_TRUE(Probe->SocketClosed);
    EXPECT_TRUE(Probe->QueuesClosed);
    EXPECT_TRUE(Probe->TimerCanceled);
    EXPECT_TRUE(Probe->ScopeCancelRequested);
    EXPECT_FALSE(Probe->SignalDeliveredBeforeRetry);
    EXPECT_TRUE(Probe->SignalDeliveredAfterRetry);
    EXPECT_FALSE(Probe->RetiredBeforeRetry);
    EXPECT_EQ(Probe->SignalCalls, 2U);
    EXPECT_EQ(Probe->TimerError, Net::error::operation_aborted);
    EXPECT_TRUE(Probe->ScopeDrained);
    EXPECT_EQ(Probe->ActiveAfter, 0U);
    EXPECT_TRUE(Probe->RetiredAfterRetry);
    EXPECT_TRUE(Probe->FirstFailure.Failed());
    EXPECT_EQ(Probe->FirstFailure.Native, std::make_error_code(std::errc::permission_denied));
}
