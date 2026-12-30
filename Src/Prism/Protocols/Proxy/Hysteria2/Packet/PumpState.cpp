/**
 * @file PumpState.cpp
 * @brief Hysteria2 包会聚状态机与关联收发排空。
 */
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Session.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Pump/State.hpp>

namespace Prism::Hysteria2
{
    auto DatagramSession::PumpState::RememberFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::Blocked};
        Owner->RecordFailure(Failure);
        PreserveFirst(Fatal, Failure);
    }

    auto DatagramSession::PumpState::PublishFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        RememberFailure(Failure);
        if (FailureNotified)
            return;
        FailureNotified = true;
        const auto WakeFailure = Prism::Protocols::DatagramFailure::NotifySignal(Completed);
        if (WakeFailure.Failed())
            CompletionWakeFailure = WakeFailure;
        if (Owner->Options_.Failed)
        {
            try
            {
                Owner->Options_.Failed(Fatal);
            }
            catch (...)
            {
            }
        }
    }

    auto DatagramSession::PumpState::Fail(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        PublishFailure(Failure);
        (void)Owner->Close();
    }

    auto DatagramSession::PumpState::PostAssociationFailure(std::weak_ptr<PumpState> State,
        Prism::Fault::Failure Failure, const bool RetryCancellation) noexcept
        -> void
    {
        const auto Root = State.lock();
        if (!Root)
            return;
        Root->ChildCloseFailure.Record(Failure);
        if (RetryCancellation)
            Root->Owner->ClosePosted_.store(false, std::memory_order_release);
        if (!Failure.Failed() && !RetryCancellation)
            return;
        const auto WakeFailure = Prism::Protocols::DatagramFailure::NotifySignal(Root->Completed);
        Root->ChildCloseFailure.Record(WakeFailure);
        if (!Root->ChildCloseFailure.Load().Failed())
            return;
        try
        {
            Net::post(Root->Owner->Options_.Executor,
                [Root] { Root->PublishFailure(Root->ChildCloseFailure.Load()); });
        }
        catch (...)
        {
            // ChildCloseFailure 和并发唤醒保留至下次 drain。
        }
    }

    auto DatagramSession::PumpState::Stop() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Stopping)
            return {};
        Stopping = true;
        Prism::Fault::Failure First;
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            const auto Closed = StopAssociation(Value);
            if (!Closed)
                PreserveFirst(First, Closed.error());
        }
        Stopping = false;
        PreserveFirst(First, Prism::Protocols::DatagramFailure::NotifySignal(Changed));
        try
        {
            AssociationFailures.close();
        }
        catch (...)
        {
            PreserveFirst(First, ExceptionFailure(std::current_exception()));
        }
        if (First.Failed())
            return std::unexpected(First);
        return {};
    }

    auto DatagramSession::PumpState::StopAssociation(const std::shared_ptr<PumpAssoc>& Value) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Value->Stop(weak_from_this());
    }

    auto DatagramSession::PumpState::FinishInput() noexcept
        -> void
    {
        if (InputFinished)
            return;
        InputFinished = true;
        const auto InputDeadline = std::chrono::steady_clock::now() + TerminalGrace;
        const auto InputDeadlineTicks = static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(InputDeadline.time_since_epoch()).count());
        Prism::Fault::Failure FirstFailure;
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            Value->InputFinished.store(true, std::memory_order_release);
            Value->InputDeadlineTicks.store(InputDeadlineTicks, std::memory_order_release);
            try
            {
                Value->Inputs.close();
            }
            catch (...)
            {
                PreserveFirst(FirstFailure, ExceptionFailure(std::current_exception()));
            }
            try
            {
                Net::post(Value->Executor,
                    [Value, State = weak_from_this()] { Value->WakeTimerOnExecutor(State); });
            }
            catch (...)
            {
                PreserveFirst(FirstFailure, ExceptionFailure(std::current_exception()));
            }
        }
        PreserveFirst(FirstFailure, Prism::Protocols::DatagramFailure::NotifySignal(Changed));
        if (FirstFailure.Failed())
            PublishFailure(FirstFailure);
    }

    auto DatagramSession::PumpState::Submit(Packet Value)
        -> void
    {
        auto Found = Associations.find(Value.SessionId);
        if (Found == Associations.end())
        {
            if (Associations.size() >= AssociationLimit)
            {
                ++Owner->Report_.DroppedDatagrams;
                Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                return;
            }
            std::shared_ptr<PumpAssoc> Child;
            try
            {
                const auto AssociationExecutor = SelectAssociationExecutor();
                if (!AssociationExecutor)
                {
                    ++Owner->Report_.DroppedDatagrams;
                    Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                    return;
                }
                Child = std::make_shared<PumpAssoc>(*AssociationExecutor, Value.SessionId);
                Found = Associations.emplace(Value.SessionId, Child).first;
                Child->Running = true;
                ++Running;
                auto State = shared_from_this();
                Net::co_spawn(*AssociationExecutor, RunAssociation(State, Child),
                    Net::bind_cancellation_slot(Child->Cancellation.slot(),
                        [State, Child](std::exception_ptr Error)
                        { QueueAssociationCompletion(State, Child, std::move(Error)); }));
            }
            catch (...)
            {
                if (Found != Associations.end())
                {
                    auto Expected = PumpAssoc::StartPhase::Pending;
                    if (Child->Phase.compare_exchange_strong(Expected, PumpAssoc::StartPhase::Aborted,
                            std::memory_order_acq_rel))
                    {
                        Child->Running = false;
                        Associations.erase(Found);
                        --Running;
                    }
                    else
                    {
                        Child->StartUnknown = true;
                        ++UnknownStarts;
                    }
                }
                ++Owner->Report_.DroppedDatagrams;
                Fail(ExceptionFailure(std::current_exception()));
                return;
            }
        }
        const auto& Child = Found->second;
        if (!Child->CanAccept())
        {
            ++Owner->Report_.DroppedDatagrams;
            const auto Failure = Child->OpenFailure.Load();
            if (Failure.Failed())
            {
                Owner->RecordFailure(Failure);
            }
            else
            {
                Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            }
            return;
        }
        if (!Child->Inputs.try_send(boost::system::error_code{}, std::move(Value)))
        {
            ++Owner->Report_.DroppedDatagrams;
            const auto Failure = Child->OpenFailure.Load();
            if (Failure.Failed())
            {
                Owner->RecordFailure(Failure);
            }
            else
            {
                Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            }
        }
    }

    auto DatagramSession::PumpState::SelectAssociationExecutor() noexcept
        -> std::optional<Net::any_io_executor>
    {
        const auto& Pool = Owner->Options_.AssociationExecutors;
        if (!Pool || Pool->empty())
        {
            if (!Prism::Protocols::IsUsableQuicExecutor(Owner->Options_.Executor))
                return std::nullopt;
            return Owner->Options_.Executor;
        }
        const auto Placement = Prism::Protocols::SelectUsableQuicSlot(Pool, NextAssociationExecutor++);
        if (!Placement)
            return std::nullopt;
        NextAssociationExecutor = Placement->Offset + 1U;
        return Placement->Executor;
    }

    auto DatagramSession::PumpState::QueueAssociationCompletion(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value, std::exception_ptr Error) noexcept
        -> void
    {
        try
        {
            Net::post(State->Owner->Options_.Executor, [State, Value, Error = std::move(Error)]() mutable
                { State->FinishAssociation(Value, std::move(Error)); });
        }
        catch (...)
        {
            if (!State->Owner->Options_.Failed)
                return;
            try
            {
                State->Owner->Options_.Failed(ExceptionFailure(std::current_exception()));
            }
            catch (...)
            {
            }
        }
    }

    auto DatagramSession::PumpState::QueueAssociationFailure(AssociationFailureEvent Event) noexcept
        -> void
    {
        auto Source = Event.Source;
        if (!AssociationFailures.try_send(boost::system::error_code{}, std::move(Event)))
        {
            Owner->RecordAsyncDrop();
            if (Owner->Options_.Failed)
                Owner->Options_.Failed({Prism::Fault::Code::ResourceUnavailable});
            if (Source)
                (void)Prism::Protocols::DatagramFailure::NotifySignal(Source->FailureHandled);
        }
    }

    auto DatagramSession::PumpState::DrainAssociationFailures(std::shared_ptr<PumpState> State)
        -> Net::awaitable<void>
    {
        for (;;)
        {
            boost::system::error_code Error;
            auto Event = co_await State->AssociationFailures.async_receive(
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (!State->Owner->Closing_ && State->AssociationFailures.is_open())
                    State->Fail(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                co_return;
            }
            switch (Event.Action)
            {
            case AssociationFailureAction::Record:
                State->Owner->RecordFailure(Event.Failure);
                break;
            case AssociationFailureAction::Publish:
                State->PublishFailure(Event.Failure);
                break;
            case AssociationFailureAction::Fail:
                State->Fail(Event.Failure);
                break;
            }
            if (Event.Source)
                PreserveFirst(State->Fatal,
                    Prism::Protocols::DatagramFailure::NotifySignal(Event.Source->FailureHandled));
        }
    }

    auto DatagramSession::PumpState::FinishAssociation(const std::shared_ptr<PumpAssoc>& Value,
        std::exception_ptr Error) noexcept
        -> void
    {
        if (!Value->Running)
            return;
        Value->Running = false;
        Owner->RecordAsyncDrop(Value->DiscardedInputs.exchange(0U, std::memory_order_acq_rel));
        if (Value->StartUnknown)
        {
            Value->StartUnknown = false;
            --UnknownStarts;
        }
        const auto OpenFailure = Value->OpenFailure.Load();
        if (OpenFailure.Failed())
        {
            if (Value->OpenThrew)
                Fail(OpenFailure);
            else
                Owner->RecordFailure(OpenFailure);
        }
        const auto CloseFailure = Value->CloseFailure.Load();
        if (CloseFailure.Failed())
        {
            ChildCloseFailure.Record(CloseFailure);
            const auto FirstCloseFailure = ChildCloseFailure.Load();
            if (FirstCloseFailure.Failed())
                PublishFailure(FirstCloseFailure);
        }
        if (Running != 0)
            --Running;
        if (Error)
        {
            const auto Failure = ExceptionFailure(std::move(Error));
            if (ShouldReportFailure(Failure, Value->Closing))
                PublishFailure(Failure);
        }
        if (Value->Retired)
        {
            if (!Stopping)
                EraseRetired(Value);
        }
        else if (!Value->Retired)
        {
            // 子任务已退栈，保留 association 交由根 owner 重试物理排空。
            const auto Closed = Owner->Close();
            if (!Closed)
                PublishFailure(Closed.error());
        }
        const auto Failure = Prism::Protocols::DatagramFailure::NotifySignal(Changed);
        if (Failure.Failed())
            Fail(Failure);
    }

    auto DatagramSession::PumpState::EraseRetired(const std::shared_ptr<PumpAssoc>& Value) noexcept
        -> void
    {
        const auto Found = Associations.find(Value->SessionId);
        if (Found == Associations.end())
            return;
        if (Found->second != Value)
            return;
        Associations.erase(Found);
    }

    auto DatagramSession::PumpState::ReceivePackets(std::shared_ptr<PumpState> State)
        -> Net::awaitable<void>
    {
        try
        {
            while (!State->Owner->Closing_)
            {
                Packet Value;
                const auto Status =
                    co_await State->Datagram->AsyncReceiveFrom(Value.Target, Value.Payload, Value.SessionId);
                if (IsMalformedDatagram(Status))
                {
                    ++State->Owner->Report_.MalformedDatagrams;
                    continue;
                }
                if (Status != Error::None)
                {
                    if (!State->Owner->Closing_)
                    {
                        State->InputFailure =
                            InputTerminalFailure(State->Datagram->ReceiveTerminal(), Status);
                        if (State->InputFailure.Failed())
                        {
                            if (Prism::Protocols::DatagramFailure::IsPeerClose(State->InputFailure))
                                State->Owner->RecordFailure(State->InputFailure);
                            else
                                State->RememberFailure(State->InputFailure);
                        }
                    }
                    break;
                }
                ++State->Owner->Report_.ValidDatagrams;
                if (State->Owner->Closing_)
                {
                    ++State->Owner->Report_.DroppedDatagrams;
                    break;
                }
                try
                {
                    State->Submit(std::move(Value));
                }
                catch (...)
                {
                    ++State->Owner->Report_.DroppedDatagrams;
                    throw;
                }
            }
        }
        catch (...)
        {
            const auto Failure = ExceptionFailure(std::current_exception());
            if (!State->Owner->Closing_)
                State->Fail(Failure);
            else if (Failure.Code != Prism::Fault::Code::Canceled)
                State->PublishFailure(Failure);
        }
        State->FinishInput();
    }

    auto DatagramSession::PumpState::GuardRootTask(std::shared_ptr<PumpState> State,
        Net::awaitable<void> Task)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        std::exception_ptr Error;
        try
        {
            co_await std::move(Task);
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        if (!Error)
            co_return;
        const auto Failure = ExceptionFailure(std::move(Error));
        if (!State->Owner->Closing_)
            State->Fail(Failure);
        else if (IsUnexpectedFailure(Failure))
            State->PublishFailure(Failure);
    }

    auto DatagramSession::PumpState::WaitAssociations(std::shared_ptr<PumpState> State)
        -> Net::awaitable<void>
    {
        while (State->HasPendingAssociations())
        {
            if (State->UnknownStarts != 0U)
                break;
            boost::system::error_code Error;
            co_await State->Changed.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                State->Fail(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                break;
            }
        }
        try
        {
            State->AssociationFailures.close();
        }
        catch (...)
        {
            State->Fail(ExceptionFailure(std::current_exception()));
        }
    }

    auto DatagramSession::PumpState::WaitCompletion(std::shared_ptr<PumpState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        while (!State->Owner->Completed_)
        {
            const auto AssociationFailure = State->ChildCloseFailure.Load();
            if (AssociationFailure.Failed())
                State->PublishFailure(AssociationFailure);
            if (State->Fatal.Failed())
                co_return std::unexpected(State->Fatal);
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (State->HasCancellationRetry())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            boost::system::error_code WaitError;
            boost::system::error_code TimerError;
            Net::steady_timer Timer(State->Owner->Options_.Executor);
            Timer.expires_after(std::chrono::seconds(5));
            std::exception_ptr WaitException;
            try
            {
                using Net::experimental::awaitable_operators::operator||;
                (void)co_await (
                    State->Completed.async_receive(Net::redirect_error(Net::use_awaitable, WaitError)) ||
                    Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
            }
            catch (...)
            {
                WaitException = std::current_exception();
            }
            if (WaitException)
                co_return std::unexpected(ExceptionFailure(std::move(WaitException)));
            if (State->CompletionWakeFailure.Failed())
                co_return std::unexpected(State->CompletionWakeFailure);
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (IsUnexpectedSignalError(WaitError))
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)));
            if (IsUnexpectedSignalError(TimerError))
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(TimerError)));
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramSession::PumpState::DrainRemaining(std::shared_ptr<PumpState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        std::optional<Prism::Fault::Failure> First;
        std::vector<std::shared_ptr<PumpAssoc>> Pending;
        Pending.reserve(State->Associations.size());
        for (const auto& [Id, Value] : State->Associations)
        {
            (void)Id;
            Pending.push_back(Value);
        }
        for (const auto& Value : Pending)
        {
            if (Value->Running)
            {
                if (!First)
                    First = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
                continue;
            }
            if (Value->Retired)
            {
                State->EraseRetired(Value);
                continue;
            }
            const auto Closed = State->StopAssociation(Value);
            if (!Closed)
            {
                if (!First)
                    First = Closed.error();
            }
            const auto Drained =
                co_await Net::co_spawn(Value->Executor, Value->DrainOnExecutor(), Net::use_awaitable);
            State->Owner->RecordAsyncDrop(Value->DiscardedInputs.exchange(0U, std::memory_order_acq_rel));
            const auto CloseFailure = Value->CloseFailure.Load();
            if (CloseFailure.Failed())
            {
                State->ChildCloseFailure.Record(CloseFailure);
                const auto FirstCloseFailure = State->ChildCloseFailure.Load();
                if (FirstCloseFailure.Failed())
                    State->PublishFailure(FirstCloseFailure);
            }
            if (!Drained)
            {
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                    co_return std::unexpected(Drained.error());
                if (!First)
                    First = Drained.error();
                continue;
            }
            State->EraseRetired(Value);
        }
        if (First)
            co_return std::unexpected(*First);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramSession::PumpState::DrainCarriers(std::shared_ptr<PumpState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!State->CarrierControlsAccepted)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        if (State->CarriersRetired)
            co_return std::expected<void, Prism::Fault::Failure>{};
        const auto First = co_await State->Datagram->Activity()->Drain();
        if (!First)
            co_return std::unexpected(First.error());
        const auto Second = co_await State->Adapter->Activity()->Drain();
        if (!Second)
            co_return std::unexpected(Second.error());
        if (!State->AreCarriersRetired())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        State->CarriersRetired = true;
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Hysteria2
