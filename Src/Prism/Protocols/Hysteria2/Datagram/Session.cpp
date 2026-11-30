/** @file Session.cpp @brief Hysteria2 根会话、关闭与真实排空。 */
#include <Prism/Protocols/Common/QuicPreparation.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Detail/PeerClose.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Detail/SessionState.hpp>

namespace Prism::Hysteria2
{
    auto DatagramSession::PumpState::RememberFailure(Prism::Fault::Failure Failure) noexcept -> void
    {
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::Blocked};
        Owner->RecordFailure(Failure);
        PreserveFirst(Fatal, Failure);
    }

    auto DatagramSession::PumpState::PublishFailure(Prism::Fault::Failure Failure) noexcept -> void
    {
        RememberFailure(Failure);
        if (FailureNotified)
            return;
        FailureNotified = true;
        const auto WakeFailure = Notify(Completed);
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

    auto DatagramSession::PumpState::Fail(Prism::Fault::Failure Failure) noexcept -> void
    {
        PublishFailure(Failure);
        (void)Owner->Close();
    }

    auto DatagramSession::PumpState::Notify(Signal& Value) noexcept -> Prism::Fault::Failure
    {
        try
        {
            (void)Value.try_send(boost::system::error_code{});
            return {};
        }
        catch (...)
        {
            const auto Failure = ExceptionFailure(std::current_exception());
            try
            {
                Value.close();
            }
            catch (...)
            {
            }
            return Failure;
        }
    }

    auto DatagramSession::PumpState::Stop() noexcept -> std::expected<void, Prism::Fault::Failure>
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
        PreserveFirst(First, Notify(Changed));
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

    auto DatagramSession::PumpState::StopAssociation(const std::shared_ptr<Association>& Value) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Value->Stop();
    }

    auto DatagramSession::PumpState::FinishInput() noexcept -> void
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
                Net::post(Value->Timer.get_executor(), [Value] { (void)Value->Timer.cancel(); });
            }
            catch (...)
            {
                PreserveFirst(FirstFailure, ExceptionFailure(std::current_exception()));
            }
        }
        PreserveFirst(FirstFailure, Notify(Changed));
        if (FirstFailure.Failed())
            PublishFailure(FirstFailure);
    }

    auto DatagramSession::PumpState::Submit(Packet Value) -> void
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
            try
            {
                const auto AssociationExecutor = SelectAssociationExecutor();
                if (!AssociationExecutor)
                {
                    ++Owner->Report_.DroppedDatagrams;
                    Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                    return;
                }
                // 仅接收本 association 已提交的目标来源；该过滤不认证 UDP 来源。
                auto Opened = Owner->Options_.Services.Associations->Open(*AssociationExecutor,
                    {.MaxPayloadBytes = Detail::MaxUdpPayloadSize,
                        .MaxPeers = 256,
                        .Sources = Prism::Contract::DatagramSourcePolicy::Contacted});
                if (!HasAssociation(Opened))
                {
                    const auto Failure = Opened
                        ? Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable}
                        : Opened.error();
                    ++Owner->Report_.DroppedDatagrams;
                    Owner->RecordFailure(Failure);
                    return;
                }
                auto Child =
                    std::make_shared<Association>(*AssociationExecutor, Value.SessionId, std::move(*Opened));
                Found = Associations.emplace(Value.SessionId, Child).first;
                auto State = shared_from_this();
                Child->Running = true;
                ++Running;
                Net::co_spawn(*AssociationExecutor, RunAssociation(State, Child),
                    Net::bind_cancellation_slot(Child->Cancellation.slot(),
                        [State, Child](std::exception_ptr Error)
                        { QueueAssociationCompletion(State, Child, std::move(Error)); }));
            }
            catch (...)
            {
                if (Found != Associations.end())
                {
                    Associations.erase(Found);
                    --Running;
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
            Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            return;
        }
        if (!Child->Inputs.try_send(boost::system::error_code{}, std::move(Value)))
        {
            ++Owner->Report_.DroppedDatagrams;
            Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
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
        std::shared_ptr<Association> Value, std::exception_ptr Error) noexcept -> void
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

    auto DatagramSession::PumpState::QueueAssociationFailure(AssociationFailureEvent Event) noexcept -> void
    {
        auto Source = Event.Source;
        if (!AssociationFailures.try_send(boost::system::error_code{}, std::move(Event)))
        {
            Owner->RecordAsyncDrop();
            if (Owner->Options_.Failed)
                Owner->Options_.Failed({Prism::Fault::Code::ResourceUnavailable});
            if (Source)
                (void)Notify(Source->FailureHandled);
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
                PreserveFirst(State->Fatal, Notify(Event.Source->FailureHandled));
        }
    }

    auto DatagramSession::PumpState::FinishAssociation(const std::shared_ptr<Association>& Value,
        std::exception_ptr Error) noexcept -> void
    {
        Value->Running = false;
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
            Fail(Fatal.Failed() ? Fatal : Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Failure = Notify(Changed);
        if (Failure.Failed())
            Fail(Failure);
    }

    auto DatagramSession::PumpState::EraseRetired(const std::shared_ptr<Association>& Value) noexcept -> void
    {
        const auto Found = Associations.find(Value->SessionId);
        if (Found == Associations.end())
            return;
        if (Found->second != Value)
            return;
        Associations.erase(Found);
    }

    auto DatagramSession::PumpState::ReceivePackets(std::shared_ptr<PumpState> State) -> Net::awaitable<void>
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
                            if (IsDatagramPeerClose(State->InputFailure))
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
        Net::awaitable<void> Task) -> Net::awaitable<void>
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
            if (State->Fatal.Failed())
                co_return std::unexpected(State->Fatal);
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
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
        std::vector<std::shared_ptr<Association>> Pending;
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
                continue;
            }
            const auto Drained = co_await Value->Socket->Drain();
            if (!Drained)
            {
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                    co_return std::unexpected(Drained.error());
                if (!First)
                    First = Drained.error();
                continue;
            }
            Value->Retired = true;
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

    auto DatagramSession::Create(Options OptionsValue) -> std::shared_ptr<DatagramSession>
    {
        if (!OptionsValue.Executor)
            return {};
        if (!OptionsValue.Provider)
            return {};
        if (!OptionsValue.Lease)
            return {};
        if (!OptionsValue.Services.Associations)
            return {};
        if (OptionsValue.IdleTimeout <= std::chrono::milliseconds::zero())
            return {};
        if (OptionsValue.IdleTimeout > PumpState::MaximumIdleTimeout)
            return {};
        return std::shared_ptr<DatagramSession>(new DatagramSession(std::move(OptionsValue)));
    }

    DatagramSession::DatagramSession(Options OptionsValue)
        : Options_(std::move(OptionsValue)), Report_{Options_.AccountId}
    {
        if (Options_.Executor.target<Net::strand<Net::any_io_executor>>() == nullptr)
            Options_.Executor = Net::make_strand(Options_.Executor);
        Report_.Metadata = Options_.Metadata;
    }

    DatagramSession::~DatagramSession() noexcept
    {
        (void)Close();
    }

    auto DatagramSession::Start() -> void
    {
        auto Self = shared_from_this();
        try
        {
            Net::dispatch(Options_.Executor, [Self] { Self->StartOnExecutor(); });
        }
        catch (...)
        {
            const auto Error = std::current_exception();
            if (State_)
            {
                State_->RememberFailure(PumpState::ExceptionFailure(Error));
                (void)Close();
                Complete(Error);
            }
            throw;
        }
    }

    auto DatagramSession::StartOnExecutor() -> void
    {
        if (Started_)
            return;
        if (Closing_)
            return;
        auto Self = shared_from_this();
        State_ = std::make_shared<PumpState>(Self);
        Started_ = true;
        try
        {
            Net::co_spawn(Options_.Executor, Self->Run(),
                [Self](std::exception_ptr Error) { Self->Complete(std::move(Error)); });
        }
        catch (...)
        {
            const auto Error = std::current_exception();
            State_->RememberFailure(PumpState::ExceptionFailure(Error));
            (void)Close();
            Complete(Error);
            throw;
        }
    }

    auto DatagramSession::Close() noexcept -> std::expected<void, Prism::Fault::Failure>
    {
        if (ClosePosted_.exchange(true, std::memory_order_acq_rel))
            return {};
        auto Self = weak_from_this().lock();
        if (!Self)
            return CloseOnExecutor();
        try
        {
            Net::dispatch(Options_.Executor,
                [Self]
                {
                    if (!Self->CloseOnExecutor())
                        Self->ClosePosted_.store(false, std::memory_order_release);
                });
            return {};
        }
        catch (...)
        {
            ClosePosted_.store(false, std::memory_order_release);
            return std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
        }
    }

    auto DatagramSession::CloseOnExecutor() noexcept -> std::expected<void, Prism::Fault::Failure>
    {
        if (Retired_)
            return {};
        Closing_ = true;
        if (!State_)
        {
            if (ProviderClosed_)
                return {};
            auto Result = std::expected<void, Prism::Fault::Failure>{};
            try
            {
                Options_.Provider->Cancel();
            }
            catch (...)
            {
                Result = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            try
            {
                Options_.Provider->Close();
            }
            catch (...)
            {
                if (Result)
                    Result = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            if (Result)
                ProviderClosed_ = true;
            return Result;
        }
        auto Result = State_->Stop();
        State_->FinishInput();
        if (!State_->CarrierControlsAccepted)
        {
            auto Canceled = std::expected<void, Prism::Fault::Failure>{};
            auto Closed = std::expected<void, Prism::Fault::Failure>{};
            try
            {
                Canceled = State_->Datagram->Cancel();
            }
            catch (...)
            {
                Canceled = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            try
            {
                Closed = State_->Datagram->Close();
            }
            catch (...)
            {
                Closed = std::unexpected(PumpState::ExceptionFailure(std::current_exception()));
            }
            if (!Canceled)
            {
                if (Result)
                    Result = std::unexpected(Canceled.error());
            }
            if (!Closed)
            {
                if (Result)
                    Result = std::unexpected(Closed.error());
            }
            if (Canceled)
            {
                if (Closed)
                    State_->CarrierControlsAccepted = true;
            }
        }
        if (!Result)
            State_->PublishFailure(Result.error());
        return Result;
    }

    auto DatagramSession::Run() -> Net::awaitable<void>
    {
        auto State = State_;
        std::exception_ptr Error;
        try
        {
            using Net::experimental::awaitable_operators::operator&&;
            co_await (PumpState::GuardRootTask(State, PumpState::ReceivePackets(State)) &&
                PumpState::GuardRootTask(State, PumpState::WaitAssociations(State)) &&
                PumpState::GuardRootTask(State, PumpState::DrainAssociationFailures(State)));
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Error)
        {
            State->PublishFailure(PumpState::ExceptionFailure(Error));
            (void)Close();
            State->FinishInput();
            co_await PumpState::WaitAssociations(State);
        }
        if (State->HasPendingAssociations())
        {
            State->FinishInput();
            co_await PumpState::WaitAssociations(State);
        }
        if (State->InputFailure.Failed() && !IsDatagramPeerClose(State->InputFailure))
            State->PublishFailure(State->InputFailure);
        (void)Close();
        const auto AssociationDrain = co_await PumpState::DrainRemaining(State);
        if (!AssociationDrain)
            State->PublishFailure(AssociationDrain.error());
        const auto CarrierDrain = co_await PumpState::DrainCarriers(State);
        if (!CarrierDrain)
            State->PublishFailure(CarrierDrain.error());
        ResourcesDrained_ = State->Running == 0 && State->Associations.empty() && State->CarriersRetired;
        if (State->Fatal.Failed())
            throw std::system_error(Prism::Fault::ToNative(State->Fatal));
        if (IsDatagramPeerClose(State->InputFailure))
            throw std::system_error(Prism::Fault::ToNative(State->InputFailure));
    }

    auto DatagramSession::Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Net::co_spawn(Options_.Executor, DrainOwned(shared_from_this()), Net::use_awaitable);
    }

    auto DatagramSession::DrainOwned(std::shared_ptr<DatagramSession> Owner)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Owner->Retired_)
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (Owner->Draining_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        if (!Owner->State_)
        {
            if (Owner->Started_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            const auto Closed = Owner->Close();
            if (!Closed)
                co_return std::unexpected(Closed.error());
            Owner->ResourcesDrained_ = true;
            Owner->Retired_ = true;
            Owner->Completed_ = true;
            Owner->Options_.Lease.Release();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        struct DrainGuard final
        {
            bool& Active;
            ~DrainGuard()
            {
                Active = false;
            }
        };
        Owner->Draining_ = true;
        DrainGuard Guard{Owner->Draining_};
        auto State = Owner->State_;
        const auto Closed = Owner->Close();
        if (!Closed)
            co_return std::unexpected(Closed.error());
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        std::exception_ptr CarrierError;
        auto CarrierResult = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            CarrierResult = co_await PumpState::DrainCarriers(State);
        }
        catch (...)
        {
            CarrierError = std::current_exception();
        }
        if (CarrierError)
            co_return std::unexpected(PumpState::ExceptionFailure(std::move(CarrierError)));
        if (!CarrierResult)
        {
            if (PumpState::IsCallerCancellation(CarrierResult.error(), Cancellation))
                co_return std::unexpected(CarrierResult.error());
            State->PublishFailure(CarrierResult.error());
            co_return std::unexpected(State->Fatal);
        }
        const auto Completion = co_await PumpState::WaitCompletion(State);
        if (!Completion)
            co_return std::unexpected(Completion.error());
        if (Owner->Retired_)
        {
            if (State->Fatal.Failed())
                co_return std::unexpected(State->Fatal);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        std::exception_ptr Error;
        auto AssociationResult = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            AssociationResult = co_await PumpState::DrainRemaining(State);
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        if (Error)
            co_return std::unexpected(PumpState::ExceptionFailure(std::move(Error)));
        if (!AssociationResult)
        {
            if (PumpState::IsCallerCancellation(AssociationResult.error(), Cancellation))
                co_return std::unexpected(AssociationResult.error());
            State->PublishFailure(AssociationResult.error());
            co_return std::unexpected(State->Fatal);
        }
        Owner->ResourcesDrained_ =
            State->Running == 0 && State->Associations.empty() && State->CarriersRetired;
        Owner->Retired_ = Owner->ResourcesDrained_ && Owner->Completed_;
        if (Owner->Retired_)
        {
            Owner->State_.reset();
            Owner->Options_.Lease.Release();
        }
        if (State->Fatal.Failed())
            co_return std::unexpected(State->Fatal);
        if (!Owner->Retired_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DatagramSession::ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded) noexcept -> void
    {
        PendingUploadedBytes_ += Uploaded;
        PendingDownloadedBytes_ += Downloaded;
        ++PendingReportCount_;
        const auto PendingBytes = PendingUploadedBytes_ + PendingDownloadedBytes_;
        if (PendingReportCount_ < 64U && PendingBytes < 64U * 1024U)
            return;
        FlushReportBytes();
    }

    auto DatagramSession::FlushReportBytes() noexcept -> void
    {
        const auto Uploaded = std::exchange(PendingUploadedBytes_, 0U);
        const auto Downloaded = std::exchange(PendingDownloadedBytes_, 0U);
        PendingReportCount_ = 0U;
        if ((!Uploaded && !Downloaded) || !Options_.Services.ReportDatagram)
            return;
        auto Report = Report_;
        Report.UploadedBytes = Uploaded;
        Report.DownloadedBytes = Downloaded;
        Report.Kind = Prism::Foundation::TrafficEventKind::Bytes;
        try
        {
            Options_.Services.ReportDatagram(std::move(Report));
        }
        catch (...)
        {
        }
    }

    auto DatagramSession::RecordAsyncDrop(const std::size_t Count) noexcept -> void
    {
        AsyncDroppedDatagrams_.fetch_add(Count, std::memory_order_relaxed);
    }

    auto DatagramSession::RecordAsyncUploaded(const std::uint64_t Bytes) noexcept -> void
    {
        AsyncUploadedBytes_.fetch_add(Bytes, std::memory_order_relaxed);
    }

    auto DatagramSession::RecordAsyncDownloaded(const std::uint64_t Bytes) noexcept -> void
    {
        AsyncDownloadedBytes_.fetch_add(Bytes, std::memory_order_relaxed);
    }

    auto DatagramSession::RecordFailure(Prism::Fault::Failure Failure) noexcept -> void
    {
        if (Failure.Failed())
            PumpState::PreserveFirst(Report_.Failure, Failure);
    }

    auto DatagramSession::Complete(std::exception_ptr Error) noexcept -> void
    {
        if (Completed_)
            return;
        Completed_ = true;
        Retired_ = ResourcesDrained_;
        auto State = State_;
        if (Error)
        {
            const auto Failure = PumpState::ExceptionFailure(Error);
            RecordFailure(Failure);
            if (State)
                State->PublishFailure(Failure);
        }
        if (Retired_)
            Options_.Lease.Release();
        const auto Uploaded = AsyncUploadedBytes_.exchange(0, std::memory_order_relaxed);
        const auto Downloaded = AsyncDownloadedBytes_.exchange(0, std::memory_order_relaxed);
        Report_.UploadedBytes += Uploaded;
        Report_.DownloadedBytes += Downloaded;
        PendingUploadedBytes_ += Uploaded;
        PendingDownloadedBytes_ += Downloaded;
        if (Uploaded != 0U || Downloaded != 0U)
            ++PendingReportCount_;
        Report_.DroppedDatagrams += AsyncDroppedDatagrams_.exchange(0, std::memory_order_relaxed);
        FlushReportBytes();
        if (State)
        {
            const auto Failure = PumpState::Notify(State->Completed);
            if (Failure.Failed())
            {
                State->CompletionWakeFailure = Failure;
                State->PublishFailure(Failure);
            }
        }
        if (Options_.Services.ReportDatagram)
        {
            try
            {
                Options_.Services.ReportDatagram(Report_);
            }
            catch (...)
            {
            }
        }
        if (Options_.Completed)
        {
            auto Completed = std::move(Options_.Completed);
            const auto OwnerExecutor = Options_.OwnerExecutor ? Options_.OwnerExecutor : Options_.Executor;
            try
            {
                Net::post(OwnerExecutor,
                    [Completed = std::move(Completed), Error]() mutable
                    {
                        try
                        {
                            Completed(Error);
                        }
                        catch (...)
                        {
                        }
                    });
            }
            catch (...)
            {
                Options_.Completed = std::move(Completed);
                if (State)
                    State->PublishFailure(PumpState::ExceptionFailure(std::current_exception()));
            }
        }
        if (Retired_)
            State_.reset();
    }
} // namespace Prism::Hysteria2
