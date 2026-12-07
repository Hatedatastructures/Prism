/**
 * @file Action.hpp
 * @brief Hysteria2 包关联的取消、丢弃和退休动作。
 */
#pragma once

#include <Prism/Protocols/Proxy/Hysteria2/Pump/Assoc.hpp>

namespace Prism::Hysteria2
{
    inline DatagramSession::PumpState::PumpAssoc::PumpAssoc(Net::any_io_executor ExecutorValue,
        std::uint32_t Id)
        : SessionId(Id), Executor(std::move(ExecutorValue)), Inputs(Executor, InputLimit),
          V4Ready(Executor, 1), V6Ready(Executor, 1), FailureHandled(Executor, 1), Timer(Executor),
          LastActivity(std::chrono::steady_clock::now())
    {
    }

    inline auto DatagramSession::PumpState::PumpAssoc::CanAccept() const noexcept
        -> bool
    {
        return !Closing;
    }

    inline auto DatagramSession::PumpState::PumpAssoc::HasCachedTarget(const Address& Target) const noexcept
        -> bool
    {
        return CachedTarget && Target.Type != AddressType::Domain && CachedTarget->Type == Target.Type &&
            CachedTarget->Host == Target.Host && CachedTarget->Port == Target.Port;
    }

    inline auto DatagramSession::PumpState::PumpAssoc::WakeTimerOnExecutor(
        std::weak_ptr<PumpState> State) noexcept
        -> void
    {
        try
        {
            (void)Timer.cancel();
        }
        catch (...)
        {
            CloseFailure.Record(ExceptionFailure(std::current_exception()));
            CancelRetryPending.store(true, std::memory_order_release);
            PostAssociationFailure(std::move(State), CloseFailure.Load(), true);
        }
    }

    inline auto DatagramSession::PumpState::PumpAssoc::CancelOnExecutor(
        std::weak_ptr<PumpState> State) noexcept
        -> void
    {
        if (Retired)
            return;
        bool RetryCancellation = false;
        try
        {
            (void)Timer.cancel();
        }
        catch (...)
        {
            CloseFailure.Record(ExceptionFailure(std::current_exception()));
            RetryCancellation = true;
        }
        try
        {
            Cancellation.emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            CloseFailure.Record(ExceptionFailure(std::current_exception()));
            RetryCancellation = true;
        }
        if (Socket && !Retired)
        {
            const auto Closed = Socket->Close();
            if (!Closed)
            {
                RetryCancellation = true;
                if (Closed.error().Code != Prism::Fault::Code::WouldBlock &&
                    Closed.error().Code != Prism::Fault::Code::Blocked)
                    CloseFailure.Record(Closed.error());
            }
        }
        CancelRetryPending.store(RetryCancellation, std::memory_order_release);
        PostAssociationFailure(State, CloseFailure.Load(), RetryCancellation);
        if (RetryCancellation && !CancellationRetried)
        {
            CancellationRetried = true;
            try
            {
                Net::post(Executor,
                    [Self = weak_from_this(), State]
                    {
                        if (const auto Owner = Self.lock())
                            Owner->CancelOnExecutor(State);
                    });
            }
            catch (...)
            {
                CloseFailure.Record(ExceptionFailure(std::current_exception()));
                PostAssociationFailure(State, CloseFailure.Load(), true);
            }
        }
    }

    inline auto DatagramSession::PumpState::PumpAssoc::DiscardInputs() noexcept
        -> void
    {
        std::size_t Count = 0;
        try
        {
            while (Inputs.try_receive([&Count](boost::system::error_code, Packet) { ++Count; }))
            {
            }
        }
        catch (...)
        {
            CloseFailure.Record(ExceptionFailure(std::current_exception()));
        }
        DiscardedInputs.fetch_add(Count, std::memory_order_relaxed);
    }

    inline auto DatagramSession::PumpState::PumpAssoc::DrainOnExecutor()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Retired)
            co_return std::expected<void, Prism::Fault::Failure>{};
        DiscardInputs();
        if (!Socket)
        {
            Retired = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        const auto Closed = Socket->Close();
        if (!Closed)
        {
            if (Closed.error().Code != Prism::Fault::Code::WouldBlock &&
                Closed.error().Code != Prism::Fault::Code::Blocked)
                CloseFailure.Record(Closed.error());
            co_return std::unexpected(Closed.error());
        }
        const auto Drained = co_await Socket->Drain();
        if (!Drained)
            co_return std::unexpected(Drained.error());
        Socket.reset();
        Retired = true;
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    inline auto DatagramSession::PumpState::PumpAssoc::Stop(std::weak_ptr<PumpState> State) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        Closing = true;
        Prism::Fault::Failure First;
        try
        {
            Inputs.close();
        }
        catch (...)
        {
            PreserveFirst(First, ExceptionFailure(std::current_exception()));
        }
        for (auto* Channel : {&V4Ready, &V6Ready})
        {
            try
            {
                Channel->close();
            }
            catch (...)
            {
                PreserveFirst(First, ExceptionFailure(std::current_exception()));
            }
        }
        try
        {
            Net::post(Executor,
                [Self = weak_from_this(), State = std::move(State)]
                {
                    if (const auto Owner = Self.lock())
                        Owner->CancelOnExecutor(State);
                });
        }
        catch (...)
        {
            PreserveFirst(First, ExceptionFailure(std::current_exception()));
        }
        if (First.Failed())
            return std::unexpected(First);
        return {};
    }

    inline DatagramSession::PumpState::PumpState(std::shared_ptr<DatagramSession> Session)
        : Owner(std::move(Session)),
          Adapter(std::make_shared<Prism::Quic::DgramLink>(Owner->Options_.Provider)),
          Datagram(std::make_shared<Dgram<>>(Adapter)), Changed(Owner->Options_.Executor, 1),
          AssociationFailures(Owner->Options_.Executor, 16), Completed(Owner->Options_.Executor, 1),
          NextAssociationExecutor(Owner->Options_.AssociationExecutorOffset)
    {
    }

    inline auto DatagramSession::PumpState::HasPendingAssociations() const noexcept
        -> bool
    {
        return !InputFinished || Running != 0;
    }

    inline auto DatagramSession::PumpState::HasCancellationRetry() const noexcept
        -> bool
    {
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            if (Value->CancelRetryPending.load(std::memory_order_acquire))
                return true;
        }
        return false;
    }

    inline auto DatagramSession::PumpState::AreCarriersRetired() const noexcept
        -> bool
    {
        return Datagram->Activity()->IsRetired() && Adapter->Activity()->IsRetired();
    }
} // namespace Prism::Hysteria2
