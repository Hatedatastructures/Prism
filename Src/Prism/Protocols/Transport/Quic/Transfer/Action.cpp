/**
 * @file Action.cpp
 * @brief 原生 QUIC stream 操作回执和真实排空实现。
 */

#include <Prism/Protocols/Transport/Quic/Engine/StreamAction.hpp>

#include <boost/asio/this_coro.hpp>

#include <memory>
#include <stdexcept>
#include <utility>

namespace Prism::Quic::Detail
{
    StreamAction::Operation::Operation(Operation&& Other) noexcept
        : Owner_(std::move(Other.Owner_)), Carrier_(std::move(Other.Carrier_)),
          Terminal_(std::exchange(Other.Terminal_, false)), Entered_(std::exchange(Other.Entered_, false))
    {
    }

    StreamAction::Operation::~Operation()
    {
        Carrier_.reset();
        if (Entered_ && Owner_)
        {
            if (Terminal_)
            {
                Owner_->TerminalObservations_.Leave();
            }
            else
            {
                Owner_->Operations_.Leave();
            }
        }
    }

    StreamAction::Operation::Operation(std::shared_ptr<StreamAction> Owner, std::shared_ptr<void> Carrier,
        const bool Terminal)
        : Owner_(std::move(Owner)), Carrier_(std::move(Carrier)), Terminal_(Terminal), Entered_(true)
    {
    }

    StreamAction::CloseOperation::CloseOperation(CloseOperation&& Other) noexcept
        : Owner_(std::move(Other.Owner_)), Carrier_(std::move(Other.Carrier_)),
          Entered_(std::exchange(Other.Entered_, false))
    {
    }

    StreamAction::CloseOperation::~CloseOperation()
    {
        Carrier_.reset();
        if (Entered_ && Owner_)
        {
            Owner_->CloseActions_.Leave();
        }
    }

    StreamAction::CloseOperation::CloseOperation(std::shared_ptr<StreamAction> Owner,
        std::shared_ptr<void> Carrier)
        : Owner_(std::move(Owner)), Carrier_(std::move(Carrier)), Entered_(true)
    {
    }

    StreamAction::StreamAction(std::shared_ptr<StreamState> State)
        : State_(RequireState(std::move(State))),
          Context_(Prism::Executor::IoContextOwner::Find(State_->Executor)),
          Reclaimer_(Prism::Executor::ExecutorReaper::Create(State_->Executor)), Operations_(Reclaimer_),
          TerminalObservations_(Reclaimer_), CloseActions_(Reclaimer_), NativeTerminal_(Reclaimer_)
    {
        if (!NativeTerminal_.Enter())
        {
            NativeTerminal_.Block();
            return;
        }
        NativeTerminal_.Seal();
        if (State_->NativeTerminal.load(std::memory_order_acquire))
        {
            MarkNativeTerminal(State_->StreamCloseFailure);
        }
    }

    [[nodiscard]] auto StreamAction::BeginOperation(std::shared_ptr<void> Carrier)
        -> std::expected<Operation, Failure>
    {
        if (!Carrier)
        {
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (!Operations_.Enter())
        {
            return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        return Operation(shared_from_this(), std::move(Carrier));
    }

    [[nodiscard]] auto StreamAction::BeginTerminalObservation(std::shared_ptr<void> Carrier)
        -> std::expected<Operation, Failure>
    {
        if (!Carrier)
        {
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        if ((!NativeTerminalSeen_.load(std::memory_order_acquire) &&
                !State_->NativeTerminal.load(std::memory_order_acquire)) ||
            !TerminalObservations_.Enter())
        {
            return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        return Operation(shared_from_this(), std::move(Carrier), true);
    }

    [[nodiscard]] auto StreamAction::BeginClose(std::shared_ptr<void> Carrier)
        -> std::expected<CloseOperation, Failure>
    {
        if (!Carrier)
        {
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (CloseAccepted_.load(std::memory_order_acquire))
        {
            return CloseOperation{};
        }
        bool Open = false;
        if (!CloseClaimed_.compare_exchange_strong(Open, true, std::memory_order_acq_rel))
        {
            if (CloseAccepted_.load(std::memory_order_acquire))
            {
                return CloseOperation{};
            }
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        if (!CloseActions_.Enter())
        {
            CloseClaimed_.store(false, std::memory_order_release);
            return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        return CloseOperation(shared_from_this(), std::move(Carrier));
    }

    auto StreamAction::Seal() noexcept
        -> void
    {
        Operations_.Seal();
        TerminalObservations_.Seal();
    }

    [[nodiscard]] auto StreamAction::IsRetired() const noexcept
        -> bool
    {
        return CloseAccepted_.load(std::memory_order_acquire) &&
            CloseDelivered_.load(std::memory_order_acquire) &&
            NativeTerminalSeen_.load(std::memory_order_acquire) && Operations_.IsSealed() &&
            Operations_.Active() == 0 && !Operations_.IsBlocked() && TerminalObservations_.IsSealed() &&
            TerminalObservations_.Active() == 0 && !TerminalObservations_.IsBlocked() &&
            CloseActions_.IsSealed() && CloseActions_.Active() == 0 && !CloseActions_.IsBlocked() &&
            NativeTerminal_.IsSealed() && NativeTerminal_.Active() == 0 && !NativeTerminal_.IsBlocked();
    }

    auto StreamAction::CommitClose() noexcept
        -> void
    {
        Operations_.Seal();
        TerminalObservations_.Seal();
        CloseAccepted_.store(true, std::memory_order_release);
        CloseActions_.Seal();
    }

    auto StreamAction::RollbackClose() noexcept
        -> void
    {
        if (!CloseAccepted_.load(std::memory_order_acquire))
        {
            CloseClaimed_.store(false, std::memory_order_release);
        }
    }

    auto StreamAction::CompleteClose(std::expected<void, Failure> Result) noexcept
        -> void
    {
        if (!Result)
        {
            Failure_.Record(Result.error());
        }
        TerminalObservations_.Seal();
        CloseAccepted_.store(true, std::memory_order_release);
        CloseDelivered_.store(true, std::memory_order_release);
    }

    auto StreamAction::MarkNativeTerminal(Failure Reason) noexcept
        -> void
    {
        if (Reason.Failed())
        {
            Failure_.Record(Reason);
        }
        const auto FirstTerminal = !NativeTerminalSeen_.exchange(true, std::memory_order_acq_rel);
        Operations_.Seal();
        CloseActions_.Seal();
        CloseAccepted_.store(true, std::memory_order_release);
        CloseDelivered_.store(true, std::memory_order_release);
        if (FirstTerminal)
        {
            NativeTerminal_.Leave();
        }
    }

    [[nodiscard]] auto StreamAction::DrainOwned(std::shared_ptr<StreamAction> Owner)
        -> boost::asio::awaitable<std::expected<void, Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        if (Owner->State_->NativeTerminal.load(std::memory_order_acquire))
        {
            Owner->MarkNativeTerminal(Owner->State_->StreamCloseFailure);
        }
        if (!Owner->CloseAccepted_.load(std::memory_order_acquire) || !Owner->CloseActions_.IsSealed())
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        Owner->TerminalObservations_.Seal();
        const auto Operations = co_await Owner->Operations_.Drain();
        if (!Operations)
        {
            co_return std::unexpected(Operations.error());
        }
        const auto Close = co_await Owner->CloseActions_.Drain();
        if (!Close)
        {
            co_return std::unexpected(Close.error());
        }
        const auto TerminalObservations = co_await Owner->TerminalObservations_.Drain();
        if (!TerminalObservations)
        {
            co_return std::unexpected(TerminalObservations.error());
        }
        const auto CloseFailure = Owner->Failure_.Load();
        if (CloseFailure.Failed() && !Owner->NativeTerminalSeen_.load(std::memory_order_acquire))
        {
            co_return std::unexpected(CloseFailure);
        }
        const auto Terminal = co_await Owner->NativeTerminal_.Drain();
        if (!Terminal)
        {
            co_return std::unexpected(Terminal.error());
        }
        if (!Owner->IsRetired())
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto FailureValue = Owner->Failure_.Load();
        if (FailureValue.Failed())
        {
            co_return std::unexpected(FailureValue);
        }
        co_return std::expected<void, Failure>{};
    }

    [[nodiscard]] auto StreamAction::RequireState(std::shared_ptr<StreamState> State)
        -> std::shared_ptr<StreamState>
    {
        if (!State)
        {
            throw std::invalid_argument("native stream activity requires a stream state");
        }
        return State;
    }
} // namespace Prism::Quic::Detail
