/**
 * @file Run.hpp
 * @brief 包退休 owner 运行状态机的模板实现。
 */
#pragma once

#include <Prism/Protocols/Common/Packet/Retirement/Owner.hpp>

namespace Prism::Protocols
{
    template <class Wire>
    [[nodiscard]] inline auto DatagramRetire<Wire>::RunOwned(std::shared_ptr<DatagramRetire> Owner)
        -> Net::awaitable<CompletionResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Executor = Owner->Strand_;
        if (!Owner->Reclaimer_->CanDispatch())
        {
            const Failure Cause{Prism::Fault::Code::Blocked};
            Owner->Record(Cause);
            co_return std::unexpected(Cause);
        }
        auto Task = RunState(Owner);
        co_return co_await Net::co_spawn(Executor, std::move(Task), Net::use_awaitable);
    }

    template <class Wire>
    [[nodiscard]] inline auto DatagramRetire<Wire>::RunState(std::shared_ptr<DatagramRetire> Owner)
        -> Net::awaitable<CompletionResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Owner->Started_)
            co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        Owner->Started_ = true;
        if (Owner->Retired_.load(std::memory_order_acquire))
        {
            const auto Cause = Owner->Failure_.Load();
            if (Cause.Failed())
                co_return std::unexpected(Cause);
            if (Owner->Cancelled_)
                co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            co_return CompletionResult{};
        }
        if (Owner->Closed_)
        {
            Owner->RunDone_ = true;
            Owner->RunTaskReturned_ = true;
            Owner->Pump_->Report();
            Owner->RequestRetirementOnStrand(false);
            const auto Cause = Owner->Failure_.Load();
            if (Cause.Failed())
                co_return std::unexpected(Cause);
            if (Owner->Cancelled_)
                co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            co_return CompletionResult{};
        }

        auto Admission = Owner->RunActivity_->TryBegin();
        if (!Admission)
        {
            Owner->RunDone_ = true;
            Owner->RunTaskReturned_ = true;
            Owner->Pump_->Report();
            Owner->BeginShutdown(false);
            Owner->RequestRetirementOnStrand(false);
            Owner->Record(Admission.error());
            const auto Cause = Owner->Failure_.Load();
            if (Cause.Failed())
                co_return std::unexpected(Cause);
            co_return std::unexpected(Admission.error());
        }
        Owner->RunReservation_.emplace(std::move(*Admission));

        const auto Validation = Owner->Pump_->Validate();
        if (Prism::Fault::Failed(Validation))
        {
            const Failure Cause{Validation};
            Owner->RunDone_ = true;
            Owner->RunTaskReturned_ = true;
            Owner->Pump_->Report();
            Owner->BeginShutdown(false);
            Owner->RequestRetirementOnStrand(false);
            Owner->Record(Cause);
            co_return std::unexpected(Cause);
        }

        CompletionResult Result;
        try
        {
            Result = co_await Net::co_spawn(Owner->Strand_, Owner->RunPump(),
                Net::bind_cancellation_slot(Owner->Pump_->CancellationSlot(), Net::use_awaitable));
            Owner->RunTaskReturned_ = true;
        }
        catch (...)
        {
            const auto Cause = DatagramFailure::FromException(std::current_exception());
            Owner->Record(Cause);
            Result = std::unexpected(Cause);
        }
        Owner->RunDone_ = true;
        if (!Result)
            Owner->Record(Result.error());
        Owner->Pump_->Report();
        Owner->BeginShutdown(false);
        Owner->RequestRetirementOnStrand(false);
        const auto First = Owner->Failure_.Load();
        if (First.Failed())
            co_return std::unexpected(First);
        if (Owner->Cancelled_)
            co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        if (!Result)
            co_return std::unexpected(Result.error());
        co_return CompletionResult{};
    }
} // namespace Prism::Protocols
