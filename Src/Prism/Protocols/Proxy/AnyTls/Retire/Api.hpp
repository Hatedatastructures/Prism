/**
 * @file Api.hpp
 * @brief AnyTLS 传输退休 owner 的同步与异步操作定义。
 */
#pragma once

#include <Prism/Protocols/Proxy/AnyTls/Retire/Callback.hpp>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Anytls::Detail
{
    inline auto TransferRetire::Prepare() noexcept
        -> std::expected<std::shared_ptr<TransferRetire>, Prism::Fault::Failure>
    {
        try
        {
            return std::shared_ptr<TransferRetire>(new TransferRetire());
        }
        catch (...)
        {
            return std::unexpected(FailureFromRetirementException(std::current_exception()));
        }
    }

    inline auto TransferRetire::Attach(SharedIoTransport&& Transport,
        Prism::Account::StreamLease&& ChildLease) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Transport || Transport_ || Attached_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        Transport_ = std::move(Transport);
        ChildLease_ = std::move(ChildLease);
        Attached_ = true;
        RetryArmed_.store(false, std::memory_order_release);
        try
        {
            Storage_ = Prism::Executor::IoContextOwner::Storage(Transport_->Executor());
        }
        catch (...)
        {
            // 预构造 ProcessStorage 仍持有该节点；Attach 不因 executor owner 查询失败丢实物。
        }
        return {};
    }

    inline auto TransferRetire::ClaimMuxRootCreate() noexcept
        -> bool
    {
        if (Retired_.load(std::memory_order_acquire) || RootPlane_)
            return false;
        bool Available = false;
        return MuxRootClaimed_.compare_exchange_strong(Available, true, std::memory_order_acq_rel,
            std::memory_order_acquire);
    }

    inline auto TransferRetire::CanAttachMuxRootParentStreamLease() const noexcept
        -> bool
    {
        return !Retired_.load(std::memory_order_acquire) &&
            !MuxRootClaimed_.load(std::memory_order_acquire) && !RootPlane_ && !Attached_;
    }

    inline auto TransferRetire::AttachMuxRootPlane(Prism::Contract::ProtocolDataPlane&& Plane) noexcept
        -> void
    {
        if (!Attached_)
        {
            Transport_ = Plane.Transport();
            Attached_ = static_cast<bool>(Transport_);
            try
            {
                if (Transport_)
                    Storage_ = Prism::Executor::IoContextOwner::Storage(Transport_->Executor());
            }
            catch (...)
            {
                // ProcessStorage is already reserved and retains this same owner.
            }
        }
        if (!RootPlane_)
            RootPlane_.emplace(std::move(Plane));
    }

    inline auto TransferRetire::AttachMuxRootGenerationLease(
        Prism::Foundation::GenerationUseLease&& Lease) noexcept
        -> void
    {
        RootGenerationLease_ = std::move(Lease);
    }

    inline auto TransferRetire::MuxRootTransport() const noexcept
        -> Prism::SharedIoTransport
    {
        if (RootPlane_)
            return RootPlane_->Transport();
        return Transport_;
    }

    inline auto TransferRetire::AttachMuxRootSession(
        std::shared_ptr<Prism::Contract::MuxSession> Session) noexcept
        -> void
    {
        if (RootPlane_)
            if (auto* Mux = RootPlane_->Mux())
                Mux->Session = std::move(Session);
    }

    inline auto TransferRetire::TakeMuxRootPlane() noexcept
        -> Prism::Contract::ProtocolDataPlane
    {
        Prism::Contract::ProtocolDataPlane Result;
        if (RootPlane_)
        {
            Result = std::move(*RootPlane_);
            RootPlane_.reset();
        }
        return Result;
    }

    inline auto TransferRetire::TakeMuxRootGenerationLease() noexcept
        -> Prism::Foundation::GenerationUseLease
    {
        return std::move(RootGenerationLease_);
    }

    inline auto TransferRetire::TransferMuxRoot() noexcept
        -> void
    {
        RootPlane_.reset();
        RootGenerationLease_ = {};
        Transport_.reset();
        Attached_ = false;
        Retired_.store(true, std::memory_order_release);
        Storage_->Collect();
    }

    inline auto TransferRetire::RetainMuxRoot() noexcept
        -> void
    {
        RetainForRetry();
        RequestRetirement();
    }

    inline auto TransferRetire::OnMuxRootRetired() noexcept
        -> void
    {
        RootGenerationLease_ = {};
    }

    inline auto TransferRetire::RetainForRetry() noexcept
        -> void
    {
        if (Transport_)
            Storage_->Retain(shared_from_this());
    }

    inline auto TransferRetire::RetireAndDrain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Transport_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        bool FirstAttempt = false;
        if (!DirectAttemptStarted_.compare_exchange_strong(FirstAttempt, true, std::memory_order_acq_rel,
                std::memory_order_acquire) &&
            !RetryArmed_.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        const auto Owner = shared_from_this();
        RetainForRetry();
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        bool Expected = false;
        if (!Scheduled_.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const auto ReclaimerReady = PrepareRetirementExecutor(Transport_, Reclaimer_);
        if (!ReclaimerReady)
        {
            Scheduled_.store(false, std::memory_order_release);
            Record(ReclaimerReady.error());
            co_return std::unexpected(ReclaimerReady.error());
        }
        std::shared_ptr<OperationTicket> Ticket;
        try
        {
            Ticket = std::make_shared<OperationTicket>(Owner);
        }
        catch (...)
        {
            Scheduled_.store(false, std::memory_order_release);
            const auto Failure = FailureFromRetirementException(std::current_exception());
            Record(Failure);
            co_return std::unexpected(Failure);
        }
        std::expected<void, Prism::Fault::Failure> Result;
        std::optional<Prism::Fault::Failure> SpawnFailure;
        try
        {
            Result = co_await Net::co_spawn(Owner->Reclaimer_->Executor(), Owner->RetireOnExecutor(Ticket),
                Net::use_awaitable);
        }
        catch (...)
        {
            const auto Failure =
                FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception());
            Record(Failure);
            if (!Ticket->Started.load(std::memory_order_acquire))
                Ticket->MarkCompleted();
            SpawnFailure = Failure;
        }
        if (SpawnFailure)
        {
            if (Ticket->Started.load(std::memory_order_acquire))
            {
                try
                {
                    co_await Net::post(Reclaimer_->Executor(), Net::use_awaitable);
                    FinishAttempt(Ticket, std::unexpected(*SpawnFailure));
                }
                catch (...)
                {
                    Record(FailureFromRetirementException(std::current_exception()));
                }
            }
            co_return std::unexpected(*SpawnFailure);
        }
        try
        {
            co_await Net::post(Reclaimer_->Executor(), Net::use_awaitable);
            FinishAttempt(Ticket, Result);
        }
        catch (...)
        {
            const auto Failure =
                FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception());
            Record(Failure);
            Ticket->MarkCompleted();
            co_return std::unexpected(Failure);
        }
        co_return Result;
    }

    inline auto TransferRetire::RequestRetirement()
        -> void
    {
        if (Retired_.load(std::memory_order_acquire) || !Transport_)
            return;
        bool Expected = false;
        if (!Scheduled_.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
            return;

        Storage_->Retain(shared_from_this());
        const auto ReclaimerReady = PrepareRetirementExecutor(Transport_, Reclaimer_);
        if (!ReclaimerReady)
        {
            Scheduled_.store(false, std::memory_order_release);
            Record(ReclaimerReady.error());
            return;
        }
        if (!Reclaimer_->CanDispatch())
        {
            Scheduled_.store(false, std::memory_order_release);
            Record({Prism::Fault::Code::Blocked});
            return;
        }

        try
        {
            auto Ticket = std::make_shared<OperationTicket>(shared_from_this());
            Storage_->Retain(shared_from_this());
            auto Result = Reclaimer_->Post(Delivery(std::move(Ticket)));
            if (!Result)
            {
                Record(Result.error());
            }
        }
        catch (...)
        {
            Scheduled_.store(false, std::memory_order_release);
            Record(FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception()));
        }
    }

    inline auto TransferRetire::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    inline auto TransferRetire::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return Reclaimer_ && !Reclaimer_->CanDispatch();
    }

    inline auto TransferRetire::SupportsDependentRetry() const noexcept
        -> bool
    {
        return RetryArmed_.load(std::memory_order_acquire);
    }

    inline TransferRetire::TransferRetire() : Storage_(Prism::Executor::CloseStore::ProcessStorage())
    {
    }

    inline auto TransferRetire::StartRetry(std::shared_ptr<OperationTicket> Ticket)
        -> void
    {
        try
        {
            const auto Executor = Reclaimer_->Executor();
            Net::co_spawn(Executor, RetireOnExecutor(Ticket),
                Net::bind_executor(Executor, Completion(Ticket)));
        }
        catch (...)
        {
            Record(FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception()));
            if (!Ticket->Started.load(std::memory_order_acquire))
                Ticket->MarkCompleted();
        }
    }

    inline auto TransferRetire::FinishAttempt(const std::shared_ptr<OperationTicket>& Ticket,
        const std::expected<void, Prism::Fault::Failure>& Result) noexcept
        -> void
    {
        if (AttemptPhysicallyComplete_)
        {
            if (!Result)
            {
                const auto Stored = Failure_.TrySet(Result.error());
                (void)Stored;
            }
            RootPlane_.reset();
            RootGenerationLease_ = {};
            Transport_.reset();
            ChildLease_.Release();
            ReleaseMuxRootParentStreamLease();
            Retired_.store(true, std::memory_order_release);
        }
        else if (!Result)
            Record(Result.error());
        AttemptPhysicallyComplete_ = false;
        Ticket->MarkCompleted();
        if (Retired_.load(std::memory_order_acquire))
            Storage_->Collect();
    }

    inline auto TransferRetire::Record(const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        const auto Stored = Failure_.TrySet(Failure);
        (void)Stored;
        Storage_->Retain(shared_from_this());
    }
} // namespace Prism::Anytls::Detail
