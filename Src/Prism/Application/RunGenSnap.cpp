/** @file RunGenSnap.cpp @brief 代次服务冻结与真实退休实现。 */

#include <Prism/Application/RunGenSnap.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>

#include <atomic>
#include <expected>
#include <utility>

namespace Prism::Application
{
    namespace
    {
        [[nodiscard]] auto IsRetryableAttemptFailure(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Failed() &&
                (Failure.Code == Prism::Fault::Code::Canceled ||
                 Failure.Code == Prism::Fault::Code::WouldBlock ||
                 Failure.Code == Prism::Fault::Code::Blocked);
        }
    } // namespace

    RuntimeGenerationServices::DrainAttempt::DrainAttempt() : ClosedSentinel_(std::make_shared<WaiterNode>())
    {
    }

    auto RuntimeGenerationServices::DrainAttempt::Publish(DrainResult Value) noexcept
        -> void
    {
        bool Idle = false;
        if (!Publishing_.compare_exchange_strong(Idle, true, std::memory_order_acq_rel,
                                                 std::memory_order_acquire))
        {
            return;
        }
        Result_ = std::move(Value);
        auto Current = Waiters_.exchange(ClosedSentinel_, std::memory_order_acq_rel);
        if (Current == ClosedSentinel_)
        {
            return;
        }
        while (Current)
        {
            if (const auto Value = Current->Value.lock())
            {
                Notify(Value);
            }
            Current = std::move(Current->Next);
        }
    }

    auto RuntimeGenerationServices::DrainAttempt::RegisterWaiter(const std::shared_ptr<Waiter>& Value)
        -> bool
    {
        auto Current = Waiters_.load(std::memory_order_acquire);
        auto Node = std::make_shared<WaiterNode>();
        Node->Value = Value;
        while (Current != ClosedSentinel_)
        {
            Node->Next = Current;
            if (Waiters_.compare_exchange_weak(Current, Node, std::memory_order_acq_rel,
                                               std::memory_order_acquire))
            {
                return true;
            }
        }
        return false;
    }

    auto RuntimeGenerationServices::DrainAttempt::WaitPinned(std::shared_ptr<DrainAttempt> Self)
        -> boost::asio::awaitable<DrainResult>
    {
        try
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());
        }
        catch (...)
        {
            if (Self->IsPublished())
            {
                co_return Self->Result_;
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        std::shared_ptr<Waiter> Waiting;
        try
        {
            const auto Executor = co_await boost::asio::this_coro::executor;
            Waiting = std::make_shared<Waiter>(Executor);
            if (!Self->RegisterWaiter(Waiting))
            {
                co_return Self->Result_;
            }
        }
        catch (...)
        {
            if (Self->IsPublished())
            {
                co_return Self->Result_;
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }

        boost::system::error_code Error;
        try
        {
            co_await Waiting->Events.async_receive(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
        }
        catch (...)
        {
            if (Self->IsPublished())
            {
                co_return Self->Result_;
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (Error && !Self->IsPublished())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!Self->IsPublished())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return Self->Result_;
    }

    auto RuntimeGenerationServices::DrainAttempt::Notify(const std::shared_ptr<Waiter>& Value) noexcept
        -> void
    {
        try
        {
            (void)Value->Events.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            try
            {
                Value->Events.close();
            }
            catch (...)
            {
            }
        }
    }

    auto RuntimeGenerationServices::DrainOwnedServices() const
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        for (;;)
        {
            auto Current = DrainAttempt_.load(std::memory_order_acquire);
            if (Current && !Current->IsPublished())
            {
                co_return co_await Current->Wait();
            }
            if (Current && PhysicalRetirementComplete())
            {
                (void)co_await Current->Wait();
                if (const auto Failure = FirstDrainFailure())
                {
                    co_return std::unexpected(*Failure);
                }
                co_return DrainResult{};
            }
            std::shared_ptr<DrainAttempt> Candidate;
            try
            {
                Candidate = std::make_shared<DrainAttempt>();
            }
            catch (...)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
            if (!DrainAttempt_.compare_exchange_weak(Current, Candidate, std::memory_order_acq_rel,
                                                     std::memory_order_acquire))
            {
                continue;
            }
            DrainResult Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            try
            {
                Result = co_await DrainAttemptOnce();
            }
            catch (...)
            {
                const auto Failure =
                    Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception());
                PreserveFirstFailure(Failure);
                Result = std::unexpected(FirstDrainFailure().value_or(Failure));
            }
            Candidate->Publish(Result);
            co_return Result;
        }
    }

    auto RuntimeGenerationServices::DrainAttemptOnce() const
        -> boost::asio::awaitable<DrainResult>
    {
        if (!UseState)
        {
            PreserveFirstFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        co_await DrainProviderOwner();
        if (!UseState->CloseAdmissionIfUnused())
        {
            co_return std::unexpected(
                FirstDrainFailure().value_or(Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        co_await DrainResolverOwner();
        co_await DrainWorkerDialOwners();
        if (!PhysicalRetirementComplete())
        {
            co_return std::unexpected(
                FirstDrainFailure().value_or(Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        if (const auto Failure = FirstDrainFailure())
        {
            co_return std::unexpected(*Failure);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto RuntimeGenerationServices::PhysicalRetirementComplete() const noexcept
        -> bool
    {
        if (!UseState || UseState->AdmissionOpen() || UseState->Outstanding() != 0U ||
            !ProvidersRetired_.load(std::memory_order_acquire))
        {
            return false;
        }
        if (OwnResolver && !ResolverRetired_.load(std::memory_order_acquire))
        {
            return false;
        }
        if (OwnWorkerDials && !WorkerDialsRetired_.load(std::memory_order_acquire))
        {
            return false;
        }
        return true;
    }

    auto RuntimeGenerationServices::PreserveFirstFailure(const Prism::Fault::Failure Cause) const
        -> void
    {
        if (FirstFailure_ && Cause.Failed() && Cause.Code != Prism::Fault::Code::Canceled &&
            Cause.Code != Prism::Fault::Code::WouldBlock)
        {
            (void)FirstFailure_->TrySet(Cause);
        }
    }

    auto RuntimeGenerationServices::DrainProviderOwner() const
        -> boost::asio::awaitable<void>
    {
        if (!Providers)
        {
            PreserveFirstFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            co_return;
        }
        Providers->Close();
        const auto Result = co_await Providers->Drain();
        const auto Receipt = Providers->PhysicalRetirement();
        const auto Retired = Receipt.Complete();
        const auto Durable = Providers->DrainFailure();
        const bool RetryableAttemptFailure = !Result && !Durable &&
            (Result.error().Code == Prism::Fault::Code::Canceled ||
             Result.error().Code == Prism::Fault::Code::WouldBlock ||
             Result.error().Code == Prism::Fault::Code::Blocked);
        if (Durable)
        {
            PreserveFirstFailure(*Durable);
        }
        else if (!Result && !RetryableAttemptFailure)
        {
            PreserveFirstFailure(Result.error());
        }
        ProvidersRetired_.store(Retired, std::memory_order_release);
        co_return;
    }

    auto RuntimeGenerationServices::DrainResolverOwner() const
        -> boost::asio::awaitable<void>
    {
        if (!OwnResolver)
        {
            co_return;
        }
        if (!Resolver)
        {
            PreserveFirstFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            co_return;
        }
        const auto Result = co_await Resolver->Shutdown();
        ResolverRetired_.store(Result.has_value(), std::memory_order_release);
        if (!Result && !IsRetryableAttemptFailure(Result.error()))
        {
            PreserveFirstFailure(Result.error());
        }
        co_return;
    }

    auto RuntimeGenerationServices::DrainWorkerDialOwners() const
        -> boost::asio::awaitable<void>
    {
        if (!OwnWorkerDials)
        {
            co_return;
        }
        bool Retired = !WorkerDials.empty();
        for (const auto& Dial : WorkerDials)
        {
            if (!Dial)
            {
                Retired = false;
                PreserveFirstFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                continue;
            }
            const auto Result = co_await Dial->Shutdown();
            if (!Result)
            {
                Retired = false;
                if (!IsRetryableAttemptFailure(Result.error()))
                {
                    PreserveFirstFailure(Result.error());
                }
            }
        }
        WorkerDialsRetired_.store(Retired, std::memory_order_release);
        co_return;
    }

    auto PreparedRuntimeGenerationServices::Freeze() &&
        -> std::expected<RuntimeGenerationServices, Prism::Fault::Failure>
    {
        if (Frozen_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (!Graph_.Session || !Graph_.Providers || !Graph_.Resolver || !Graph_.UseState ||
            !Graph_.DatagramSelection ||
            !Graph_.DatagramSelection->Matches(Graph_.Session->Generation, Graph_.UseState) ||
            Graph_.WorkerDials.empty() || Graph_.WorkerSessions.size() != Graph_.WorkerDials.size() ||
            Graph_.Session->GenerationUseState != Graph_.UseState)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        for (const auto& Dial : Graph_.WorkerDials)
        {
            if (!Dial)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }
        for (const auto& WorkerSession : Graph_.WorkerSessions)
        {
            if (WorkerSession.GenerationUseState != Graph_.UseState)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }
        Frozen_ = true;
        return std::move(Graph_);
    }
} // namespace Prism::Application
