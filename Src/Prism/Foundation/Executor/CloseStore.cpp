/**
 * @file CloseStore.cpp
 * @brief 进程级关闭实物存储实现。
 */
#include <Prism/Foundation/Executor/CloseStore.hpp>

#include <exception>

namespace Prism::Executor
{
    auto CloseStore::ProcessStorage()
        -> std::shared_ptr<CloseStore>
    {
        static auto* const Owner = new std::shared_ptr<CloseStore>(std::make_shared<CloseStore>());
        return *Owner;
    }

    auto CloseStore::Retain(std::shared_ptr<ClosingResource> Resource) noexcept
        -> void
    {
        if (!Resource)
            return;
        if (!Resource->Registered_.exchange(true))
        {
            MutationStarted_.fetch_add(1);
            Retained_.fetch_add(1);
            auto Current = Head_.load();
            do
            {
                Resource->Next_.store(Current);
            }
            while (!Head_.compare_exchange_weak(Current, Resource));
            MutationFinished_.fetch_add(1);
            AdvanceProgress();
        }
        if (Resource->IsDispatchUnavailable() && !Sealed_.exchange(true))
        {
            if (auto Observer = Observer_.load().lock())
                Observer->OnDispatchUnavailable();
            AdvanceProgress();
        }
    }

    auto CloseStore::Observe(std::weak_ptr<ClosingFailureObserver> Observer) noexcept
        -> void
    {
        Observer_.store(std::move(Observer));
    }

    auto CloseStore::ObserveProgress(std::weak_ptr<ClosingProgressObserver> Observer) noexcept
        -> void
    {
        const auto Current = Observer.lock();
        ProgressObserver_.store(std::move(Observer), std::memory_order_release);
        if (Current)
            Current->OnProgress(ProgressEpoch());
    }

    auto CloseStore::Retry()
        -> void
    {
        RetryResources(true);
    }

    auto CloseStore::RetryDependents()
        -> void
    {
        RetryResources(false);
    }

    auto CloseStore::RetryResources(const bool IncludeDeferred)
        -> void
    {
        auto Work = RetryDependentWork;
        if (IncludeDeferred)
        {
            Work = RetryAllWork;
        }
        TraversalState_.fetch_or(Work | CollectWork, std::memory_order_acq_rel);
        if (const auto Failure = DrainPending())
            std::rethrow_exception(Failure);
    }

    auto CloseStore::VisitResources(const bool IncludeDeferred) noexcept
        -> std::exception_ptr
    {
        std::exception_ptr FirstException;
        for (auto Value = Head_.load(); Value; Value = Value->Next_.load())
        {
            if (Value->IsRetired() || (!IncludeDeferred && !Value->SupportsDependentRetry()))
                continue;
            try
            {
                Value->RequestRetirement();
            }
            catch (...)
            {
                if (!FirstException)
                    FirstException = std::current_exception();
            }
        }
        return FirstException;
    }

    auto CloseStore::DrainPending() noexcept
        -> std::exception_ptr
    {
        std::exception_ptr FirstException;
        for (;;)
        {
            auto State = TraversalState_.load(std::memory_order_acquire);
            if ((State & Traversing) != 0 || (State & WorkMask) == 0)
                return FirstException;
            const auto Claimed = (State | Traversing) & ~WorkMask;
            if (!TraversalState_.compare_exchange_weak(State, Claimed, std::memory_order_acq_rel,
                                                       std::memory_order_acquire))
                continue;
            const auto Work = State & WorkMask;
            if ((Work & (RetryAllWork | RetryDependentWork)) != 0)
            {
                const auto Failure = VisitResources((Work & RetryAllWork) != 0);
                if (!FirstException)
                    FirstException = Failure;
            }
            if ((Work & CollectWork) != 0)
                CollectResources();
            const auto Previous = TraversalState_.fetch_and(~Traversing, std::memory_order_acq_rel);
            if ((Previous & WorkMask) == 0)
                return FirstException;
        }
    }

    auto CloseStore::Collect() noexcept
        -> void
    {
        TraversalState_.fetch_or(CollectWork, std::memory_order_acq_rel);
        (void)DrainPending();
    }

    auto CloseStore::CollectResources() noexcept
        -> void
    {
        auto* Link = &Head_;
        auto Value = Link->load();
        std::shared_ptr<ClosingResource> Previous;
        auto Removed = false;
        while (Value)
        {
            const auto Next = Value->Next_.load();
            if (Value->IsRetired())
            {
                MutationStarted_.fetch_add(1);
                if (!Link->compare_exchange_weak(Value, Next))
                {
                    MutationFinished_.fetch_add(1);
                    continue;
                }
                Value->Next_.store({});
                Retained_.fetch_sub(1);
                MutationFinished_.fetch_add(1);
                Removed = true;
                Value = Next;
            }
            else
            {
                Previous = std::move(Value);
                Link = &Previous->Next_;
                Value = Next;
            }
        }
        if (Removed)
            AdvanceProgress();
    }

    [[nodiscard]] auto CloseStore::HasPendingExcept(const ClosingResource* Excluded) const noexcept
        -> bool
    {
        const auto Started = MutationStarted_.load();
        if (Started != MutationFinished_.load())
            return true;
        for (auto Value = Head_.load(); Value; Value = Value->Next_.load())
        {
            if (Value.get() == Excluded || Value->IsRetirementSupport())
                continue;
            if (!Value->IsRetired())
                return true;
        }
        const auto FinishedScan = MutationStarted_.load();
        return FinishedScan != Started || FinishedScan != MutationFinished_.load();
    }

    auto CloseStore::AdvanceProgress() noexcept
        -> void
    {
        const auto Epoch = ProgressEpoch_.fetch_add(1, std::memory_order_acq_rel) + 1U;
        const auto WeakObserver = ProgressObserver_.load(std::memory_order_acquire);
        if (const auto Observer = WeakObserver.lock())
            Observer->OnProgress(Epoch);
    }
} // namespace Prism::Executor
