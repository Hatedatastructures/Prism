/**
 * @file ClosingStorage.cpp
 * @brief 进程级关闭实物存储实现。
 */
#include <Prism/Foundation/Executor/ClosingStorage.hpp>

#include <exception>

namespace Prism::Executor
{
    auto ClosingStorage::ProcessStorage() -> std::shared_ptr<ClosingStorage>
    {
        static auto* const Owner = new std::shared_ptr<ClosingStorage>(std::make_shared<ClosingStorage>());
        return *Owner;
    }

    auto ClosingStorage::Retain(std::shared_ptr<ClosingResource> Resource) noexcept -> void
    {
        if (!Resource)
            return;
        if (!Resource->Registered_.exchange(true))
        {
            Retained_.fetch_add(1);
            auto Current = Head_.load();
            do
            {
                Resource->Next_.store(Current);
            }
            while (!Head_.compare_exchange_weak(Current, Resource));
            AdvanceProgress();
        }
        if (Resource->IsDispatchUnavailable() && !Sealed_.exchange(true))
        {
            if (auto Observer = Observer_.load().lock())
                Observer->OnDispatchUnavailable();
            AdvanceProgress();
        }
    }

    auto ClosingStorage::Observe(std::weak_ptr<ClosingFailureObserver> Observer) noexcept -> void
    {
        Observer_.store(std::move(Observer));
    }

    auto ClosingStorage::ObserveProgress(std::weak_ptr<ClosingProgressObserver> Observer) noexcept -> void
    {
        const auto Current = Observer.lock();
        ProgressObserver_.store(std::move(Observer), std::memory_order_release);
        if (Current)
            Current->OnProgress(ProgressEpoch());
    }

    auto ClosingStorage::Retry() -> void
    {
        RetryResources(true);
    }

    auto ClosingStorage::RetryDependents() -> void
    {
        RetryResources(false);
    }

    auto ClosingStorage::RetryResources(const bool IncludeDeferred) -> void
    {
        RetryEpoch_.fetch_add(1, std::memory_order_acq_rel);
        if (Traversing_.test_and_set(std::memory_order_acquire))
            return;

        auto OwnsTraversal = true;
        auto FirstException = std::exception_ptr{};
        try
        {
            for (;;)
            {
                const auto Target = RetryEpoch_.load(std::memory_order_acquire);
                for (auto Value = Head_.load(); Value; Value = Value->Next_.load())
                {
                    if (Value->IsRetired())
                        continue;
                    if (!IncludeDeferred && !Value->SupportsDependentRetry())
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

                Traversing_.clear(std::memory_order_release);
                OwnsTraversal = false;
                if (RetryEpoch_.load(std::memory_order_acquire) == Target)
                    break;
                if (Traversing_.test_and_set(std::memory_order_acquire))
                {
                    if (FirstException)
                        std::rethrow_exception(FirstException);
                    return;
                }
                OwnsTraversal = true;
            }
        }
        catch (...)
        {
            if (OwnsTraversal)
                Traversing_.clear(std::memory_order_release);
            throw;
        }

        Collect();
        if (FirstException)
            std::rethrow_exception(FirstException);
    }

    auto ClosingStorage::Collect() noexcept -> void
    {
        if (Traversing_.test_and_set(std::memory_order_acquire))
            return;

        auto* Link = &Head_;
        auto Value = Link->load();
        std::shared_ptr<ClosingResource> Previous;
        auto Removed = false;
        {
            TraversalLease Lease{Traversing_};
            while (Value)
            {
                const auto Next = Value->Next_.load();
                if (Value->IsRetired())
                {
                    if (!Link->compare_exchange_weak(Value, Next))
                        continue;
                    Value->Next_.store({});
                    Retained_.fetch_sub(1);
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
        }
        if (Removed)
            AdvanceProgress();
    }

    [[nodiscard]] auto ClosingStorage::HasPendingExcept(const ClosingResource* Excluded) const noexcept
        -> bool
    {
        for (auto Value = Head_.load(); Value; Value = Value->Next_.load())
        {
            if (Value.get() == Excluded || Value->IsRetirementSupport())
                continue;
            if (!Value->IsRetired())
                return true;
        }
        return false;
    }

    ClosingStorage::TraversalLease::~TraversalLease()
    {
        Flag.clear(std::memory_order_release);
    }

    auto ClosingStorage::AdvanceProgress() noexcept -> void
    {
        const auto Epoch = ProgressEpoch_.fetch_add(1, std::memory_order_acq_rel) + 1U;
        const auto WeakObserver = ProgressObserver_.load(std::memory_order_acquire);
        if (const auto Observer = WeakObserver.lock())
            Observer->OnProgress(Epoch);
    }
} // namespace Prism::Executor
