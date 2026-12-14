/**
 * @file CloseStore.cpp
 * @brief 进程级关闭实物存储的 64 分片并发实现。
 */
#include <Prism/Infra/Executor/CloseStore.hpp>

#include <bit>
#include <exception>
#include <utility>
#include <vector>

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
        const bool Unavailable = Resource->IsDispatchUnavailable();
        const auto Index = ShardIndex(Resource.get());
        auto& ShardSlot = Shards_[Index];
        bool Inserted = false;
        try
        {
            std::scoped_lock Lock(ShardSlot.Gate);
            if (!Resource->IsRetired() && !Resource->Registered_.exchange(true, std::memory_order_acq_rel))
            {
                const bool DependentRetry = Resource->SupportsDependentRetry();
                auto* const Raw = Resource.get();
                try
                {
                    ShardSlot.Items.push_back(std::move(Resource));
                }
                catch (...)
                {
                    Raw->Registered_.store(false, std::memory_order_release);
                    throw;
                }
                if (DependentRetry)
                    DependentRetryCount_.fetch_add(1U, std::memory_order_release);
                Retained_.fetch_add(1U, std::memory_order_release);
                if (ShardSlot.Items.size() == 1U)
                {
                    NonEmptyMask_.fetch_or(std::uint64_t{1U} << Index, std::memory_order_release);
                }
                Inserted = true;
            }
        }
        catch (...)
        {
        }
        if (Inserted)
        {
            AdvanceProgress();
        }
        if (Unavailable && !Sealed_.exchange(true, std::memory_order_acq_rel))
        {
            if (HasObserver_.load(std::memory_order_acquire))
            {
                std::shared_ptr<ClosingFailureObserver> Observer;
                {
                    std::scoped_lock Lock(ObserverGate_);
                    Observer = Observer_.lock();
                }
                if (Observer)
                    Observer->OnDispatchUnavailable();
            }
            AdvanceProgress();
        }
    }

    auto CloseStore::Unretain(const ClosingResource* Resource) noexcept
        -> void
    {
        if (!Resource || !Resource->Registered_.load(std::memory_order_acquire) || !Resource->IsRetired())
            return;
        const auto ShardIdx = ShardIndex(Resource);
        auto& ShardSlot = Shards_[ShardIdx];
        std::shared_ptr<ClosingResource> Released;
        {
            std::scoped_lock Lock(ShardSlot.Gate);
            auto& Items = ShardSlot.Items;
            for (std::size_t Index = 0; Index < Items.size(); ++Index)
            {
                if (Items[Index].get() == Resource)
                {
                    Released = std::move(Items[Index]);
                    Items[Index] = std::move(Items.back());
                    Items.pop_back();
                    if (Items.empty())
                    {
                        NonEmptyMask_.fetch_and(~(std::uint64_t{1U} << ShardIdx), std::memory_order_release);
                    }
                    if (Released->SupportsDependentRetry())
                        DependentRetryCount_.fetch_sub(1U, std::memory_order_release);
                    Retained_.fetch_sub(1U, std::memory_order_release);
                    break;
                }
            }
        }
        if (Released)
        {
            AdvanceProgress();
        }
    }

    auto CloseStore::Observe(std::weak_ptr<ClosingFailureObserver> Observer) noexcept
        -> void
    {
        const bool Present = !Observer.expired();
        {
            std::scoped_lock Lock(ObserverGate_);
            Observer_ = std::move(Observer);
        }
        HasObserver_.store(Present, std::memory_order_release);
    }

    auto CloseStore::ObserveProgress(std::weak_ptr<ClosingProgressObserver> Observer) noexcept
        -> void
    {
        const auto Current = Observer.lock();
        {
            std::scoped_lock Lock(ObserverGate_);
            ProgressObserver_ = std::move(Observer);
        }
        HasProgressObserver_.store(static_cast<bool>(Current), std::memory_order_release);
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
        auto Mask = NonEmptyMask_.load(std::memory_order_acquire);
        if (Mask == 0U)
            return;
        if (!IncludeDeferred && DependentRetryCount_.load(std::memory_order_acquire) == 0U)
        {
            return;
        }
        std::vector<std::shared_ptr<ClosingResource>> Snapshot;
        while (Mask != 0U)
        {
            const auto Idx = static_cast<std::size_t>(std::countr_zero(Mask));
            Mask &= (Mask - 1U);
            auto& ShardSlot = Shards_[Idx];
            std::scoped_lock Lock(ShardSlot.Gate);
            for (const auto& Value : ShardSlot.Items)
            {
                if (!Value || Value->IsRetired() || (!IncludeDeferred && !Value->SupportsDependentRetry()))
                    continue;
                Snapshot.push_back(Value);
            }
        }
        std::exception_ptr FirstException;
        for (const auto& Value : Snapshot)
        {
            if (Value->IsRetired())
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
        if (!Snapshot.empty())
            Collect();
        if (FirstException)
            std::rethrow_exception(FirstException);
    }

    auto CloseStore::Collect() noexcept
        -> void
    {
        auto Mask = NonEmptyMask_.load(std::memory_order_acquire);
        if (Mask == 0U)
            return;
        std::size_t RemovedCount = 0;
        std::vector<std::shared_ptr<ClosingResource>> Released;
        while (Mask != 0U)
        {
            const auto Idx = static_cast<std::size_t>(std::countr_zero(Mask));
            Mask &= (Mask - 1U);
            auto& ShardSlot = Shards_[Idx];
            std::scoped_lock Lock(ShardSlot.Gate);
            auto& Items = ShardSlot.Items;
            std::size_t ShardRemoved = 0;
            std::size_t ShardRemovedDependent = 0;
            std::size_t Index = 0;
            while (Index < Items.size())
            {
                if (!Items[Index] || Items[Index]->IsRetired())
                {
                    if (Items[Index])
                    {
                        if (Items[Index]->SupportsDependentRetry())
                            ++ShardRemovedDependent;
                        try
                        {
                            Released.push_back(std::move(Items[Index]));
                        }
                        catch (...)
                        {
                        }
                    }
                    Items[Index] = std::move(Items.back());
                    Items.pop_back();
                    ++ShardRemoved;
                }
                else
                {
                    ++Index;
                }
            }
            if (Items.empty())
            {
                NonEmptyMask_.fetch_and(~(std::uint64_t{1U} << Idx), std::memory_order_release);
                if (Items.capacity() > 64U)
                    Items.shrink_to_fit();
            }
            if (ShardRemovedDependent != 0U)
                DependentRetryCount_.fetch_sub(ShardRemovedDependent, std::memory_order_release);
            if (ShardRemoved != 0U)
                Retained_.fetch_sub(ShardRemoved, std::memory_order_release);
            RemovedCount += ShardRemoved;
        }
        if (RemovedCount != 0U)
        {
            AdvanceProgress();
        }
    }

    auto CloseStore::HasPendingExcept(const ClosingResource* Excluded) const noexcept
        -> bool
    {
        auto Mask = NonEmptyMask_.load(std::memory_order_acquire);
        if (Mask == 0U)
            return false;
        while (Mask != 0U)
        {
            const auto Idx = static_cast<std::size_t>(std::countr_zero(Mask));
            Mask &= (Mask - 1U);
            auto& ShardSlot = Shards_[Idx];
            std::scoped_lock Lock(ShardSlot.Gate);
            for (const auto& Value : ShardSlot.Items)
            {
                if (!Value || Value.get() == Excluded || Value->IsRetirementSupport())
                    continue;
                if (!Value->IsRetired())
                    return true;
            }
        }
        return false;
    }

    auto CloseStore::AdvanceProgress() noexcept
        -> void
    {
        const auto Epoch = ProgressEpoch_.fetch_add(1U, std::memory_order_acq_rel) + 1U;
        if (!HasProgressObserver_.load(std::memory_order_acquire))
            return;
        std::shared_ptr<ClosingProgressObserver> Observer;
        {
            std::scoped_lock Lock(ObserverGate_);
            Observer = ProgressObserver_.lock();
        }
        if (Observer)
            Observer->OnProgress(Epoch);
    }
} // namespace Prism::Executor
