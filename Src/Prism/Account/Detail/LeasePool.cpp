/** @file LeasePool.cpp
 * @brief 账户 root lease 槽池的获取、归还与关闭实现。
 */
#include <Prism/Account/Detail/LeasePool.hpp>
#include <Prism/Account/Usage/Store.hpp>

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <stdexcept>

namespace Prism::Account::Detail
{
    auto RootLeaseSlot::Close() noexcept
        -> void
    {
        const auto Before = Children.fetch_or(ClosedBit, std::memory_order_acq_rel);
        if ((Before & ~ClosedBit) == 0U)
        {
            ReleaseConnection();
        }
    }

    auto RootLeaseSlot::TryAttachChild() noexcept
        -> std::expected<void, Fault::Failure>
    {
        auto State = Children.load(std::memory_order_acquire);
        for (;;)
        {
            if ((State & ClosedBit) != 0U)
            {
                return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            }
            if (State == ClosedBit - 1U)
            {
                return std::unexpected(MakeFailure(FailureReason::RootSlots));
            }
            if (Children.compare_exchange_weak(State, State + 1U, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                return {};
            }
        }
    }

    auto RootLeaseSlot::DetachChild() noexcept
        -> void
    {
        const auto Before = Children.fetch_sub(1U, std::memory_order_acq_rel);
        if (Before == ClosedBit + 1U)
        {
            ReleaseConnection();
        }
    }

    auto RootLeaseSlot::Open() const noexcept
        -> bool
    {
        return (Children.load(std::memory_order_acquire) & ClosedBit) == 0U;
    }

    auto RootLeaseSlot::ReleaseConnection() noexcept
        -> void
    {
        if (Connected.exchange(false, std::memory_order_acq_rel))
        {
            Binding->Runtime()->ReleaseConnection();
        }
    }

    LeasePool::LeasePool(const std::size_t Capacity)
        : Capacity_(CheckedCapacity(Capacity)), WordCount_((Capacity_ + 63U) / 64U),
          Slots_(std::make_unique<RootLeaseSlot[]>(Capacity_)),
          Words_(std::make_unique<std::atomic<std::uint64_t>[]>(WordCount_))
    {
    }

    auto LeasePool::TryAcquire() noexcept
        -> std::expected<RootLeaseSlot*, Fault::Failure>
    {
        static std::atomic<std::size_t> ThreadSeedCounter{0U};
        thread_local const std::size_t ThreadId = ThreadSeedCounter.fetch_add(1U, std::memory_order_relaxed);
        thread_local std::size_t LocalCursor = ThreadId;
        const auto Start = LocalCursor % WordCount_;
        const unsigned BitBias = static_cast<unsigned>((ThreadId * 13U) & 63U);
        for (std::size_t Offset = 0U; Offset < WordCount_; ++Offset)
        {
            const auto Word = (Start + Offset) % WordCount_;
            const std::size_t WordBase = Word * 64U;
            std::size_t ValidBits = Capacity_ - WordBase;
            if (WordBase + 64U <= Capacity_)
            {
                ValidBits = 64U;
            }
            std::uint64_t ValidMask = UINT64_MAX;
            if (ValidBits < 64U)
            {
                ValidMask = (std::uint64_t{1U} << ValidBits) - 1U;
            }
            auto Used = Words_[Word].load(std::memory_order_relaxed);
            while ((Used & ValidMask) != ValidMask)
            {
                const std::uint64_t Free = (~Used) & ValidMask;
                const std::uint64_t Rotated = std::rotr(Free, BitBias);
                const unsigned Bit = (static_cast<unsigned>(std::countr_zero(Rotated)) + BitBias) & 63U;
                const auto Index = WordBase + Bit;
                if (Index >= Capacity_)
                {
                    break;
                }
                if (Words_[Word].compare_exchange_weak(Used, Used | (std::uint64_t{1U} << Bit),
                        std::memory_order_acquire, std::memory_order_relaxed))
                {
                    LocalCursor = Word;
                    auto* Result = &Slots_[Index];
                    Result->References.store(1U, std::memory_order_relaxed);
                    Result->Children.store(0U, std::memory_order_relaxed);
                    Result->Connected.store(false, std::memory_order_relaxed);
                    Result->Admission = {};
                    return Result;
                }
            }
        }
        return std::unexpected(MakeFailure(FailureReason::RootSlots));
    }

    auto LeasePool::Hold(RootLeaseSlot* Slot) noexcept
        -> void
    {
        Slot->References.fetch_add(1U, std::memory_order_relaxed);
    }

    auto LeasePool::Release(RootLeaseSlot* Slot) noexcept
        -> void
    {
        if (!Slot || Slot->References.fetch_sub(1U, std::memory_order_acq_rel) != 1U)
        {
            return;
        }
        Slot->Close();
        Slot->Admission = {};
        Slot->Binding.reset();
        const auto Index = static_cast<std::size_t>(Slot - Slots_.get());
        Words_[Index / 64U].fetch_and(~(std::uint64_t{1U} << (Index % 64U)), std::memory_order_release);
    }

    auto LeasePool::CheckedCapacity(const std::size_t Capacity)
        -> std::size_t
    {
        if (Capacity == 0U || Capacity > MaxRootLeaseSlots)
        {
            throw std::invalid_argument("invalid account root lease capacity");
        }
        return Capacity;
    }
} // namespace Prism::Account::Detail
