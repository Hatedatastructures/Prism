/** @file ReqBudget.cpp @brief HTTP 请求字节预算与租约实现。 */
#include <Prism/Operations/ReqBudget.hpp>

#include <algorithm>
#include <utility>

namespace Prism::Operations::HttpConnection
{
    auto ReqBudget::TryReserve(const std::size_t Bytes) noexcept
        -> bool
    {
        auto Used = Used_.load(std::memory_order_acquire);
        while (Bytes <= MaxInFlightRequestBytes - std::min(Used, MaxInFlightRequestBytes))
        {
            if (Used_.compare_exchange_weak(Used, Used + Bytes, std::memory_order_acq_rel,
                                            std::memory_order_acquire))
            {
                return true;
            }
        }
        return false;
    }

    auto ReqBudget::Release(const std::size_t Bytes) noexcept
        -> void
    {
        Used_.fetch_sub(Bytes, std::memory_order_acq_rel);
    }

    ReqLease::ReqLease(std::shared_ptr<ReqBudget> BudgetValue,
                                       const std::size_t BytesValue)
        : Budget_(std::move(BudgetValue)), Bytes_(BytesValue)
    {
    }

    ReqLease::ReqLease(ReqLease&& Other) noexcept
        : Budget_(std::move(Other.Budget_)), Bytes_(std::exchange(Other.Bytes_, 0U))
    {
    }

    auto ReqLease::operator=(ReqLease&& Other) noexcept
        -> ReqLease&
    {
        if (this != &Other)
        {
            Reset();
            Budget_ = std::move(Other.Budget_);
            Bytes_ = std::exchange(Other.Bytes_, 0U);
        }
        return *this;
    }

    ReqLease::~ReqLease() noexcept
    {
        Reset();
    }

    auto ReqLease::Reset() noexcept
        -> void
    {
        if (Budget_ && Bytes_ != 0U)
        {
            Budget_->Release(Bytes_);
            Bytes_ = 0U;
        }
    }
} // namespace Prism::Operations::HttpConnection
