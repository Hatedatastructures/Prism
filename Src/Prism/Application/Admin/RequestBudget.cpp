/**
 * @file RequestBudget.cpp
 * @brief HTTP 请求字节预算与租约实现。
 */
#include <Prism/Application/Admin/RequestBudget.hpp>

#include <algorithm>
#include <utility>

namespace Prism::Operations::HttpConnection
{
    auto RequestBudget::TryReserve(const std::size_t Bytes) noexcept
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

    auto RequestBudget::Release(const std::size_t Bytes) noexcept
        -> void
    {
        Used_.fetch_sub(Bytes, std::memory_order_acq_rel);
    }

    RequestLease::RequestLease(std::shared_ptr<RequestBudget> BudgetValue, const std::size_t BytesValue)
        : Budget_(std::move(BudgetValue)), Bytes_(BytesValue)
    {
    }

    RequestLease::RequestLease(RequestLease&& Other) noexcept
        : Budget_(std::move(Other.Budget_)), Bytes_(std::exchange(Other.Bytes_, 0U))
    {
    }

    auto RequestLease::operator=(RequestLease&& Other) noexcept -> RequestLease&
    {
        if (this != &Other)
        {
            Reset();
            Budget_ = std::move(Other.Budget_);
            Bytes_ = std::exchange(Other.Bytes_, 0U);
        }
        return *this;
    }

    RequestLease::~RequestLease() noexcept
    {
        Reset();
    }

    auto RequestLease::Reset() noexcept
        -> void
    {
        if (Budget_ && Bytes_ != 0U)
        {
            Budget_->Release(Bytes_);
            Bytes_ = 0U;
        }
    }
} // namespace Prism::Operations::HttpConnection
