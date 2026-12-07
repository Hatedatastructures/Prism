/**
 * @file Failure.cpp
 * @brief 首个失败值的原子发布实现。
 */
#include <Prism/Infra/Fault/Failure.hpp>

namespace Prism::Fault
{
    auto FailState::TrySet(Failure Value) noexcept
        -> bool
    {
        if (Value.Succeeded())
            return false;
        bool Empty = false;
        if (!Claimed_.compare_exchange_strong(Empty, true, std::memory_order_acq_rel))
            return false;
        Value_ = Value;
        Ready_.store(true, std::memory_order_release);
        return true;
    }

    auto FailState::Record(Failure Value) noexcept
        -> void
    {
        if (TrySet(Value))
            return;
    }
} // namespace Prism::Fault
