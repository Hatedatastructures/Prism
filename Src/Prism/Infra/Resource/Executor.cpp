/**
 * @file Executor.cpp
 * @brief 单线程存储执行域的关闭计数实现。
 */
#include <Prism/Infra/Resource/Executor.hpp>

#include <atomic>
#include <utility>

namespace Prism::Resource::Storage
{
    Executor::Executor() : State_(std::make_shared<ControlState>()), Pool_(1)
    {
    }

    Executor::~Executor()
    {
        State_->Gate.fetch_or(ClosedBit, std::memory_order_acq_rel);
        Pool_.join();
    }

    auto Executor::Join()
        -> void
    {
        Pool_.join();
    }

    auto Executor::ForceStopAndJoin() noexcept
        -> void
    {
        State_->Gate.fetch_or(ClosedBit, std::memory_order_acq_rel);
        try
        {
            Pool_.stop();
            Pool_.join();
        }
        catch (...)
        {
        }
    }

    auto Executor::ControlState::Enter() noexcept
        -> bool
    {
        auto Value = Gate.load(std::memory_order_acquire);
        while ((Value & ClosedBit) == 0U)
        {
            if (Gate.compare_exchange_weak(Value, Value + 1, std::memory_order_acq_rel))
                return true;
        }
        return false;
    }

    auto Executor::ControlState::Leave()
        -> void
    {
        if (Gate.fetch_sub(1, std::memory_order_acq_rel) == ClosedBit + 1)
            NotifyDrain();
    }

    auto Executor::ControlState::NotifyDrain()
        -> void
    {
        if (Gate.load(std::memory_order_acquire) != ClosedBit)
            return;
        auto Waiting = std::move(DrainWaiters);
        DrainWaiters.clear();
        for (auto& Complete : Waiting)
            Complete();
    }
} // namespace Prism::Resource::Storage
