/**
 * @file EpochGate.hpp
 * @brief Diagnose epoch 注册使用的原子门与短期 guard。
 */
#pragma once

#include <atomic>

namespace Prism::Diagnose::Detail
{
    /** @brief 不阻塞协程 prepare 的 epoch registry gate；worker 可 wait 原子通知。 */
    class EpochGate final
    {
    public:
        /**
         * @brief 尝试立即取得 epoch 注册门。
         * @return 取得门时为 true；门已被占用时返回 false，不等待。
         */
        [[nodiscard]] auto TryLock() noexcept
            -> bool
        {
            return !Flag_.test_and_set(std::memory_order_acquire);
        }

        /**
         * @brief 阻塞等待并取得 epoch 注册门。
         * @details 取得后须调用 unlock 释放。
         */
        auto lock() noexcept
            -> void
        {
            while (Flag_.test_and_set(std::memory_order_acquire))
            {
                Flag_.wait(true, std::memory_order_acquire);
            }
        }

        /**
         * @brief 释放 epoch 注册门并唤醒一个等待者。
         * @details 只能由当前持门者调用。
         */
        auto unlock() noexcept
            -> void
        {
            Flag_.clear(std::memory_order_release);
            Flag_.notify_one();
        }

    private:
        /** @brief epoch 注册门的原子占用标志。 */
        std::atomic_flag Flag_ = ATOMIC_FLAG_INIT;
    };

    /** @brief Prepare 使用的非阻塞 gate scope；竞争时调用方返回 typed ResourceUnavailable。 */
    class EpochGateGuard final
    {
    public:
        /**
         * @brief 尝试取得借用的 epoch 注册门。
         * @param Gate 门对象；须活到本 guard 析构。
         */
        explicit EpochGateGuard(EpochGate& Gate) noexcept : Gate_(Gate), Acquired_(Gate_.TryLock())
        {
        }

        /** @brief 若本 guard 已取得门则释放门。 */
        ~EpochGateGuard()
        {
            if (Acquired_)
            {
                Gate_.unlock();
            }
        }

        /**
         * @brief 查询本 guard 是否取得门。
         * @return 构造时取得门则为 true，否则为 false。
         */
        [[nodiscard]] auto Acquired() const noexcept
            -> bool
        {
            return Acquired_;
        }

    private:
        /** @brief 借用的 epoch 注册门；不延长其寿命。 */
        EpochGate& Gate_;
        /** @brief 本 guard 是否实际取得门。 */
        bool Acquired_{false};
    };
} // namespace Prism::Diagnose::Detail
