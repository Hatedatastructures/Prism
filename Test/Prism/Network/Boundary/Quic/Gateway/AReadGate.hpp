#pragma once

/**
 * @file AReadGate.hpp
 * @brief 控制连接 A 接收处理时的阻塞时刻。
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>

#include "../Hold/HolCommon.hpp"

namespace
{
    /** @brief 在 A 连接读取时按配置阻塞并记录门控时刻。 */
    struct AReadGate final
    {
        /**
         * @brief 创建使用指定事件通道的 A 读门控。
         * @param EventsValue 接收门控开始和释放事件的共享通道。
         */
        explicit AReadGate(std::shared_ptr<SignalBus> EventsValue) : Events(std::move(EventsValue))
        {
        }

        /**
         * @brief 重置观察状态并配置下一次读取保持时长。
         * @param Hold 下一次首次观察后的阻塞时长；非正值不阻塞。
         */
        auto Arm(const std::chrono::milliseconds Hold)
            -> void
        {
            {
                std::lock_guard Lock{Mutex_};
                Start = {};
                Release = {};
            }
            FireCount.store(0U, std::memory_order_release);
            HoldMilliseconds.store(Hold.count(), std::memory_order_release);
            Armed.store(true, std::memory_order_release);
        }

        /**
         * @brief 消费一次已布置门控并同步保持当前读取处理。
         * @details 仅首次观察生效，保持结束后发布释放事件。
         */
        auto Observe()
            -> void
        {
            if (!Armed.exchange(false, std::memory_order_acq_rel))
            {
                return;
            }

            const auto StartValue = Clock::now();
            {
                std::lock_guard Lock{Mutex_};
                Start = StartValue;
            }
            FireCount.fetch_add(1U, std::memory_order_release);
            Signal(Events, HolEvent::AGateStarted);

            const auto Hold = std::chrono::milliseconds(HoldMilliseconds.load(std::memory_order_acquire));
            if (Hold > std::chrono::milliseconds::zero())
            {
                std::this_thread::sleep_until(StartValue + Hold);
            }

            {
                std::lock_guard Lock{Mutex_};
                Release = Clock::now();
            }
            Signal(Events, HolEvent::AGateReleased);
        }

        /**
         * @brief 查询当前布置是否已经由读取回调开始处理。
         * @return 已记录开始时刻时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Started() const
            -> bool
        {
            std::lock_guard Lock{Mutex_};
            return Start != Clock::time_point{};
        }

        /**
         * @brief 查询当前布置是否已经结束保持。
         * @return 已记录释放时刻时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Released() const
            -> bool
        {
            std::lock_guard Lock{Mutex_};
            return Release != Clock::time_point{};
        }

        /**
         * @brief 读取门控开始保持的时刻。
         * @return 已开始时的稳定时钟时刻，否则返回默认时刻。
         */
        [[nodiscard]] auto StartTime() const
            -> Clock::time_point
        {
            std::lock_guard Lock{Mutex_};
            return Start;
        }

        /**
         * @brief 读取门控结束保持的时刻。
         * @return 已释放时的稳定时钟时刻，否则返回默认时刻。
         */
        [[nodiscard]] auto ReleaseTime() const
            -> Clock::time_point
        {
            std::lock_guard Lock{Mutex_};
            return Release;
        }

        /** @brief 发布门控开始和释放事件的共享通道。 */
        std::shared_ptr<SignalBus> Events;

        /** @brief 下一次读取回调是否可以消费门控。 */
        std::atomic<bool> Armed{false};

        /** @brief 当前布置被实际观察到的次数。 */
        std::atomic<std::uint64_t> FireCount{0};

        /** @brief 当前布置请求的保持时长，以毫秒计数。 */
        std::atomic<std::int64_t> HoldMilliseconds{0};

    private:
        /** @brief 保护开始与释放时刻。 */
        mutable std::mutex Mutex_;

        /** @brief 最近一次门控开始时刻。 */
        Clock::time_point Start{};

        /** @brief 最近一次门控释放时刻。 */
        Clock::time_point Release{};
    };
} // namespace
