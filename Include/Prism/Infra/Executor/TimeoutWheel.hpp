/**
 * @file TimeoutWheel.hpp
 * @brief 每工作线程共享的粗粒度超时轮，用于摊薄高并发场景的定时器开销。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Executor
{
    namespace Net = boost::asio;

    /** @brief 未登记在超时轮中的哨兵槽位值。 */
    inline constexpr std::size_t InvalidWheelSlot = (std::numeric_limits<std::size_t>::max)();

    /**
     * @brief 绑定单线程执行上下文的粗粒度超时轮。
     * @tparam Target 含 Finished 标志与 WheelSlot 槽位字段的共享目标类型。
     * @tparam TimeoutPolicy 提供 OnTimeout(Target&) 静态回调的超时策略类型。
     * @tparam IntervalMs 轮询周期，单位为毫秒。
     * @details 活跃数归零立即释放定时器，避免悬垂上下文引用。
     */
    template <typename Target, typename TimeoutPolicy, int IntervalMs = 250>
    struct CoarseTimeoutWheel final
    {
        /** @brief 记录单个超时目标及其截止时刻。 */
        struct Entry final
        {
            /** @brief 触发超时的单调时钟截止时刻。 */
            std::chrono::steady_clock::time_point Deadline;
            /** @brief 目标对象的弱引用，不延长其生命周期。 */
            std::weak_ptr<Target> Item;
        };

        /** @brief 当前绑定的执行上下文地址标识。 */
        std::uintptr_t ContextTag{0U};
        /** @brief 驱动周期性扫描的共享稳态定时器。 */
        std::optional<Net::steady_timer> Timer;
        /** @brief 已登记的活跃超时条目集合。 */
        std::vector<Entry> Entries;
        /** @brief 当前尚未注销的登记数量。 */
        std::size_t ActiveCount{0U};
        /** @brief 周期定时器是否处于运行状态。 */
        bool Armed{false};

        /**
         * @brief 处理单次轮询到期并触发超时条目。
         * @param Error 定时器等待结果；非空时停止本次扫描。
         */
        auto OnTick(const boost::system::error_code& Error) noexcept
            -> void
        {
            if (Error || !Armed)
            {
                return;
            }
            const auto Now = std::chrono::steady_clock::now();
            std::size_t WriteIndex = 0U;
            for (std::size_t ReadIndex = 0U; ReadIndex < Entries.size(); ++ReadIndex)
            {
                auto Item = Entries[ReadIndex].Item.lock();
                if (!Item || Item->Finished)
                {
                    if (Item)
                    {
                        Item->WheelSlot = InvalidWheelSlot;
                    }
                    continue;
                }
                if (Now >= Entries[ReadIndex].Deadline)
                {
                    Item->WheelSlot = InvalidWheelSlot;
                    TimeoutPolicy::OnTimeout(*Item);
                    continue;
                }
                if (WriteIndex != ReadIndex)
                {
                    Entries[WriteIndex] = std::move(Entries[ReadIndex]);
                }
                Item->WheelSlot = WriteIndex;
                ++WriteIndex;
            }
            Entries.resize(WriteIndex);
            if (ActiveCount == 0U && Entries.empty())
            {
                Armed = false;
                Timer.reset();
                return;
            }
            ScheduleTick();
        }

        /** @brief 预约下一次周期扫描。 */
        auto ScheduleTick()
            -> void
        {
            if (!Timer || !Armed)
            {
                return;
            }
            Timer->expires_after(std::chrono::milliseconds(IntervalMs));
            Timer->async_wait([this](const boost::system::error_code Error) noexcept { OnTick(Error); });
        }

        /**
         * @brief 在当前工作线程的超时轮中登记目标。
         * @param Executor 与当前线程一致的异步执行器。
         * @param Deadline 触发超时的截止时刻。
         * @param Item 待跟踪的目标共享句柄。
         * @return 登记成功返回 true；上下文冲突且仍有活跃条目时返回 false。
         */
        [[nodiscard]] auto Register(const Net::any_io_executor& Executor,
            const std::chrono::steady_clock::time_point Deadline,
            const std::shared_ptr<Target>& Item)
            -> bool
        {
            const auto Tag = reinterpret_cast<std::uintptr_t>(&Executor.context());
            if (ContextTag != Tag)
            {
                if (ActiveCount != 0U)
                {
                    return false;
                }
                Armed = false;
                Timer.reset();
                Entries.clear();
                ContextTag = Tag;
            }
            Item->WheelSlot = Entries.size();
            Entries.push_back(Entry{Deadline, Item});
            ++ActiveCount;
            if (!Armed)
            {
                Timer.emplace(Executor);
                Armed = true;
                ScheduleTick();
            }
            return true;
        }

        /**
         * @brief 从超时轮中 O(1) 移除目标，并在无活跃条目时销毁定时器。
         * @param[in,out] Item 待注销的目标。
         */
        auto Unregister(Target& Item) noexcept
            -> void
        {
            const auto Slot = Item.WheelSlot;
            Item.WheelSlot = InvalidWheelSlot;
            if (Slot < Entries.size())
            {
                const auto Last = Entries.size() - 1U;
                if (Slot != Last)
                {
                    Entries[Slot] = std::move(Entries[Last]);
                    if (auto Moved = Entries[Slot].Item.lock())
                    {
                        Moved->WheelSlot = Slot;
                    }
                }
                Entries.pop_back();
            }
            if (ActiveCount == 0U)
            {
                return;
            }
            --ActiveCount;
            if (ActiveCount == 0U)
            {
                Armed = false;
                Entries.clear();
                Timer.reset();
            }
        }
    };
} // namespace Prism::Executor
