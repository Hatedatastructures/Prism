/**
 * @file TimeoutWheel.hpp
 * @brief 绑定执行上下文的粗粒度超时轮，用于摊薄高并发场景的定时器开销。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/execution_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Executor
{
    namespace Net = boost::asio;

    /** @brief 未登记在超时轮中的哨兵槽位值。 */
    inline constexpr std::size_t InvalidWheelSlot = (std::numeric_limits<std::size_t>::max)();

    template <typename Target, typename TimeoutPolicy, int IntervalMs = 250>
    class CoarseTimeoutWheel;

    /**
     * @brief 粗粒度超时轮的 RAII 注销守卫。
     * @tparam Target 含 Finished 标志与 WheelSlot 槽位字段的目标类型。
     * @tparam TimeoutPolicy 提供 OnTimeout(Target&) 静态回调的超时策略类型。
     * @tparam IntervalMs 轮询周期，单位为毫秒。
     * @details 离开作用域或协程提前销毁时自动 O(1) 注销。
     */
    template <typename Target, typename TimeoutPolicy, int IntervalMs = 250>
    class CoarseTimeoutRegistration final
    {
    public:
        /** @brief 所属超时轮类型。 */
        using WheelType = CoarseTimeoutWheel<Target, TimeoutPolicy, IntervalMs>;

        /** @brief 构造未登记的空守卫。 */
        CoarseTimeoutRegistration() noexcept = default;

        /**
         * @brief 绑定目标与所属超时轮。
         * @param Wheel 所属超时轮弱引用。
         * @param Item 待跟踪目标的共享句柄。
         */
        CoarseTimeoutRegistration(std::weak_ptr<WheelType> Wheel, std::shared_ptr<Target> Item) noexcept
            : Wheel_(std::move(Wheel)), Item_(std::move(Item))
        {
        }

        /** @brief 析构时自动从超时轮注销目标。 */
        ~CoarseTimeoutRegistration() noexcept
        {
            Reset();
        }

        /** @brief 禁止复制注销守卫。 */
        CoarseTimeoutRegistration(const CoarseTimeoutRegistration&) = delete;

        /** @brief 禁止复制赋值注销守卫。 */
        auto operator=(const CoarseTimeoutRegistration&) -> CoarseTimeoutRegistration& = delete;

        /**
         * @brief 移动接管已有登记。
         * @param Other 被移动的原守卫。
         */
        CoarseTimeoutRegistration(CoarseTimeoutRegistration&& Other) noexcept
            : Wheel_(std::move(Other.Wheel_)), Item_(std::move(Other.Item_))
        {
            Other.Wheel_.reset();
            Other.Item_.reset();
        }

        /**
         * @brief 移动赋值前先注销当前已持有的登记。
         * @param Other 被移动的原守卫。
         * @return 当前守卫引用。
         */
        auto operator=(CoarseTimeoutRegistration&& Other) noexcept
            -> CoarseTimeoutRegistration&
        {
            if (this != &Other)
            {
                Reset();
                Wheel_ = std::move(Other.Wheel_);
                Item_ = std::move(Other.Item_);
                Other.Wheel_.reset();
                Other.Item_.reset();
            }
            return *this;
        }

        /**
         * @brief 查询是否持有有效登记。
         * @return 已登记到超时轮时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Active() const noexcept
            -> bool
        {
            return static_cast<bool>(Item_);
        }

        /** @brief 幂等注销当前目标并清空守卫。 */
        auto Reset() noexcept
            -> void
        {
            auto Item = std::move(Item_);
            auto WheelWeak = std::move(Wheel_);
            if (!Item)
            {
                return;
            }
            if (const auto Wheel = WheelWeak.lock())
            {
                Wheel->Unregister(*Item);
            }
        }

    private:
        /** @brief 所属超时轮弱引用，不延长执行上下文寿命。 */
        std::weak_ptr<WheelType> Wheel_;
        /** @brief 已登记的目标共享句柄。 */
        std::shared_ptr<Target> Item_;
    };

    /**
     * @brief 绑定执行上下文生命周期的粗粒度超时轮。
     * @tparam Target 含 Finished 标志与 WheelSlot 槽位字段的共享目标类型。
     * @tparam TimeoutPolicy 提供 OnTimeout(Target&) 静态回调的超时策略类型。
     * @tparam IntervalMs 轮询周期，单位为毫秒。
     * @details 随执行上下文停机清理，两阶段派发。
     */
    template <typename Target, typename TimeoutPolicy, int IntervalMs>
    class CoarseTimeoutWheel final
        : public std::enable_shared_from_this<CoarseTimeoutWheel<Target, TimeoutPolicy, IntervalMs>>
    {
    public:
        /** @brief 登记句柄类型。 */
        using Registration = CoarseTimeoutRegistration<Target, TimeoutPolicy, IntervalMs>;

        /** @brief 记录单个超时目标及其截止时刻。 */
        struct Entry final
        {
            /** @brief 触发超时的单调时钟截止时刻。 */
            std::chrono::steady_clock::time_point Deadline;
            /** @brief 目标对象的弱引用，不延长其生命周期。 */
            std::weak_ptr<Target> Item;
        };

        /**
         * @brief 在超时轮中登记目标并返回 RAII 注销守卫。
         * @param Executor 所属执行上下文的异步执行器。
         * @param Deadline 触发超时的截止时刻。
         * @param Item 待跟踪的目标共享句柄。
         * @return 登记成功返回活跃守卫，停机或分配失败返回空守卫。
         */
        [[nodiscard]] auto Register(const Net::any_io_executor& Executor,
            const std::chrono::steady_clock::time_point Deadline,
            const std::shared_ptr<Target>& Item)
            -> Registration
        {
            if (!Item)
            {
                return {};
            }
            std::lock_guard Lock(Mutex_);
            if (ShuttingDown_)
            {
                return {};
            }
            Item->WheelSlot = Entries_.size();
            Entries_.push_back(Entry{Deadline, Item});
            if (!Armed_)
            {
                try
                {
                    Timer_.emplace(Executor);
                    Armed_ = true;
                    ScheduleTickLocked();
                }
                catch (...)
                {
                    Entries_.pop_back();
                    Item->WheelSlot = InvalidWheelSlot;
                    Armed_ = false;
                    Timer_.reset();
                    return {};
                }
            }
            return Registration{this->weak_from_this(), Item};
        }

        /**
         * @brief 从超时轮中 O(1) 移除目标，并在条目清空时释放定时器。
         * @param[in,out] Item 待注销的目标。
         */
        auto Unregister(Target& Item) noexcept
            -> void
        {
            std::lock_guard Lock(Mutex_);
            const auto Slot = Item.WheelSlot;
            Item.WheelSlot = InvalidWheelSlot;
            if (Slot < Entries_.size())
            {
                const auto Last = Entries_.size() - 1U;
                if (Slot != Last)
                {
                    Entries_[Slot] = std::move(Entries_[Last]);
                    if (auto Moved = Entries_[Slot].Item.lock())
                    {
                        Moved->WheelSlot = Slot;
                    }
                }
                Entries_.pop_back();
            }
            if (Entries_.empty())
            {
                Armed_ = false;
                Timer_.reset();
            }
        }

        /** @brief 在执行上下文停机前封止新登记、取消定时器并清空条目。 */
        auto Shutdown() noexcept
            -> void
        {
            std::lock_guard Lock(Mutex_);
            ShuttingDown_ = true;
            Armed_ = false;
            for (auto& Current : Entries_)
            {
                if (auto Item = Current.Item.lock())
                {
                    Item->WheelSlot = InvalidWheelSlot;
                }
            }
            Entries_.clear();
            Timer_.reset();
        }

    private:
        /**
         * @brief 处理单次轮询到期：先锁内压缩收集，再锁外派发回调。
         * @param Weak 超时轮弱引用，避免执行域销毁后悬垂访问。
         * @param Error 定时器等待结果；非空时停止本次扫描。
         */
        static auto OnTick(std::weak_ptr<CoarseTimeoutWheel> Weak,
            const boost::system::error_code& Error) noexcept
            -> void
        {
            if (Error)
            {
                return;
            }
            const auto Self = Weak.lock();
            if (!Self)
            {
                return;
            }
            std::vector<std::shared_ptr<Target>> Due;
            {
                std::lock_guard Lock(Self->Mutex_);
                if (!Self->Armed_ || Self->ShuttingDown_)
                {
                    return;
                }
                const auto Now = std::chrono::steady_clock::now();
                Self->CompactLocked(Now, Due);
                if (Self->Entries_.empty())
                {
                    Self->Armed_ = false;
                    Self->Timer_.reset();
                }
                else
                {
                    Self->ScheduleTickLocked();
                }
            }
            for (const auto& Item : Due)
            {
                TimeoutPolicy::OnTimeout(*Item);
            }
        }

        /**
         * @brief 锁内原地压缩条目列表并收集到期目标。
         * @param Now 当前单调时钟时刻。
         * @param[out] Due 接收本次到期目标的局部列表。
         */
        auto CompactLocked(const std::chrono::steady_clock::time_point Now,
            std::vector<std::shared_ptr<Target>>& Due) noexcept
            -> void
        {
            std::size_t WriteIndex = 0U;
            for (std::size_t ReadIndex = 0U; ReadIndex < Entries_.size(); ++ReadIndex)
            {
                auto Item = Entries_[ReadIndex].Item.lock();
                if (!Item || Item->Finished)
                {
                    if (Item)
                    {
                        Item->WheelSlot = InvalidWheelSlot;
                    }
                    continue;
                }
                if (Now >= Entries_[ReadIndex].Deadline)
                {
                    Item->WheelSlot = InvalidWheelSlot;
                    try
                    {
                        Due.push_back(std::move(Item));
                        continue;
                    }
                    catch (...)
                    {
                        // 分配失败时留在下一拍重试，不违背 noexcept。
                    }
                }
                if (WriteIndex != ReadIndex)
                {
                    Entries_[WriteIndex] = std::move(Entries_[ReadIndex]);
                }
                Item->WheelSlot = WriteIndex;
                ++WriteIndex;
            }
            Entries_.resize(WriteIndex);
        }

        /** @brief 锁内预约下一次周期扫描，异常收敛为停表避免 terminate。 */
        auto ScheduleTickLocked() noexcept
            -> void
        {
            if (!Timer_ || !Armed_ || ShuttingDown_)
            {
                return;
            }
            try
            {
                Timer_->expires_after(std::chrono::milliseconds(IntervalMs));
                auto Weak = this->weak_from_this();
                Timer_->async_wait([Weak](const boost::system::error_code Error) noexcept
                    { OnTick(Weak, Error); });
            }
            catch (...)
            {
                Armed_ = false;
                Timer_.reset();
            }
        }

        /** @brief 保护超时轮条目、定时器与停机状态的互斥锁。 */
        std::mutex Mutex_{};
        /** @brief 驱动周期性扫描的共享稳态定时器。 */
        std::optional<Net::steady_timer> Timer_{};
        /** @brief 已登记的活跃超时条目集合。 */
        std::vector<Entry> Entries_{};
        /** @brief 周期定时器是否处于运行状态。 */
        bool Armed_{false};
        /** @brief 执行上下文是否已进入停机清理。 */
        bool ShuttingDown_{false};
    };

    /**
     * @brief 将粗粒度超时轮托管到 Boost.Asio execution_context 的服务适配器。
     * @tparam Target 含 Finished 标志与 WheelSlot 槽位字段的目标类型。
     * @tparam TimeoutPolicy 提供 OnTimeout(Target&) 静态回调的超时策略类型。
     * @tparam IntervalMs 轮询周期，单位为毫秒。
     */
    template <typename Target, typename TimeoutPolicy, int IntervalMs = 250>
    class CoarseTimeoutWheelService final : public Net::execution_context::service
    {
    public:
        /** @brief 托管的超时轮类型。 */
        using WheelType = CoarseTimeoutWheel<Target, TimeoutPolicy, IntervalMs>;

        /** @brief Boost.Asio 服务注册标识。 */
        static inline Net::execution_context::id id{};

        /**
         * @brief 随执行上下文创建对应超时轮实例。
         * @param Owner 所属执行上下文。
         */
        explicit CoarseTimeoutWheelService(Net::execution_context& Owner)
            : Net::execution_context::service(Owner), Wheel_(std::make_shared<WheelType>())
        {
        }

        /**
         * @brief 读取所属执行上下文的超时轮实例。
         * @return 托管超时轮的引用。
         */
        [[nodiscard]] auto Wheel() noexcept
            -> WheelType&
        {
            return *Wheel_;
        }

    private:
        /** @brief 执行上下文销毁前关闭超时轮并取消定时器。 */
        auto shutdown() noexcept
            -> void override
        {
            if (Wheel_)
            {
                Wheel_->Shutdown();
            }
        }

        /** @brief 随执行上下文存活的超时轮共享实例。 */
        std::shared_ptr<WheelType> Wheel_;
    };

    /**
     * @brief 在执行器对应的执行上下文超时轮中登记目标。
     * @tparam Target 含 Finished 标志与 WheelSlot 槽位字段的目标类型。
     * @tparam TimeoutPolicy 提供 OnTimeout(Target&) 静态回调的超时策略类型。
     * @tparam IntervalMs 轮询周期，单位为毫秒。
     * @param Executor 所属执行上下文的执行器。
     * @param Deadline 触发超时的截止时刻。
     * @param Item 待跟踪的目标共享句柄。
     * @return 成功返回 RAII 注销守卫，上下文关闭时返回空守卫。
     */
    template <typename Target, typename TimeoutPolicy, int IntervalMs = 250>
    [[nodiscard]] auto RegisterCoarseTimeout(const Net::any_io_executor& Executor,
        const std::chrono::steady_clock::time_point Deadline,
        const std::shared_ptr<Target>& Item)
        -> CoarseTimeoutRegistration<Target, TimeoutPolicy, IntervalMs>
    {
        using Service = CoarseTimeoutWheelService<Target, TimeoutPolicy, IntervalMs>;
        return Net::use_service<Service>(Executor.context()).Wheel().Register(Executor, Deadline, Item);
    }
} // namespace Prism::Executor
