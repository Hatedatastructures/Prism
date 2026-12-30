/**
 * @file Delivery.cpp
 * @brief Session 执行器投递屏障实现。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Runtime/Session/Delivery.hpp>

#include <boost/asio/execution_context.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/query.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <mutex>
#include <system_error>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 同步保护会话投递所属执行上下文的活动状态。 */
    struct Delivery::ContextGate final
    {
        /** @brief 保护执行上下文活动标志及通知检查的互斥锁。 */
        std::mutex Mutex;
        /** @brief 执行上下文是否仍允许交付通知。 */
        bool Active{true};
    };

    /** @brief 在执行上下文停机时关闭会话投递的上下文门。 */
    class Delivery::ContextLifetime final : public Net::execution_context::service
    {
    public:
        /** @brief Asio 服务注册使用的类型标识。 */
        inline static Net::execution_context::id id;

        /**
         * @brief 将生命周期服务绑定到执行上下文。
         * @param Value 借用的 Asio 执行上下文。
         */
        explicit ContextLifetime(Net::execution_context& Value) : Net::execution_context::service(Value)
        {
        }

        /** @brief 与 fence 共享的上下文活动门。 */
        std::shared_ptr<ContextGate> Gate{std::make_shared<ContextGate>()};

    private:
        /** @brief 关闭上下文门，使后续 fence 不再通知该上下文。 */
        auto shutdown()
            -> void override
        {
            const std::lock_guard Lock(Gate->Mutex);
            Gate->Active = false;
        }
    };

    /** @brief 保存会话投递的回收器和等待状态。 */
    struct Delivery::State final
    {
        /**
         * @brief 保存用于投递 fence 的回收器。
         * @param Value 按值持有的回收器句柄。
         */
        explicit State(std::shared_ptr<Prism::Executor::ExecutorReaper> Value) : Reclaimer(std::move(Value))
        {
        }

        /** @brief 负责向原执行器投递 fence 的回收器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
        /** @brief 是否已有一次交付等待在途。 */
        std::atomic<bool> Waiting{false};
    };

    /** @brief 保存会话投递等待者的通知通道和上下文门。 */
    struct Delivery::Waiter final
    {
        /** @brief 通知 fence 交付结果的并发通道类型。 */
        using SignalType = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /**
         * @brief 在调用方执行器上创建单槽通知通道并绑定上下文门。
         * @param Executor 按值接收的等待者执行器。
         */
        explicit Waiter(Net::any_io_executor Executor)
            : Signal(Executor, 1),
              Gate(Net::use_service<ContextLifetime>(Net::query(Executor, Net::execution::context)).Gate)
        {
        }

        /** @brief 接收 fence 通知的单槽通道。 */
        SignalType Signal;
        /** @brief 调用方执行上下文的共享活动门。 */
        std::shared_ptr<ContextGate> Gate;
        /** @brief fence 是否实际执行并报告交付。 */
        std::atomic<bool> Delivered{false};
    };

    /** @brief 向等待者交付执行器屏障结果并处理投递丢失。 */
    struct Delivery::Fence final
    {
        /**
         * @brief 保存等待者弱引用及其上下文门。
         * @param Value 同步借用的非空等待者句柄。
         */
        explicit Fence(const std::shared_ptr<Waiter>& Value) : Target(Value), Gate(Value->Gate)
        {
        }

        /**
         * @brief 转移 fence 的通知责任。
         * @param Other 被移动的 fence；移出后析构不再通知。
         */
        Fence(Fence&& Other) noexcept
            : Target(std::move(Other.Target)), Gate(std::move(Other.Gate)), Executed(Other.Executed)
        {
            Other.Executed = true;
        }

        /** @brief 未执行时尝试向等待者报告投递未交付。 */
        ~Fence()
        {
            if (!Executed)
                Notify(false);
        }

        /** @brief 标记 fence 已执行并尝试通知等待者。 */
        auto operator()()
            -> void
        {
            Executed = true;
            Notify(true);
        }

    private:
        /**
         * @brief 在上下文仍活动且等待者存在时发布交付状态。
         * @param Success fence 是否实际执行。
         */
        auto Notify(const bool Success)
            -> void
        {
            if (!Gate)
                return;
            const std::lock_guard Lock(Gate->Mutex);
            if (!Gate->Active)
                return;
            const auto Value = Target.lock();
            if (!Value)
                return;
            Value->Delivered.store(Success, std::memory_order_release);
            (void)Value->Signal.try_send(boost::system::error_code{});
        }

        /** @brief 弱引用等待者，不延长其生命周期。 */
        std::weak_ptr<Waiter> Target;
        /** @brief 保护通知目标上下文的共享活动门。 */
        std::shared_ptr<ContextGate> Gate;
        /** @brief fence 是否已执行或已转移通知责任。 */
        bool Executed{false};
    };

    /** @brief 在会话投递等待结束时释放等待标记。 */
    struct Delivery::WaitReservation final
    {
        /**
         * @brief 接管一次已设置的等待标记。
         * @param Value 按值持有的共享交付状态。
         */
        explicit WaitReservation(std::shared_ptr<State> Value) : Owner(std::move(Value))
        {
        }

        /** @brief 释放该次交付等待标记。 */
        ~WaitReservation()
        {
            Owner->Waiting.store(false, std::memory_order_release);
        }

        /** @brief 保活等待标记的共享状态。 */
        std::shared_ptr<State> Owner;
    };

    Delivery::Delivery(std::shared_ptr<Prism::Executor::ExecutorReaper> Value)
        : State_(std::make_shared<State>(std::move(Value)))
    {
    }

    auto Delivery::AwaitState(std::shared_ptr<State> Value)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Value->Waiting.exchange(true))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        WaitReservation Reservation{Value};
        if (Value->Reclaimer->CanDispatch() &&
            Prism::Executor::RunningInThisThread(Value->Reclaimer->Executor()) &&
            Value->Reclaimer->Pending() == 0U)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        auto CallerExecutor = co_await Net::this_coro::executor;
        auto WaiterValue = std::make_shared<Waiter>(std::move(CallerExecutor));
        if (!Value->Reclaimer->Post(Fence(WaiterValue)))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        boost::system::error_code Error;
        co_await WaiterValue->Signal.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        if (!WaiterValue->Delivered.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Runtime
