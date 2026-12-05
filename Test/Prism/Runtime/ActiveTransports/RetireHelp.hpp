/**
 * @file RetireHelp.hpp
 * @brief ActTrans 取消退休测试共享的虚拟 Activity 与 datagram owner。
 */
#pragma once

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

#include <Prism/Contract/Ingress/Datagram/DgramSess.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/ActTrans.hpp>

namespace
{
    namespace Net = boost::asio;
    /** @brief 退休测试使用的无载荷关闭通知通道。 */
    using CloseSignal = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 测试 Activity 交付的领域故障类型。 */
    using Failure = Prism::Fault::Failure;

    /** @brief 控制测试 Activity 是否已经确认实物退休。 */
    struct CanceledRetirementState final
    {
        /** @brief 测试 owner 是否已标记物理退休。 */
        std::atomic<bool> PhysicallyRetired{false};
        /** @brief 调用关闭时是否标记物理退休。 */
        std::atomic<bool> RetireOnClose{true};
        /** @brief 封止后排空要返回的错误码。 */
        std::atomic<Prism::Fault::Code> DrainResultCode{Prism::Fault::Code::Canceled};
        /** @brief 取消入口的调用次数。 */
        std::atomic<std::size_t> CancelCalls{0};
        /** @brief 关闭入口的调用次数。 */
        std::atomic<std::size_t> CloseCalls{0};
        /** @brief 排空入口的调用次数。 */
        std::atomic<std::size_t> DrainCalls{0};
        /** @brief 关闭时尝试发送通知的共享通道；可为空。 */
        std::shared_ptr<CloseSignal> CloseEvents;
    };

    /** @brief 按封止状态及配置的错误码返回排空错误；退休状态独立记录。 */
    class CanceledDrainActivity final : public Prism::Contract::CarrAct
    {
    public:
        /**
         * @brief 创建使用指定执行器和共享状态的测试活动。
         * @param Executor 按值接收的执行器。
         * @param State 按值持有的非空测试状态。
         */
        CanceledDrainActivity(Net::any_io_executor Executor, std::shared_ptr<CanceledRetirementState> State)
            : Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /** @brief 设置活动封止标志。 */
        auto Seal() noexcept
            -> void override
        {
            Sealed_.store(true);
        }

        /**
         * @brief 查询封止和物理退休状态。
         * @return 两项均已标记时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Sealed_.load(std::memory_order_acquire) &&
                State_->PhysicallyRetired.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取测试活动保存的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 记录排空调用并返回测试状态配置的错误。
         * @return 未封止时交付 InvalidArgument；已封止时交付配置的错误码。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            State_->DrainCalls.fetch_add(1, std::memory_order_relaxed);
            if (!Sealed_.load(std::memory_order_acquire))
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return std::unexpected(Failure{State_->DrainResultCode.load(std::memory_order_acquire)});
        }

    private:
        /** @brief 构造时保存的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 测试活动共享的退休状态。 */
        std::shared_ptr<CanceledRetirementState> State_;
        /** @brief 活动是否已封止。 */
        std::atomic<bool> Sealed_{false};
    };

    /** @brief 提供可重试 close 的 DgramSess 测试 owner。 */
    class CanceledDrainDatagram final : public Prism::Contract::DgramSess
    {
    public:
        /**
         * @brief 创建持有测试状态及其活动的虚拟数据报会话。
         * @param Executor 按值接收的活动执行器。
         * @param State 按值持有的非空测试状态。
         */
        CanceledDrainDatagram(Net::any_io_executor Executor, std::shared_ptr<CanceledRetirementState> State)
            : State_(std::move(State)),
              Activity_(std::make_shared<CanceledDrainActivity>(std::move(Executor), State_))
        {
        }

        /**
         * @brief 获取该测试会话的活动对象。
         * @return 共享持有的测试活动。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /**
         * @brief 立即完成测试会话运行。
         * @return 等待协程结束并返回成功。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            co_return std::expected<void, Failure>{};
        }

        /** @brief 记录一次取消调用。 */
        auto Cancel() noexcept
            -> void override
        {
            State_->CancelCalls.fetch_add(1, std::memory_order_relaxed);
        }

        /** @brief 记录关闭、尝试通知，并按配置标记物理退休。 */
        auto Close() noexcept
            -> void override
        {
            State_->CloseCalls.fetch_add(1, std::memory_order_relaxed);
            if (State_->CloseEvents)
                (void)State_->CloseEvents->try_send(boost::system::error_code{});
            if (State_->RetireOnClose.load(std::memory_order_acquire))
            {
                State_->PhysicallyRetired.store(true, std::memory_order_release);
            }
        }

    private:
        /** @brief 测试会话共享的退休状态。 */
        std::shared_ptr<CanceledRetirementState> State_;
        /** @brief 该会话持有的测试活动。 */
        std::shared_ptr<CanceledDrainActivity> Activity_;
    };

    /**
     * @brief 驱动 ActTrans 的 Finalize 直至事件循环返回。
     * @param Context 驱动操作的事件循环。
     * @param Active 待排空的传输集合。
     * @return 回调保存的结果；协程抛出异常时重新抛出。
     * @note 事件循环未执行完成回调时，结果保持默认值。
     */
    [[nodiscard]] auto Finalize(Net::io_context& Context, Prism::Runtime::ActTrans& Active)
        -> std::expected<void, Failure>
    {
        std::expected<void, Failure> Result;
        std::exception_ptr Fatal;
        Net::co_spawn(Context, Active.Finalize(),
                      [&Result, &Fatal](std::exception_ptr Error, std::expected<void, Failure> Value)
                      {
                          Fatal = std::move(Error);
                          Result = std::move(Value);
                      });
        Context.run();
        if (Fatal)
            std::rethrow_exception(Fatal);
        return Result;
    }

    /**
     * @brief Finalize 结果交付后停止调度，保留待显式重试的控制失败 owner。
     * @param Context 驱动操作并在完成回调中停止的事件循环。
     * @param Active 待排空的传输集合。
     * @return 回调保存的结果；协程抛出异常时重新抛出。
     * @note 事件循环未执行完成回调时，结果保持默认值。
     */
    [[nodiscard]] auto FinalizeAndStopAtResult(Net::io_context& Context,
                                               Prism::Runtime::ActTrans& Active)
        -> std::expected<void, Failure>
    {
        std::expected<void, Failure> Result;
        std::exception_ptr Fatal;
        Net::co_spawn(
            Context, Active.Finalize(),
            [&Result, &Fatal, &Context](std::exception_ptr Error, std::expected<void, Failure> Value)
            {
                Fatal = std::move(Error);
                Result = std::move(Value);
                Context.stop();
            });
        Context.run();
        if (Fatal)
            std::rethrow_exception(Fatal);
        return Result;
    }
}
