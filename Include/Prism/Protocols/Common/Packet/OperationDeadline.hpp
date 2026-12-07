/** @file OperationDeadline.hpp @brief Common UDP 队列、resolver 与 传输 操作期限。 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

namespace Prism::Protocols
{
    namespace Net = boost::asio;

    /**
     * @brief 一个 association 共享的非阻塞期限 owner；非正期限显式禁用计时。
     * @note 调用者须保持此对象存活，直到发起的协程结束。
     */
    class OpDeadline final
    {
        /** @brief 包期限操作使用的类型化故障。 */
        using Failure = Prism::Fault::Failure;

        /**
         * @brief 协调操作完成、超时和父级取消的结果交付。
         * @tparam Value 操作成功结果的类型。
         * @tparam CancelOperation 请求底层取消的可调用类型。
         */
        template <class Value, class CancelOperation>
        struct OperationCompletion final
        {
            /**
             * @brief 创建操作完成通知、计时器和取消回调。
             * @param ExecutorValue 通知和计时器使用的执行器。
             * @param CancelValue 超时或父级取消时调用的操作。
             */
            explicit OperationCompletion(Net::any_io_executor ExecutorValue, CancelOperation CancelValue)
                : Changed(ExecutorValue, 1), Timer(std::move(ExecutorValue)), Cancel(std::move(CancelValue))
            {
            }

            /** @brief 子操作完成后通知等待协程的通道。 */
            Net::experimental::concurrent_channel<void(boost::system::error_code)> Changed;
            /** @brief 限制本次操作时长的计时器。 */
            Net::steady_timer Timer;
            /** @brief 竞速结果：0 待定、1 完成、2 超时、3 父级取消。 */
            std::atomic_uint8_t Winner{0};
            /** @brief 子操作正常完成时保存的结果。 */
            std::optional<std::expected<Value, Failure>> Result;
            /** @brief 子操作抛出的异常。 */
            std::exception_ptr Exception;
            /** @brief 超时或父级取消胜出时调用的取消操作。 */
            CancelOperation Cancel;

            /**
             * @brief 父级取消先到达时请求取消子操作。
             * @param Type 父级交付的取消类型；none 不执行操作。
             */
            auto CancelParent(const Net::cancellation_type Type) noexcept
                -> void
            {
                if (Type == Net::cancellation_type::none)
                {
                    return;
                }
                std::uint8_t Pending = 0;
                if (Winner.compare_exchange_strong(Pending, 3, std::memory_order_acq_rel))
                {
                    Cancel();
                }
            }

            /**
             * @brief 计时正常到期且先于其他终态时请求取消子操作。
             * @param Error 计时器完成错误；非空时忽略。
             */
            auto CancelTimeout(const boost::system::error_code Error) noexcept
                -> void
            {
                if (Error)
                {
                    return;
                }
                std::uint8_t Pending = 0;
                if (Winner.compare_exchange_strong(Pending, 2, std::memory_order_acq_rel))
                {
                    Cancel();
                }
            }

            /**
             * @brief 保存子操作完成结果、取消计时并通知等待者。
             * @param ExceptionValue 子操作抛出的异常；为空表示使用结果。
             * @param ResultValue 子操作的类型化结果。
             */
            auto Complete(std::exception_ptr ExceptionValue, std::expected<Value, Failure> ResultValue)
                -> void
            {
                std::uint8_t Pending = 0;
                (void)Winner.compare_exchange_strong(Pending, 1, std::memory_order_acq_rel);
                Exception = std::move(ExceptionValue);
                if (!Exception)
                {
                    Result.emplace(std::move(ResultValue));
                }
                try
                {
                    (void)Timer.cancel();
                }
                catch (...)
                {
                }
                (void)Changed.try_send(boost::system::error_code{});
            }
        };

        /** @brief 在等待结束或作用域退出时清除父级取消槽。 */
        struct CancellationSlotReset final
        {
            /**
             * @brief 保存需要在离开等待时清除的取消槽。
             * @param SlotValue 父级操作的取消槽。
             */
            explicit CancellationSlotReset(Net::cancellation_slot SlotValue) : Slot(std::move(SlotValue))
            {
            }

            /** @brief 离开作用域时清除取消槽。 */
            ~CancellationSlotReset()
            {
                Slot.clear();
            }

            /** @brief 提前清除已保存的取消槽。 */
            auto Clear() noexcept
                -> void
            {
                Slot.clear();
            }

            /** @brief 需要清除的父级取消槽。 */
            Net::cancellation_slot Slot;
        };

    public:
        /**
         * @brief 创建共享的包操作期限。
         * @param Executor 计时器使用的执行器。
         * @param Timeout 操作期限；非正值禁用计时。
         */
        OpDeadline(Net::any_io_executor Executor, std::chrono::milliseconds Timeout)
            : Executor_(std::move(Executor)), Timeout_(Timeout)
        {
        }

        /**
         * @brief 为返回类型化结果的操作设置期限。
         * @tparam Value 操作成功结果的类型。
         * @param Operation 按值移交的异步操作。
         * @return 等待操作或期限结束；返回操作结果、超时或计时器错误。
         */
        template <class Value>
        [[nodiscard]] auto Await(Net::awaitable<std::expected<Value, Failure>> Operation)
            -> Net::awaitable<std::expected<Value, Failure>>
        {
            if (Timeout_.count() <= 0)
                co_return co_await std::move(Operation);
            Net::steady_timer Timer(Executor_);
            Timer.expires_after(Timeout_);
            boost::system::error_code TimerError;
            using Net::experimental::awaitable_operators::operator||;
            auto Timeout = Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            const auto Outcome = co_await (std::move(Operation) || std::move(Timeout));
            if (Outcome.index() == 1U)
            {
                if (TimerError)
                    co_return std::unexpected(
                        Prism::Fault::FromNative(static_cast<std::error_code>(TimerError)));
                co_return std::unexpected(Failure{Prism::Fault::Code::Timeout});
            }
            co_return std::get<0>(std::move(Outcome));
        }

        /**
         * @brief 为操作设置期限，并在超时或父操作取消时请求取消。
         * @tparam Value 操作成功结果的类型。
         * @tparam CancelOperation 请求底层操作取消的可调用类型。
         * @param Operation 按值移交的异步操作。
         * @param Cancel 超时或取消时调用的取消操作，执行时不得抛出异常。
         * @return 已启动操作退栈后返回其结果、超时或取消错误。
         * @note 父操作在启动前已取消时，不启动子操作。
         * @note 期限非正时直接等待操作，不调用此取消操作。
         */
        template <class Value, class CancelOperation>
        [[nodiscard]] auto AwaitWithCancel(Net::awaitable<std::expected<Value, Failure>> Operation,
            CancelOperation Cancel)
            -> Net::awaitable<std::expected<Value, Failure>>
        {
            if (Timeout_.count() <= 0)
                co_return co_await std::move(Operation);
            const auto ParentCancellation = co_await Net::this_coro::cancellation_state;
            if (ParentCancellation.cancelled() != Net::cancellation_type::none)
            {
                Cancel();
                co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            }
            const auto CancellationSlot = ParentCancellation.slot();
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto Executor = co_await Net::this_coro::executor;
            using Completion = OperationCompletion<Value, CancelOperation>;
            CancellationSlotReset ResetCancellationSlot{CancellationSlot};
            const auto State = std::make_shared<Completion>(Executor, std::move(Cancel));
            ResetCancellationSlot.Slot.assign(
                [Weak = std::weak_ptr<Completion>(State)](Net::cancellation_type Type)
                {
                    const auto Owner = Weak.lock();
                    if (Owner)
                        Owner->CancelParent(Type);
                });
            State->Timer.expires_after(Timeout_);
            State->Timer.async_wait(
                [State](boost::system::error_code Error) { State->CancelTimeout(Error); });
            Net::co_spawn(Executor, std::move(Operation),
                [State](std::exception_ptr Exception, std::expected<Value, Failure> Result) mutable
                { State->Complete(std::move(Exception), std::move(Result)); });
            boost::system::error_code Error;
            co_await State->Changed.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            const auto Winner = State->Winner.load(std::memory_order_acquire);
            ResetCancellationSlot.Clear();
            co_await Net::this_coro::reset_cancellation_state();
            if (Error)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
            if (State->Exception)
                std::rethrow_exception(State->Exception);
            if (Winner == 2)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::Timeout});
            }
            if (Winner == 3)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            }
            co_return std::move(*State->Result);
        }

        /**
         * @brief 为使用错误码的异步操作设置期限。
         * @tparam Value 操作结果的类型，可以为 void。
         * @param Operation 按值移交的异步操作。
         * @param[in,out] Error 操作使用的错误码，须保持有效至协程结束。
         * @return 等待操作或期限结束；成功返回结果，失败返回含原生错误的结果或超时。
         */
        template <class Value>
        [[nodiscard]] auto AwaitIo(Net::awaitable<Value> Operation, boost::system::error_code& Error)
            -> Net::awaitable<std::expected<Value, Failure>>
        {
            if (Timeout_.count() <= 0)
            {
                if constexpr (std::is_void_v<Value>)
                {
                    co_await std::move(Operation);
                    if (Error)
                        co_return std::unexpected(
                            Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                    co_return std::expected<void, Failure>{};
                }
                else
                {
                    const auto Result = co_await std::move(Operation);
                    if (Error)
                        co_return std::unexpected(
                            Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                    co_return Result;
                }
            }

            Net::steady_timer Timer(Executor_);
            Timer.expires_after(Timeout_);
            boost::system::error_code TimerError;
            using Net::experimental::awaitable_operators::operator||;
            auto Timeout = Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            const auto Outcome = co_await (std::move(Operation) || std::move(Timeout));
            if (Outcome.index() == 1U)
            {
                if (TimerError)
                    co_return std::unexpected(
                        Prism::Fault::FromNative(static_cast<std::error_code>(TimerError)));
                co_return std::unexpected(Failure{Prism::Fault::Code::Timeout});
            }
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            if constexpr (std::is_void_v<Value>)
                co_return std::expected<void, Failure>{};
            else
                co_return std::get<0>(std::move(Outcome));
        }

    private:
        /** @brief 计时器使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 操作期限；非正值表示禁用。 */
        std::chrono::milliseconds Timeout_;
    };
} // namespace Prism::Protocols

namespace Prism::Protocols
{
    /** @brief 单次包交换的计时设置。 */
    struct DatagramDeadline final
    {
        /** @brief 计时器使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 交换期限；非正值禁用计时。 */
        std::chrono::milliseconds Timeout;
    };

    /**
     * @brief 等待一次包交换或期限到达。
     * @param Operation 按值接管的交换；其借用资源须保持有效至协程完成。
     * @param Deadline 计时器执行器和期限。
     * @return 等待竞速结束；超时返回 Timeout，否则返回交换结果。
     * @details 超时后取消交换并等待其退出。
     * @note 套接字和载体的最终关闭由协议会话负责。
     */
    [[nodiscard]] auto AwaitDatagramDeadline(boost::asio::awaitable<Prism::Fault::Code> Operation,
        DatagramDeadline Deadline)
        -> boost::asio::awaitable<Prism::Fault::Code>;
} // namespace Prism::Protocols
