/**
 * @file Executor.hpp
 * @brief 单线程存储执行域，封止、真实排空及完成返回原 executor。
 */
#pragma once

#include <Prism/Infra/Sqlite.hpp>

#include <boost/asio/associated_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace Prism::Resource::Storage
{
    namespace Net = boost::asio;

    /**
     * @brief 在单独线程执行存储工作并将结果交回调用方执行器。
     * @details 已受理的工作不会因取消而停止。
     */
    class Executor final : public std::enable_shared_from_this<Executor>
    {
    public:
        /** @brief 创建单线程存储执行域。 */
        Executor();

        /**
         * @brief 禁止复制存储执行器。
         * @param 1 被禁止复制的执行器。
         */
        Executor(const Executor&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的执行器。
         * @return 此操作已禁用。
         */
        auto operator=(const Executor&) -> Executor& = delete;

        /** @brief 等待存储线程退出。 */
        ~Executor();

        /**
         * @brief 提交同步存储工作。
         * @tparam Function 返回可接收 Fault::Failure 的结果类型的可调用对象。
         * @param Work 按值接管并在存储线程执行的工作。
         * @return 等待后返回工作结果；封止后返回 ResourceUnavailable，异常转换为失败结果。
         * @details 完成结果交回调用方执行器。
         */
        template <class Function>
        [[nodiscard]] auto Execute(Function Work)
            -> Net::awaitable<std::invoke_result_t<Function>>
        {
            auto Token = Net::use_awaitable;
            co_return co_await Net::async_initiate<decltype(Token), void(std::invoke_result_t<Function>)>(
                Start<Function>{shared_from_this(), std::move(Work)}, Token);
        }

        /**
         * @brief 封止新工作，等待已受理工作执行后关闭存储。
         * @tparam Function 返回关闭结果的可调用对象类型。
         * @param Close 按值接管并在存储线程执行的关闭工作。
         * @return 等待关闭工作结束后返回其结果，异常转换为失败结果。
         * @details 不等待其他工作的完成回调执行。
         */
        template <class Function>
        [[nodiscard]] auto Shutdown(Function Close)
            -> Net::awaitable<std::expected<void, Fault::Failure>>
        {
            State_->Gate.fetch_or(ClosedBit, std::memory_order_acq_rel);
            auto Token = Net::use_awaitable;
            co_return co_await Net::async_initiate<decltype(Token),
                void(std::expected<void, Fault::Failure>)>(
                StartDrain<Function>{shared_from_this(), std::move(Close)}, Token);
        }

        /**
         * @brief 在冷关闭路径等待存储线程退出。
         * @details 调用前须等待 Shutdown 完成。
         * @note 禁止从存储线程或网络协程同步调用。
         */
        auto Join()
            -> void;

        /**
         * @brief 致命停机路径强制停止并回收存储线程。
         * @details 禁止从存储线程调用。
         */
        auto ForceStopAndJoin() noexcept
            -> void;

    private:
        /** @brief 准入计数中的封止位。 */
        static constexpr auto ClosedBit = std::uint64_t{1} << 63U;

        /** @brief 与线程池所有权分离的共享排空状态。 */
        struct ControlState final
        {
            /** @brief 尝试为工作取得准入，封止后返回 false。 */
            [[nodiscard]] auto Enter() noexcept
                -> bool;

            /** @brief 归还一次工作准入并通知排空。 */
            auto Leave()
                -> void;

            /** @brief 无受理工作时执行等待中的关闭动作。 */
            auto NotifyDrain()
                -> void;

            /** @brief 封止位与当前受理工作计数。 */
            std::atomic<std::uint64_t> Gate{0};
            /** @brief 等待受理计数归零的关闭工作。 */
            std::vector<std::move_only_function<void()>> DrainWaiters;
        };

        /**
         * @brief 执行工作并将异常转换为失败结果。
         * @tparam Function 可调用对象类型。
         * @param Work 要执行的工作。
         * @return 工作结果，或映射后的失败。
         */
        template <class Function>
        static auto Invoke(Function& Work)
            -> std::invoke_result_t<Function>
        {
            try
            {
                return Work();
            }
            catch (const Prism::Storage::SqliteError& Error)
            {
                return std::unexpected(Prism::Storage::SqliteFailure(Error.Code));
            }
            catch (const std::system_error& Error)
            {
                return std::unexpected(Fault::Failure{Fault::Code::IoError, Error.code()});
            }
            catch (...)
            {
                return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
            }
        }

        /**
         * @brief 在存储线程执行工作并将结果与工作对象交回完成域销毁。
         * @tparam Function 存储工作类型。
         * @tparam Handler 完成处理器类型。
         */
        template <class Function, class Handler>
        struct Job final
        {
            /** @brief 仅保活共享排空状态，不持有线程池。 */
            std::shared_ptr<ControlState> State;
            /** @brief 待执行的存储工作。 */
            Function Work;
            /** @brief 接收工作结果的完成处理器。 */
            Handler Completion;
            /** @brief 结果交付前保活完成执行器的工作守卫。 */
            decltype(Net::make_work_guard(Net::get_associated_executor(std::declval<Handler>()))) Guard;

            /** @brief 执行工作、归还预约并投递结果与工作对象回完成域。 */
            auto operator()()
                -> void
            {
                auto Result = Invoke(Work);
                State->Leave();
                const auto CompletionExecutor = Guard.get_executor();
                Net::post(CompletionExecutor,
                    [RetiredWork = std::move(Work), Done = std::move(Completion), Keep = std::move(Guard),
                        Value = std::move(Result)]() mutable
                    {
                        auto Dispose = std::move(RetiredWork);
                        (void)Dispose;
                        Done(std::move(Value));
                    });
            }
        };

        /**
         * @brief 为工作预约准入并提交到存储线程。
         * @tparam Function 存储工作类型。
         */
        template <class Function>
        struct Start final
        {
            /** @brief 提交期间保活的执行器。 */
            std::shared_ptr<Executor> Owner;
            /** @brief 待提交的存储工作。 */
            Function Work;

            /**
             * @brief 发起工作，或在准入失败时投递错误。
             * @tparam Handler 完成处理器类型。
             * @param Completion 按值接管的完成处理器。
             */
            template <class Handler>
            auto operator()(Handler Completion)
                -> void
            {
                if (!Owner->State_->Enter())
                {
                    using Result = std::invoke_result_t<Function>;
                    auto CompletionExecutor = Net::get_associated_executor(Completion);
                    auto Guard = Net::make_work_guard(CompletionExecutor);
                    const auto Target = Guard.get_executor();
                    Net::post(Target, [Done = std::move(Completion), Keep = std::move(Guard)]() mutable
                        { Done(Result(std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable}))); });
                    return;
                }
                auto Guard = Net::make_work_guard(Net::get_associated_executor(Completion));
                auto State = Owner->State_;
                try
                {
                    Net::post(Owner->Pool_,
                        Job<Function, Handler>{State, std::move(Work), std::move(Completion),
                            std::move(Guard)});
                }
                catch (...)
                {
                    State->Leave();
                    throw;
                }
            }
        };

        /**
         * @brief 等待已受理工作退出后执行关闭工作。
         * @tparam Function 关闭工作类型。
         * @tparam Handler 完成处理器类型。
         */
        template <class Function, class Handler>
        struct DrainJob final
        {
            /** @brief 仅保活共享排空状态，不持有线程池。 */
            std::shared_ptr<ControlState> State;
            /** @brief 待执行的关闭工作。 */
            Function Close;
            /** @brief 接收关闭结果的完成处理器。 */
            Handler Completion;
            /** @brief 结果交付前保活完成执行器的工作守卫。 */
            decltype(Net::make_work_guard(Net::get_associated_executor(std::declval<Handler>()))) Guard;

            /** @brief 执行关闭工作并将结果与关闭闭包交回完成域销毁。 */
            auto Finish()
                -> void
            {
                auto Result = Invoke(Close);
                const auto CompletionExecutor = Guard.get_executor();
                Net::post(CompletionExecutor,
                    [RetiredClose = std::move(Close), Done = std::move(Completion), Keep = std::move(Guard),
                        Value = std::move(Result)]() mutable
                    {
                        auto Dispose = std::move(RetiredClose);
                        (void)Dispose;
                        Done(std::move(Value));
                    });
            }

            /** @brief 登记关闭工作并检查准入计数是否归零。 */
            auto operator()()
                -> void
            {
                const auto SharedState = State;
                SharedState->DrainWaiters.emplace_back([Value = std::move(*this)]() mutable { Value.Finish(); });
                SharedState->NotifyDrain();
            }
        };

        /**
         * @brief 将关闭工作提交到存储线程。
         * @tparam Function 关闭工作类型。
         */
        template <class Function>
        struct StartDrain final
        {
            /** @brief 提交期间保活的执行器。 */
            std::shared_ptr<Executor> Owner;
            /** @brief 待提交的关闭工作。 */
            Function Close;

            /**
             * @brief 登记完成处理器并投递排空工作。
             * @tparam Handler 完成处理器类型。
             * @param Completion 按值接管的完成处理器。
             */
            template <class Handler>
            auto operator()(Handler Completion)
                -> void
            {
                auto Guard = Net::make_work_guard(Net::get_associated_executor(Completion));
                Net::post(Owner->Pool_,
                    DrainJob<Function, Handler>{Owner->State_, std::move(Close), std::move(Completion),
                        std::move(Guard)});
            }
        };

        /** @brief 与线程池解耦的共享准入与排空状态。 */
        std::shared_ptr<ControlState> State_;
        /** @brief 执行存储工作的单线程池。 */
        Net::thread_pool Pool_;
    };
} // namespace Prism::Resource::Storage
