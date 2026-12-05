/** @file Runtime/Recognition/Detail/RecConfig.hpp @brief 识别控制协调器的私有协程与清理实现。 */
#pragma once

#include <Prism/Runtime/Recognition/RecConfig.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <memory>
#include <optional>
#include <utility>
#include <variant>

namespace Prism::Recognition
{
    class ProbeBuf;

    namespace detail
    {

        /**
         * @brief 保存受控操作结果并通知协程退休。
         * @tparam T 操作的结果类型。
         */
        template <typename T>
        struct OperationState
        {
            /**
             * @brief 在指定执行器上创建完成通知。
             * @param Executor 按值接收的执行器。
             */
            explicit OperationState(Net::any_io_executor Executor)
                : Completion(std::move(Executor), Net::steady_timer::time_point::max())
            {
            }

            /** @brief 操作成功返回的值。 */
            std::optional<T> Value;
            /** @brief 操作完成回调收到的异常。 */
            std::exception_ptr Failure;
            /** @brief 由完成回调取消以唤醒等待者的计时器。 */
            Net::steady_timer Completion;
            /** @brief 操作完成回调是否已执行。 */
            bool Retired{false};
        };

        /** @brief 控制回调的调用状态和异常。 */
        struct ControlInvocationState final
        {
            /** @brief 是否已调用取消回调。 */
            bool Invoked{false};
            /** @brief 取消回调抛出的异常。 */
            std::exception_ptr Failure;
        };

        /**
         * @brief 等待操作并把返回值保存到共享状态。
         * @tparam T 操作的结果类型。
         * @param Operation 按值接收的异步操作。
         * @param State 按值持有的共享操作状态。
         * @return 等待操作返回并保存结果；异常交给完成回调。
         */
        template <typename T>
        auto RunOperation(Net::awaitable<T> Operation, std::shared_ptr<OperationState<T>> State)
            -> Net::awaitable<void>
        {
            State->Value = co_await std::move(Operation);
        }

        /**
         * @brief 保存操作异常、标记退休并唤醒等待者。
         * @tparam T 操作的结果类型。
         */
        template <typename T>
        struct CompleteOperation final
        {
            /** @brief 操作和等待者共享的状态。 */
            std::shared_ptr<OperationState<T>> State;

            /**
             * @brief 记录完成回调的异常并通知退休。
             * @param Error 操作的异常；成功时为空。
             */
            auto operator()(std::exception_ptr Error) const
                -> void
            {
                State->Failure = std::move(Error);
                State->Retired = true;
                (void)State->Completion.cancel();
            }
        };

        /**
         * @brief 等待受控操作的完成回调执行。
         * @tparam T 操作的结果类型。
         * @param State 按值持有的共享操作状态。
         * @return 等待完成回调通知；等待失败时抛出异常。
         */
        template <typename T>
        auto WaitForOperation(std::shared_ptr<OperationState<T>> State)
            -> Net::awaitable<void>
        {
            if (State->Retired)
            {
                co_return;
            }
            boost::system::error_code Error;
            co_await State->Completion.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (!State->Retired)
            {
                if (Error)
                {
                    throw boost::system::system_error(Error);
                }
                throw boost::system::system_error(Net::error::timed_out);
            }
        }

        /**
         * @brief 屏蔽取消并等待操作退休。
         * @tparam T 操作的结果类型。
         * @param State 按值持有的共享操作状态。
         * @return 等待完成回调执行；等待失败时抛出异常。
         */
        template <typename T>
        auto JoinOperation(std::shared_ptr<OperationState<T>> State)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            co_await WaitForOperation(std::move(State));
        }

        /**
         * @brief 判断错误是否表示取消。
         * @param Error 调用期间借用的错误码。
         * @return 映射为取消时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCancellationError(const std::error_code& Error) noexcept
            -> bool;

        /**
         * @brief 判断填充失败时是否仍可检查伴随 EOF 收到的新字节。
         * @param Fill 同步借用的本次填充结果。
         * @param Buffer 同步借用的探测缓冲及其终态。
         * @return 填充为 I/O 错误、增加了字节且终态为 EOF 时为 true，否则为 false。
         */
        [[nodiscard]] auto HasBufferedEof(const ProbeFillResult& Fill, const ProbeBuf& Buffer) noexcept
            -> bool;

        /**
         * @brief 将取消错误对应的候选状态归一为 I/O 错误。
         * @tparam Result 提供 Error 和 Status 的候选结果类型。
         * @param[in,out] Candidate 同步借用并按需更新的候选结果。
         */
        template <typename Result>
        inline auto NormalizeCandidateStatus(Result& Candidate)
            -> void
        {
            if (IsCancellationError(Candidate.Error))
            {
                Candidate.Status = RecognitionStatus::IoError;
            }
        }

        /**
         * @brief 等待指定的单调时钟截止时刻。
         * @param Deadline 等待使用的绝对时刻。
         * @return 等待计时器到期并返回 TimedOut；等待失败时抛出异常。
         */
        [[nodiscard]] auto WaitUntil(RecognitionControl::Clock::time_point Deadline)
            -> Net::awaitable<RecognitionControlEvent>;

        /**
         * @brief 等待控制事件，然后按需请求取消在途操作。
         * @param Wait 按值接收的控制事件等待操作。
         * @param Cancel 可空的取消回调。
         * @param State 按值持有的回调调用状态。
         * @return 等待事件和取消回调完成后返回事件；等待或回调异常会传播。
         */
        [[nodiscard]] auto WaitForControl(Net::awaitable<RecognitionControlEvent> Wait,
                                          RecognitionControl::CancelFn Cancel,
                                          std::shared_ptr<ControlInvocationState> State)
            -> Net::awaitable<RecognitionControlEvent>;

        /**
         * @brief 等待调用方控制事件或有效截止时间。
         * @param Caller 可重复创建等待操作的调用方回调，可为空。
         * @param Deadline 使用的绝对截止时刻。
         * @return 等待成功完成的控制源并返回事件；等待异常由异步机制传播。
         */
        [[nodiscard]] auto WaitForControlSource(RecognitionControl::WaitFn Caller,
                                                RecognitionControl::Clock::time_point Deadline)
            -> Net::awaitable<RecognitionControlEvent>;

        /**
         * @brief 必要时请求取消和关闭载体，不等待 drain。
         * @param Transport 按值持有的载体，可为空。
         * @return 本次请求中的首个异常；无异常时为空。
         */
        auto RequestTransportCleanup(SharedIoCarrier Transport)
            -> std::exception_ptr;

        /**
         * @brief 请求载体清理，并在需要时等待活动排空。
         * @param Transport 按值持有的载体，可为空。
         * @return 等待本轮清理结束后返回首个异常；无异常时为空。
         * @note 清理等待屏蔽协程取消；已关闭或关闭请求获受理时才等待 drain。
         */
        auto CleanupTransport(SharedIoCarrier Transport)
            -> Net::awaitable<std::exception_ptr>;

        /**
         * @brief 清理操作结果中可用的载体。
         * @tparam T 操作结果类型；有 Transport 成员时清理该载体。
         * @param[in,out] Value 借用的操作结果；须保持有效直至协程结束。
         * @return 等待清理结束并返回首个异常；无载体或无异常时为空。
         */
        template <typename T>
        auto CleanupOperationValue(T& Value)
            -> Net::awaitable<std::exception_ptr>
        {
            if constexpr (requires { Value.Transport; })
            {
                co_return co_await CleanupTransport(std::move(Value.Transport));
            }
            co_return std::exception_ptr{};
        }

        /**
         * @brief 协调操作和取消控制，必要时等待操作退休。
         * @tparam T 操作的结果类型。
         * @param Operation 按值接收的异步操作。
         * @param Request 按值接收的控制回调和有效截止时刻。
         * @return 等待操作完成或受控操作退休，返回操作值及控制事件。
         * @note 控制或操作异常时先等待退休并处理迟到结果，再向调用方传播异常。
         */
        template <typename T>
        [[nodiscard]] auto AwaitWithControl(Net::awaitable<T> Operation, ControlRaceRequest Request)
            -> Net::awaitable<ControlRaceResult<T>>
        {
            ControlRaceResult<T> Result;
            if (!Request.Control.Wait && Request.Deadline == RecognitionControl::Clock::time_point::max())
            {
                Result.Value = co_await std::move(Operation);
                co_return Result;
            }

            const auto Executor = co_await Net::this_coro::executor;
            auto State = std::make_shared<OperationState<T>>(Executor);
            auto ControlState = std::make_shared<ControlInvocationState>();
            auto Source = WaitForControlSource(Request.Control.Wait, Request.Deadline);
            auto Wait = WaitForControl(std::move(Source), Request.Control.CancelTransport, ControlState);
            Net::co_spawn(Executor, RunOperation(std::move(Operation), State), CompleteOperation<T>{State});
            using Net::experimental::awaitable_operators::operator||;
            bool OperationCompleted = false;
            bool RethrowAfterJoin = false;
            std::exception_ptr Failure;
            try
            {
                auto Race = co_await (WaitForOperation(State) || std::move(Wait));
                if (Race.index() == 0)
                {
                    OperationCompleted = true;
                    // operator|| 等待首个成功分支；取消回调已失败时，迟到的 completion
                    // 仍会成功，必须保留此前的首个控制异常并先 join，不能返回成功值。
                    if (ControlState->Failure || State->Failure)
                    {
                        if (ControlState->Failure)
                        {
                            Failure = ControlState->Failure;
                        }
                        else
                        {
                            Failure = State->Failure;
                        }
                        RethrowAfterJoin = true;
                    }
                    else
                    {
                        if (State->Value)
                        {
                            Result.Value = std::move(*State->Value);
                        }
                        co_return Result;
                    }
                }
                else
                {
                    Result.Event = std::get<1>(Race);
                    Result.Controlled = true;
                }
            }
            catch (...)
            {
                if (ControlState->Failure)
                {
                    Failure = ControlState->Failure;
                }
                else
                {
                    Failure = std::current_exception();
                }
                RethrowAfterJoin = true;
            }

            if (RethrowAfterJoin)
            {
                if (!OperationCompleted && !ControlState->Invoked && Request.Control.CancelTransport)
                {
                    ControlState->Invoked = true;
                    try
                    {
                        Request.Control.CancelTransport();
                    }
                    catch (...)
                    {
                        if (!Failure)
                        {
                            Failure = std::current_exception();
                        }
                    }
                }
                std::exception_ptr JoinFailure;
                try
                {
                    co_await JoinOperation(State);
                }
                catch (...)
                {
                    JoinFailure = std::current_exception();
                }
                if (!Failure)
                {
                    Failure = JoinFailure;
                }
                if (State->Value)
                {
                    const auto ValueFailure = co_await CleanupOperationValue(*State->Value);
                    if (!Failure)
                    {
                        Failure = ValueFailure;
                    }
                    State->Value.reset();
                }
                std::rethrow_exception(Failure);
            }

            co_await JoinOperation(State);
            if (State->Value)
            {
                Result.Value = std::move(*State->Value);
            }
            co_return Result;
        }

        /**
         * @brief 调用已设置的载体取消回调。
         * @param Control 调用期间借用的控制配置。
         * @note 回调异常向调用方传播。
         */
        auto InvokeCancel(const RecognitionControl& Control)
            -> void;

        /**
         * @brief 同步检查载体层级是否包含目标载体。
         * @param Outer 调用期间借用的外层载体句柄。
         * @param Target 调用期间借用的目标载体句柄。
         * @return 层级中找到同一对象时为 true；空句柄或未找到时为 false。
         */
        [[nodiscard]] auto ContainsTransport(const SharedIoCarrier& Outer,
                                             const SharedIoCarrier& Target) noexcept
            -> bool;

        /** @brief 持有识别清理时需要处理的返回载体和入站载体。 */
        struct CleanupTransportsRequest
        {
            /** @brief 识别操作返回的载体。 */
            SharedIoCarrier Returned;
            /** @brief 原始入站载体。 */
            SharedIoCarrier Inbound;
        };

        /**
         * @brief 清理提交结果和入站载体，避免重复清理互为层级的载体。
         * @param Request 按值接收的两个共享载体。
         * @return 等待本轮清理结束后返回首个异常；无异常时为空。
         */
        auto CleanupTransports(CleanupTransportsRequest Request)
            -> Net::awaitable<std::exception_ptr>;

        /**
         * @brief 存在清理异常时重新抛出。
         * @param Failure 按值接收的异常指针；为空时不操作。
         */
        auto RethrowCleanupFailure(std::exception_ptr Failure)
            -> void;

        /** @brief 保存识别取消动作及其入站载体。 */
        struct ArmedCancellation final
        {
            /** @brief 先执行的调用方取消回调；可为空。 */
            RecognitionControl::CancelFn Cancel;
            /** @brief 取消时请求清理的共享入站载体；可为空。 */
            SharedIoCarrier Inbound;

            /**
             * @brief 执行调用方取消并请求清理入站载体。
             * @note 两步均尝试执行；存在异常时重新抛出首个异常。
             */
            auto operator()()
                -> void;
        };

        /**
         * @brief 创建组合调用方取消与入站载体清理的回调。
         * @param Cancel 按值接收的调用方取消回调；可为空。
         * @param Inbound 同步借用并复制到回调中的共享入站载体；可为空。
         * @return 返回持有回调和载体的组合取消动作。
         */
        auto ArmCancellation(RecognitionControl::CancelFn Cancel, const SharedIoCarrier& Inbound)
            -> RecognitionControl::CancelFn;

        /**
         * @brief 校验控制配置并安装载体取消和关闭回调。
         * @param[in,out] Control 调用期间借用并更新的控制配置。
         * @param Inbound 调用期间借用的入站载体句柄；安装的回调共享持有该载体。
         * @param Deadline 本次识别使用的有效截止时刻。
         * @return 配置可用时为 true；等待或取消配置不受支持时为 false。
         * @note 调用方的状态查询回调若抛出异常，会向外传播。
         */
        auto ArmControl(RecognitionControl& Control, const SharedIoCarrier& Inbound,
                        RecognitionControl::Clock::time_point Deadline)
            -> bool;

        /**
         * @brief 更新识别结果的状态、错误、污染和成功标志。
         * @param Request 按值接收的更新条件；结果指针须非空有效。
         * @note 取消错误会将状态归一为 I/O 错误并设置取消标志。
         */
        auto SetResultStatus(ResultStatusRequest Request)
            -> void;

        /**
         * @brief 保留预读及载体；回放失败时保留原 owner 和首因。
         * @param Result 按值接收的识别结果。
         * @param Buffer 同步借用的预读缓冲。
         * @param Inbound 共享持有的原始载体。
         * @return 带回放载体或原载体的结果。
         */
        [[nodiscard]] auto CompleteBufferResult(RecognizeResult Result, ProbeBuf& Buffer,
            const SharedIoCarrier& Inbound)
            -> RecognizeResult;

        /**
         * @brief 保存预读并交付无载体的识别结果。
         * @param Result 按值接收的识别结果。
         * @param Buffer 同步借用的预读缓冲。
         * @return 清除载体后的结果。
         */
        [[nodiscard]] auto CompleteNoTransportResult(RecognizeResult Result, ProbeBuf& Buffer)
            -> RecognizeResult;

        /**
         * @brief 按控制事件更新识别结果。
         * @param[in,out] Result 同步借用并更新的识别结果。
         * @param Event 控制事件；取消映射为取消错误，其他事件映射为超时。
         */
        auto SetControlStatus(RecognizeResult& Result, RecognitionControlEvent Event)
            -> void;

    } // namespace detail
} // namespace Prism::Recognition
