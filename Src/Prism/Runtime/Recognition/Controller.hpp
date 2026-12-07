/** @file Controller.hpp @brief 识别控制协调器的私有协程与清理实现。 */
#pragma once

#include <Prism/Runtime/Recognition/Config.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Recognition
{
    class ProbeBuf;

    namespace detail
    {

        /** @brief 仅通过关闭发布完成，等待晚于关闭也可观察到退休。 */
        using RetirementSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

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
            explicit OperationState(Net::any_io_executor Executor) : Completion(std::move(Executor), 0)
            {
            }

            /** @brief 操作成功返回的值。 */
            std::optional<T> Value;
            /** @brief 操作完成回调收到的异常。 */
            std::exception_ptr Failure;
            /** @brief 完成回调在发布结果后关闭的退休通知。 */
            RetirementSignal Completion;
        };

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
             * @param Value 成功时交付的结果；失败时忽略。
             */
            auto operator()(std::exception_ptr Error, T Value) const
                -> void
            {
                if (!Error)
                {
                    try
                    {
                        State->Value.emplace(std::move(Value));
                    }
                    catch (...)
                    {
                        Error = std::current_exception();
                    }
                }
                State->Failure = std::move(Error);
                State->Completion.close();
            }
        };

        /**
         * @brief 等待操作退休或控制源首次完成，并收回落败的等待。
         * @param Retired 完成通知，借用至协程结束。
         * @param Source 按值接收的控制等待。
         * @return 操作先退休时为空，控制胜出时返回事件，首个等待失败时抛出异常。
         */
        [[nodiscard]] auto WaitForWinner(RetirementSignal& Retired,
            Net::awaitable<RecognitionControlEvent> Source)
            -> Net::awaitable<std::optional<RecognitionControlEvent>>;

        /**
         * @brief 在屏蔽外层取消的情况下等待操作退休。
         * @param Retired 借用至完成回调关闭通知。
         * @return 等待结果发布，通知异常时抛出。
         */
        auto JoinOperation(RetirementSignal& Retired)
            -> Net::awaitable<void>;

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
         * @brief 等待调用方控制事件或有效截止时间。
         * @param Caller 可重复创建等待操作的调用方回调，可为空。
         * @param Deadline 使用的绝对截止时刻。
         * @return 返回先就绪的有效控制事件；调用方主动取消计为取消，落败等待的中止不计。
         */
        [[nodiscard]] auto WaitForControlSource(RecognitionControl::WaitFn Caller,
            RecognitionControl::Clock::time_point Deadline)
            -> Net::awaitable<RecognitionControlEvent>;

        /**
         * @brief 必要时请求取消和关闭载体，不等待 drain。
         * @param Transport 按值持有的载体，可为空。
         * @return 本次请求中的首个异常；无异常时为空。
         */
        auto RequestTransportCleanup(SharedIoTransport Transport)
            -> std::exception_ptr;

        /**
         * @brief 请求载体清理，并在需要时等待活动排空。
         * @param Transport 按值持有的载体，可为空。
         * @return 等待本轮清理结束后返回首个异常；无异常时为空。
         * @note 清理等待屏蔽协程取消；已关闭或关闭请求获受理时才等待 drain。
         */
        auto CleanupTransport(SharedIoTransport Transport)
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
            auto Source = WaitForControlSource(Request.Control.Wait, Request.Deadline);
            Net::co_spawn(Executor, std::move(Operation), CompleteOperation<T>{State});
            std::optional<RecognitionControlEvent> Winner;
            std::exception_ptr Failure;
            try
            {
                Winner = co_await WaitForWinner(State->Completion, std::move(Source));
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
            if (Winner || Failure)
            {
                if (Request.Control.CancelTransport)
                {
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
                co_await JoinOperation(State->Completion);
                if (Winner)
                {
                    Result.Event = *Winner;
                    Result.Controlled = true;
                }
            }
            else
            {
                Failure = State->Failure;
            }
            if (!Failure && State->Value)
            {
                try
                {
                    Result.Value = std::move(*State->Value);
                }
                catch (...)
                {
                    Failure = std::current_exception();
                }
            }
            if (Failure)
            {
                if (State->Value)
                {
                    (void)co_await CleanupOperationValue(*State->Value);
                }
                std::rethrow_exception(Failure);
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
        [[nodiscard]] auto ContainsTransport(const SharedIoTransport& Outer,
            const SharedIoTransport& Target) noexcept
            -> bool;

        /** @brief 持有识别清理时需要处理的返回载体和入站载体。 */
        struct CleanupTransportsRequest
        {
            /** @brief 识别操作返回的载体。 */
            SharedIoTransport Returned;
            /** @brief 原始入站载体。 */
            SharedIoTransport Inbound;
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
            SharedIoTransport Inbound;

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
        auto ArmCancellation(RecognitionControl::CancelFn Cancel, const SharedIoTransport& Inbound)
            -> RecognitionControl::CancelFn;

        /**
         * @brief 校验控制配置并安装载体取消和关闭回调。
         * @param[in,out] Control 调用期间借用并更新的控制配置。
         * @param Inbound 调用期间借用的入站载体句柄；安装的回调共享持有该载体。
         * @param Deadline 本次识别使用的有效截止时刻。
         * @return 配置可用时为 true；等待或取消配置不受支持时为 false。
         * @note 调用方的状态查询回调若抛出异常，会向外传播。
         */
        auto ArmControl(RecognitionControl& Control, const SharedIoTransport& Inbound,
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
            const SharedIoTransport& Inbound)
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
