/** @file Controller.hpp @brief 识别控制协调器的私有协程与清理实现。 */
#pragma once

#include <Prism/Infra/Executor/TimeoutWheel.hpp>
#include <Prism/Runtime/Recognition/Candidate/Prepare.hpp>
#include <Prism/Runtime/Recognition/Config.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Recognition
{
    class ProbeBuf;

    namespace detail
    {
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

        /** @brief 单协程直接竞速的共享状态，防止定时器或取消通道迟到回调悬垂。 */
        struct DirectRaceState final
        {
            /** @brief 业务操作是否已结束。 */
            bool Finished{false};
            /** @brief 当前在超时轮中的槽位索引，便于 O(1) 移除。 */
            std::size_t WheelSlot{Prism::Executor::InvalidWheelSlot};
            /** @brief 先行触发的控制事件。 */
            std::optional<RecognitionControlEvent> Event;
            /** @brief 取消载体动作抛出的首个异常。 */
            std::exception_ptr CancelFailure;
            /** @brief 控制触发时立即中止底层载体的回调。 */
            RecognitionControl::CancelFn CancelTransport;

            auto Trigger(const RecognitionControlEvent Kind) noexcept
                -> void
            {
                if (Finished || Event)
                {
                    return;
                }
                Event = Kind;
                if (CancelTransport)
                {
                    try
                    {
                        CancelTransport();
                    }
                    catch (...)
                    {
                        if (!CancelFailure)
                        {
                            CancelFailure = std::current_exception();
                        }
                    }
                }
            }
        };

        /** @brief 识别超时轮到期回调策略。 */
        struct RecognitionWheelTimeout final
        {
            static auto OnTimeout(DirectRaceState& Target) noexcept
                -> void
            {
                Target.Trigger(RecognitionControlEvent::TimedOut);
            }
        };

        /** @brief 每工作线程共享粗粒度识别超时轮（余量 >= 500ms 启用）。 */
        using CoarseRecognitionWheel =
            Prism::Executor::CoarseTimeoutWheel<DirectRaceState, RecognitionWheelTimeout>;

        [[nodiscard]] inline auto GetThreadRecognitionWheel() noexcept -> CoarseRecognitionWheel&
        {
            static thread_local CoarseRecognitionWheel Wheel{};
            return Wheel;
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
            const bool HasDeadline = Request.Deadline != RecognitionControl::Clock::time_point::max();
            if (!Request.Control.CancelChannel && !HasDeadline)
            {
                Result.Value = co_await std::move(Operation);
                co_return Result;
            }
            const auto Executor = co_await Net::this_coro::executor;
            if (Request.Control.IsCancelled())
            {
                if (Request.Control.CancelTransport)
                    Request.Control.CancelTransport();
                Result.Event = RecognitionControlEvent::Cancelled;
                Result.Controlled = true;
                co_return Result;
            }
            const auto Now = HasDeadline ? RecognitionControl::Clock::now()
                                         : RecognitionControl::Clock::time_point{};
            if (HasDeadline && Now >= Request.Deadline)
            {
                if (Request.Control.CancelTransport)
                    Request.Control.CancelTransport();
                Result.Event = RecognitionControlEvent::TimedOut;
                Result.Controlled = true;
                co_return Result;
            }
            auto Race = std::make_shared<DirectRaceState>();
            Race->CancelTransport = Request.Control.CancelTransport;
            std::optional<Net::steady_timer> Timer;
            bool UsesWheel = false;
            if (HasDeadline)
            {
                if (Request.Deadline - Now >= std::chrono::milliseconds(500) &&
                    GetThreadRecognitionWheel().Register(Executor, Request.Deadline, Race))
                {
                    UsesWheel = true;
                }
                else
                {
                    Timer.emplace(Executor, Request.Deadline);
                    Timer->async_wait(
                        [Race](const boost::system::error_code Error)
                        {
                            if (!Error)
                                Race->Trigger(RecognitionControlEvent::TimedOut);
                        });
                }
            }
            if (Request.Control.CancelChannel)
            {
                Request.Control.CancelChannel->async_receive(
                    [Race](const boost::system::error_code Error)
                    {
                        if (Error != Net::error::operation_aborted)
                            Race->Trigger(RecognitionControlEvent::Cancelled);
                    });
            }
            std::optional<T> Output;
            std::exception_ptr Failure;
            try
            {
                Output.emplace(co_await std::move(Operation));
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
            Race->Finished = true;
            if (UsesWheel)
                GetThreadRecognitionWheel().Unregister(*Race);
            else if (Timer)
                (void)Timer->cancel();
            if (Request.Control.CancelChannel)
                Request.Control.CancelChannel->cancel();
            if (Race->Event)
            {
                Result.Event = *Race->Event;
                Result.Controlled = true;
                Failure = Race->CancelFailure;
            }
            else if (!Failure && Request.Control.IsCancelled())
            {
                Result.Event = RecognitionControlEvent::Cancelled;
                Result.Controlled = true;
            }
            if (!Failure && Output)
            {
                try
                {
                    Result.Value = std::move(*Output);
                }
                catch (...)
                {
                    Failure = std::current_exception();
                }
            }
            if (Failure)
            {
                if (Output)
                    (void)co_await CleanupOperationValue(*Output);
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

        /** @brief 控制终态检查所需的借用上下文。 */
        struct TerminalCheckRequest final
        {
            /** @brief 待更新的识别结果，须非空。 */
            RecognizeResult* Result{nullptr};
            /** @brief 当前识别控制配置，须非空。 */
            const RecognitionControl* Control{nullptr};
            /** @brief 有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{RecognitionControl::Clock::time_point::max()};
            /** @brief 当前探测缓冲，须非空。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 当前入站载体，须非空。 */
            const SharedIoTransport* Inbound{nullptr};
            /** @brief 命中控制终态时是否触发取消回调。 */
            bool InvokeCancel{true};
        };

        /** @brief 候选提交共享流程所需的按值与借用输入。 */
        struct CommitPreparedInput final
        {
            /** @brief 当前识别结果。 */
            RecognizeResult Result;
            /** @brief 已完成准备阶段的候选。 */
            CandidatePrep Prepared;
            /** @brief 目标候选句柄。 */
            CandidateHandle Handle;
            /** @brief 原始入站载体。 */
            SharedIoTransport Inbound;
            /** @brief 控制取消与超时配置。 */
            RecognitionControl Control;
            /** @brief 借用至提交完成的探测缓冲，须非空。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{RecognitionControl::Clock::time_point::max()};
            /** @brief 提交上下文使用的诊断日志上下文。 */
            Prism::Diagnose::LogContext Trace;
            /** @brief 是否保留结果中已记录的 ECH 标记。 */
            bool PreserveEchOffered{false};
        };

        /**
         * @brief 合并调用方截止时刻与识别超时预算。
         * @param Budget 调用期间借用的识别预算。
         * @param Control 调用期间借用的控制配置。
         * @return 有效截止时刻；预算未启用时沿用调用方截止时刻。
         */
        [[nodiscard]] auto EffectiveDeadline(const RecognitionBudget& Budget,
            const RecognitionControl& Control) noexcept
            -> RecognitionControl::Clock::time_point;

        /**
         * @brief 按有效截止时刻计算剩余识别预算。
         * @param Budget 调用期间借用的原始预算。
         * @param Deadline 有效截止时刻。
         * @return 预算副本；截止时刻已到时超时值为零。
         */
        [[nodiscard]] auto RemainingBudget(const RecognitionBudget& Budget,
            RecognitionControl::Clock::time_point Deadline) noexcept
            -> RecognitionBudget;

        /**
         * @brief 将候选身份、协议和 scheme 写入识别结果。
         * @param[in,out] Result 接收字段的识别结果。
         * @param Handle 调用期间借用的候选句柄。
         */
        auto InitializeCandidateResult(RecognizeResult& Result, const CandidateHandle& Handle)
            -> void;

        /**
         * @brief 检查取消或超时并构造带回放的终态。
         * @param Request 调用期间借用的结果、控制、缓冲和入站载体。
         * @return 已设置控制终态时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SetControlTerminal(TerminalCheckRequest Request)
            -> bool;

        /** @brief 归一化候选提交结果所需的借用目标与选项。 */
        struct NormalizeCommitRequest final
        {
            /** @brief 接收提交状态和载体的识别结果，须非空。 */
            RecognizeResult* Result{nullptr};
            /** @brief 需要归一化的提交结果，须非空。 */
            CommitResult* Committed{nullptr};
            /** @brief 对应的候选句柄。 */
            CandidateHandle Handle;
            /** @brief 为 true 时保留结果中原有的 ECH 标记。 */
            bool PreserveEchOffered{false};
        };

        /**
         * @brief 归一化候选提交结果并写入识别结果。
         * @param Request 包含目标结果、提交结果、候选句柄与保留选项的请求。
         */
        auto NormalizeCommitResult(NormalizeCommitRequest Request)
            -> void;

        /**
         * @brief 提交已准备候选并统一处理受控终态及载体清理。
         * @param Request 提交输入；其中缓冲借用至等待结束。
         * @return 等待提交或控制处理结束并返回识别结果。
         */
        [[nodiscard]] auto CommitPreparedCandidate(CommitPreparedInput Request)
            -> Net::awaitable<RecognizeResult>;

    } // namespace detail
} // namespace Prism::Recognition
