/**
 * @file Coord.hpp
 * @brief Prism 应用关闭 gate 与唯一 typed 终态回执。
 * @details 结果和通知由关闭 strand 协调。
 * @note 异步入口按值持有运行状态至协程退栈，不能借用 completion handler 中的共享指针。
 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Shutdown/Detail/BoundOp.hpp>
#include <Prism/Application/Shutdown/Detail/Failure.hpp>
#include <Prism/Application/Shutdown/Detail/Types.hpp>
#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>

#include <boost/asio/bind_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <exception>
#include <memory>
#include <utility>

namespace Prism::Application::Shutdown
{

    namespace Net = boost::asio;

    /**
     * @brief 在协调执行域完成关闭回执接力后停止根执行器。
     * @param State 已发布终态的运行时；为空时不操作。
     * @note 由关闭 driver 完成回调调用，确保终态回执已返回。
     */
    inline auto RequestShutdownContextStop(const std::shared_ptr<App::AppState>& State) noexcept
        -> void;

    /**
     * @brief 关闭 driver 退栈后请求回执栅栏及停止执行器。
     * @param State 同步借用的运行时；可为空。
     * @param ExceptionValue driver 退栈异常；可为空。
     */
    inline auto OnShutdownDriverComplete(const std::shared_ptr<App::AppState>& State,
                                         const std::exception_ptr ExceptionValue) noexcept
        -> void;

    /** @brief 协调 strand 上执行 shutdown result 操作的实现细节。 */
    namespace Detail
    {

        /**
         * @brief 将协调过程中的异常记入唯一首因和 Fatal owner。
         * @param State 同步借用的运行时；不能为空。
         * @param ExceptionValue 按值接收的协调异常。
         * @return 已保存的首个失败原因。
         */
        inline auto RecordCoordinatorException(const std::shared_ptr<App::AppState>& State,
                                               const std::exception_ptr ExceptionValue) noexcept
            -> Prism::Fault::Failure
        {
            const auto Cause = ShutdownOperation::FailureFromException(ExceptionValue);
            const auto StoredCause = State->RecordShutdownFailure(Cause);
            State->ControlContext->Fatal->Publish(ExceptionValue);
            return StoredCause;
        }

        /**
         * @brief 在 ShutdownCoordinator executor 上保存唯一结果。
         * @param State 按值持有的运行时；不能为空。
         * @param Outcome 按值接收的阶段结果。
         * @return 等待最终结果写入结束；并发发布时返回 Blocked。
         */
        [[nodiscard]] inline auto PublishOnCoordinator(std::shared_ptr<App::AppState> State,
                                                       ShutdownOutcome Outcome)
            -> Net::awaitable<ShutdownOutcome>
        {
            const auto Status = State->ShutdownResultStatus.load(std::memory_order_acquire);
            if (Status == ShutdownResultStage::Published && State->ShutdownResult)
            {
                co_return *State->ShutdownResult;
            }
            if (Status == ShutdownResultStage::Publishing)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            State->ShutdownResultStatus.store(ShutdownResultStage::Publishing, std::memory_order_release);
            auto Result = FinalizeShutdownOutcome(State, std::move(Outcome));
            State->ShutdownResult = Result;
            State->ShutdownResultStatus.store(ShutdownResultStage::Published, std::memory_order_release);
            const auto* Diagnose = State->Diagnose.get();
            const auto* Generation = State->Generation.get();
            const bool ShouldLogDrain =
                Result.has_value() && Diagnose && Generation && Diagnose->IsInstalled();
            if (ShouldLogDrain)
            {
                (void)Prism::Diagnose::Info(State->CurrentProcessContext(),
                                            "RuntimeDrained Generation={} Status=Success",
                                            Generation->Id().Value());
            }
            co_return Result;
        }

        /**
         * @brief 发布结果后经 coordinator 接力停止应用 executor。
         * @param State 按值持有的运行时；不能为空。
         * @return 等待 root executor 停止及完成标志写入后返回。
         */
        [[nodiscard]] inline auto StopAfterReceipt(std::shared_ptr<App::AppState> State)
            -> Net::awaitable<void>
        {
            if (State->ShutdownResultStatus.load(std::memory_order_acquire) != ShutdownResultStage::Published)
            {
                auto Cause =
                    State->ShutdownFailure.value_or(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                (void)co_await PublishOnCoordinator(State, std::unexpected(Cause));
            }
            std::exception_ptr NativeFailure;
            try
            {
                co_await Net::post(State->ShutdownCoordinator, Net::use_awaitable);
            }
            catch (...)
            {
                NativeFailure = std::current_exception();
                (void)RecordCoordinatorException(State, NativeFailure);
            }
            State->Io.stop();
            State->StopCompleted.store(true, std::memory_order_release);
            co_return;
        }

        /**
         * @brief stop fence coroutine 异常的 coordinator-strand 收口。
         * @param State 同步借用的运行时；不能为空。
         * @param ExceptionValue 按值接收的 stop fence 异常。
         */
        inline auto OnStopFenceComplete(const std::shared_ptr<App::AppState>& State,
                                        const std::exception_ptr ExceptionValue) noexcept
            -> void
        {
            if (ExceptionValue)
            {
                (void)RecordCoordinatorException(State, ExceptionValue);
                State->Io.stop();
                State->StopCompleted.store(true, std::memory_order_release);
            }
        }

    } // namespace Detail

    /**
     * @brief 竞争应用关闭的唯一 gate。
     * @param State 共享进程级运行时。
     * @return 首个调用取得关闭责任；后续调用不得重复 drain。
     */
    [[nodiscard]] inline auto
    TryClaimShutdown(const std::shared_ptr<App::AppState>& State) noexcept
        -> bool
    {
        if (!State)
        {
            return false;
        }
        bool Expected = false;
        if (!State->ShutdownScheduled.compare_exchange_strong(Expected, true, std::memory_order_acq_rel))
        {
            return false;
        }
        State->StopRequested.store(true, std::memory_order_release);
        return true;
    }

    /**
     * @brief 在控制 executor 退出后读取已发布的关闭结果。
     * @param State 已停止 I/O 的应用运行时。
     * @return 已发布的 typed 关闭结果；缺少真实回执时返回 Blocked。
     * @note acquire 读取与协调 strand 上的 release 发布配对；仅由应用控制线程在 Io.run 返回后调用。
     */
    [[nodiscard]] inline auto
    ReadPublishedShutdownOutcome(const std::shared_ptr<App::AppState>& State) noexcept
        -> ShutdownOutcome
    {
        if (!State ||
            State->ShutdownResultStatus.load(std::memory_order_acquire) != ShutdownResultStage::Published ||
            !State->ShutdownResult)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        return *State->ShutdownResult;
    }

    /**
     * @brief 在应用控制线程合成最终 typed shutdown 结果。
     * @param State 已停止 I/O 并等待同步资源最终化的运行时。
     * @return 原发布结果；缺失回执、worker fatal 或 control fatal 保留为失败。
     * @note 仅由应用控制线程在 Io.run 返回后调用；不执行 join 或资源释放。
     */
    [[nodiscard]] inline auto
    CheckPublishedShutdownOutcome(const std::shared_ptr<App::AppState>& State) noexcept
        -> ShutdownOutcome
    {
        if (!State)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (State->ShutdownFailure)
        {
            return std::unexpected(*State->ShutdownFailure);
        }
        if (const auto ExceptionValue = State->ControlContext->Fatal->Error())
        {
            return std::unexpected(
                State->RecordShutdownFailure(ShutdownOperation::FailureFromException(ExceptionValue)));
        }
        if (State->WorkerFatal.load(std::memory_order_acquire))
        {
            return std::unexpected(
                State->RecordShutdownFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        const auto Outcome = ReadPublishedShutdownOutcome(State);
        if (!Outcome)
        {
            return std::unexpected(State->RecordShutdownFailure(Outcome.error()));
        }
        return Outcome;
    }

    /**
     * @brief 在 ShutdownCoordinator 上发布唯一 typed 结果；不提前停止结果接收 executor。
     * @param State 按值持有协调 strand 和最终 root executor 的运行时。
     * @param Outcome 已按关闭阶段顺序合成的 typed 结果。
     * @return coordinator 操作的真实结果；调用者 continuation 得到结果后再安排 stop fence。
     */
    [[nodiscard]] inline auto PublishShutdownResult(std::shared_ptr<App::AppState> State,
                                                    ShutdownOutcome Outcome)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        try
        {
            co_return co_await Net::co_spawn(State->ShutdownCoordinator,
                                             Detail::PublishOnCoordinator(State, std::move(Outcome)),
                                             Net::use_awaitable);
        }
        catch (...)
        {
            co_return std::unexpected(ShutdownOperation::FailureFromException(std::current_exception()));
        }
    }

    /**
     * @brief 在关闭回执完成后请求停止控制上下文。
     * @param State 可空的运行状态；为空或协程提交失败时进入失败收尾。
     */
    inline auto RequestShutdownContextStop(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        if (!State)
        {
            return;
        }
        try
        {
            Net::co_spawn(State->ShutdownCoordinator, Detail::StopAfterReceipt(State),
                          Net::bind_executor(State->ShutdownCoordinator,
                                             [State](std::exception_ptr ExceptionValue) noexcept
                                             { Detail::OnStopFenceComplete(State, ExceptionValue); }));
        }
        catch (...)
        {
            State->ControlContext->Fatal->Publish(std::current_exception());
            State->Io.stop();
            State->StopCompleted.store(true, std::memory_order_release);
        }
    }

    namespace Detail
    {

        /**
         * @brief 将逃逸 shutdown 异常在 coordinator 上发布为真实 typed failure。
         * @param State 按值持有的运行时；不能为空。
         * @param ExceptionValue 按值接收的逃逸异常。
         * @return 等待首因记录及必要失败发布结束后返回。
         */
        [[nodiscard]] inline auto
        PublishEscapedDriverFailure(std::shared_ptr<App::AppState> State,
                                    std::exception_ptr ExceptionValue)
            -> Net::awaitable<void>
        {
            const auto Cause = RecordCoordinatorException(State, ExceptionValue);
            if (State->ShutdownResultStatus.load(std::memory_order_acquire) != ShutdownResultStage::Published)
            {
                (void)co_await PublishOnCoordinator(State, std::unexpected(Cause));
            }
            co_return;
        }

        /**
         * @brief 处理 escape-failure 发布完成并继续关闭 context。
         * @param State 同步借用的运行时；不能为空。
         * @param ExceptionValue 按值接收的发布协程异常；可空。
         */
        inline auto OnEscapedDriverFailurePublished(const std::shared_ptr<App::AppState>& State,
                                                    const std::exception_ptr ExceptionValue) noexcept
            -> void
        {
            if (ExceptionValue)
            {
                OnStopFenceComplete(State, ExceptionValue);
                return;
            }
            RequestShutdownContextStop(State);
        }

    } // namespace Detail

    /**
     * @brief 处理关闭驱动协程的退栈结果。
     * @param State 可空的运行状态；为空时忽略。
     * @param ExceptionValue 驱动协程异常；为空时请求停止控制上下文。
     */
    inline auto OnShutdownDriverComplete(const std::shared_ptr<App::AppState>& State,
                                         const std::exception_ptr ExceptionValue) noexcept
        -> void
    {
        if (!State)
        {
            return;
        }
        if (!ExceptionValue)
        {
            RequestShutdownContextStop(State);
            return;
        }
        try
        {
            Net::co_spawn(State->ShutdownCoordinator,
                          Detail::PublishEscapedDriverFailure(State, ExceptionValue),
                          Net::bind_executor(
                              State->ShutdownCoordinator, [State](std::exception_ptr FailureValue) noexcept
                              { Detail::OnEscapedDriverFailurePublished(State, FailureValue); }));
        }
        catch (...)
        {
            State->ControlContext->Fatal->Publish(std::current_exception());
            State->Io.stop();
            State->StopCompleted.store(true, std::memory_order_release);
        }
    }

} // namespace Prism::Application::Shutdown
