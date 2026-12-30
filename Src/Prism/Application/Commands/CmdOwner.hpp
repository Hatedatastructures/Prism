/**
 * @file CmdOwner.hpp
 * @brief 管理 scoped command 的执行 owner 与终态发布。
 */
#pragma once

#include <Prism/Application/Admin/Http/Router.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Commands/Telemetry/Producer.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/State.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/system/system_error.hpp>

#include <chrono>
#include <exception>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Application::CommandOperationOwner
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief 应用运行状态的共享 owner 类型。 */
    using RuntimeState = Prism::Application::App::AppState;
    /** @brief scoped 命令真实操作的 typed 停机结果。 */
    using ShutdownOutcome = Prism::Application::Shutdown::ShutdownOutcome;
    /** @brief scoped 命令使用的绝对停机期限。 */
    using ShutdownDeadline = Prism::Application::Shutdown::ShutdownDeadline;

    /**
     * @brief 将异常转换为命令执行 failure。
     * @param Error 按值接收的异常；空值表示没有异常。
     * @return system error 保留原生 cause；空值返回 GenericError；其它异常返回 IoError。
     */
    [[nodiscard]] inline auto FailureFromException(const std::exception_ptr Error) noexcept
        -> Prism::Fault::Failure
    {
        if (!Error)
        {
            return {Prism::Fault::Code::GenericError};
        }
        try
        {
            std::rethrow_exception(Error);
        }
        catch (const std::system_error& Native)
        {
            return Prism::Fault::FromNative(Native.code());
        }
        catch (const boost::system::system_error& Native)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Native.code()));
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
    }

    /** @brief 一次异步命令接受响应与终态共享的固定身份。 */
    struct ScopedCommandRequest final
    {
        /** @brief 命令执行与生命周期所依赖的应用运行状态。 */
        std::shared_ptr<RuntimeState> State;
        /** @brief 接收最终命令结果并通知等待者的完成端。 */
        Prism::Operations::OperationCompletion Completion;
        /** @brief 客户端命令关联 ID。 */
        Prism::RequestId Correlation{};
        /** @brief 命令真实操作使用的绝对停机期限。 */
        ShutdownDeadline Deadline;
        /** @brief 附加到接受响应和终态结果的命令目标。 */
        const Prism::Operations::CommandTargetScope Target;
        /** @brief 按值移交给 ShutdownCoordinator 的真实命令协程。 */
        Net::awaitable<ShutdownOutcome> Operation;
        /** @brief 命令目标的 generation；零值表示提交时读取当前快照。 */
        Prism::GenerationId ResultGeneration{};
        /** @brief 向受理和终态事件传递的进程操作种类。 */
        Prism::Statistics::ProcessAction Action{Prism::Statistics::ProcessAction::None};
    };

    /** @brief 保活真实完成所需应用、Router、executor 和目标身份直到终态提交结束。 */
    struct CmdOwner final
    {
        /**
         * @brief 从预登记请求捕获终态提交所需的共享 owner 和固定身份。
         * @param Request 仅构造期间借用并在请求有效时完成预登记的请求。
         * @param EventIdentityValue 按值接收并保存的固定事件身份。
         */
        CmdOwner(const ScopedCommandRequest& Request,
            Prism::Application::OperationsEventProducer::Identity EventIdentityValue)
            : RuntimePin(Request.State), ContextPin(Request.State->ControlContext),
              ControllerPin(Request.State->ManagementController), Completion(Request.Completion),
              EventIdentity(std::move(EventIdentityValue)), Deadline(Request.Deadline)
        {
        }

        /** @brief 作用域结束时向运行时注销当前在途命令。 */
        struct ActiveGuard final
        {
            /** @brief 登记命令的应用运行状态。 */
            std::shared_ptr<RuntimeState> State;
            /** @brief 本次命令关联的取消信号。 */
            std::shared_ptr<Net::cancellation_signal> CancelSignal;

            /** @brief 析构时释放命令计数并触发排空通知。 */
            ~ActiveGuard() noexcept
            {
                if (State && CancelSignal)
                {
                    State->LeaveScopedCommand(CancelSignal);
                }
            }
        };

        /** @brief 终态提交完成前保活的应用运行状态。 */
        std::shared_ptr<RuntimeState> RuntimePin;
        /** @brief 终态提交期间保活的 executor 控制上下文。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> ContextPin;
        /** @brief 终态提交期间保活的 Management Controller。 */
        std::shared_ptr<Prism::Operations::Controller> ControllerPin;
        /** @brief 接收终态命令结果并通知等待者的完成端。 */
        Prism::Operations::OperationCompletion Completion;
        /** @brief Accepted 与 Terminal 事件共用的固定身份。 */
        Prism::Application::OperationsEventProducer::Identity EventIdentity;
        /** @brief 判断真实操作是否在期限内完成的绝对期限。 */
        ShutdownDeadline Deadline;
    };

    /**
     * @brief 从一次预登记命令构造固定事件身份。
     * @param Request 借用的已预登记命令请求。
     * @return 含 Process、generation、completion、correlation 和 target 的身份。
     * @details 无目标 generation 时读取当前快照。
     */
    [[nodiscard]] inline auto MakeEventIdentity(const ScopedCommandRequest& Request)
        -> Prism::Application::OperationsEventProducer::Identity
    {
        auto Generation = Request.ResultGeneration;
        if (!Generation)
        {
            const auto Snapshot = Request.State->ActiveGenerationSnapshot();
            if (Snapshot)
            {
                Generation = Snapshot->Id();
            }
        }
        return Prism::Application::OperationsEventProducer::Identity{Request.State->Process->Id(), Generation,
            Request.Completion.Id(), Request.Correlation, Request.Target, Request.Action};
    }

    /**
     * @brief 记录终态发布失败并交给唯一进程停机 owner。
     * @param Owner 借用并保活发布所需运行状态的命令 owner。
     * @param Cause 首个终态发布或等待者通知失败。
     */
    inline auto RecordTerminalPublicationFailure(const std::shared_ptr<CmdOwner>& Owner,
        const Prism::Fault::Failure Cause) noexcept
        -> void
    {
        (void)Owner->RuntimePin->RecordShutdownFailure(Cause);
        Owner->RuntimePin->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
        Prism::Application::Shutdown::ScheduleShutdown(Owner->RuntimePin);
    }

    /**
     * @brief 保有命令 owner 直至实际操作退栈并尝试提交终态。
     * @param Owner 按值保活的命令及运行时 owner。
     * @param Operation 按值接收的实际命令。
     * @return 等待实际操作退出及终态提交尝试；达到期限后的成功映射为 Timeout，原有失败保留其原因。
     */
    [[nodiscard]] inline auto RunScopedCommandOperation(std::shared_ptr<CmdOwner> Owner,
        std::shared_ptr<Net::cancellation_signal> CancelSignal, Net::awaitable<ShutdownOutcome> Operation)
        -> Net::awaitable<void>
    {
        const CmdOwner::ActiveGuard Active{Owner->RuntimePin, std::move(CancelSignal)};
        Prism::Application::OperationsEventProducer::Append(Owner->RuntimePin,
            Prism::Application::OperationsEventProducer::MakeAccepted(Owner->EventIdentity));
        ShutdownOutcome Outcome;
        try
        {
            Outcome = co_await std::move(Operation);
        }
        catch (...)
        {
            Outcome = std::unexpected(FailureFromException(std::current_exception()));
        }
        const auto CompletedAt = std::chrono::steady_clock::now();
        if (Outcome && CompletedAt >= Owner->Deadline)
        {
            Outcome = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                std::make_error_code(std::errc::timed_out)});
        }

        try
        {
            Prism::Operations::CommandResult Terminal;
            if (Outcome)
            {
                Terminal = Prism::Operations::CommandResult::Completed(Owner->EventIdentity.Correlation, {},
                    Owner->EventIdentity.Generation);
            }
            else
            {
                Terminal = Prism::Operations::CommandResult::FromFailure(Owner->EventIdentity.Correlation,
                    Outcome.error());
            }
            Prism::Operations::ApplyCommandTarget(Terminal, Owner->EventIdentity.Target);
            const auto Published = co_await Owner->Completion.CompleteAsync(std::move(Terminal));
            if (!Published)
            {
                RecordTerminalPublicationFailure(Owner, Published.error());
                co_return;
            }
            if (Published->WaiterSignalFailure.Failed())
            {
                RecordTerminalPublicationFailure(Owner, Published->WaiterSignalFailure);
            }
        }
        catch (...)
        {
            RecordTerminalPublicationFailure(Owner, FailureFromException(std::current_exception()));
            co_return;
        }

        Prism::Application::OperationsEventProducer::Append(Owner->RuntimePin,
            Prism::Application::OperationsEventProducer::MakeTerminal(Owner->EventIdentity,
                static_cast<bool>(Outcome)));
        co_return;
    }

    /**
     * @brief 提交已预登记的 scoped operation；提交失败不产生 Accepted 事件。
     * @param Request 已预登记的身份、期限和 target，以及按值移交到 ShutdownCoordinator 的命令 awaitable。
     * @return 提交成功返回 Accepted，不代表业务资源已退栈；其他情况返回带原 target 的非 Accepted 结果。
     * @note 本函数在调用者的 control executor 同步提交；取消与传输关闭仍由 Request.Operation 的真实 owner 执行。
     */
    [[nodiscard]] inline auto StartScopedCommand(ScopedCommandRequest Request)
        -> Prism::Operations::CommandResult
    {
        if (!Request.State || !Request.State->Process || !Request.State->ManagementController)
        {
            auto Result = Prism::Operations::CommandResult::Blocked(Request.Correlation,
                Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Prism::Operations::ApplyCommandTarget(Result, Request.Target);
            return Result;
        }

        auto CancelSignal = std::make_shared<Net::cancellation_signal>();
        if (!Request.State->TryEnterScopedCommand(CancelSignal))
        {
            auto Result = Prism::Operations::CommandResult::Blocked(Request.Correlation,
                Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Prism::Operations::ApplyCommandTarget(Result, Request.Target);
            return Result;
        }
        try
        {
            auto Owner = std::make_shared<CmdOwner>(Request, MakeEventIdentity(Request));
            auto Slot = CancelSignal->slot();
            Net::co_spawn(Request.State->ShutdownCoordinator,
                RunScopedCommandOperation(Owner, CancelSignal, std::move(Request.Operation)),
                Net::bind_cancellation_slot(Slot,
                    [Owner](std::exception_ptr Exception) noexcept
                    {
                        if (Exception)
                        {
                            RecordTerminalPublicationFailure(Owner, FailureFromException(Exception));
                        }
                    }));
        }
        catch (...)
        {
            Request.State->LeaveScopedCommand(CancelSignal);
            auto Result = Prism::Operations::CommandResult::FromFailure(Request.Correlation,
                FailureFromException(std::current_exception()));
            Prism::Operations::ApplyCommandTarget(Result, Request.Target);
            return Result;
        }

        auto Result =
            Prism::Operations::CommandResult::Accepted(Request.Correlation, Request.Completion.Id());
        Prism::Operations::ApplyCommandTarget(Result, Request.Target);
        return Result;
    }
} // namespace Prism::Application::CommandOperationOwner
