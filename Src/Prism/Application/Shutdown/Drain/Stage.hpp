/**
 * @file Stage.hpp
 * @brief 依序排空 Prism 应用数据面与 worker，并归还其各自持有的资源。
 */
#pragma once

#include <Prism/Application/Composition/Provider/Catalog.hpp>
#include <Prism/Application/Shutdown/Coordinator/ProcessDns.hpp>
#include <Prism/Application/Shutdown/Coordinator/RunResource.hpp>
#include <Prism/Application/Shutdown/Drain/BoundOperation.hpp>
#include <Prism/Application/Shutdown/Drain/Gate.hpp>
#include <Prism/Application/Shutdown/Drain/GenerationRetirement.hpp>
#include <Prism/Application/Shutdown/Failure.hpp>
#include <Prism/Application/Shutdown/Types.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Storage/Lifecycle.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Application::Shutdown
{
    /** @brief 应用 shutdown 阶段实现使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;

    /**
     * @brief 等待旧 TCP owner 后依次关闭 listener 与共享 TCP 资源。
     * @param State 持有 listener、共享资源和 owner drain 槽位的应用状态。
     * @param Retry 等待旧 owner 期间持续重试关闭存储的对象。
     * @return 全部 owner 完成时成功；否则返回首个主体或重试失败。
     */
    [[nodiscard]] inline auto DrainTcpListeners(std::shared_ptr<App::AppState> State,
        std::shared_ptr<TcpClosingRetry> Retry)
        -> Net::awaitable<ShutdownOutcome>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        OwnerDrainAttempt Attempt(State->TcpOwnerDrainRunning);
        const TcpClosingRetryGuard RetryGuard{Retry};
        Retry->Start();
        if (!Attempt)
        {
            const auto Acquired = co_await WaitForTcpOwner(Attempt, Retry);
            if (!Acquired)
                co_return std::unexpected(Acquired.error());
        }
        const auto Resources = State->TcpResources;
        std::optional<Prism::Fault::Failure> FirstFailure;
        if (Resources)
        {
            Resources->BeginShutdown();
        }
        for (auto& Owner : State->Listeners)
        {
            if (!Owner)
            {
                continue;
            }
            const auto Result = co_await Owner->Shutdown();
            if (!Result && !FirstFailure)
            {
                FirstFailure = Result.error();
            }
        }
        if (Resources)
        {
            const auto Result = co_await Resources->Shutdown();
            if (!Result && !FirstFailure)
            {
                FirstFailure = Result.error();
            }
        }
        Retry->Stop();
        if (!FirstFailure && Retry->Failure().Failed())
            FirstFailure = Retry->Failure();
        if (FirstFailure)
        {
            co_return std::unexpected(*FirstFailure);
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 保留运行时 provider 槽位并等待其真实排空。
     * @param State 持有 provider owner drain 槽位的应用状态。
     * @return 无 provider 或 drain 成功时成功；槽位占用返回 WouldBlock，失败返回原错误。
     */
    [[nodiscard]] inline auto DrainProviderBindings(std::shared_ptr<App::AppState> State)
        -> Net::awaitable<ShutdownOutcome>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        OwnerDrainAttempt Attempt(State->ProviderOwnerDrainRunning);
        if (!Attempt)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        const auto Owner = State->ProviderBindings;
        if (!Owner)
            co_return ShutdownOutcome{};
        co_return co_await Owner->Drain();
    }

    /**
     * @brief 保留 datagram owner 槽位并确认真实排空。
     * @param State 持有 datagram listener 与 owner drain 槽位的应用状态。
     * @return 无 listener 或已完成排空时成功；槽位占用返回 WouldBlock，未完成为 Blocked。
     */
    [[nodiscard]] inline auto DrainDatagramListener(std::shared_ptr<App::AppState> State)
        -> Net::awaitable<ShutdownOutcome>
    {
        OwnerDrainAttempt Attempt(State->DatagramOwnerDrainRunning);
        if (!Attempt)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        if (!State->DatagramListener)
            co_return ShutdownOutcome{};
        const auto Result = co_await State->DatagramListener->Drain();
        if (!Result.Completed)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 保留 TaskRegistry 槽位并返回原始 typed drain 结果。
     * @param State 持有 task registry 与 owner drain 槽位的应用状态。
     * @return 无任务或排空成功时成功；槽位占用返回 WouldBlock，否则返回原 drain 错误。
     */
    [[nodiscard]] inline auto DrainTasks(std::shared_ptr<App::AppState> State)
        -> Net::awaitable<ShutdownOutcome>
    {
        OwnerDrainAttempt Attempt(State->TaskOwnerDrainRunning);
        if (!Attempt)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        const auto Owner = State->Tasks;
        if (!Owner)
            co_return ShutdownOutcome{};
        co_return co_await Owner->Drain();
    }

    /**
     * @brief 保持 worker Process owner 并排空 root scope。
     * @param State 提供 worker process 的应用状态；可为空。
     * @param Deadline 本次 shutdown 使用的共享绝对期限。
     * @return worker 真正退栈时成功；缺少状态或 process 时返回 Blocked，否则返回原错误。
     */
    [[nodiscard]] inline auto DrainWorkers(std::shared_ptr<App::AppState> State,
        const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State || !State->Process)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await State->Process->ShutdownWorkers(Deadline);
    }

    /**
     * @brief 在数据报监听所属执行域关闭 QUIC 连接注册表。
     * @param State 应用运行状态，调用期间须保持有效。
     * @return 等待关闭结束；成功返回空值，失败返回错误。
     */
    [[nodiscard]] inline auto CloseQuicRegistryOnOwnerExecutor(const std::shared_ptr<App::AppState>& State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (State->DatagramListener && State->DatagramListener->SharedSocket())
        {
            const auto Registry = State->QuicConnectionRegistry;
            const auto ListenerExecutor = State->DatagramListener->SharedSocket()->get_executor();
            co_return co_await Net::co_spawn(
                ListenerExecutor,
                [Registry]() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
                {
                    co_return Registry->Close();
                },
                Net::use_awaitable);
        }
        co_return State->QuicConnectionRegistry->Close();
    }

    /**
     * @brief 按 owner 顺序排空 listener、provider、datagram 与 task。
     * @param State 持有阶段 owner 和 control IoContextOwner 的运行时。
     * @param Deadline 本次 shutdown 全阶段共享的绝对截止时间。
     * @return 全部 owner 真实完成时成功；失败返回首因，超时发出的取消请求不代表完成。
     * @details 不触碰 Operations 管理入口。
     */
    [[nodiscard]] inline auto DrainApplicationOwners(std::shared_ptr<App::AppState> State,
        const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        auto FirstFailure = std::optional<Prism::Fault::Failure>{};
        auto DatagramDrainSucceeded = !State->DatagramListener;
        if (State->QuicConnectionRegistry)
        {
            State->QuicConnectionRegistry->StopAdmission();
        }
        const auto ActiveGeneration = State->ActiveGenerationSnapshot();
        std::shared_ptr<Prism::Composition::Provider::BoundCatalog> ActiveProviders;
        if (ActiveGeneration)
        {
            ActiveProviders = ActiveGeneration->Services.Providers;
        }
        if (State->ProviderBindings && State->ProviderBindings != ActiveProviders)
        {
            State->ProviderBindings->Close();
        }
        if (!State->Listeners.empty() || State->TcpResources)
        {
            for (auto& Listener : State->Listeners)
            {
                if (Listener)
                {
                    Listener->Stop();
                }
            }
            if (State->TcpResources)
            {
                State->TcpResources->BeginShutdown();
            }
            auto Retry = std::make_shared<TcpClosingRetry>(State, Deadline);
            auto Operation = DrainTcpListeners(State, Retry);
            const auto Result = co_await ShutdownOperation::Await(
                ShutdownOperation::Request{State, Deadline, std::move(Operation)});
            Retry->Stop();
            if (!Result.Completed || !Result.Outcome)
            {
                auto Cause = ShutdownOperation::FailureFromReceipt(Result);
                if (!Result.Completed && Retry->Failure().Failed())
                    Cause = Retry->Failure();
                if (!FirstFailure)
                    FirstFailure = Cause;
            }
        }
        if (State->DatagramListener)
        {
            State->DatagramListener->Stop(Prism::Boundary::DatagramListener::StopRequest{});
            if (State->QuicPacketGateway)
            {
                State->QuicPacketGateway->Drain();
            }
            auto Operation = DrainDatagramListener(State);
            const auto Result = co_await ShutdownOperation::Await(
                ShutdownOperation::Request{State, Deadline, std::move(Operation)});
            if (!Result.Completed || !Result.Outcome)
            {
                const auto Cause = ShutdownOperation::FailureFromReceipt(Result);
                if (!FirstFailure)
                    FirstFailure = Cause;
            }
            else
            {
                DatagramDrainSucceeded = true;
            }
            if (State->QuicPacketGateway)
            {
                State->QuicPacketGateway->Close();
            }
        }
        if (State->Tasks)
        {
            (void)State->Tasks->Cancel();
            auto Operation = DrainTasks(State);
            const auto Result = co_await ShutdownOperation::Await(
                ShutdownOperation::Request{State, Deadline, std::move(Operation)});
            if (!Result.Completed || !Result.Outcome)
            {
                const auto Cause = ShutdownOperation::FailureFromReceipt(Result);
                if (!FirstFailure)
                    FirstFailure = Cause;
            }
        }
        /** @brief 无活动 generation 时排空唯一 provider slot，超时仍由原运行时持有。 */
        if (State->ProviderBindings && State->ProviderBindings != ActiveProviders)
        {
            auto Operation = DrainProviderBindings(State);
            const auto Result = co_await ShutdownOperation::Await(
                ShutdownOperation::Request{State, Deadline, std::move(Operation)});
            if (!Result.Completed || !Result.Outcome)
            {
                const auto Cause = ShutdownOperation::FailureFromReceipt(Result);
                if (!FirstFailure)
                    FirstFailure = Cause;
            }
        }
        if (State->QuicConnectionRegistry && DatagramDrainSucceeded)
        {
            if (const auto CloseResult = co_await CloseQuicRegistryOnOwnerExecutor(State); !CloseResult)
            {
                if (!FirstFailure)
                    FirstFailure = CloseResult.error();
            }
        }
        if (!FirstFailure)
        {
            const auto Generations = co_await GenerationRetirement::DrainGenerationSnapshots(State, Deadline);
            if (!Generations)
            {
                State->ProtocolDrainFailed.store(true, std::memory_order_release);
                FirstFailure = Generations.error();
            }
        }
        if (FirstFailure)
        {
            co_return std::unexpected(*FirstFailure);
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 记录数据面阶段首因并发布 Failed 进度。
     * @param State 需要更新 shutdown 状态的应用状态。
     * @param Cause 本次数据面失败原因。
     * @return 始终返回记录后的 unexpected 失败。
     */
    inline auto FailDataPlaneShutdown(const std::shared_ptr<App::AppState>& State,
        const Prism::Fault::Failure Cause) noexcept
        -> ShutdownOutcome
    {
        const auto StoredCause = MarkShutdownDrainFailed(State, Cause);
        State->DataPlaneShutdown.store(ShutdownStage::Failed, std::memory_order_release);
        return std::unexpected(StoredCause);
    }

    [[nodiscard]] inline auto DrainStorageAfterRelease(const std::shared_ptr<App::AppState>& State,
        const ShutdownDeadline Deadline)
        -> Net::awaitable<std::optional<Prism::Fault::Failure>>
    {
        const auto Released = Detail::ReleaseRuntimeResources(State);
        if (!Released)
            co_return Released.error();
        auto StorageOperation = StorageLifecycle::Finalize(State);
        const auto Storage = co_await ShutdownOperation::Await(
            ShutdownOperation::Request{State, Deadline, std::move(StorageOperation)});
        if (!Storage.Completed || !Storage.Outcome)
            co_return ShutdownOperation::FailureFromReceipt(Storage);
        co_return std::nullopt;
    }

    /**
     * @brief 完成数据面、worker、DNS 与非管理资源的真实 retirement。
     * @param State 唯一应用 shutdown owner。
     * @param Deadline 与最后 Operations close 共用的 absolute deadline。
     * @return 全部数据面与 worker 真实退栈时成功；运行中返回已记录失败或 WouldBlock，不启动重复 drain。
     * @details 不关闭 Operations 管理入口。
     */
    [[nodiscard]] inline auto DrainApplicationDataPlane(std::shared_ptr<App::AppState> State,
        const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        auto Expected = State->DataPlaneShutdown.load(std::memory_order_acquire);
        for (;;)
        {
            if (Expected == ShutdownStage::Completed)
            {
                if (State->ShutdownFailure)
                    co_return std::unexpected(*State->ShutdownFailure);
                co_return ShutdownOutcome{};
            }
            if (Expected == ShutdownStage::Running)
            {
                co_return std::unexpected(
                    State->ShutdownFailure.value_or(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock}));
            }
            if (State->DataPlaneShutdown.compare_exchange_weak(Expected, ShutdownStage::Running,
                    std::memory_order_acq_rel))
                break;
        }
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Failed)
            State->Phase.store(RuntimePhase::Stopping, std::memory_order_release);
        try
        {
            auto FirstFailure = std::optional<Prism::Fault::Failure>{};
            const auto RecordFirst = [&FirstFailure](const Prism::Fault::Failure Cause)
            {
                if (Cause.Failed() && !FirstFailure)
                    FirstFailure = Cause;
            };
            const auto OwnersDrained = co_await DrainApplicationOwners(State, Deadline);
            if (!OwnersDrained)
                RecordFirst(OwnersDrained.error());
            try
            {
                State->ClosingResources->Retry();
            }
            catch (...)
            {
                RecordFirst(ShutdownOperation::FailureFromException(std::current_exception()));
            }
            co_await Net::post(State->Io.get_executor(), Net::use_awaitable);
            if (State->Process && !State->WorkersStarted)
                RecordFirst(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            auto WorkersDrained = !State->Process;
            if (State->Process && State->WorkersStarted)
            {
                const auto Result = co_await DrainWorkers(State, Deadline);
                if (!Result)
                    RecordFirst(Result.error());
                else
                    WorkersDrained = true;
            }
            if (WorkersDrained)
                State->WorkerShutdownSucceeded.store(true, std::memory_order_release);
            co_await Net::post(State->Io.get_executor(), Net::use_awaitable);
            State->ClosingResources->Collect();
            const auto DnsDrained = co_await Detail::DrainProcessDnsResolver(State, Deadline);
            if (!DnsDrained)
                RecordFirst(DnsDrained.error());
            const auto QuicRetired =
                !State->QuicConnectionRegistry || State->QuicConnectionRegistry->IsRetired();
            const auto ClosingRetired = !State->ClosingResources->IsSealed() &&
                !State->ClosingResources->HasPendingExcept(State->FailedOwner.get());
            if (!OwnersDrained || !WorkersDrained || !DnsDrained || !QuicRetired || !ClosingRetired)
            {
                RecordFirst(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            else if (const auto StorageError = co_await DrainStorageAfterRelease(State, Deadline))
            {
                RecordFirst(*StorageError);
            }
            if (FirstFailure)
                co_return FailDataPlaneShutdown(State, *FirstFailure);
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            const auto Cause =
                MarkShutdownDrainFailed(State, ShutdownOperation::FailureFromException(ExceptionValue));
            State->DataPlaneShutdown.store(ShutdownStage::Failed, std::memory_order_release);
            State->ControlContext->Fatal->Publish(ExceptionValue);
            co_return std::unexpected(Cause);
        }
        State->DataPlaneShutdown.store(ShutdownStage::Completed, std::memory_order_release);
        if (State->ShutdownFailure)
            co_return std::unexpected(*State->ShutdownFailure);
        co_return ShutdownOutcome{};
    }

} // namespace Prism::Application::Shutdown
