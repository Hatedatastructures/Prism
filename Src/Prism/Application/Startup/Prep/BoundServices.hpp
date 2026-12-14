/**
 * @file BoundServices.hpp
 * @brief Prism TCP/UDP/QUIC 入口、TLS 和边界服务的冷路径装配。
 */

#pragma once

#include <Prism/Application/App.hpp>
#include <Prism/Application/Assembly/Account.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Startup/Prep/BoundPrepare.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Diagnostic.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Text/Redaction.hpp>
#include <Prism/Network/Boundary/PacketDispatch.hpp>
#include <Prism/Network/Boundary/QuicGateway.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Protocols/Tls/EchPrepare.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Services.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/ssl.h>

#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Application::BoundaryStartup
{

    /** @brief 按准入信息创建指定 listener 会话的工厂。 */
    struct SessionFactoryRunner final
    {
        /** @brief 按 worker 缓存行隔离的不可变 SessionServices 缓存，零跨核争用、零每连接堆分配。 */
        struct ServiceCache final
        {
            static constexpr std::size_t MaxFastWorkers = 64U;

            struct alignas(64) WorkerSlot final
            {
                Prism::Executor::SpinMutex Mutex;
                std::weak_ptr<const RunGenSnap> SnapshotKey;
                Prism::Runtime::SharedSessionServices Services;
            };

            std::array<WorkerSlot, MaxFastWorkers> Slots{};
        };

        /** @brief 会话工厂绑定的 TCP listener 标识。 */
        std::string ListenerId;
        /** @brief 监听配置序号，复用在该监听器的 Worker 服务上。 */
        std::uint64_t IngressSlot{0};
        /** @brief 共享缓存，仅保存弱代次键和不含 RuntimeSnapshotPin 的不可变服务副本。 */
        std::shared_ptr<ServiceCache> Cache{std::make_shared<ServiceCache>()};

        /**
         * @brief 从准入代次快照创建指定 listener 的会话。
         * @param Admission 已预约代次使用的会话准入。
         * @return 成功时返回新会话，准入或所需配置无效时返回故障。
         * @note 构造会话时的异常由监听器映射并报告。
         */
        [[nodiscard]] auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            if (!Admission.Inbound || !Admission.Worker || !Admission.Generation ||
                !Admission.GenerationUseReserved)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto Snapshot = std::dynamic_pointer_cast<const RunGenSnap>(Admission.Generation);
            if (!Snapshot || Snapshot->Id() != Admission.Generation->Id())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            const auto WorkerValue = Admission.Worker.Value();
            if (WorkerValue == 0U || WorkerValue > Snapshot->Services.WorkerSessions.size())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (!Snapshot->Services.UseState)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto WorkerIndex = static_cast<std::size_t>(WorkerValue - 1U);
            Prism::Runtime::SharedSessionServices Services;
            if (Cache && WorkerIndex < ServiceCache::MaxFastWorkers)
            {
                auto& Slot = Cache->Slots[WorkerIndex];
                std::lock_guard Lock(Slot.Mutex);
                if (Slot.SnapshotKey.lock().get() == Snapshot.get())
                {
                    Services = Slot.Services;
                }
            }
            if (!Services)
            {
                const auto& WorkerBase = Snapshot->Services.WorkerSessions[WorkerIndex];
                if (!WorkerBase.ListenerProfiles)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                const auto Profile = WorkerBase.ListenerProfiles->Entries.find(ListenerId);
                if (Profile == WorkerBase.ListenerProfiles->Entries.end() || !Profile->second.Profile ||
                    !Profile->second.ResolveCandidate)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                auto Built = std::make_shared<Prism::Runtime::SessionServices>(WorkerBase);
                Built->IngressSlot = IngressSlot;
            Built->Profile = Profile->second.Profile;
                Built->ResolveCandidate = Profile->second.ResolveCandidate;
                Built->Generation = Snapshot->Generation;
                // RuntimeSnapshotPin 改由 SessionOptions 单独持有，避免缓存强引用阻塞代次退休。
                Services = Built;
                if (Cache && WorkerIndex < ServiceCache::MaxFastWorkers)
                {
                    auto& Slot = Cache->Slots[WorkerIndex];
                    std::lock_guard Lock(Slot.Mutex);
                    Slot.SnapshotKey = Snapshot;
                    Slot.Services = Built;
                }
            }
            return std::make_shared<Prism::Runtime::Session>(Prism::Runtime::SessionOptions{
                std::move(Services), {}, std::move(Admission.SourceIp), Snapshot,
                std::move(Admission.SourceAddress)});
        }
    };

    /**
     * @brief 创建绑定指定 TCP listener 标识的会话工厂。
     * @param ListenerId 创建会话时使用的 listener 标识。
     * @param IngressSlot 从 1 开始的 TCP 监听序号。
     * @return 按值持有该标识的会话工厂。
     */
    [[nodiscard]] inline auto MakeSessionFactory(std::string ListenerId,
        const std::uint64_t IngressSlot)
        -> Prism::Runtime::TcpListen::SessionFactory
    {
        return SessionFactoryRunner{std::move(ListenerId), IngressSlot};
    }

    /**
     * @brief 为 listener 准入预约当前代次的活动使用。
     * @param Generation 已加载的配置代次。
     * @return 成功时返回活动租约，快照无效或预约不可用时返回故障。
     */
    [[nodiscard]] inline auto AcquireListenerGenerationUse(const Prism::Foundation::GenerationPin& Generation)
        -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>
    {
        const auto Snapshot = std::dynamic_pointer_cast<const RunGenSnap>(Generation);
        if (!Snapshot || !Snapshot->Services.UseState)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        return Snapshot->Services.UseState->Acquire();
    }

    /** @brief 记录流监听器启动是否完成及其失败原因。 */
    struct ListenerStartResult final
    {
        /** @brief 启动协程是否已执行完成回调。 */
        bool Completed{false};
        /** @brief 启动协程抛出的异常；为空表示未抛出。 */
        std::exception_ptr Failure;
        /** @brief 启动协程返回的故障码。 */
        Prism::Fault::Code Code{Prism::Fault::Code::IoError};
    };

    /**
     * @brief 启动指定 TCP listener 并等待启动回调。
     * @param State 非空运行时状态，须包含对应 listener。
     * @param Endpoint listener 绑定的 TCP 端点。
     * @param Index 从零开始的 listener 索引。
     * @return 无异常且未报告故障时成功，否则返回启动错误。
     */
    [[nodiscard]] inline auto StartListener(const std::shared_ptr<App::AppState>& State,
        const Net::ip::tcp::endpoint& Endpoint, const std::size_t Index)
        -> std::expected<void, StartupError>
    {
        if (!State || Index >= State->Listeners.size() || !State->Listeners[Index])
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                "Listeners.Tcp[" + std::to_string(Index) + "]", "TCP listener owner is unavailable"));
        }
        ListenerStartResult Result;
        const bool RunsOnSingleWorker = State->Process && State->Process->Workers().Size() == 1U;
        if (RunsOnSingleWorker)
        {
            auto* OnlyWorker = State->Process->Workers().Find(Prism::WorkerId{1U});
            if (!OnlyWorker)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                    "Listeners.Tcp[" + std::to_string(Index) + "]", "Worker 1 is unavailable"));
            }
            std::promise<void> Done;
            auto Waiter = Done.get_future();
            Net::co_spawn(OnlyWorker->Executor(), State->Listeners[Index]->Start(Endpoint),
                [&Result, &Done](std::exception_ptr Failure, const Prism::Fault::Code Code)
                {
                    Result.Failure = std::move(Failure);
                    Result.Code = Code;
                    Result.Completed = true;
                    Done.set_value();
                });
            Waiter.wait();
        }
        else
        {
            Net::co_spawn(State->Io.get_executor(), State->Listeners[Index]->Start(Endpoint),
                [&Result](std::exception_ptr Failure, const Prism::Fault::Code Code)
                {
                    Result.Failure = std::move(Failure);
                    Result.Code = Code;
                    Result.Completed = true;
                });

            while (!Result.Completed)
            {
                if (State->Io.run_one() == 0U)
                {
                    State->Io.restart();
                }
            }
        }
        if (Result.Failure)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind,
                "Listeners.Tcp[" + std::to_string(Index) + "]",
                "TCP listener startup threw: " + Startup::DescribeException(Result.Failure)));
        }
        if (Prism::Fault::Failed(Result.Code))
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind,
                "Listeners.Tcp[" + std::to_string(Index) + "]", "TCP listener bind/listen failed"));
        }
        return {};
    }

    /** @brief 记录包监听器的启动结果和异常。 */
    struct DatagramListenerStartResult final
    {
        /** @brief 启动协程是否已执行完成回调。 */
        bool Completed{false};
        /** @brief 启动协程抛出的异常；为空表示未抛出。 */
        std::exception_ptr Failure;
        /** @brief UDP listener 返回的启动结果。 */
        Prism::Boundary::DatagramStartResult Result;
    };

    /** @brief 根据当前活动代次分发入站包。 */
    struct ActiveGenerationDatagramDispatcher final
    {
        /** @brief 读取活动代次的弱运行时状态引用。 */
        std::weak_ptr<App::AppState> State;
        /** @brief 共享的边界包分发器。 */
        std::shared_ptr<Prism::Boundary::DatagramDispatch> Dispatcher;

        /**
         * @brief 按当前活动代次分发一个入站包。
         * @param Packet 分发期间借用的边界包。
         */
        auto operator()(const Prism::Boundary::BoundaryPacketView& Packet) const
            -> void
        {
            const auto StateValue = State.lock();
            if (!StateValue)
            {
                return;
            }
            const auto Generation = StateValue->ActiveGenerationSnapshot();
            std::shared_ptr<const Prism::Contract::DatagramSelect> Selection;
            if (Generation)
            {
                Selection = Generation->Services.DatagramSelection;
            }
            Dispatcher->Dispatch(Packet, Selection);
        }

        /**
         * @brief 按当前活动代次分发既有关联的有序包前缀。
         * @param Packets 分发期间借用的包视图。
         * @return 已接管的前缀包数；状态失效或无法接管时返回零。
         */
        [[nodiscard]] auto Batch(std::span<const Prism::Boundary::BoundaryPacketView> Packets) const
            -> std::size_t
        {
            const auto StateValue = State.lock();
            if (!StateValue)
                return 0U;
            const auto Generation = StateValue->ActiveGenerationSnapshot();
            std::shared_ptr<const Prism::Contract::DatagramSelect> Selection;
            if (Generation)
            {
                Selection = Generation->Services.DatagramSelection;
            }
            return Dispatcher->DispatchKnownBatch(Packets, Selection);
        }
    };

    /**
     * @brief 启动 UDP listener 并等待启动回调。
     * @param State 非空运行时状态，须包含 UDP listener 及分发依赖。
     * @param Endpoint listener 绑定的 UDP 端点。
     * @return 无异常且启动成功时返回成功，否则返回启动错误。
     */
    [[nodiscard]] inline auto StartDatagramListener(const std::shared_ptr<App::AppState>& State,
        const Net::ip::udp::endpoint& Endpoint)
        -> std::expected<void, StartupError>
    {
        if (!State->DatagramListener || !State->DatagramClassifier || !State->BoundaryDispatcher)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Listeners.Udp",
                "UDP listener composition is incomplete"));
        }

        DatagramListenerStartResult Result;
        const auto WeakState = std::weak_ptr<App::AppState>(State);
        const ActiveGenerationDatagramDispatcher Handler{WeakState, State->BoundaryDispatcher};
        const auto OnError = [WeakState](const boost::system::error_code Error) noexcept
        {
            if (const auto StateValue = WeakState.lock())
            {
                const auto Message = Prism::Text::RedactSensitiveText(Error.message());
                (void)Prism::Diagnose::Error(StateValue->CurrentProcessContext(), "UdpReceiveFailed Error={}",
                    Message);
            }
        };
        Net::co_spawn(State->Io.get_executor(),
            State->DatagramListener->Start(
                Prism::Boundary::DatagramListener::StartRequest{Endpoint, State->DatagramClassifier, Handler,
                    OnError, [Handler](std::span<const Prism::Boundary::BoundaryPacketView> Packets)
                    { return Handler.Batch(Packets); }}),
            [&Result](std::exception_ptr Failure, Prism::Boundary::DatagramStartResult Started)
            {
                Result.Failure = std::move(Failure);
                Result.Result = std::move(Started);
                Result.Completed = true;
            });

        while (!Result.Completed)
        {
            if (State->Io.run_one() == 0U)
            {
                State->Io.restart();
            }
        }
        if (Result.Failure)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind, "Listeners.Udp[0]",
                "UDP listener startup threw: " + Startup::DescribeException(Result.Failure)));
        }
        if (!Result.Result.Succeeded())
        {
            std::string Message;
            if (Result.Result.Error)
            {
                Message = Result.Result.Error.message();
            }
            else
            {
                Message = "UDP listener bind/listen failed";
            }
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::Bind, "Listeners.Udp[0]", Message));
        }
        return {};
    }

} // namespace Prism::Application::BoundaryStartup
