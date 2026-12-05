/**
 * @file BoundSvc.hpp
 * @brief Prism TCP/UDP/QUIC 入口、TLS 和边界服务的冷路径装配。
 */

#pragma once

#include <Prism/Application/App.hpp>
#include <Prism/Application/Assembly/Account.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Application/Startup/Detail/DiagRun.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Startup/Detail/BoundPrep.hpp>
#include <Prism/Application/RunGenSnap.hpp>
#include <Prism/Application/Startup/Detail/Errors.hpp>
#include <Prism/Boundary/Contract/DgramDisp.hpp>
#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>
#include <Prism/Boundary/Quic/QuicGate.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Protocols/Ech/PrepKeys.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Foundation/Utility/Text/Redaction.hpp>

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
        /** @brief 会话工厂绑定的 TCP listener 标识。 */
        std::string ListenerId;

        /**
         * @brief 从准入代次快照创建指定 listener 的会话。
         * @param Admission 已预约代次使用的会话准入。
         * @return 成功时返回新会话，准入或所需配置无效时返回故障。
         */
        [[nodiscard]] auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            if (!Admission.Inbound || !Admission.Worker || !Admission.Generation ||
                !Admission.GenerationUseReserved)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto Snapshot =
                std::dynamic_pointer_cast<const RunGenSnap>(Admission.Generation);
            if (!Snapshot || Snapshot->Id() != Admission.Generation->Id())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            const auto WorkerValue = Admission.Worker.Value();
            if (WorkerValue == 0U || WorkerValue > Snapshot->Services.WorkerSessions.size())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
            if (!Snapshot->Services.UseState)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            try
            {
                auto Services = std::make_shared<Prism::Runtime::SessionServices>(
                    Snapshot->Services.WorkerSessions[static_cast<std::size_t>(WorkerValue - 1U)]);
                if (!Services->ListenerProfiles)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                const auto Profile = Services->ListenerProfiles->Entries.find(ListenerId);
                if (Profile == Services->ListenerProfiles->Entries.end() || !Profile->second.Profile ||
                    !Profile->second.ResolveCandidate)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                Services->Profile = Profile->second.Profile;
                Services->ResolveCandidate = Profile->second.ResolveCandidate;
                Services->Generation = Snapshot->Generation;
                Services->RuntimeSnapshotPin = Snapshot;
                Prism::Runtime::SessionOptions Options;
                Options.SourceIp = std::move(Admission.SourceIp);
                Options.Services = std::move(Services);
                auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
                return Session;
            }
            catch (...)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }
    };

    /**
     * @brief 创建绑定指定 TCP listener 标识的会话工厂。
     * @param ListenerId 创建会话时使用的 listener 标识。
     * @return 按值持有该标识的会话工厂。
     */
    [[nodiscard]] inline auto MakeSessionFactory(std::string ListenerId)
        -> Prism::Runtime::TcpListen::SessionFactory
    {
        return SessionFactoryRunner{std::move(ListenerId)};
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
                                                             "Listeners.Tcp[" + std::to_string(Index) + "]",
                                                             "TCP listener owner is unavailable"));
        }
        ListenerStartResult Result;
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
        if (Result.Failure)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Bind, "Listeners.Tcp[" + std::to_string(Index) + "]",
                "TCP listener startup threw: " + Startup::DescribeException(Result.Failure)));
        }
        if (Prism::Fault::Failed(Result.Code))
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind,
                                                             "Listeners.Tcp[" + std::to_string(Index) + "]",
                                                             "TCP listener bind/listen failed"));
        }
        return {};
    }

    /** @brief 记录数据报监听器的启动结果和异常。 */
    struct DatagramListenerStartResult final
    {
        /** @brief 启动协程是否已执行完成回调。 */
        bool Completed{false};
        /** @brief 启动协程抛出的异常；为空表示未抛出。 */
        std::exception_ptr Failure;
        /** @brief UDP listener 返回的启动结果。 */
        Prism::Boundary::DatagramStartResult Result;
    };

    /** @brief 根据当前活动代次分发入站数据报。 */
    struct ActiveGenerationDatagramDispatcher final
    {
        /** @brief 读取活动代次的弱运行时状态引用。 */
        std::weak_ptr<App::AppState> State;
        /** @brief 共享的边界数据报分发器。 */
        std::shared_ptr<Prism::Boundary::DgramDisp> Dispatcher;

        /**
         * @brief 按当前活动代次分发一个入站数据报。
         * @param Packet 分发期间借用的边界数据报。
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
            std::shared_ptr<const Prism::Contract::DgramSel> Selection;
            if (Generation)
            {
                Selection = Generation->Services.DatagramSelection;
            }
            Dispatcher->Dispatch(Packet, Selection);
        }

        /**
         * @brief 按当前活动代次分发既有关联的有序数据报前缀。
         * @param Packets 分发期间借用的数据报视图。
         * @return 已接管的前缀包数；状态失效或无法接管时返回零。
         */
        [[nodiscard]] auto Batch(std::span<const Prism::Boundary::BoundaryPacketView> Packets) const
            -> std::size_t
        {
            const auto StateValue = State.lock();
            if (!StateValue)
                return 0U;
            const auto Generation = StateValue->ActiveGenerationSnapshot();
            std::shared_ptr<const Prism::Contract::DgramSel> Selection;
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
                      State->DatagramListener->Start(Prism::Boundary::DatagramListener::StartRequest{
                          Endpoint, State->DatagramClassifier, Handler, OnError,
                          [Handler](std::span<const Prism::Boundary::BoundaryPacketView> Packets)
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
                                                             "UDP listener startup threw: " +
                                                                 Startup::DescribeException(Result.Failure)));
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
