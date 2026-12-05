#pragma once

/**
 * @file TopoEgress.hpp
 * @brief 真实 Mux root 共享 control 与 lane-affine egress 拓扑实验设施。
 * @details 提供路径和执行域观察。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include <Prism/Transport/ActOwner.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "RootFix.hpp"
#include "MatrixCtrl.hpp"
#include "RootMetric.hpp"

#include "TopoModes.hpp"

#include "PathObs.hpp"
#include "PinCore.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 配置真实根会话测试的出站拓扑和执行器。 */
    struct TopologyEgressOptions final
    {
        /** @brief 拓扑 lane 对应的真实根测试状态。 */
        std::weak_ptr<RootState> State;
        /** @brief 本场景选择的执行器拓扑分支。 */
        EgressTopologyArm Arm{EgressTopologyArm::SharedControl};
        /** @brief ProductionControl 分支使用的控制执行器。 */
        Net::any_io_executor ControlExecutor;
        /** @brief 接收连接和路径计数的共享观察状态。 */
        std::shared_ptr<EgressPathObservation> Observation;
        /** @brief 是否允许包装层报告直接读取快照。 */
        bool AllowDirect{false};
    };

    /** @brief 保存出站连接测试的执行器、目标和观察状态。 */
    struct TopologyConnectInput final
    {
        /** @brief 本次 socket 连接使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 要连接的目标主机和端口。 */
        Prism::Network::Target Target;
        /** @brief 接收路径计数的共享观察状态。 */
        std::shared_ptr<EgressPathObservation> Observation;
        /** @brief 是否允许包装层报告直接读取快照。 */
        bool AllowDirect{false};
    };

    /** @brief 按测试拓扑提供真实根会话的流出站。 */
    class TopoEgress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 按给定拓扑选项创建真实出站。
         * @param Options 根状态、拓扑分支、执行器和路径观察。
         */
        explicit TopoEgress(TopologyEgressOptions Options)
            : State_(std::move(Options.State)), Arm_(Options.Arm),
              ControlExecutor_(std::move(Options.ControlExecutor)),
              Observation_(std::move(Options.Observation)), AllowDirect_(Options.AllowDirect)
        {
        }

        /**
         * @brief 按选定拓扑连接目标并返回带观察的载体。
         * @param Target 要连接的目标主机和端口。
         * @return 等待连接结束；成功返回观察包装载体，失败返回首个故障。
         */
        inline auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>> override
        {
            const auto State = State_.lock();
            if (!State)
            {
                co_return std::unexpected(Prism::Fault::Failure{Code::Canceled});
            }
            ++State->Dials;
            Observation_->ConnectCalls.fetch_add(1U, std::memory_order_acq_rel);
            const auto Caller = co_await Net::this_coro::executor;
            if (Arm_ == EgressTopologyArm::ProductionControl)
            {
                Prism::Network::DialEgress Production({ControlExecutor_, {}, std::chrono::seconds(10)});
                auto Connected = co_await Production.Connect(std::move(Target));
                if (!Connected)
                {
                    co_return Connected;
                }
                if ((*Connected)->Executor() == Caller)
                {
                    Observation_->SocketExecutorMatches.fetch_add(1U, std::memory_order_acq_rel);
                }
                co_return Prism::SharedIoCarrier{
                    std::make_shared<OpaquePumpTransport>(std::move(*Connected), Observation_, true)};
            }
            const auto SocketExecutor =
                SelectTopologyExecutor(Arm_, ControlExecutor_, Caller);
            const auto Input = TopologyConnectInput{SocketExecutor, Target, Observation_, AllowDirect_};
            std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure> Connected;
            if (Arm_ == EgressTopologyArm::SharedControl)
            {
                Connected = co_await Net::co_spawn(
                    SocketExecutor, ConnectTransport(Input), Net::use_awaitable);
            }
            else
            {
                Connected = co_await ConnectTransport(Input);
            }
            if (Connected && (*Connected)->Executor() == SocketExecutor)
            {
                Observation_->SocketExecutorMatches.fetch_add(1U, std::memory_order_acq_rel);
            }
            co_return Connected;
        }

    private:
        /**
         * @brief 在指定执行器连接目标并包装可靠载体。
         * @param Input 执行器、目标、观察状态和 direct 开关。
         * @return 等待连接结束；成功返回包装载体，连接错误返回 Unreachable。
         */
        [[nodiscard]] static auto ConnectTransport(TopologyConnectInput Input)
            -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
        {
            Tcp::socket Socket(Input.Executor);
            boost::system::error_code Error;
            co_await Socket.async_connect(
                Tcp::endpoint(*Prism::Network::IpAddress(Input.Target.Host), Input.Target.Port),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Code::Unreachable, static_cast<std::error_code>(Error)});
            }
            auto Leaf =
                Prism::SharedIoCarrier{std::make_shared<Prism::Transport::Reliable>(std::move(Socket))};
            co_return Prism::SharedIoCarrier{std::make_shared<OpaquePumpTransport>(std::move(Leaf),
                std::move(Input.Observation), Input.AllowDirect)};
        }

        /** @brief 拓扑 lane 对应的真实根测试状态。 */
        std::weak_ptr<RootState> State_;
        /** @brief 当前出站使用的执行器拓扑分支。 */
        EgressTopologyArm Arm_;
        /** @brief ProductionControl 分支使用的控制执行器。 */
        Net::any_io_executor ControlExecutor_;
        /** @brief 接收连接和路径计数的共享观察状态。 */
        std::shared_ptr<EgressPathObservation> Observation_;
        /** @brief 是否允许包装层报告直接读取快照。 */
        bool AllowDirect_{false};
    };

    /**
     * @brief 创建拓扑实验的根状态和路径观察。
     * @param Arm 要测试的执行器拓扑分支。
     * @param LaneExecutor lane 状态使用的执行器。
     * @param ControlExecutor 共享或生产控制分支使用的执行器。
     * @return 成功时返回根状态和路径观察；模式或绑定无效时返回两个空指针。
     */
    [[nodiscard]] inline auto MakeEgressTopologyState(const EgressTopologyArm Arm,
        const Net::any_io_executor LaneExecutor, const Net::any_io_executor ControlExecutor)
        -> std::pair<std::shared_ptr<RootState>, std::shared_ptr<EgressPathObservation>>
    {
        const auto Mode = TopologyMuxMode();
        if (!Mode)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=invalid-mode\n");
            return {};
        }
        auto State = MakeRealRootState(*Mode, LaneExecutor);
        if (!State)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=real-root-state-empty\n");
            return {};
        }
        auto Observation = std::make_shared<EgressPathObservation>();
        const auto Wire = TopologyMuxWire(*Mode);
        if (Wire == Prism::Mux::Mode::Auto)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=wire-auto\n");
            return {};
        }
        State->Harness->Binding =
            std::make_shared<Prism::Mux::RootBind>(Prism::Mux::RootOpts{.Wire = Wire,
                .Services = {.Egress = std::make_shared<TopoEgress>(
                                 TopologyEgressOptions{.State = State,
                                     .Arm = Arm,
                                     .ControlExecutor = ControlExecutor,
                                     .Observation = Observation,
                                     .AllowDirect = Arm == EgressTopologyArm::LaneAffineDirect}),
                    .Bytes = State->Harness->Bytes},
                .GenerationUseState = State->Harness->UseState,
                .Observe = [WeakState = std::weak_ptr<RootState>(State)](Prism::Mux::ChildReport Report)
                {
                    if (const auto Owner = WeakState.lock())
                    {
                        Owner->Harness->Reports.push_back(std::move(Report));
                    }
                }});
        State->Harness->Factory = State->Harness->Provider->WithIngress({.Mux = State->Harness->Binding});
        if (!State->Harness->Factory)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=with-ingress-empty\n");
            return {};
        }
        return {std::move(State), std::move(Observation)};
    }

} // namespace Prism::Testing::MuxRealRoot
