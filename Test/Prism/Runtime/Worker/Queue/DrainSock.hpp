/** @file DrainSock.hpp @brief worker 排空测试的回声接纳状态。 */
#pragma once

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Runtime/Control/AdmissionOwner.hpp>
#include <Prism/Runtime/PostCode.hpp>
#include <Prism/Runtime/Process.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Worker.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include "../../Listener/Lifecycle/ListenHelp.hpp"
#include "../Timing/WorkHelp.hpp"

namespace
{

    using Prism::GenerationId;
    using Prism::ProcessId;
    using Prism::WorkerId;
    using Prism::Runtime::Process;
    using Prism::Runtime::Worker;
    using Prism::Runtime::WorkerDispatchResult;
    using Prism::Runtime::WorkHelp;

    /** @brief 两 worker 回环链路的 executor、上游端口与工厂调用计数。 */
    struct WorkerDrainEchoState final
    {
        /** @brief 测试拨号使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 本地回声服务的端口。 */
        std::uint16_t EchoPort{0};
        /** @brief 两个 worker 各自的会话工厂调用次数。 */
        std::array<std::atomic<std::size_t>, 2> SessionFactories{};
    };

    /** @brief 持有工作线程排空测试的入站请求和回显状态。 */
    struct WorkerDrainAcceptRequest final
    {
        /** @brief 共享的回声服务状态。 */
        std::shared_ptr<WorkerDrainEchoState> State;
        /** @brief 按值接管的入站接纳输入。 */
        Prism::Contract::StreamAcceptInput Input;
    };

    /**
     * @brief 把真实 listener 入站流装配成指向本地回声服务的转发数据面。
     * @param Request 按值接收的入站输入与共享回声状态。
     * @return 等待装配结束并返回转发数据面。
     */
    auto AcceptWorkerDrainEcho(WorkerDrainAcceptRequest Request)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Request.Input.Inbound)};
        Plane.Target.Route = Prism::Network::RouteKind::Forward;
        Plane.Target.Host = *Prism::Network::ParseHost("127.0.0.1");
        Plane.Target.Port = Request.State->EchoPort;
        co_return Plane;
    }
} // namespace
