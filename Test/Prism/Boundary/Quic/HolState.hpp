/** @file HolState.hpp @brief QUIC 接收队头阻塞测试的结果和夹具状态。 */
#pragma once

#include <Prism/Boundary/Datagram/Listener.hpp>

#include <boost/asio/buffer.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>

#include <boost/asio/redirect_error.hpp>

#include <boost/asio/steady_timer.hpp>

#include <boost/asio/strand.hpp>

#include <boost/asio/this_coro.hpp>

#include <boost/asio/use_awaitable.hpp>

#include <gtest/gtest.h>

#include <algorithm>

#include <array>

#include <atomic>

#include <chrono>

#include <cstddef>

#include <cstdint>

#include <cstring>

#include <exception>

#include <future>

#include <memory>

#include <span>

#include <system_error>

#include <thread>

#include <tuple>

#include <utility>

#include "HolHelp.hpp"


namespace
{
    using boost::asio::experimental::awaitable_operators::operator&&;
    using boost::asio::experimental::awaitable_operators::operator||;
    /** @brief 记录读门控时间及另一连接在释放前后的进展。 */
    struct ScenarioResult final
    {
        /** @brief 本次场景设置的读门控延迟。 */
        std::chrono::milliseconds Hold{0};
        /** @brief 是否在期限内观察到读门控启动。 */
        bool GateStarted{false};
        /** @brief 是否在期限内观察到读门控释放。 */
        bool GateReleased{false};
        /** @brief 连接 B 在门控释放前回显且各进展计数已增加。 */
        bool AdvancedBeforeRelease{false};
        /** @brief 连接 B 的匹配回显是否在门控释放时刻之前到达。 */
        bool EchoBeforeRelease{false};
        /** @brief 门控等待后是否在期限内观察到 A 和 B 均有进展。 */
        bool CompletedAfterGate{false};
        /** @brief 连接 A 的触发数据报是否成功提交。 */
        bool TriggerQueued{false};
    };
    /** @brief 持有队头阻塞场景的监听、连接、路由和事件资源。 */
    struct Harness final
    {
        /** @brief 唤醒场景等待者的共享事件总线。 */
        std::shared_ptr<SignalBus> Events;
        /** @brief 记录各执行域线程标识的共享观察器。 */
        std::shared_ptr<ThreadObservation> Threads;
        /** @brief 控制连接 A 读取时机的共享门控。 */
        std::shared_ptr<AReadGate> Gate;
        /** @brief 分别记录连接 A 和 B 数据包进展的探针。 */
        std::array<std::shared_ptr<PacketProbe>, 2> Probes;
        /** @brief 接收测试数据报的共享监听器。 */
        std::shared_ptr<Boundary::DatagramListener> Listener;
        /** @brief 接纳和路由 QUIC 连接的共享注册表。 */
        std::shared_ptr<Boundary::QuicReg> Registry;
        /** @brief 将边界数据报分派给注册表的共享分派器。 */
        std::shared_ptr<Boundary::DgramDisp> Dispatcher;
        /** @brief 供监听器使用的数据报分类器。 */
        std::shared_ptr<Boundary::DatagramClassifier> Classifier;
        /** @brief 创建并记录 A、B 对应服务端连接的测试工厂。 */
        std::shared_ptr<HolFactory> Factory;
        /** @brief 连接 A 的共享客户端。 */
        std::shared_ptr<Quic::Client> AClient;
        /** @brief 连接 B 的共享客户端。 */
        std::shared_ptr<Quic::Client> BClient;
        /** @brief 连接 A 服务端 owner 使用的执行器。 */
        Net::any_io_executor AOwner;
        /** @brief 连接 B 服务端 owner 使用的执行器。 */
        Net::any_io_executor BOwner;
        /** @brief 连接 A 服务端协议任务使用的执行器。 */
        Net::any_io_executor AProtocol;
        /** @brief 连接 B 服务端协议任务使用的执行器。 */
        Net::any_io_executor BProtocol;
        /** @brief 连接 A 客户端使用的执行器。 */
        Net::any_io_executor AClientExecutor;
        /** @brief 连接 B 客户端使用的执行器。 */
        Net::any_io_executor BClientExecutor;
        /** @brief 监听和注册表控制操作使用的执行器。 */
        Net::any_io_executor ControlExecutor;
        /** @brief 连接 A 客户端的数据报提供者。 */
        Quic::SharedDatagramProvider AClientDatagram;
        /** @brief 连接 B 客户端的数据报提供者。 */
        Quic::SharedDatagramProvider BClientDatagram;
        /** @brief 匹配到的连接 B 回显次数。 */
        std::atomic<std::uint64_t> EchoCount{0};
        /** @brief 是否已启动连接 B 的服务端回显协程。 */
        bool EchoLoopStarted{false};
        /** @brief 连接 B 的服务端回显协程是否已结束。 */
        std::atomic<bool> EchoLoopDone{false};
        /** @brief 连接 B 的服务端回显协程是否以异常结束。 */
        std::atomic<bool> EchoLoopFailed{false};
    };
} // namespace
