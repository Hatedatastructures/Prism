/**
 * @file TopoModes.hpp
 * @brief Mux 出站拓扑实验的模式选择。
 */
#pragma once

#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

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

#include "../Cause/MatrixCtrl.hpp"
#include "../Root/RootFix.hpp"
#include "../Root/RootMetric.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 当前实验要比较的 outbound socket 执行域。 */
    enum class EgressTopologyArm : std::uint8_t
    {
        /** @brief 在共享控制执行器上发起出站连接。 */
        SharedControl,
        /** @brief 在调用方执行器上发起出站连接。 */
        LaneAffine,
        /** @brief 在调用方执行器上发起连接并允许直接路径。 */
        LaneAffineDirect,
        /** @brief 使用生产出站连接器和控制执行器。 */
        ProductionControl,
    };

    /**
     * @brief 按拓扑分支选择 socket 执行器。
     * @param Arm 当前拓扑实验分支。
     * @param SharedControl 共享控制执行器。
     * @param Caller 调用方执行器。
     * @return 共享控制分支返回 control 执行器，其余返回调用方执行器。
     */
    [[nodiscard]] inline auto SelectTopologyExecutor(const EgressTopologyArm Arm,
        const Net::any_io_executor& SharedControl, const Net::any_io_executor& Caller)
        -> Net::any_io_executor
    {
        if (Arm == EgressTopologyArm::SharedControl)
        {
            return SharedControl;
        }
        return Caller;
    }

    /**
     * @brief 从环境变量解析拓扑实验使用的 Mux 协议。
     * @return 未设置或为空时返回 Smux；已知名称返回对应模式，其余返回空值。
     */
    [[nodiscard]] inline auto TopologyMuxMode() noexcept
        -> std::optional<RealRootMode>
    {
        const auto* Value = std::getenv("PRISM_MUX_EGRESS_TOPOLOGY_MODE");
        if (Value == nullptr || *Value == '\0')
        {
            return RealRootMode::Smux;
        }
        const std::string_view Name(Value);
        if (Name == "smux")
        {
            return RealRootMode::Smux;
        }
        if (Name == "yamux")
        {
            return RealRootMode::Yamux;
        }
        if (Name == "h2mux")
        {
            return RealRootMode::H2Mux;
        }
        return std::nullopt;
    }

    /**
     * @brief 将测试拓扑模式转换为 Mux wire 模式。
     * @param Mode 要转换的真实根会话测试模式。
     * @return 对应的 wire 模式；未知枚举值返回 Auto。
     */
    [[nodiscard]] inline auto TopologyMuxWire(const RealRootMode Mode) noexcept
        -> Prism::Mux::Mode
    {
        switch (Mode)
        {
        case RealRootMode::Smux:
            return Prism::Mux::Mode::Smux;
        case RealRootMode::Yamux:
            return Prism::Mux::Mode::Yamux;
        case RealRootMode::H2Mux:
            return Prism::Mux::Mode::H2Mux;
        }
        return Prism::Mux::Mode::Auto;
    }
} // namespace Prism::Testing::MuxRealRoot
