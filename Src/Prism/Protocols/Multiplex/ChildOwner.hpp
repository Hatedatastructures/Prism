/**
 * @file ChildOwner.hpp
 * @brief Mux 子流重置 owner 的模块内构造入口。
 */
#pragma once

#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/Task/State.hpp>

#include <memory>

namespace Prism::Mux::Detail
{
    /**
     * @brief 创建持有任务句柄的子流重置所有者。
     * @param Task 按值移交的子流任务句柄。
     * @param ControlFailure 共享的控制失败状态。
     * @param Scope 限定重置目标的请求作用域。
     * @return 新建重置所有者的共享指针。
     */
    [[nodiscard]] auto CreateStreamResetTaskOwner(Prism::Lifecycle::TaskHandle Task,
        std::shared_ptr<Prism::Fault::FailState> ControlFailure,
        Prism::Contract::Ingress::StreamResetRequest Scope)
        -> std::shared_ptr<Prism::Contract::Ingress::StreamResetOwner>;
} // namespace Prism::Mux::Detail
