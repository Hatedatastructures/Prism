/**
 * @file Quic.hpp
 * @brief 构造进程级 QUIC CID 和 peer 路由所需的 registry。
 * @details 工厂由每包代次选择提供。
 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>
#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>

#include <memory>
#include <utility>

namespace Prism::Application::Startup::QuicServices
{
    /**
     * @brief 在运行时仍存活时记录一次 QUIC registry 事件。
     * @param WeakRuntime 用于尝试获取应用状态的弱引用。
     * @param Event 按值接收的事件和可选失败信息。
     */
    inline auto WriteRegistryEvent(const std::weak_ptr<App::AppState>& WeakRuntime,
                                   const Prism::Boundary::QuicConnectionRegistryEvent Event)
        -> void
    {
        const auto Owner = WeakRuntime.lock();
        if (!Owner)
        {
            return;
        }
        if (Event.Failure.Failed())
        {
            (void)Prism::Diagnose::Trace(
                Owner->CurrentProcessContext(),
                "QuicRegistryStage Stage={} Accepted={} Connections={} Failure={}:{}",
                Prism::Boundary::QuicConnectionRegistryStageName(Event.Stage), Event.Accepted,
                Event.ActiveConnections, static_cast<unsigned>(Event.Failure.Code),
                Event.Failure.Native.value());
            return;
        }
        (void)Prism::Diagnose::Trace(Owner->CurrentProcessContext(),
                                     "QuicRegistryStage Stage={} Accepted={} Connections={}",
                                     Prism::Boundary::QuicConnectionRegistryStageName(Event.Stage),
                                     Event.Accepted, Event.ActiveConnections);
    }

    /**
     * @brief 构造进程级 QUIC CID/peer registry；factory 随每包 generation selection 提供。
     * @param Runtime 非空运行时状态；存在数据报监听器时须已装配网关。
     * @note Registry 只负责既有 CID/peer 路由与连接租约；未知 CID 的工厂来自当前包 selection。
     *       协议 binding 负责连接 Close/Drain，Boundary 保持 CID 与 UDP socket 所有权。
     */
    inline auto Build(const std::shared_ptr<App::AppState>& Runtime)
        -> void
    {
        if (!Runtime->DatagramListener)
        {
            return;
        }

        const auto WeakRuntime = std::weak_ptr<App::AppState>(Runtime);
        auto Events = [WeakRuntime](Prism::Boundary::QuicConnectionRegistryEvent Event)
        { WriteRegistryEvent(WeakRuntime, Event); };

        Runtime->QuicConnectionRegistry = std::make_shared<Prism::Boundary::QuicReg>(
            Prism::Boundary::QuicReg::Options{
                .OnEvent = std::move(Events),
                .AdmissionBudget = Runtime->QuicPacketGateway->AdmissionBudget(),
                .Classifier = Runtime->DatagramClassifier,
                .Executor = Runtime->DatagramListener->SharedSocket()->get_executor()});
    }
} // namespace Prism::Application::Startup::QuicServices
