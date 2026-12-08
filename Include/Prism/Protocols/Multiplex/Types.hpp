/**
 * @file Types.hpp
 * @brief 多路复用协议族共享的根 wire 选择。
 */
#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace Prism::Mux
{
    /** @brief 根 binding 的 wire 选择；Auto 仅用于配置与监听前装配。 */
    enum class Mode : std::uint8_t
    {
        /** @brief 由首个根握手选择协议。 */
        Auto,
        /** @brief 使用 smux 协议。 */
        Smux,
        /** @brief 使用 yamux 协议。 */
        Yamux,
        /** @brief 使用 h2mux 协议。 */
        H2Mux,
    };
} // namespace Prism::Mux

namespace Prism::Mux
{
    /** @brief 多路复用连接角色；决定流 ID 奇偶。 */
    enum class Role
    {
        /** @brief 服务端接收对端握手并分配偶数流 ID。 */
        Server,
        /** @brief 客户端主动发起握手并分配奇数流 ID。 */
        Client,
    };

    /**
     * @struct SessionOptions
     * @brief 多路复用会话选项。
     * @details 构造后只读，经 Session::Create 传入。
     */
    struct SessionOptions
    {
        /** @brief 协议任务注册表；为空时建立独立注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Registry{};
        /** @brief 子任务继承的父任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity{};
        /** @brief 决定流 ID 奇偶的连接角色。 */
        Prism::Mux::Role Role{Prism::Mux::Role::Client};
        /** @brief 最大并发流数；流状态按实际开流分配。 */
        std::size_t MaxStreams{1024};
        /** @brief 底层载体超时；仅正值在构造时设置，非正值保留载体现有配置。 */
        std::chrono::milliseconds timeout{0};
        /** @brief 每流接收队列的字节预算；零表示不限，超限关闭会话。 */
        std::size_t MaxStreamRxBytes{4 * 1024 * 1024};
        /** @brief 会话接收队列的总字节预算；零表示不限，超限关闭会话。 */
        std::size_t MaxSessionRxBytes{16 * 1024 * 1024};
        /** @brief 待发送帧的总字节预算；零表示不限，超限拒绝本次写入。 */
        std::size_t MaxPendingWriteBytes{32 * 1024 * 1024};
        /** @brief 会话固定使用的诊断上下文。 */
        Prism::Diagnose::LogContext Trace{Prism::Diagnose::CaptureCurrentContext()};
    };
} // namespace Prism::Mux
