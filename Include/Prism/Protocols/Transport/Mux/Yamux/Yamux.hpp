/**
 * @file Yamux.hpp
 * @brief yamux 协议聚合头（re-export 子头）
 * @details 提供会话别名和客户端、服务端工厂。
 */

#pragma once

#include <memory>
#include <utility>

// clang-format off
#include <Prism/Protocols/Transport/Mux/Yamux/Wire.hpp>
#include <Prism/Protocols/Transport/Mux/Client.hpp>
#include <Prism/Protocols/Transport/Mux/Server.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Session/State.hpp>
#include <Prism/Protocols/Transport/Mux/Session/FlowControl.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Writer.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Frames.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Teardown.hpp>
#include <Prism/Protocols/Transport/Mux/Types.hpp>
#include <Prism/Protocols/Transport/Mux/StreamTransfer.hpp>
#include <Prism/Protocols/Transport/Mux/Yamux/Types.hpp>
// clang-format on

namespace Prism::Mux::Yamux
{

    // =========================================================================
    // yamux 类型别名与工厂。
    // =========================================================================

    /**
     * @brief yamux 客户端会话类型。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    using Client = Mux::Client<Detail::Codec, Memory>;

    /**
     * @brief yamux 服务端会话类型。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    using Server = Mux::Server<Detail::Codec, Memory>;

    /**
     * @brief yamux 共享会话类型。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    using Session = Mux::Session<Detail::Codec, Memory>;

    /**
     * @brief 创建 yamux 会话并尝试启动帧任务。
     * @tparam Memory 会话内存策略。
     * @param Raw 按值传入并由会话持有的底层载体。
     * @param Options 会话选项，调用期间借用。
     * @return Raw 为空时返回空指针；否则返回会话，启动失败时会话可能已关闭。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    [[nodiscard]] inline auto MakeSession(SharedIoTransport Raw, const SessionOptions& Options = {})
        -> std::shared_ptr<Session<Memory>>
    {
        return Session<Memory>::Create(std::move(Raw), Options);
    }

    /**
     * @brief 创建并绑定客户端会话容器。
     * @tparam Memory 会话内存策略。
     * @param Upstream 按值接收的共享载体。
     * @param Options 调用期间借用的会话选项。
     * @return 成功返回客户端容器；绑定或启动失败时返回错误。
     * @note 成功不表示对端已经确认握手。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    [[nodiscard]] inline auto Connect(SharedIoTransport Upstream, const SessionOptions& Options = {})
        -> std::expected<Client<Memory>, Prism::Fault::Failure>
    {
        return Mux::Connect<Detail::Codec, Memory>(std::move(Upstream), Options);
    }

    /**
     * @brief 创建并绑定服务端会话容器。
     * @tparam Memory 会话内存策略。
     * @param Upstream 按值接收的共享载体。
     * @param Options 调用期间借用的会话选项。
     * @return 成功返回服务端容器；绑定或启动失败时返回错误。
     * @note 成功不表示对端已经确认握手。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    [[nodiscard]] inline auto Accept(SharedIoTransport Upstream, const SessionOptions& Options = {})
        -> std::expected<Server<Memory>, Prism::Fault::Failure>
    {
        return Mux::Accept<Detail::Codec, Memory>(std::move(Upstream), Options);
    }

} // namespace Prism::Mux::Yamux
