/**
 * @file FactHelp.hpp
 * @brief WebSocket 测试工厂选项与有界字节池。
 * @details 测试侧显式提供传输和字节池。
 */
#pragma once

#include <memory>
#include <utility>

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Ws/WsStream.hpp>

namespace Prism::Tests::WsFactorySupport
{
    /**
     * @brief 获取测试进程共享的 WebSocket 字节池。
     * @return 进程内复用的字节池共享句柄。
     */
    [[nodiscard]] inline auto WebSocketTestBytes()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        static auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
        return Bytes;
    }

    /**
     * @brief 组装客户端测试选项。
     * @param Transport 底层传输共享句柄。
     * @param Options 客户端握手选项。
     * @return 包含传输、共享字节池和握手选项的输入。
     */
    [[nodiscard]] inline auto MakeConnectOptionsForTest(Prism::SharedIoCarrier Transport,
                                                        Prism::Ws::ClientOptions Options)
        -> Prism::Ws::ConnectOptions
    {
        return Prism::Ws::ConnectOptions{std::move(Transport), WebSocketTestBytes(), std::move(Options)};
    }

    /**
     * @brief 组装服务端测试选项。
     * @param Transport 底层传输共享句柄。
     * @param Options 服务端握手选项。
     * @return 包含传输、共享字节池和握手选项的输入。
     */
    [[nodiscard]] inline auto MakeAcceptOptionsForTest(Prism::SharedIoCarrier Transport,
                                                       Prism::Ws::ServerOptions Options)
        -> Prism::Ws::AcceptOptions
    {
        return Prism::Ws::AcceptOptions{std::move(Transport), WebSocketTestBytes(), std::move(Options)};
    }
} // namespace Prism::Tests::WsFactorySupport
