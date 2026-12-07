/**
 * @file Xhttp.hpp
 * @brief XHTTP 客户端与服务端连接工厂接口。
 * @details TLS context 保活至操作完成。
 */
#pragma once

#include <Prism/Protocols/Transport/Xhttp/Types.hpp>

#include <boost/asio/awaitable.hpp>

namespace Prism::Xhttp
{
    /** @brief XHTTP 服务端接受连接的输入。 */
    struct AcceptRequest final
    {
        /** @brief 按值传入的底层载体共享句柄。 */
        SharedIoTransport Raw;
        /** @brief 借用的服务端 TLS 上下文。 */
        Net::ssl::context& SslContext;
        /** @brief 按值传入的服务端配置。 */
        Config Configuration;
    };

    /**
     * @brief 使用给定载体建立 XHTTP 客户端连接。
     * @param Request 建连配置和载体；TLS 上下文须保持有效至操作完成。
     * @return 等待建连完成；成功返回载体，失败返回配置、握手或传输错误。
     */
    [[nodiscard]] auto Connect(ClientConnectRequest Request)
        -> Net::awaitable<FactoryResult>;

    /**
     * @brief 在给定载体上接受 XHTTP 服务端连接。
     * @param Request 接受配置和载体；TLS 上下文须保持有效至操作完成。
     * @return 等待接受完成；成功返回载体及 TLS 协商信息，失败返回错误。
     */
    [[nodiscard]] auto Accept(AcceptRequest Request)
        -> Net::awaitable<ServerAcceptResult>;
} // namespace Prism::Xhttp
