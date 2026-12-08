/**
 * @file Types.hpp
 * @brief XHTTP 的配置、连接请求和接受结果。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/ssl/context.hpp>

#include <expected>
#include <memory>
#include <string>

namespace Prism::Xhttp
{

    namespace Net = boost::asio;

    /**
     * @struct Config
     * @brief XHTTP 方案配置。
     * @note Path 为空时方案不可用；是否挂载由调用方决定。
     */
    struct Config
    {
        /** @brief 请求路径；拆分模式将其作为会话路径前缀。 */
        std::string Path{"/"};
        /** @brief 服务端可选的 :authority 约束。 */
        std::string Host{};
        /** @brief 传输模式：StreamOne、StreamUp 或 PacketUp。 */
        std::string Mode{"StreamOne"};

        /**
         * @brief 判断方案是否启用。
         * @return 路径非空且模式受支持时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Enabled() const noexcept
            -> bool
        {
            return !Path.empty() && (Mode == "StreamOne" || Mode == "StreamUp" || Mode == "PacketUp");
        }

        /**
         * @brief 判断是否使用拆分传输模式。
         * @return 模式为 StreamUp 或 PacketUp 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsSplit() const noexcept
            -> bool
        {
            return Mode == "StreamUp" || Mode == "PacketUp";
        }
    };

    /**
     * @struct ClientConnectRequest
     * @brief XHTTP 客户端连接的正式按值输入。
     * @details TLS context 保活至连接操作完成。
     */
    struct ClientConnectRequest final
    {
        /** @brief 按值传入的底层载体共享句柄。 */
        SharedIoTransport Raw;
        /** @brief 借用的客户端 TLS 上下文，不能为空。 */
        Net::ssl::context* SslContext{nullptr};
        /** @brief 按值传入的连接配置。 */
        Config Configuration;
        /** @brief TLS 服务器名称和 HTTP 请求使用的主机名。 */
        std::string Host;
    };

    /** @brief 客户端建连成功时的载体或失败原因。 */
    using FactoryResult = std::expected<SharedIoTransport, Prism::Fault::Failure>;

    /** @brief XHTTP 服务端接受结果，包含载体句柄与 TLS 协商快照。 */
    struct ServerAcceptance final
    {
        /** @brief 接受连接后的载体共享句柄。 */
        SharedIoTransport Transport;
        /** @brief TLS 握手协商信息的快照。 */
        Prism::Transport::Encrypted::NegotiatedTlsInfo Negotiated;
    };

    /** @brief 服务端接受成功时的连接及协商信息或失败原因。 */
    using ServerAcceptResult = std::expected<ServerAcceptance, Prism::Fault::Failure>;

} // namespace Prism::Xhttp
