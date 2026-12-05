/**
 * @file Socks5.hpp
 * @brief SOCKS5 类型、编解码与连接工厂入口。
 */

#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Socks5/AddrCodec.hpp>
#include <Prism/Protocols/Socks5/AuthCodec.hpp>
#include <Prism/Protocols/Socks5/Conn.hpp>
#include <Prism/Protocols/Socks5/Dgram.hpp>
#include <Prism/Protocols/Socks5/MsgCodec.hpp>
#include <Prism/Protocols/Socks5/Reply.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>
#include <Prism/Protocols/Socks5/UdpAssoc.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace Prism::Socks5
{

    /**
     * @struct ConnectParameters
     * @brief SOCKS5 客户端连接装配参数。
     * @details 配置与目标须保持有效至连接协程结束。
     */
    struct ConnectParameters
    {
        /** @brief 按值持有的上游载体。 */
        SharedIoCarrier Upstream;
        /** @brief 连接协程结束前保持有效的客户端配置。 */
        const ClientConfig& Config;
        /** @brief 连接协程结束前保持有效的目标地址。 */
        const Address& Target;
        /** @brief 客户端请求的 SOCKS5 命令。 */
        Command Cmd{Command::Connect};
    };

    /** @brief 保存服务端解析的请求和流连接。 */
    struct AcceptedConnection final
    {
        /** @brief 服务端解析出的 SOCKS5 请求。 */
        Request RequestValue;
        /** @brief 握手完成的共享流连接。 */
        SharedConn Connection;
    };

    /** @brief 保存 UDP 关联请求和数据报连接。 */
    struct AcceptedDatagram final
    {
        /** @brief 服务端解析出的 SOCKS5 请求。 */
        Request RequestValue;
        /** @brief 握手完成的共享数据报连接。 */
        SharedDgram Connection;
    };

    // =========================================================================
    // 工厂（自由函数，握手在内部完成）
    // =========================================================================

    /**
     * @brief 创建客户端流连接并等待服务端握手应答。
     * @param Params 按值接收的装配参数；其中配置和目标借用至协程结束。
     * @return 等待握手结束；成功返回连接，失败返回错误。
     */
    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 创建客户端数据报连接并完成 UDP_ASSOCIATE 握手。
     * @param Upstream 按值接收的共享上游传输。
     * @param Config 客户端配置，借用至协程结束。
     * @param Target 目标地址，借用至协程结束。
     * @return 等待握手结束；成功返回数据报连接，失败返回错误。
     */
    [[nodiscard]] auto ConnectPacket(SharedIoCarrier Upstream, const ClientConfig& Config,
                                     const Address& Target)
        -> Net::awaitable<std::expected<SharedDgram, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端连接并解析握手请求。
     * @param Upstream 按值接收的共享上游传输。
     * @param Config 服务端配置，借用至协程结束。
     * @return 等待握手结束；成功返回请求和连接，失败返回错误。
     * @note 配置可将成功应答交给调用方延迟发送。
     */
    [[nodiscard]] auto Accept(SharedIoCarrier Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端 UDP_ASSOCIATE 请求并创建数据报连接。
     * @param Upstream 按值接收的共享上游传输。
     * @param Config 服务端配置，借用至协程结束。
     * @return 等待握手结束；成功返回请求和数据报连接，失败返回错误。
     */
    [[nodiscard]] auto AcceptPacket(SharedIoCarrier Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedDatagram, Prism::Fault::Failure>>;

} // namespace Prism::Socks5
