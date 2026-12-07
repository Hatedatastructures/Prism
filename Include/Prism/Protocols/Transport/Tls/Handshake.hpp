/**
 * @file Handshake.hpp
 * @brief Native TLS 的公开请求、结果与握手入口。
 * @details 借用的 SSL context 须保持至 TLS 流销毁。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <expected>
#include <functional>
#include <memory>
#include <string>

namespace Prism::Native
{
    namespace Net = boost::asio;

    /** @brief TLS 握手完成后的 owning transport 与协商元数据。 */
    struct NegotiatedTlsSession final
    {
        /** @brief 握手完成后的加密载体。 */
        std::shared_ptr<Prism::Transport::Encrypted> Transport;
        /** @brief 握手得到的服务器名称。 */
        std::string ServerName;
        /** @brief 协商得到的应用层协议。 */
        std::string Alpn;
        /** @brief 协商得到的 TLS 版本。 */
        std::string TlsVersion;
        /** @brief 是否接受了加密的 ClientHello。 */
        bool EchAccepted{false};
    };

    /** @brief 服务端握手的协商结果或错误。 */
    using AcceptResult = std::expected<NegotiatedTlsSession, Prism::Fault::Failure>;
    /** @brief 客户端握手得到的加密载体或错误。 */
    using ConnectResult = std::expected<SharedIoTransport, Prism::Fault::Failure>;

    /** @brief Native 服务端 TLS 握手的 owning 冷路径输入。 */
    struct AcceptRequest final
    {
        /** @brief 参与握手的底层载体共享句柄。 */
        SharedIoTransport Raw;
        /** @brief 借用的服务端 TLS 上下文，须保持至相关 TLS 流销毁。 */
        std::reference_wrapper<Net::ssl::context> SslContext;
    };

    /** @brief Native 客户端 TLS 握手的 owning 冷路径输入。 */
    struct ConnectRequest final
    {
        /** @brief 参与握手的底层载体共享句柄。 */
        SharedIoTransport Raw;
        /** @brief 借用的客户端 TLS 上下文，须保持至相关 TLS 流销毁。 */
        std::reference_wrapper<Net::ssl::context> SslContext;
        /** @brief 客户端握手使用的服务器名称。 */
        std::string ServerName;
    };

    /**
     * @brief 严格完成服务端 TLS 握手。
     * @param Request 按值接收载体和字节池的共享句柄；SSL context 须保活至相关 TLS 流销毁。
     * @return 等待握手及必要的失败处理；成功返回载体和协商信息，失败返回 Fault。
     * @note TLS 引擎和超时计时器使用基于载体执行器的串行域。
     * @note 已预约的失败资源由退休所有者尝试清理；未完成部分由该所有者保留重试。
     * @note 未被处理的异常可能沿协程传播。
     */
    [[nodiscard]] auto Accept(AcceptRequest Request)
        -> Net::awaitable<AcceptResult>;

    /**
     * @brief 完成客户端 TLS 握手。
     * @param Request 按值接收载体、服务器名称和字节池；SSL context 须保活至相关 TLS 流销毁。
     * @return 等待握手及必要的失败处理；成功返回加密载体，失败返回 Fault。
     * @note TLS 引擎和超时计时器使用基于载体执行器的串行域。
     * @note 已预约的失败资源由退休所有者尝试清理；未完成部分由该所有者保留重试。
     * @note 未被处理的异常可能沿协程传播。
     */
    [[nodiscard]] auto Connect(ConnectRequest Request)
        -> Net::awaitable<ConnectResult>;
} // namespace Prism::Native
