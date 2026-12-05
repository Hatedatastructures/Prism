/**
 * @file ClientTls.hpp
 * @brief XHTTP 客户端 TLS 握手与失败回收策略。
 */

#pragma once

#include <Prism/Protocols/Xhttp/Detail/SessShared.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/Encrypted.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl.hpp>

#include <expected>
#include <memory>
#include <string>

namespace Prism::Xhttp::Detail
{

    /** @brief XHTTP 客户端 TLS 建立的完整冷路径输入。 */
    struct ClientTlsRequest final
    {
        /** @brief 底层载体共享句柄。 */
        SharedIoCarrier Raw;
        /** @brief 借用的客户端 TLS 上下文。 */
        Net::ssl::context& SslContext;
        /** @brief 非空时用于设置 TLS 服务器名称。 */
        std::string Host;
    };

    /**
     * @brief 将 TLS 流登记到准入票据并尝试退休失败资源。
     * @param Admission 借用的准入票据，保持有效至操作完成。
     * @param Stream 待退休的 TLS 流共享句柄。
     * @param Cause 已发生的失败原因。
     * @return 等待退休尝试结束，返回保留的失败原因。
     */
    [[nodiscard]] auto RetireClientTlsFailure(Prism::Contract::InboundAdm& Admission,
                                              Prism::Transport::Encrypted::SharedStream Stream,
                                              Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>;

    /**
     * @brief 建立客户端 TLS 流并应用 SNI、ALPN 和超时策略。
     * @param Request 按值传入的建连材料；TLS 上下文保持有效至操作完成。
     * @param Admission 借用的准入票据，保持有效至操作完成。
     * @return 等待握手完成；成功返回 TLS 流，失败返回握手或退休错误。
     */
    [[nodiscard]] auto ConnectTls(ClientTlsRequest Request, Prism::Contract::InboundAdm& Admission)
        -> Net::awaitable<std::expected<Prism::Transport::Encrypted::SharedStream, Prism::Fault::Failure>>;

} // namespace Prism::Xhttp::Detail
