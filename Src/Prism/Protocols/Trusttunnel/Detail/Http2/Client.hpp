/**
 * @file Client.hpp
 * @brief TrustTunnel HTTP/2 客户端 TLS 与 CONNECT 私有操作接口。
 */
#pragma once

#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Client/Types.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <expected>

namespace Prism::Trusttunnel::Detail
{
    namespace Net = boost::asio;
    struct Http2TlsClientRequest;

    using Http2TlsResult = std::expected<Prism::Transport::Encrypted::SharedStream, Prism::Fault::Failure>;

    /**
     * @brief 在已有 TLS 流上执行客户端握手。
     * @param Stream 握手流的共享 owner。
     * @return 等待握手结束，交付底层错误码。
     */
    [[nodiscard]] auto RunHttp2TlsHandshake(Prism::Transport::Encrypted::SharedStream Stream)
        -> Net::awaitable<boost::system::error_code>;

    /**
     * @brief 将恢复的载体交给接入 owner 并结束失败接入。
     * @param Admission 接入 owner，须保持有效至协程结束。
     * @param Cause 要保留的失败原因。
     * @param Recovered 可为空的恢复载体共享 owner。
     * @return 等待退休尝试结束，返回保留的失败。
     */
    [[nodiscard]] auto RetireHttp2TlsFailure(Prism::Contract::InboundAdm& Admission,
                                             Prism::Fault::Failure Cause, Prism::SharedIoCarrier Recovered)
        -> Net::awaitable<Http2TlsResult>;

    /**
     * @brief 建立客户端 TLS 连接并准备 HTTP/2 ALPN。
     * @param Request 按值接收的连接输入，其借用上下文须保持有效至协程结束。
     * @param Admission 接入 owner，须保持有效至协程结束。
     * @return 等待握手结束；成功返回 TLS 流，失败返回接入清理记录的错误。
     */
    [[nodiscard]] auto ConnectHttp2Tls(Http2TlsClientRequest Request,
                                       Prism::Contract::InboundAdm& Admission)
        -> Net::awaitable<Http2TlsResult>;

    /**
     * @brief 建立 TLS 和 HTTP/2 CONNECT 客户端流。
     * @param Parameters 按值接收的连接输入，其借用字段须保持有效至协程结束。
     * @param Admission 接入 owner，须保持有效至协程结束。
     * @return 等待 CONNECT 结果；成功返回承载，失败返回接入错误。
     */
    [[nodiscard]] auto ConnectHttp2Core(Http2ConnectParameters Parameters,
                                        Prism::Contract::InboundAdm& Admission)
        -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>;
}
