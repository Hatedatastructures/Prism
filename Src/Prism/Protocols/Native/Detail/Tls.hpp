/**
 * @file Tls.hpp
 * @brief Native 严格 TLS 握手的私有执行 owner。
 * @details 负责握手准入及载体接管。
 * @note 调用 TLS engine；准入后的握手失败时执行退休。
 */
#pragma once

#include <Prism/Protocols/Native/Native.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <functional>
#include <memory>
#include <string>

namespace Prism::Native
{
    namespace Detail
    {
        /** @brief 执行一次严格 TLS 握手所需的输入。 */
        struct StrictHandshakeRequest final
        {
            /** @brief 参与握手的底层载体共享句柄。 */
            SharedIoCarrier Inbound;
            /** @brief 借用的 TLS 上下文，须保持至相关 TLS 流销毁。 */
            std::reference_wrapper<Net::ssl::context> Context;
            /** @brief 客户端握手使用的服务器名称。 */
            std::string ServerName;
            /** @brief 本次握手使用的客户端或服务端角色。 */
            Prism::Transport::Encrypted::HandshakeRole Role{
                Prism::Transport::Encrypted::HandshakeRole::Server};
        };

        /**
         * @brief 执行 TLS 握手并处理准入结果。
         * @param Request 按值传入的握手输入；Context 借用至相关 TLS 流销毁。
         * @return 等待握手及必要的失败处理；成功返回载体和协商信息，失败返回 Fault。
         * @note 未退休的已预约资源由入站 owner 保留重试。
         */
        [[nodiscard]] auto RunStrictHandshake(StrictHandshakeRequest Request)
            -> Net::awaitable<AcceptResult>;
    }
}
