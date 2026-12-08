/**
 * @file WireAuth.hpp
 * @brief TrustTunnel wire 与账户认证凭据的私有 generation binding。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Admission.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Types.hpp>

#include <memory>
#include <string>

namespace Prism::Trusttunnel
{
    class IngressFac;

    namespace Detail
    {
        class Http2Accept;
    }

    /** @brief 保存一个配置代次的 wire 参数和认证依赖。 */
    struct WireAuth final
    {
    private:
        friend class IngressFac;
        friend class Detail::Http2Accept;
        /**
         * @brief 创建共享只读 wire 认证绑定。
         * @param Configuration 按值接收的服务端配置。
         * @param Authenticator 按值接收的共享认证器。
         * @return 新建的只读认证绑定；分配失败时可能抛出异常。
         */
        friend auto MakeWireAuthBinding(ServerConfig Configuration, Prism::SharedAuthenticator Authenticator)
            -> std::shared_ptr<const WireAuth>;

        /**
         * @brief 接收服务端配置和账户认证器。
         * @param ConfigurationValue 按值接收的服务端配置。
         * @param AuthenticatorValue 按值接收的共享认证器。
         */
        WireAuth(ServerConfig ConfigurationValue, Prism::SharedAuthenticator AuthenticatorValue);

        /** @brief 该代次的服务端配置。 */
        const ServerConfig Configuration;
        /** @brief 从配置构造的用户名和密码组合。 */
        const std::string Credential;
        /** @brief 可供接入复用的账户认证器。 */
        const Prism::SharedAuthenticator Authenticator;
    };
} // namespace Prism::Trusttunnel
