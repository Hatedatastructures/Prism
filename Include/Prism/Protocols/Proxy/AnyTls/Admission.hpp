/**
 * @file Admission.hpp
 * @brief AnyTLS 入站工厂公开接口。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Protocols/Proxy/AnyTls/AnyTls.hpp>

#include <boost/asio/awaitable.hpp>

#include <memory>
#include <string>
#include <string_view>

namespace Prism::Anytls
{

    namespace Net = boost::asio;

    /** @brief AnyTLS 入站认证配置及共享服务。 */
    struct IngressOptions final
    {
        /** @brief 服务端认证配置。 */
        ServerConfig Configuration;
        /** @brief 入站会话使用的流服务。 */
        Prism::Contract::StreamServices Streams;
        /** @brief 可选的账户认证器。 */
        Prism::SharedAuthenticator Authenticator;
    };

    /**
     * @brief 创建完成 AnyTLS 握手和认证的多路复用根会话。
     * @details 该对象不协调并发调用。
     */
    class Ingress final : public Prism::Contract::StreamFactory
    {
    public:
        /**
         * @brief 创建入站工厂。
         * @param Options 按值接收的配置和服务句柄。
         */
        explicit Ingress(IngressOptions Options);

        /**
         * @brief 握手、认证并发布多路复用根会话。
         * @param Input 按值接收的入站传输、字节池和代际状态。
         * @return 等待处理结束；成功时移交数据面，失败时返回首个错误。
         * @note 成功后由根会话负责关闭；失败时可能由退休 owner 保留重试。
         */
        [[nodiscard]] auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 获取协议名称。
         * @return 指向静态字符串 anytls 的视图。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "anytls";
        }

    private:
        /** @brief 工厂持有的配置和服务。 */
        IngressOptions Options_;
    };

} // namespace Prism::Anytls
