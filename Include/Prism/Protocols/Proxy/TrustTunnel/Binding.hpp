/** @file Binding.hpp @brief TrustTunnel wire proof 与账户认证的冷绑定材料。 */
#pragma once

#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Admission.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Packet.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Session.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Types.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>

namespace Prism::Trusttunnel
{
    /**
     * @brief 将密码材料转换为账户凭据。
     * @param Value 密码材料。
     * @return 密码类型的账户凭据。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> Prism::Account::Credential;

    /** @brief 保存准备完成的实例、TLS 上下文和认证绑定。 */
    struct PreparedBinding final
    {
        /** @brief 实例名称。 */
        std::string Instance;
        /** @brief 共享持有的服务端 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> NativeTls;
        /** @brief 共享持有的 wire 认证绑定。 */
        SharedWireAuthBinding Wire;
    };

    /** @brief 持有 TrustTunnel 实例配置并记录关闭状态。 */
    struct Binding final
    {
        /**
         * @brief 保存已准备的实例、TLS 上下文和认证绑定。
         * @param Prepared 按值移交的绑定材料。
         */
        explicit Binding(PreparedBinding Prepared);

        /** @brief 关闭该无独立异步活动的协议配置 owner。 */
        auto Close() const noexcept
            -> void;

        /**
         * @brief 查询是否已请求关闭配置 owner。
         * @return 已关闭返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /** @brief 绑定所属的实例名称。 */
        std::string Instance;
        /** @brief 共享持有的服务端 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> NativeTls;
        /** @brief 共享持有的 wire 认证绑定。 */
        SharedWireAuthBinding Wire;

    private:
        /** @brief 记录是否已请求关闭配置 owner。 */
        mutable std::atomic<bool> Closed_{false};
    };

    /**
     * @brief 将冒号分隔的凭据解析为服务端认证配置。
     * @param Credential 用户名和密码，以首个冒号分隔。
     * @return 两侧均非空时返回配置，否则返回凭据错误。
     */
    [[nodiscard]] auto ParseServerCredential(std::string_view Credential)
        -> std::expected<ServerConfig, Prism::Contract::ProviderFailure>;

    /**
     * @brief 准备实例的 TLS 和账户认证绑定。
     * @param Instance 实例名称。
     * @param Authentication 账户代次、认证器和凭据来源。
     * @param NativeTls 共享持有的 TLS 上下文。
     * @return 成功返回准备结果，缺少资源或凭据无效时返回错误。
     */
    [[nodiscard]] auto PrepareProviderBinding(std::string Instance,
        Prism::Contract::AuthServices Authentication, std::shared_ptr<boost::asio::ssl::context> NativeTls)
        -> std::expected<PreparedBinding, Prism::Contract::ProviderFailure>;

    /**
     * @brief 将准备好的配置封装为共享绑定。
     * @param Prepared 按值接收的实例配置。
     * @return 新建的只读共享绑定；分配失败时可能抛出异常。
     */
    [[nodiscard]] auto BindProvider(PreparedBinding Prepared)
        -> std::shared_ptr<const Binding>;
} // namespace Prism::Trusttunnel

namespace Prism::Trusttunnel
{
    namespace Net = boost::asio;

    /** @brief 发起 TrustTunnel 连接所需的上游、凭据和目标。 */
    struct ConnectParameters final
    {
        /** @brief 按值接收的共享上游传输。 */
        SharedIoTransport Upstream;
        /** @brief 客户端认证配置。 */
        ClientConfig Configuration;
        /** @brief CONNECT 目标主机。 */
        std::string Target;
        /** @brief CONNECT 目标端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 服务端握手后的目标和流连接。 */
    struct AcceptedConnection final
    {
        /** @brief 握手解析出的目标主机。 */
        std::string Target;
        /** @brief 持有的流连接。 */
        SharedConn Connection;
    };

    /** @brief 服务端握手后的目标和包传输。 */
    struct AcceptedDatagram final
    {
        /** @brief 握手解析出的目标主机。 */
        std::string Target;
        /** @brief 持有的包传输。 */
        SharedDgram Datagram;
    };

    /**
     * @brief 创建客户端流连接并写出 CONNECT 握手。
     * @param Parameters 按值接收的上游、配置和目标。
     * @return 等待握手写入结束；成功返回连接，失败返回错误。
     */
    [[nodiscard]] auto Connect(ConnectParameters Parameters)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 握手后创建客户端包传输。
     * @param Parameters 按值接收的上游、配置和目标。
     * @return 等待创建结束；成功返回包传输，失败返回错误。
     */
    [[nodiscard]] auto ConnectPacket(ConnectParameters Parameters)
        -> Net::awaitable<std::expected<SharedDgram, Prism::Fault::Failure>>;

    /**
     * @brief 读取并校验服务端 CONNECT 握手。
     * @param Upstream 按值接收的共享上游传输。
     * @param Configuration 按值接收的认证配置。
     * @return 等待握手结束；成功返回目标和流连接，失败返回错误。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, ServerConfig Configuration)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

    /**
     * @brief 读取服务端握手后创建包传输。
     * @param Upstream 按值接收的共享上游传输。
     * @param Configuration 按值接收的认证配置。
     * @return 等待创建结束；成功返回目标和包传输，失败返回错误。
     */
    [[nodiscard]] auto AcceptPacket(SharedIoTransport Upstream, ServerConfig Configuration)
        -> Net::awaitable<std::expected<AcceptedDatagram, Prism::Fault::Failure>>;
} // namespace Prism::Trusttunnel
