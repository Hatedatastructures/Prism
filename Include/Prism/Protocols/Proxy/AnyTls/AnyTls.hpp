/**
 * @file AnyTls.hpp
 * @brief AnyTLS 配置与连接工厂公开接口。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Frame.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Wire.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <string>

namespace Prism::Anytls
{

    /** @brief AnyTLS 客户端认证配置。 */
    struct ClientConfig
    {
        /** @brief 用于生成客户端认证帧的密码。 */
        std::string Password;
    };

    /** @brief AnyTLS 服务端认证配置。 */
    struct ServerConfig
    {
        /** @brief 用于校验客户端认证帧的密码。 */
        std::string Password;
    };

    /**
     * @brief 完成 AnyTLS 客户端认证握手。
     * @param Upstream 按值持有的上游传输共享句柄。
     * @param Config 客户端认证配置；保持有效至等待结束。
     * @return 正常路径等待认证握手；构造或握手失败时尝试退休/排空，并等待已启动的尝试；
     *         成功返回共享连接，失败返回错误及可用的原生原因。
     * @note 成功后由调用方负责连接关闭和排空；部分失败可由退休 owner 保留以便重试。
     *       返回错误不保证资源已物理退休。
     */
    [[nodiscard]] auto Connect(SharedIoTransport Upstream, const ClientConfig& Config)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 完成 AnyTLS 服务端认证校验。
     * @param Upstream 按值持有的上游传输共享句柄。
     * @param Config 服务端认证配置；保持有效至等待结束。
     * @return 等待校验及必要的失败清理；成功返回共享连接，失败返回错误及可用的原生原因。
     * @note 成功后由调用方负责连接关闭和排空；部分失败可由退休 owner 保留以便重试。
     *       返回错误不保证资源已物理退休。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

} // namespace Prism::Anytls
