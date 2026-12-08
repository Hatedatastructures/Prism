/**
 * @file Restls.hpp
 * @brief 配置驱动的 Restls 中间人 传输 构造。
 */
#pragma once

#include <Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp>
#include <Prism/Network/Dialer/Stream.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <string>

namespace Prism::Composition::Recognition
{

    namespace Core = Prism::Recognition;

    /** @brief 构造 Restls 服务端载体接入回调时的配置错误。 */
    enum class RestlsCarrierBuildError : std::uint8_t
    {
        /** @brief 未提供 Restls 密码。 */
        MissingPassword,
        /** @brief 未提供目标拨号回调。 */
        MissingDial,
        /** @brief 目标主机或端口无效。 */
        InvalidDestination,
    };

    /** @brief 配置 Restls 服务端载体的目标、秘密、脚本和拨号函数。 */
    struct RestlsCarrierOptions final
    {
        /** @brief 握手目标主机及可选端口；未指定端口时使用 443。 */
        std::string Host;
        /** @brief 接入配置使用的 Restls 密码。 */
        std::string Password;
        /** @brief 配置中的 Restls 脚本文本；当前接入工厂未读取该字段。 */
        std::string RestlsScript;
        /** @brief 传入 Restls 服务端配置的 TLS 1.3 选择标志。 */
        bool Tls13{false};
        /** @brief 连接目标的委托拨号回调。 */
        Prism::Network::DialStreamFn Dial;
    };

    /**
     * @brief 构造委托 Restls 服务端会话处理接入的回调。
     * @param Options 按值接收的目标、密码、版本选择及拨号回调。
     * @return 成功返回持有会话和配置的回调；密码、拨号回调或目标无效时返回对应错误。
     * @note 此工厂当前不读取 RestlsScript；回调将服务端会话故障转换为载体结果。
     * @note 回调返回等待体后可释放该回调副本；等待体持有会话、配置和入站载体。
     */
    [[nodiscard]] auto MakeConfiguredRestlsServerAccept(RestlsCarrierOptions Options)
        -> std::expected<CarrierAcceptFn, RestlsCarrierBuildError>;

} // namespace Prism::Composition::Recognition
