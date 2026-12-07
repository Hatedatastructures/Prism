/** @file PeerDial.hpp @brief 配置化 Mux 场景的真实协议客户端。 */
#pragma once

#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Testing::ConfiguredMuxProvider
{
    /** @brief 配置化 Mux 场景使用的外层协议。 */
    enum class ProtocolFamily
    {
        /** @brief SOCKS5 TCP CONNECT。 */
        Socks5,
        /** @brief Shadowsocks 2022 TCP。 */
        Ss2022,
    };

    /** @brief 客户端发出的线协议目标，默认值独立固定 sing-mux 约定。 */
    struct PeerTarget final
    {
        /** @brief 握手期间有效的主机文本。 */
        std::string_view Host{"sp.mux.sing-box.arpa"};
        /** @brief 线协议目标端口。 */
        std::uint16_t Port{444};
        /** @brief 使用 IPv4 地址编码；默认以域名编码。 */
        bool Ipv4{false};
    };

    /**
     * @brief 经配置对应的真实客户端认证并发送外层目标。
     * @param Family 当前夹具配置的协议族。
     * @param Carrier 握手期间按值保活的双向载体。
     * @param Target 线协议目标；主机文本须有效至握手完成。
     * @return 成功交付协议流，失败保留握手错误。
     */
    [[nodiscard]] inline auto DialPeer(ProtocolFamily Family, Prism::SharedIoTransport Carrier,
        PeerTarget Target = {})
        -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        if (Family == ProtocolFamily::Socks5)
        {
            const Prism::Socks5::ClientConfig Config{true, "configured-account", "task4-provider-password"};
            Prism::Socks5::Address Address{.Host = std::string(Target.Host), .Port = Target.Port};
            if (Target.Ipv4)
                Address.Type = Prism::Socks5::AddressType::Ipv4;
            co_return co_await Prism::Socks5::Connect({std::move(Carrier), Config, Address});
        }
        const auto Psk = Prism::Shadowsocks2022::DecodePsk("d3d3d3d3d3d3d3d3d3d3dw==");
        if (!Psk)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        Prism::Shadowsocks2022::ClientConfig Config;
        Config.Psk = *Psk;
        Prism::Shadowsocks2022::Address Address{.Host = std::string(Target.Host), .Port = Target.Port};
        if (Target.Ipv4)
            Address.Type = Prism::Shadowsocks2022::AddressType::Ipv4;
        co_return co_await Prism::Shadowsocks2022::Connect(std::move(Carrier), Config, Address);
    }
} // namespace Prism::Testing::ConfiguredMuxProvider
