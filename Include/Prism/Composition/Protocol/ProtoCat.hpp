/**
 * @file ProtoCat.hpp
 * @brief Prism 内建协议/carrier 的静态能力目录；不执行 I/O 或持有运行时对象。
 */
#pragma once

#include <Prism/Composition/Builtin/CapSet.hpp>
#include <Prism/Contract/Ingress/Protocol.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <variant>

namespace Prism::Composition::Protocol
{
    /** @brief 五种互不混淆的正式装配槽位；配置别名只在本目录规范化一次。 */
    enum class ProviderCategory : std::uint8_t
    {
        /** @brief TCP 代理 provider 的类型化槽位。 */
        TcpProxy,
        /** @brief QUIC 代理 provider 的类型化槽位。 */
        QuicProxy,
        /** @brief TLS carrier provider 的类型化槽位。 */
        TlsCarrier,
        /** @brief 多路复用 provider 的类型化槽位。 */
        Mux,
        /** @brief ECH provider 的类型化槽位。 */
        Ech,
    };

    /**
     * @brief TLS recognition 的载体类型及协议候选。
     */
    enum class CarrierKind : std::uint8_t
    {
        /** @brief 未指定 TLS 载体或协议候选。 */
        None,
        /** @brief 原生 TLS 载体。 */
        Native,
        /** @brief REALITY 载体。 */
        Reality,
        /** @brief ShadowTLS 载体。 */
        Shadowtls,
        /** @brief RESTLS 载体。 */
        Restls,
        /** @brief WebSocket 载体。 */
        WebSocket,
        /** @brief XHTTP 载体。 */
        Xhttp,
        /** @brief Gun 载体。 */
        Gun,
        /** @brief TLS 后的协议候选，不是 carrier provider 槽位，不能注册为 TLS carrier。 */
        TrustTunnel,
    };

    /** @brief 标识多路复用绑定的类型化槽位。 */
    enum class MuxSlot : std::uint8_t
    {
        /** @brief 多路复用绑定槽位。 */
        Binding,
    };

    /** @brief 标识 ECH 服务端密钥的类型化槽位。 */
    enum class EchSlot : std::uint8_t
    {
        /** @brief ECH 服务端密钥槽位。 */
        ServerKeys,
    };

    /** @brief 协议、载体、复用与 ECH 槽位的类型化标识。 */
    using ProviderIdentity = std::variant<Prism::Contract::ProtocolType, CarrierKind, MuxSlot, EchSlot>;

    /** @brief 可直接索引槽位的 typed identity；热路径不从字符串反推。 */
    struct ProviderKey final
    {
        /** @brief 标识所属的正式装配槽类别。 */
        ProviderCategory Category;
        /** @brief 该槽类别对应的类型化身份。 */
        ProviderIdentity Identity;
        /**
         * @brief 比较槽类别和类型化身份。
         * @param 1 左侧槽位键。
         * @param 2 右侧槽位键。
         * @return 类别和身份均相同时为 true，否则为 false。
         */
        friend auto operator==(const ProviderKey&, const ProviderKey&) noexcept
            -> bool = default;
    };

    /** @brief 区分协议描述与载体描述。 */
    enum class DescriptorKind : std::uint8_t
    {
        /** @brief 协议描述。 */
        Protocol,
        /** @brief 载体描述。 */
        Carrier,
    };

    /** @brief 协议监听准备阶段所需的证书 owner。 */
    enum class TlsResourceRequirement : std::uint8_t
    {
        /** @brief 无需登记额外证书资源。 */
        None,
        /** @brief 要求原生 TLS 证书和私钥。 */
        NativeCertificate,
        /** @brief 可使用原生 TLS 证书或原生 TLS 载体。 */
        NativeCertificateOrCarrier,
    };

    /** @brief 描述内建协议或载体的身份、能力和支持范围。 */
    struct ProtocolDescriptor final
    {
        /** @brief 描述的是协议还是载体。 */
        DescriptorKind Kind{DescriptorKind::Protocol};
        /** @brief 协议类型标识；静态目录中的载体项使用 TLS 类型。 */
        Prism::Contract::ProtocolType Id{Prism::Contract::ProtocolType::Unknown};
        /** @brief 协议或载体名称的借用视图；静态目录项指向静态存储。 */
        std::string_view Name;
        /** @brief 装配该项所需的能力集合。 */
        Builtin::CapSet Requires{};
        /** @brief 该项声明提供的能力集合。 */
        Builtin::CapSet Provides{};
        /** @brief 是否声明支持 TCP 识别入口。 */
        bool SupportsTcp{false};
        /** @brief 是否声明支持 QUIC 绑定入口。 */
        bool SupportsQuic{false};
        /** @brief 载体描述的类型；非载体项通常为 None。 */
        CarrierKind Carrier{CarrierKind::None};
        /** @brief 账户凭据配置使用的借用键；没有对应键时为空。 */
        std::string_view AccountKey;
        /** @brief 监听准备时需要的 TLS 证书资源类别。 */
        TlsResourceRequirement TlsResource{TlsResourceRequirement::None};

        /**
         * @brief 按描述类别和 QUIC 支持状态生成正式槽位键。
         * @return 载体返回 TLS 槽键；QUIC 协议返回 QUIC 槽键，其余返回 TCP 槽键。
         */
        [[nodiscard]] constexpr auto Slot() const noexcept
            -> ProviderKey
        {
            if (Kind == DescriptorKind::Carrier)
            {
                return {ProviderCategory::TlsCarrier, Carrier};
            }
            if (SupportsQuic)
            {
                return {ProviderCategory::QuicProxy, Id};
            }
            return {ProviderCategory::TcpProxy, Id};
        }
    };

    /** @brief 提供启动装配使用的只读静态协议与载体描述。 */
    class ProtoCat final
    {
    public:
        /**
         * @brief 读取全部协议与载体描述。
         * @return 借用静态目录的只读视图。
         */
        [[nodiscard]] static constexpr auto All() noexcept
            -> std::span<const ProtocolDescriptor>
        {
            return Descriptors_;
        }

        /**
         * @brief 按名称查找描述，支持 websocket 别名。
         * @param Name 调用期间借用的名称，按大小写精确比较。
         * @return 找到时返回描述副本，否则返回空值。
         */
        [[nodiscard]] static auto Find(const std::string_view Name) noexcept
            -> std::optional<ProtocolDescriptor>;

        /**
         * @brief 按协议类型查找描述。
         * @param Id 要查找的协议类型。
         * @return 找到时返回协议描述副本，否则返回空值。
         */
        [[nodiscard]] static auto Find(const Prism::Contract::ProtocolType Id) noexcept
            -> std::optional<ProtocolDescriptor>;

        /**
         * @brief 按类型化槽位键查找描述。
         * @param Key 调用期间借用的槽位键。
         * @return 找到时返回描述副本，不存在的槽位返回空值。
         */
        [[nodiscard]] static auto Find(const ProviderKey& Key) noexcept
            -> std::optional<ProtocolDescriptor>;

        /**
         * @brief 按 TLS carrier 类型查找描述。
         * @param Kind 要查找的载体类型。
         * @return 找到时返回描述副本，否则返回空值。
         */
        [[nodiscard]] static auto Find(const CarrierKind Kind) noexcept
            -> std::optional<ProtocolDescriptor>;

        /**
         * @brief 获取载体或 TrustTunnel 协议候选的稳定名称。
         * @param Kind 载体或候选类型。
         * @return 借用静态目录的名称；找不到时为空视图。
         */
        [[nodiscard]] static auto CarrierName(const CarrierKind Kind) noexcept
            -> std::string_view;

    private:
        /** @brief 编译期固定的协议与载体描述表。 */
        inline static constexpr std::array<ProtocolDescriptor, 17> Descriptors_{
            ProtocolDescriptor{DescriptorKind::Protocol, Prism::Contract::ProtocolType::Http, "http",
                               Builtin::CapSet{Builtin::Capability::Transport},
                               Builtin::CapSet{Builtin::Capability::Stream}, true, false,
                               CarrierKind::None, "Http"},
            ProtocolDescriptor{DescriptorKind::Protocol, Prism::Contract::ProtocolType::Socks5, "socks5",
                               Builtin::CapSet{Builtin::Capability::Transport},
                               Builtin::CapSet{Builtin::Capability::Stream,
                                                      Builtin::Capability::Datagram,
                                                      Builtin::Capability::Multiplex},
                               true, false, CarrierKind::None, "Socks5"},
            ProtocolDescriptor{DescriptorKind::Protocol, Prism::Contract::ProtocolType::Vless, "vless",
                               Builtin::CapSet{Builtin::Capability::Transport},
                               Builtin::CapSet{Builtin::Capability::Stream,
                                                      Builtin::Capability::Datagram,
                                                      Builtin::Capability::Multiplex},
                               true, false, CarrierKind::None, "Vless"},
            ProtocolDescriptor{DescriptorKind::Protocol, Prism::Contract::ProtocolType::Trojan, "trojan",
                               Builtin::CapSet{Builtin::Capability::Transport},
                               Builtin::CapSet{Builtin::Capability::Stream,
                                                      Builtin::Capability::Datagram,
                                                      Builtin::Capability::Multiplex},
                               true, false, CarrierKind::None, "Trojan"},
            ProtocolDescriptor{DescriptorKind::Protocol, Prism::Contract::ProtocolType::Vmess, "vmess",
                               Builtin::CapSet{Builtin::Capability::Transport},
                               Builtin::CapSet{Builtin::Capability::Stream,
                                                      Builtin::Capability::Datagram,
                                                      Builtin::Capability::Multiplex},
                               true, false, CarrierKind::None, "Vmess"},
            ProtocolDescriptor{DescriptorKind::Protocol, Prism::Contract::ProtocolType::Shadowsocks, "ss2022",
                               Builtin::CapSet{Builtin::Capability::Transport},
                               Builtin::CapSet{Builtin::Capability::Stream,
                                                      Builtin::Capability::Datagram,
                                                      Builtin::Capability::Multiplex},
                               true, false, CarrierKind::None, "Shadowsocks2022"},
            ProtocolDescriptor{DescriptorKind::Protocol,
                               Prism::Contract::ProtocolType::Hysteria2,
                               "hysteria2",
                               Builtin::CapSet{Builtin::Capability::Quic},
                               Builtin::CapSet{Builtin::Capability::Quic, Builtin::Capability::Alpn},
                               false, true, CarrierKind::None,
                               {},
                               TlsResourceRequirement::NativeCertificateOrCarrier},
            ProtocolDescriptor{DescriptorKind::Protocol,
                               Prism::Contract::ProtocolType::Tuic,
                               "tuic",
                               Builtin::CapSet{Builtin::Capability::Quic},
                               Builtin::CapSet{Builtin::Capability::Quic, Builtin::Capability::Alpn},
                               false, true, CarrierKind::None,
                               {},
                               TlsResourceRequirement::NativeCertificateOrCarrier},
            ProtocolDescriptor{
                DescriptorKind::Protocol, Prism::Contract::ProtocolType::AnyTls, "anytls",
                Builtin::CapSet{Builtin::Capability::Transport, Builtin::Capability::Tls},
                Builtin::CapSet{Builtin::Capability::Stream, Builtin::Capability::Multiplex},
                true, false, CarrierKind::None, "AnyTls",
                TlsResourceRequirement::NativeCertificateOrCarrier},
            ProtocolDescriptor{
                DescriptorKind::Protocol, Prism::Contract::ProtocolType::TrustTunnel, "trusttunnel",
                Builtin::CapSet{Builtin::Capability::Transport, Builtin::Capability::Tls,
                                       Builtin::Capability::Alpn},
                Builtin::CapSet{Builtin::Capability::Stream, Builtin::Capability::Datagram},
                true, false, CarrierKind::None, "TrustTunnel", TlsResourceRequirement::NativeCertificate},
            ProtocolDescriptor{
                DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "native",
                Builtin::CapSet{Builtin::Capability::Tls},
                Builtin::CapSet{Builtin::Capability::Stream}, true, false, CarrierKind::Native},
            ProtocolDescriptor{DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "reality",
                               Builtin::CapSet{Builtin::Capability::Tls},
                               Builtin::CapSet{Builtin::Capability::Stream}, true, false,
                               CarrierKind::Reality},
            ProtocolDescriptor{DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "shadowtls",
                               Builtin::CapSet{Builtin::Capability::Tls},
                               Builtin::CapSet{Builtin::Capability::Stream}, true, false,
                               CarrierKind::Shadowtls},
            ProtocolDescriptor{
                DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "restls",
                Builtin::CapSet{Builtin::Capability::Tls},
                Builtin::CapSet{Builtin::Capability::Stream}, true, false, CarrierKind::Restls},
            ProtocolDescriptor{DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "ws",
                               Builtin::CapSet{Builtin::Capability::Tls},
                               Builtin::CapSet{Builtin::Capability::Stream}, true, false,
                               CarrierKind::WebSocket},
            ProtocolDescriptor{
                DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "xhttp",
                Builtin::CapSet{Builtin::Capability::Tls},
                Builtin::CapSet{Builtin::Capability::Stream}, true, false, CarrierKind::Xhttp},
            ProtocolDescriptor{
                DescriptorKind::Carrier, Prism::Contract::ProtocolType::Tls, "gun",
                Builtin::CapSet{Builtin::Capability::Tls},
                Builtin::CapSet{Builtin::Capability::Stream}, true, false, CarrierKind::Gun}};
    };

} // namespace Prism::Composition::Protocol
