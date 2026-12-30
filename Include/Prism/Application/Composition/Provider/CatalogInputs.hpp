/**
 * @file CatalogInputs.hpp
 * @brief Provider prepare 的冷、typed 输入值。
 */
#pragma once

#include <Prism/Contracts/Ingress/ProtocolConfig.hpp>
#include <Prism/Contracts/Packet/Egress.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Http/V3/Server.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ssl/context.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace Prism::Composition::Provider
{
    /** @brief provider binding 的独立物理退休观察；Unknown 不能用于归还代次资源。 */
    enum class PhysicalRetirementState : std::uint8_t
    {
        /** @brief 已确认相关 owner 和资源达到退休条件。 */
        Retired,

        /** @brief 已知 owner 或关联资源尚未达到退休条件。 */
        Active,

        /** @brief 无法从 owner 确认退休状态。 */
        Unknown,
    };

    /** @brief 一个 configured protocol instance 的冷配置值。 */
    struct ConfiguredInstance final
    {
        /** @brief 协议实例配置。 */
        Prism::Contract::ProtocolConfig Protocol;

        /** @brief 是否启用该实例的 TCP 能力。 */
        bool Tcp{true};

        /** @brief 是否启用该实例的 UDP 能力。 */
        bool Udp{false};

        /** @brief 该实例使用的认证服务。 */
        Prism::Contract::AuthServices Authentication;
    };

    /**
     * @brief Prepare 按值接管代次、活动计数、协议实例与配置绑定。
     */
    struct Preparation final
    {
        /** @brief 保活配置代次材料。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 传递给下游的代次活动计数，不拥有运行时快照。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;

        /** @brief 要准备的协议实例。 */
        std::vector<ConfiguredInstance> Instances;

        /** @brief 用于准备监听和多路复用的协议绑定配置。 */
        std::vector<Prism::Contract::ProtocolBindingConfiguration> Bindings;
    };

    /** @brief 各协议 Prepared 阶段使用的 typed service 句柄。 */
    struct BindingServices final
    {
        /** @brief 供协议绑定使用的执行器。 */
        boost::asio::any_io_executor Executor;

        /** @brief 包关联及其配套服务。 */
        Prism::Contract::DatagramServices Associations;

        /** @brief 包出站服务句柄。 */
        std::shared_ptr<Prism::Contract::DatagramEgress> Egress;

        /** @brief 包发送服务句柄。 */
        std::shared_ptr<Prism::Contract::DatagramSender> Sender;

        /** @brief QUIC 监听和关联服务句柄。 */
        Prism::Contract::QuicBindingServices Quic;

        /** @brief HTTP/3 服务端工厂。 */
        std::shared_ptr<Prism::Http3::ServerFactory> Http3;

        /** @brief Mux root 的实际 owning dial/traffic/idle/buffer 能力。 */
        Prism::Contract::StreamServices Streams;

        /** @brief TCP provider 使用的正式 Native TLS 上下文；QUIC provider 使用 Quic.Listener。 */
        std::shared_ptr<boost::asio::ssl::context> NativeTls;
    };
} // namespace Prism::Composition::Provider
