/** @file Prepared.hpp @brief SS2022 实例材料准备；全部 PSK 必须属于原 generation 的账户记录。 */
#pragma once
#include <Prism/Contract/Services/AuthSvcs.hpp>
#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>
#include <Prism/Contract/Services/Datagram/Egress.hpp>
#include <Prism/Contract/Ingress/ProvFail.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Protocols/Common/Authentication/CredPin.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022
{
    /** @brief SS2022 实例的 TCP 和原始 UDP 配置。 */
    struct BindingConfig final
    {
        /** @brief 是否启用 TCP 接入。 */
        bool EnableTcp{true};
        /** @brief 是否启用原始 UDP 接入。 */
        bool RawUdp{false};
        /** @brief 认证时间戳允许的误差，单位为秒，必须在 1 至 30 之间。 */
        std::uint64_t TimeWindow{MaxTimestampSkewSeconds};
        /** @brief UDP 转发操作的期限。 */
        std::chrono::milliseconds RelayTimeout{2000};
        /** @brief UDP 对端会话的空闲期限。 */
        std::chrono::milliseconds PeerIdleTimeout{60000};
        /** @brief 最多保留的 UDP 对端数量。 */
        std::size_t MaxPeers{1024};
    };

    /** @brief 一次实例材料准备的配置。 */
    struct Preparation final
    {
        /** @brief 实例名称。 */
        std::string Instance;
        /** @brief 账户和绑定所属的 generation 句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief TCP 和 UDP 配置。 */
        BindingConfig Config;
    };

    /** @brief SS2022 实例使用的网络、认证和观测服务。 */
    struct BindingServices final
    {
        /** @brief 协议绑定使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief generation 对应的认证服务。 */
        Prism::Contract::AuthSvcs Authentication;
        /** @brief UDP 关联工厂的共享句柄。 */
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations;
        /** @brief UDP 数据报发送服务的共享句柄。 */
        std::shared_ptr<Prism::Contract::DatagramSender> Sender;
        /** @brief 流量观测服务的共享句柄。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
    };

    /** @brief 持有实例配置、服务和账户凭据的准备结果。 */
    struct Prepared final
    {
        /** @brief 实例配置和 generation。 */
        Preparation Input;
        /** @brief 实例服务句柄。 */
        BindingServices Services;
        /** @brief 固定账户材料及其 generation 的凭据列表。 */
        std::vector<Prism::Protocols::CredPin> Credentials;

        /**
         * @brief 按值接管配置和服务。
         * @param InputValue 实例配置。
         * @param ServicesValue 实例服务。
         */
        Prepared(Preparation InputValue, BindingServices ServicesValue)
            : Input(std::move(InputValue)), Services(std::move(ServicesValue))
        {
        }

        /**
         * @brief 移交准备结果。
         * @param 1 被移交的准备结果。
         */
        Prepared(Prepared&&) = default;

        /**
         * @brief 移交并替换准备结果。
         * @param 1 被移交的准备结果。
         * @return 当前准备结果的引用。
         */
        auto operator=(Prepared&&)
            -> Prepared& = default;

        /**
         * @brief 准备结果不可复制。
         * @param 1 不可复制的准备结果。
         */
        Prepared(const Prepared&) = delete;
    };

    /**
     * @brief 校验实例配置、服务和凭据并准备绑定材料。
     * @param Input 按值传入的实例配置和 generation。
     * @param Services 按值传入的实例服务。
     * @return 成功返回持有材料的准备结果；失败返回 provider 错误。
     */
    [[nodiscard]] auto Prepare(Preparation Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProvFail>;

    /**
     * @brief 复制协议使用的 16 字节预共享密钥。
     * @param Record 借用的账户材料，凭据内容须至少包含 16 字节。
     * @return 按值拥有的密钥字节。
     */
    [[nodiscard]] auto WireKey(const Prism::Protocols::CredPin& Record)
        -> std::array<std::uint8_t, 16>;
} // namespace Prism::Shadowsocks2022
