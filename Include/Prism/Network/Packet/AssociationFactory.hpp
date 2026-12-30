/**
 * @file AssociationFactory.hpp
 * @brief 持久 UDP 出站 association 工厂。
 */
#pragma once

#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Network/AddressPolicy.hpp>

#include <memory>

namespace Prism::Network::Dns
{
    class Resolver;
}

namespace Prism::Network
{
    namespace Net = boost::asio;

    /**
     * @brief 创建持有独占 socket 的包关联，并共享持有 DNS 解析器。
     * @details 工厂析构不取消已创建的对象或解析。
     */
    class AssocFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        /**
         * @brief 接收用于域名解析的共享解析器与出站地址策略。
         * @param Resolver 共享解析器；为空时域名解析失败，数值地址仍可解析。
         * @param Policy 出站目标 IP 地址访问策略。
         */
        explicit AssocFactory(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
            OutboundPolicy Policy = OutboundPolicy::AllowAll);

        /**
         * @brief 创建一个包关联。
         * @param Executor 关联使用的执行器，须有效。
         * @param Limits 关联使用的资源限制。
         * @return 成功返回独占关联；执行器或限制无效及创建失败时返回错误。
         */
        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssoc>, Prism::Fault::Failure> override;

        /**
         * @brief 将目标解析为 UDP 端点。
         * @param Target 按值接收的目标主机和端口。
         * @return 等待结束后返回端点；目标无效、解析失败或取消时返回错误。
         */
        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>> override;

    private:
        /**
         * @brief 在异步解析期间保留解析器、出站策略和目标。
         * @param Resolver 共享解析器；数值地址不依赖它。
         * @param Policy 本次解析应用的出站地址访问策略。
         * @param Target 按值接收的目标主机和端口。
         * @return 等待结束后返回端点；目标无效、禁止访问、解析失败或取消时返回错误。
         */
        [[nodiscard]] static auto ResolveOwned(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
            OutboundPolicy Policy, Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

        /** @brief 发起域名解析时共享持有的解析器，可为空。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver_;
        /** @brief 工厂分配关联及解析目标时使用的出站策略。 */
        OutboundPolicy Policy_{OutboundPolicy::AllowAll};
    };
} // namespace Prism::Network
