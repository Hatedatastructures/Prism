/** @file Association.hpp @brief 持久 UDP 出站 association 工厂。 */
#pragma once

#include <Prism/Contract/Services/Datagram/Association.hpp>

#include <memory>

namespace Prism::Network::Dns
{
    class Resolver;
}

namespace Prism::Network
{
    namespace Net = boost::asio;

    /**
     * @brief 创建独占 socket 的 association；共享持有 DNS resolver。
     * @details association 与解析操作各自独立拥有其异步状态；工厂销毁不取消已创建对象或解析。
     */
    class DatagramAssociationFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        explicit DatagramAssociationFactory(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver);

        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>,
                Prism::Fault::Failure> override;

        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>> override;

    private:
        [[nodiscard]] static auto ResolveOwned(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
            Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver_;
    };
} // namespace Prism::Network
