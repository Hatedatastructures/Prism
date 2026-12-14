/**
 * @file Egress.hpp
 * @brief 拥有私有 UDP socket 的通用解析、交换和回包服务。
 */
#pragma once

#include <Prism/Contracts/Packet/Egress.hpp>
#include <Prism/Network/AddressPolicy.hpp>

#include <boost/asio/awaitable.hpp>

#include <memory>

namespace Prism::Network::Dns
{
    class Resolver;
}

namespace Prism::Network
{
    namespace Net = boost::asio;

    /**
     * @class UdpEgress
     * @brief 执行一次 UDP 解析、发送和接收。
     * @details 每次交换拥有并关闭自己的 socket。
     */
    class UdpEgress final : public Prism::Contract::DatagramEgress
    {
    public:
        /**
         * @brief 接管 DNS resolver 的共享所有权并配置出站策略。
         * @param Resolver 共享解析器；为空时域名解析失败，数值地址仍可使用。
         * @param Policy 出站目标 IP 地址访问策略。
         */
        explicit UdpEgress(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
            OutboundPolicy Policy = OutboundPolicy::AllowAll);

        /**
         * @brief 执行一次拥有型 UDP 交换。
         * @param Request 目标、payload、账户和超时预算；调用后由返回协程帧接管。
         * @return 等待交换结束后返回来源、回复、上传字节数和 Failure；接收失败时保留已发送字节数。
         * @details 超时预算覆盖解析、发送和接收。
         * @note 调用时复制 Resolver owner，服务对象可在交换期间释放；取消或超时会收束本次操作。
         * @note 交换准备阶段抛出的异常直接传播。
         * @note 核心协程抛异常后，计时器仍可能成功并交付 Timeout。
         */
        [[nodiscard]] auto Exchange(Prism::Contract::DatagramExchangeRequest Request)
            -> Net::awaitable<Prism::Contract::DatagramExchangeResult> override;

    private:
        /** @brief 交换与超时路径共享的上传进度。 */
        struct ExchangeProgress;

        /**
         * @brief 保活输入并以总超时预算运行一次包交换。
         * @param ResolverOwner 交换期间持有的解析器，可为空。
         * @param Request 按值接收的目标、载荷和超时预算。
         * @return 等待交换或超时结束后返回结果；超时及系统错误携带已上传字节数。
         */
        [[nodiscard]] static auto ExchangeOwned(std::shared_ptr<Prism::Network::Dns::Resolver> ResolverOwner,
            OutboundPolicy Policy, Prism::Contract::DatagramExchangeRequest Request)
            -> Net::awaitable<Prism::Contract::DatagramExchangeResult>;

        /**
         * @brief 解析目标，发送包并等待该目标的回复。
         * @param Policy 出站目标 IP 地址访问策略。
         * @param Request 共享进度、目标、解析器与载荷上下文。
         * @param Progress 借用的共享进度句柄，须保持有效直至协程结束。
         * @return 等待结束后返回回复或错误；发送完成后更新已上传字节数。
         */
        [[nodiscard]] static auto ExchangeCore(OutboundPolicy Policy,
            std::pair<std::shared_ptr<Prism::Network::Dns::Resolver>, Prism::Contract::DatagramExchangeRequest> Input,
            const std::shared_ptr<ExchangeProgress>& Progress)
            -> Net::awaitable<Prism::Contract::DatagramExchangeResult>;

        /** @brief 启动交换时复制的解析器所有者，可为空。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver_;
        /** @brief 本服务使用的出站地址访问策略。 */
        OutboundPolicy Policy_{OutboundPolicy::AllowAll};
    };
} // namespace Prism::Network
