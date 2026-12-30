/**
 * @file Egress.hpp
 * @brief Contract::StreamEgress 端口：把 TCP 拨号全部委托给唯一 Dialer engine。
 */

#pragma once

#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>

#include <chrono>
#include <expected>
#include <memory>
#include <system_error>

namespace Prism::Network
{
    /** @brief 冷路径注入 executor、DNS owner 与拨号总 deadline；不含协议选择。 */
    struct StreamEgressOptions final
    {
        /** @brief 拨号器使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 域名解析使用的共享解析器。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver;
        /** @brief 单次拨号使用的总超时预算。 */
        std::chrono::milliseconds Timeout;
        /** @brief 出站目标 IP 地址访问策略。 */
        OutboundPolicy Outbound{OutboundPolicy::AllowAll};
        /** @brief 是否允许使用 IPv6 拨号候选。 */
        bool EnableIpv6{true};
    };

    /**
     * @brief 使用 Dialer 建立出站流载体。
     * @details 拨号失败前等待候选退出。
     */
    class DialEgress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 使用注入的执行器、解析器和预算创建拨号出站。
         * @param Options 按值接收的拨号参数。
         */
        explicit DialEgress(StreamEgressOptions Options);

        /**
         * @brief 建立并交付出站流载体。
         * @param Target 按值提交的目标。
         * @return 成功返回载体；取消、超时或拨号失败时返回错误。
         * @note 拨号完成后，若 socket 不在本协程 executor，则迁移至该 executor；迁移失败返回错误。
         * @note 接收方负责载体的半关闭和最终关闭。
         */
        [[nodiscard]] auto Connect(Prism::Network::Target Target)
            -> boost::asio::awaitable<
            std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override;

    private:
        /** @brief 执行目标解析和 TCP 拨号的引擎。 */
        Prism::Network::Dialer::Dialer Dialer_;
    };
} // namespace Prism::Network
