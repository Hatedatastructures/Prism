/** @file StreamEgress.hpp @brief Contract::StreamEgress 端口：把 TCP 拨号全部委托给唯一 Dialer engine。 */

#pragma once

#include <Prism/Contract/Services/Stream.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>

#include <chrono>
#include <expected>
#include <memory>
#include <system_error>

namespace Prism::Network
{
    /** @brief 冷路径注入 executor、DNS owner 与拨号总 deadline；不含协议选择。 */
    struct StreamEgressOptions final
    {
        boost::asio::any_io_executor Executor;
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver;
        std::chrono::milliseconds Timeout;
    };

    /**
     * @class StreamEgress
     * @brief 拥有唯一拨号 engine 的 StreamEgress 实现。
     * @details 目标按值交给 engine；取消随 await 传播，失败不留下活跃候选或 socket。
     *          成功传输的半关闭与最终关闭由返回 owner 负责。
     */
    class StreamEgress final : public Prism::Contract::StreamEgress
    {
    public:
        explicit StreamEgress(StreamEgressOptions Options);

        /** @brief 接收 engine 的独占 socket 并发布流传输；失败保留原生 cause。 */
        [[nodiscard]] auto Connect(Prism::Network::Target Target)
            -> boost::asio::awaitable<std::expected<Prism::SharedTransmission, Prism::Fault::Failure>> override;

    private:
        Prism::Network::Dialer::Dialer Dialer_;
    };
} // namespace Prism::Network
