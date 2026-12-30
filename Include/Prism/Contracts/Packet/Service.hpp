/**
 * @file Service.hpp
 * @brief 协议包解析、观察与超时服务。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Target.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <chrono>
#include <expected>
#include <functional>
#include <memory>

namespace Prism::Contract
{

    /** @brief 协议包解析、流量观察和空闲超时服务。 */
    struct DatagramServices final
    {
        /**
         * @brief 解析函数拥有 resolver、按值接管 Target，并将协程取消传播至解析。
         * @note 等待体携带 UDP 端点或 Failure；异常与取消结果由解析实现处理。
         */
        using ResolveFn = std::function<boost::asio::awaitable<
            std::expected<boost::asio::ip::udp::endpoint, Prism::Fault::Failure>>(Prism::Network::Target)>;
        /** @brief 包会话的空闲超时。 */
        std::chrono::milliseconds IdleTimeout{std::chrono::seconds(60)};
        /** @brief 解析目标的可调用对象。 */
        ResolveFn Resolve;
        /** @brief 随会话保活的流量观察 owner；观察失败不得中断业务。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
    };
} // namespace Prism::Contract
