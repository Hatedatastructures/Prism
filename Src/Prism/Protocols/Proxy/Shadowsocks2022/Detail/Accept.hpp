/**
 * @file Accept.hpp
 * @brief SS2022 服务端握手失败的上游所有权策略。
 */
#pragma once

#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>

namespace Prism::Shadowsocks2022::Detail
{
    /** @brief 控制服务端握手失败后的上游关闭策略。 */
    enum class AcceptFailurePolicy
    {
        /** @brief 握手失败时请求连接关闭。 */
        CloseUpstream,
        /** @brief 不在此处关闭上游，由调用方负责最终关闭。 */
        PreserveUpstream
    };

    /**
     * @brief 执行服务端握手，并按策略处理握手失败。
     * @param Upstream 按值传入的上游载体共享句柄。
     * @param Config 借用的服务端配置，须保持有效至操作完成。
     * @param FailurePolicy 握手失败后的上游关闭策略。
     * @return 等待握手完成；成功返回请求和连接，失败返回错误。
     * @details 保留上游时调用方负责最终关闭。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config,
        AcceptFailurePolicy FailurePolicy)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;
} // namespace Prism::Shadowsocks2022::Detail
