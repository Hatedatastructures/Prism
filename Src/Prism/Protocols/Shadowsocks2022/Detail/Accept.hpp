/** @file Accept.hpp @brief SS2022 服务端握手失败的上游所有权策略。 */
#pragma once

#include <Prism/Protocols/Shadowsocks2022/Shadowsocks2022.hpp>

namespace Prism::Shadowsocks2022::Detail
{
    /** @brief 公共入口关闭失败上游；admission 重试入口保留 Replay 供下一凭据试验。 */
    enum class AcceptFailurePolicy
    {
        CloseUpstream,
        PreserveUpstream
    };

    /**
     * @brief 共享服务端握手实现，并按调用者策略处理失败上游。
     * @details PreserveUpstream 只适用于调用者已拥有最终 Replay/Admission 关闭责任的重试路径。
     */
    [[nodiscard]] auto Accept(SharedTransmission Upstream, const ServerConfig& Config,
        AcceptFailurePolicy FailurePolicy)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;
} // namespace Prism::Shadowsocks2022::Detail
