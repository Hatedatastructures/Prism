/**
 * @file TunnCand.hpp
 * @brief 原生 TLS 与 TrustTunnel HTTP/2 分层候选契约。
 */

#pragma once

#include <Prism/Composition/Recognition/CandModel.hpp>
#include <Prism/Composition/Recognition/TlsFactory.hpp>
#include <Prism/Protocols/Trusttunnel/IngressFac.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <memory>

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /**
     * @struct TrusttunnelCandidateState
     * @brief TrustTunnel TLS 候选共享的上下文和 wire/auth binding。
     * @details 不借用配置或上下文裸引用。
     */
    struct TrusttunnelCandidateState final
    {
        /** @brief 共享持有的原生 TLS 上下文；为空时接入返回 NotSupported。 */
        std::shared_ptr<Net::ssl::context> NativeTls;
        /** @brief 共享持有的 wire 与认证绑定；为空时接入返回 NotSupported。 */
        Prism::Trusttunnel::SharedWireAuthBinding Binding;
    };

    /**
     * @brief 使用已准备状态接收 TrustTunnel HTTP/2 连接。
     * @param State 按值接收并在异步接入期间持有的 TLS 上下文与认证 binding。
     * @param Inbound 按值移交的入站载体。
     * @return 等待接入后返回载体或错误；缺少 TLS 上下文或 binding 时返回 NotSupported 和原载体，
     *         进入接收流程后的失败不保证返还输入载体。
     */
    [[nodiscard]] auto AcceptPreparedTrusttunnel(TrusttunnelCandidateState State,
                                                 Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<Core::CarrierAcceptResult>;

    /**
     * @brief 创建原生 TLS 与 TrustTunnel HTTP/2 的分层候选。
     * @param Options 按值接收的候选元数据；此工厂使用其中的 Id 和 Name。
     * @param NativeTls 共享的 TLS 上下文。
     * @param Binding 共享的 wire/auth binding。
     * @return 持有接入状态的候选；上下文或 binding 缺失将在接入时返回 NotSupported。
     * @note 外层使用 trusttunnel scheme、h2 ALPN，并作为回落候选。
     * @note 接入委托的协程完成前，须保持被调用的回调副本有效。
     */
    [[nodiscard]] auto MakeTrusttunnelCandidate(CandidateOptions Options,
                                                std::shared_ptr<Net::ssl::context> NativeTls,
                                                Prism::Trusttunnel::SharedWireAuthBinding Binding)
        -> CandidateBinding;

} // namespace Prism::Composition::Recognition
