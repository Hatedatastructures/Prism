/**
 * @file Admission.hpp
 * @brief Hysteria2 admission provider 关闭辅助函数声明。
 */
#pragma once

#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <expected>

namespace Prism::Hysteria2
{
    /**
     * @brief 请求关闭尚未移交给子流的提供者。
     * @param Provider 待关闭的流提供者；空值无需处理。
     * @return 返回关闭请求结果；异常转换为失败，不表示活动已排空。
     */
    [[nodiscard]] auto CloseStream(const Prism::Quic::SharedStreamProvider& Provider) noexcept
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 请求取消并关闭尚未移交给包子会话的提供者。
     * @param Provider 待关闭的包提供者；空值无需处理。
     * @return 调用完成返回空结果，异常转换为失败；不表示活动已排空。
     */
    [[nodiscard]] auto CloseDatagram(const Prism::Quic::SharedDatagramProvider& Provider) noexcept
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 从 QUIC 绑定服务构造 Hysteria2 准入服务。
     * @param Services 按值接收的网络、转发和流量服务。
     * @return 持有相关服务的准入服务集合。
     */
    [[nodiscard]] auto BindServices(Prism::Contract::QuicBindingServices Services)
        -> AdmissionServices;
} // namespace Prism::Hysteria2
