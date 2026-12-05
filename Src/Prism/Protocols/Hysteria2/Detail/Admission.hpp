/**
 * @file Admission.hpp
 * @brief Hysteria2 admission provider 关闭辅助函数声明。
 */
#pragma once

#include <Prism/Protocols/Hysteria2/Datagram/Detail/PeerClose.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <expected>

namespace Prism::Hysteria2
{
    /**
     * @brief 请求关闭尚未移交给子流的提供者。
     * @param Provider 待关闭的流提供者；空值无需处理。
     * @return 返回关闭请求结果；异常转换为失败，不表示活动已排空。
     */
    [[nodiscard]] auto CloseStream(const Prism::Quic::SharedStreamProvider &Provider) noexcept
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 请求取消并关闭尚未移交给数据报子会话的提供者。
     * @param Provider 待关闭的数据报提供者；空值无需处理。
     * @return 调用完成返回空结果，异常转换为失败；不表示活动已排空。
     */
    [[nodiscard]] auto CloseDatagram(const Prism::Quic::SharedDatagramProvider &Provider) noexcept
        -> std::expected<void, Prism::Fault::Failure>;
}
