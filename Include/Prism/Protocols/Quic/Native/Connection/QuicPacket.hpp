/**
 * @file QuicPacket.hpp
 * @brief 原生 QUIC 出站包及其发送回执。
 */
#pragma once

#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <memory>

namespace Prism::Quic::Detail
{
    struct DatagramSendControl;

    /** @brief 保存一个待发送 QUIC 包、目标地址和可选数据报回执。 */
    struct QuicPacket final
    {
        /** @brief 单个出站 UDP 载荷的最大字节数。 */
        static constexpr std::size_t MaxBytes{1472U};

        /** @brief 编码后等待发送的 QUIC 包字节。 */
        std::array<std::byte, MaxBytes> Data{};
        /** @brief Data 中有效字节数；零表示尚未提交的预约。 */
        std::size_t Length{0};
        /** @brief 本包发送到的 UDP 对端。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 数据报发送完成时通知的控制节点。 */
        std::weak_ptr<DatagramSendControl> Receipt;
        /** @brief 本包是否占用控制包槽位。 */
        bool Control{false};
    };
} // namespace Prism::Quic::Detail
