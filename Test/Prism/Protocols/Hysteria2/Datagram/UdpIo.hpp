/** @file UdpIo.hpp @brief 持久关联测试的 UDP 收发辅助设施。 */
#pragma once

#include <utility>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstdint>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /**
     * @brief 接收数据报并检查单字节内容。
     * @param Socket 借用的套接字，须在协程完成前保持有效。
     * @param Expected 预期的负载字节。
     * @return 数据报发送方的端点；接收错误时抛出异常。
     */
    [[nodiscard]] auto ReceiveUdp(Udp::socket& Socket, std::uint8_t Expected)
        -> Net::awaitable<Udp::endpoint>
    {
        std::array<std::uint8_t, 16> Buffer{};
        Udp::endpoint Sender;
        const auto Count =
            co_await Socket.async_receive_from(Net::buffer(Buffer), Sender, Net::use_awaitable);
        EXPECT_EQ(Count, 1U);
        if (Count == 1U)
            EXPECT_EQ(Buffer[0], Expected);
        co_return Sender;
    }

    /**
     * @brief 发送单字节数据报并检查写入长度。
     * @param Socket 借用的套接字，须在协程完成前保持有效。
     * @param Target 接收端点。
     * @param Byte 待发送的字节。
     * @return 发送和长度检查结束后完成；发送错误时抛出异常。
     */
    auto SendUdp(Udp::socket& Socket, Udp::endpoint Target, std::uint8_t Byte)
        -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, 1> Payload{Byte};
        const auto Sent = co_await Socket.async_send_to(Net::buffer(Payload), Target, Net::use_awaitable);
        EXPECT_EQ(Sent, Payload.size());
    }

} // namespace
