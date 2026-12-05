/**
 * @file State.hpp
 * @brief 数据报中继的队列和地址族资源状态。
 */
#pragma once

#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <vector>

namespace Prism::Protocols
{
    /** @brief 数据报中继使用的 Boost.Asio 命名空间。 */
    namespace Net = boost::asio;
    /** @brief 数据报中继使用的 UDP 协议类型。 */
    using Udp = Net::ip::udp;

    /** @brief 一条已解析 UDP 发送项；vector 拥有载荷直到 socket 写入完成。 */
    struct DatagramEgress final
    {
        /** @brief 解析后的 UDP 目标端点。 */
        Udp::endpoint Target;
        /** @brief 待发送的数据报载荷。 */
        std::vector<std::uint8_t> Payload;
    };

    /** @brief 一条已通过目标 peer 校验的 UDP 回复。 */
    struct DatagramReply final
    {
        /** @brief 已通过校验的来源端点。 */
        Udp::endpoint Source;
        /** @brief 收到的数据报载荷。 */
        std::vector<std::uint8_t> Payload;
    };

    /** @brief 一种地址族独占 socket、发送队列、peer 集与静默退休 timer。 */
    struct DatagramFamilyLane final
    {
        /** @brief 待发送数据报队列。 */
        using EgressQueue = Net::experimental::concurrent_channel<
            void(boost::system::error_code, DatagramEgress)>;
        /** @brief 通知 socket 就绪或发送结束的信号队列。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /**
         * @brief 创建一个地址族的数据报收发状态。
         * @param Executor socket、队列和计时器使用的执行器。
         * @param IsV6 是否使用 IPv6 地址族。
         */
        DatagramFamilyLane(Net::any_io_executor Executor, bool IsV6)
            : Socket(Executor), Outgoing(Executor, 64), Ready(Executor, 1),
              Idle(Executor), IsV6(IsV6)
        {
            Idle.expires_at(Net::steady_timer::time_point::max());
        }

        /** @brief 延迟打开的数据报 socket。 */
        Udp::socket Socket;
        /** @brief 等待发送的数据报队列。 */
        EgressQueue Outgoing;
        /** @brief 通知接收协程状态变化的队列。 */
        Signal Ready;
        /** @brief 发送结束后等待回复的空闲计时器。 */
        Net::steady_timer Idle;
        /** @brief 允许接收回复的目标端点集合。 */
        std::vector<Udp::endpoint> Peers;
        /** @brief 是否使用 IPv6。 */
        bool IsV6{false};
        /** @brief 发送循环是否已结束。 */
        bool SenderFinished{false};
    };

    namespace Detail
    {
        /**
         * @brief 按目标地址族选择数据报收发状态。
         * @param IsV4 目标是否为 IPv4。
         * @param V4 IPv4 收发状态。
         * @param V6 IPv6 收发状态。
         * @return 选中状态的引用；有效期由对应输入对象决定。
         */
        [[nodiscard]] inline auto SelectDatagramFamily(
            const bool IsV4, DatagramFamilyLane& V4, DatagramFamilyLane& V6) noexcept
            -> DatagramFamilyLane&
        {
            if (IsV4)
            {
                return V4;
            }
            return V6;
        }

        /**
         * @brief 取得数据报地址族对应的 UDP 协议。
         * @param IsV6 是否使用 IPv6 地址族。
         * @return 指定地址族的 UDP 协议值。
         */
        [[nodiscard]] inline auto DatagramProtocol(const bool IsV6)
            -> Udp
        {
            if (IsV6)
            {
                return Udp::v6();
            }
            return Udp::v4();
        }
    }
} // namespace Prism::Protocols
