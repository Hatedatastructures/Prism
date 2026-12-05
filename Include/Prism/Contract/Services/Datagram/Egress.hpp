/** @file Egress.hpp @brief 解析/交换和回包的独立数据报服务端口。 */
#pragma once
#include <Prism/Contract/Services/Datagram.hpp>
#include <Prism/Contract/Ingress/Datagram/Raw.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Target.hpp>
#include <boost/asio/ip/udp.hpp>
#include <chrono>
#include <cstddef>
#include <optional>
#include <cstdint>
#include <vector>

namespace Prism::Contract
{
    /** @brief 一次数据报交换所需的目标、载荷和超时。 */
    struct DatagramExchangeRequest final
    {
        /** @brief 数据报目标。 */
        Prism::Network::Target Target;
        /** @brief 请求拥有的载荷。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 请求关联的账户身份。 */
        Prism::AccountId AccountId;
        /** @brief 交换的超时时长。 */
        std::chrono::milliseconds Timeout{2000};
    };

    /** @brief 一次数据报交换的结果和已发送进度。 */
    struct DatagramExchangeResult final
    {
        /** @brief 唯一失败值；成功时实现显式写入成功值。 */
        Prism::Fault::Failure Failure{Prism::Fault::Code::IoError,
                                      {}};
        /** @brief 接收数据报的来源。 */
        boost::asio::ip::udp::endpoint Source;
        /** @brief 收到的载荷。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 已发送的字节数；后续接收失败时仍保留。 */
        std::size_t Uploaded{0};
    };

    /** @brief 接管请求字节并返回数据报交换结果。 */
    class DatagramEgress
    {
    public:
        /** @brief 销毁数据报交换服务。 */
        virtual ~DatagramEgress() = default;

        /**
         * @brief 在调用者当前 executor 上执行一次交换。
         * @param Request 按值接管的目标、载荷和交换选项。
         * @return 等待交换结束后返回结果；取消或超时写入 Failure，接收失败仍保留已发送字节数。
         * @note 实现负责关闭私有 socket；UDP 无半关闭。
         */
        [[nodiscard]] virtual auto Exchange(DatagramExchangeRequest Request)
            -> boost::asio::awaitable<DatagramExchangeResult> = 0;
    };

    /** @brief 接管回包字节到发送完成；sender 借用公共 socket，不拥有关闭权，无半关闭。 */
    class DatagramSender
    {
    public:
        /** @brief 销毁回包发送服务。 */
        virtual ~DatagramSender() = default;

        /**
         * @brief 异步发送一个回包。
         * @param Packet 按值接管至发送完成的数据报。
         * @return 等待发送结束后返回错误码；成功时错误码为空。
         */
        [[nodiscard]] virtual auto Send(DatagramPacket Packet)
            -> boost::asio::awaitable<boost::system::error_code> = 0;

        /**
         * @brief 尝试在调用线程直接完成同步非阻塞发送，不跨 executor。
         * @param Packet 借用的待发送数据报。
         * @return true 表示整包已提交，false 表示确定失败；不可用或 WouldBlock 返回空值。
         * @note 空值时调用方可回退到 Send；默认实现始终返回空值。
         */
        [[nodiscard]] virtual auto TryDirect(DatagramPacket& Packet)
            -> std::optional<bool>
        {
            return std::nullopt;
        }
    };
}
