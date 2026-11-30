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
    struct DatagramExchangeRequest final
    {
        Prism::Network::Target Target;
        std::vector<std::uint8_t> Payload;
        Prism::AccountId AccountId;
        std::chrono::milliseconds Timeout{2000};
    };
    struct DatagramExchangeResult final
    {
        Prism::Fault::Failure Failure{Prism::Fault::Code::IoError, {}}; ///< 唯一失败值；成功时实现显式写入成功值。
        boost::asio::ip::udp::endpoint Source;
        std::vector<std::uint8_t> Payload;
        std::size_t Uploaded{0}; ///< 已发送进度；后续接收失败时仍保留。
    };
    /**
     * @brief 接管请求字节并返回数据报交换结果。
     * @details 实现使用调用者当前 executor；取消与 timeout 作为唯一 Failure 返回。若发送完成而接收失败，
     *          返回仍包含已发送字节数，因而错误与部分进度由同一结果值携带。UDP 无半关闭；服务实现关闭其私有 socket。
     */
    class DatagramEgress
    {
    public:
        virtual ~DatagramEgress() = default;
        [[nodiscard]] virtual auto Exchange(DatagramExchangeRequest Request)
            -> boost::asio::awaitable<DatagramExchangeResult> = 0;
    };
    /** @brief 接管回包字节到发送完成；sender 借用公共 socket，不拥有关闭权，无半关闭。 */
    class DatagramSender
    {
    public:
        virtual ~DatagramSender() = default;
        [[nodiscard]] virtual auto Send(DatagramPacket Packet)
            -> boost::asio::awaitable<boost::system::error_code> = 0;

        /**
         * @brief 尝试在调用线程直接完成同步非阻塞发送，不跨 executor。
         * @details UDP 的内核 socket 对象本身并发安全；默认实现返回空表示不可用，
         *          调用方回退到 Send 的跨 executor 路径。WouldBlock/不可用都以空值表示。
         *          返回 true 表示整包已提交（UDP 无部分写），false 表示发送确定失败。
         */
        [[nodiscard]] virtual auto TryDirect(DatagramPacket& Packet) -> std::optional<bool>
        {
            return std::nullopt;
        }
    };
}
