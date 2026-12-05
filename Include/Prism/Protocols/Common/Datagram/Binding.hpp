/** @file Binding.hpp @brief 工厂向协议会话移交数据报服务和观察快照。 */
#pragma once
#include <Prism/Protocols/Common/Datagram/DgramObs.hpp>
#include <Prism/Contract/Services/Datagram.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Target.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <expected>

namespace Prism::Protocols
{
    /** @brief 数据报会话使用的服务和观察快照。 */
    struct DatagramBinding final
    {
        /** @brief 数据报出站和解析服务。 */
        Prism::Contract::DatagramServices Services;
        /** @brief 请求与结束摘要的观察信息。 */
        DgramObs Observation;
    };

    /**
     * @brief 将协议目标解析为 UDP 端点。
     * @param Services 解析服务，须保持有效至协程结束；没有解析器时仅接受字面 IP。
     * @param Target 按值传入的目标地址和端口。
     * @return 等待解析结束；成功返回端点，无效目标或解析失败返回错误。
     */
    [[nodiscard]] auto ResolveDatagram(const Prism::Contract::DatagramServices& Services,
        Prism::Network::Target Target)
        -> boost::asio::awaitable<std::expected<
            boost::asio::ip::udp::endpoint, Prism::Fault::Failure>>;
}
