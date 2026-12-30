/**
 * @file Stream.hpp
 * @brief 拨号与中继之间的上游端点契约。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Target.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <expected>
#include <functional>
#include <memory>
#include <variant>

namespace Prism
{
    class IoTransport;
}

namespace Prism::Network
{
    /** @brief 上游端点，持有已连接的原生 socket 或已建立的字节载体。 */
    using DialStream = std::variant<std::shared_ptr<Prism::IoTransport>, boost::asio::ip::tcp::socket>;

    /** @brief 在拨号服务的原执行域建立端点，按值交付端点或首因。
     * @note 目标借用至完成。取消等待候选退出，成功后交付半关闭和最终关闭责任。
     */
    using DialStreamFn =
        std::function<boost::asio::awaitable<std::expected<DialStream, Prism::Fault::Failure>>(
            const Target&)>;
} // namespace Prism::Network
