/**
 * @file SocketTransfer.hpp
 * @brief 在无在途 I/O 时把已接纳 TCP socket 的 native owner 移交到目标 executor。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <expected>

namespace Prism::Network::Tcp
{
    namespace Net = boost::asio;
    using TcpSocket = Net::ip::tcp::socket;

    /**
     * @brief 把已接纳的 TCP socket 移交给目标执行器。
     * @param Socket 按值移交的 socket；调用时不得存在在途 I/O、控制交付或并发访问。
     * @param Executor 目标执行器；其 context 须存活至 socket 的 I/O、取消、关闭和排空结束。
     * @return 成功返回唯一 socket；移交或关闭失败时返回 Failure，包含可用的原生错误。
     * @details 失败时尝试关闭已移交的原生句柄。
     * @note 移交后清理句柄若失败，返回关闭错误而非原始移交错误。
     * @note 成功后的最终关闭由接收方负责；此函数不执行半关闭。
     */
    [[nodiscard]] auto MoveAcceptedSocket(TcpSocket Socket, Net::any_io_executor Executor)
        -> std::expected<TcpSocket, Prism::Fault::Failure>;
} // namespace Prism::Network::Tcp
