/** @file DirectFix.hpp @brief 直连中继测试的端点夹具。 */
#pragma once

#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio.hpp>

#include <memory>
#include <span>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 为直连中继测试持有监听器、客户端和服务端载体。 */
    struct DirectFix final
    {
        /**
         * @brief 创建回环监听器及尚未连接的客户端 socket。
         * @param Executor 监听器和客户端 socket 使用的执行器。
         */
        explicit DirectFix(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), Client(Executor)
        {
        }

        /** @brief 使用系统分配端口的回环监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 测试主动连接侧的 socket。 */
        Tcp::socket Client;
        /** @brief 测试建立后保存的服务端可靠载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Server;
    };

    [[nodiscard]] inline auto Connect(DirectFix& Fixture)
        -> Net::awaitable<void>
    {
        co_await Fixture.Client.async_connect(Fixture.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Accepted = co_await Fixture.Acceptor.async_accept(Net::use_awaitable);
        Fixture.Server = std::make_shared<Prism::Transport::Reliable>(std::move(Accepted));
    }

    /** @brief 检查预先取消后读取直接会话。 */
    [[nodiscard]] inline auto ReadDirect(Prism::Transport::RelaySession& Session, std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        co_return co_await Session.Read(Buffer);
    }

    /** @brief 写入直接会话并转换原生错误。 */
    [[nodiscard]] inline auto WriteDirect(Prism::Transport::RelaySession& Session,
        std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        boost::system::error_code Error;
        const auto Count = co_await Session.Write(Buffer, Error);
        co_return Prism::IoResult{Count, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }
} // namespace
