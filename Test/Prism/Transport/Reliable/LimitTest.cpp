/**
 * @file LimitTest.cpp
 * @brief Reliable TCP 读取 deadline 与连接拒绝结果测试。
 * @details 检查回调、超时和错误结果。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    using ReadCompletion = Net::experimental::channel<void(boost::system::error_code)>;

    /**
     * @brief 重启事件循环并驱动协程，循环退出后传播异常。
     * @param Context 驱动协程的事件循环。
     * @param Operation 待执行的协程。
     */
    auto RunCoro(Net::io_context& Context, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Context.restart();
        Net::co_spawn(Context, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Context.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 同步建立本地 TCP socket 对。
     * @param Context 两端和监听器使用的事件循环。
     * @return 已连接的客户端与服务端 socket；连接或接受失败时抛出异常。
     */
    auto MakeTcpPair(Net::io_context& Context)
        -> std::pair<Net::ip::tcp::socket, Net::ip::tcp::socket>
    {
        Net::ip::tcp::acceptor Acceptor(Context, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Net::ip::tcp::socket Client(Context);
        Client.connect(Acceptor.local_endpoint());
        Net::ip::tcp::socket Server(Context);
        Acceptor.accept(Server);
        return {std::move(Client), std::move(Server)};
    }

    /**
     * @brief 检查 40 毫秒读取超时及耗时下界。
     * @param Reliable 客户端传输指针引用，须保持有效直至协程完成。
     * @param Server 服务端 socket，须保持有效直至协程完成。
     * @return 读取检查结束并关闭服务端 socket 后完成。
     */
    auto RunReliableReadTimeout(const std::shared_ptr<Prism::Transport::Reliable>& Reliable,
                                Net::ip::tcp::socket& Server)
        -> Net::awaitable<void>
    {
        Reliable->SetTimeout(std::chrono::milliseconds(40));
        std::array<std::byte, 8> Buffer{};
        const auto Started = std::chrono::steady_clock::now();
        const auto Result = co_await Reliable->ReadSome(Buffer);
        const auto Elapsed =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - Started)
                .count();
        EXPECT_EQ(Result.Bytes, 0U);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_GE(Elapsed, 25);
        Server.close();
    }

    /**
     * @brief 检查 500 毫秒窗口内的读取结果和首字节。
     * @param Reliable 客户端传输指针引用，须保持有效直至协程完成。
     * @param Server 服务端 socket，须保持有效直至协程完成。
     * @param Payload 用于核对长度和首字节的数据，须保持有效直至协程完成。
     * @return 读取检查结束并关闭服务端 socket 后完成。
     */
    auto RunReliableReadBeforeTimeout(const std::shared_ptr<Prism::Transport::Reliable>& Reliable,
                                      Net::ip::tcp::socket& Server, const std::array<std::byte, 4>& Payload)
        -> Net::awaitable<void>
    {
        Reliable->SetTimeout(std::chrono::milliseconds(500));
        std::array<std::byte, 8> Buffer{};
        const auto Result = co_await Reliable->ReadSome(Buffer);
        EXPECT_EQ(Result.Bytes, Payload.size());
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Buffer[0], Payload[0]);
        Server.close();
    }

    /**
     * @brief 通过回调入口检查 40 毫秒读取超时。
     * @param Reliable 客户端传输指针引用，须保持有效直至协程完成。
     * @param Server 服务端 socket，须保持有效直至协程完成。
     * @return 收到完成通知并关闭服务端 socket 后完成。
     */
    auto RunReliableHandlerReadTimeout(const std::shared_ptr<Prism::Transport::Reliable>& Reliable,
                                       Net::ip::tcp::socket& Server)
        -> Net::awaitable<void>
    {
        Reliable->SetTimeout(std::chrono::milliseconds(40));
        std::array<std::byte, 8> Buffer{};
        const auto Result = std::make_shared<Prism::IoResult>();
        const auto Done = std::make_shared<ReadCompletion>(Reliable->Executor(), 1);
        Reliable->ReadSome(std::span<std::byte>(Buffer),
                           [Result, Done](Prism::IoResult Value)
                           {
                               *Result = Value;
                               (void)Done->try_send(boost::system::error_code{});
                           });
        co_await Done->async_receive(Net::use_awaitable);
        EXPECT_EQ(Result->Bytes, 0U);
        EXPECT_EQ(Result->Failure.Code, Prism::Fault::Code::Timeout);
        Server.close();
    }
}

TEST(Transport, ReliableReadTimeout)
{
    Net::io_context Io;
    auto [Client, Server] = MakeTcpPair(Io);
    auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(Client));
    RunCoro(Io, RunReliableReadTimeout(Reliable, Server));
}

TEST(Transport, ReliableReadBeforeTimeoutStillSucceeds)
{
    Net::io_context Io;
    auto [Client, Server] = MakeTcpPair(Io);
    auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(Client));
    const std::array<std::byte, 4> Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33},
                                           std::byte{0x44}};
    boost::system::error_code WriteError;
    Net::write(Server, Net::buffer(Payload), WriteError);
    ASSERT_FALSE(WriteError);
    RunCoro(Io, RunReliableReadBeforeTimeout(Reliable, Server, Payload));
}

TEST(Transport, ReliableConnectReturnsErrorCodeOnRefusal)
{
    Net::io_context Io;
    Net::ip::tcp::acceptor Acceptor(Io, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
    const auto Endpoint = Acceptor.local_endpoint();
    boost::system::error_code CloseError;
    Acceptor.close(CloseError);
    ASSERT_FALSE(CloseError);

    auto Reliable = std::make_shared<Prism::Transport::Reliable>(Io.get_executor());
    Prism::IoCarrier::ControlResult Result;
    std::exception_ptr Thrown;
    Net::co_spawn(
        Io, [&]() -> Net::awaitable<void>
        { Result = co_await Reliable->Connect(Endpoint, std::chrono::milliseconds(0)); },
        [&Thrown](std::exception_ptr Error) { Thrown = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Thrown);
    EXPECT_FALSE(Result.has_value());
}

TEST(Transport, ReliableHandlerReadTimeout)
{
    Net::io_context Io;
    auto [Client, Server] = MakeTcpPair(Io);
    auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(Client));
    RunCoro(Io, RunReliableHandlerReadTimeout(Reliable, Server));
}
