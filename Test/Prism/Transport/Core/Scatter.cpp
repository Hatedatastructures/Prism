/** @file Scatter.cpp @brief 双缓冲 TCP 中继对真实连接重置的处理。 */
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnLife.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <exception>
#include <memory>
#include <utility>
#include "SockProbe.hpp"
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    [[nodiscard]] auto ConnectedPair(Net::any_io_executor Executor)
        -> Net::awaitable<std::array<Net::ip::tcp::socket, 2>>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        auto Server = co_await (Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable) &&
                                Acceptor.async_accept(Net::use_awaitable));
        co_return std::array<Net::ip::tcp::socket, 2>{std::move(Client), std::move(Server)};
    }

    [[nodiscard]] auto ResetScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 4});
        Prism::Transport::BufferPool Pool(Backing);
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor)};
        boost::system::error_code Error;
        First[0].set_option(Net::socket_base::linger(true, 0), Error);
        EXPECT_FALSE(Error);
        First[0].close(Error);
        EXPECT_FALSE(Error);
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_TRUE(Result.Failure.Native);
        EXPECT_EQ(Result.Total[0], 0U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    /**
     * @brief 按指定顺序交换载荷并检查 EOF。
     * @param Socket 借用的 socket，须存活至等待结束。
     * @param Payload 借用的收发载荷，须保持有效且不变至等待结束。
     * @param SendFirst 为 true 时先发送并半关闭，否则在读取 EOF 后发送。
     * @return 等待载荷交换、半关闭及相关断言结束。
     */
    [[nodiscard]] auto TransferPeer(Net::ip::tcp::socket& Socket, const std::vector<std::byte>& Payload,
                                    const bool SendFirst)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(Payload.size());
        boost::system::error_code Error;
        if (SendFirst)
        {
            EXPECT_EQ(co_await Net::async_write(Socket, Net::buffer(Payload), Net::use_awaitable),
                      Payload.size());
            Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
            EXPECT_FALSE(Error);
        }
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable),
                  Payload.size());
        EXPECT_EQ(Received, Payload);
        std::array<std::byte, 1> Byte{};
        EXPECT_EQ(co_await Socket.async_read_some(Net::buffer(Byte),
                                                  Net::redirect_error(Net::use_awaitable, Error)),
                  0U);
        EXPECT_EQ(Error, Net::error::eof);
        if (!SendFirst)
        {
            EXPECT_EQ(co_await Net::async_write(Socket, Net::buffer(Payload), Net::use_awaitable),
                      Payload.size());
            Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
            EXPECT_FALSE(Error);
        }
    }

    [[nodiscard]] auto BackpressureScenario(Net::any_io_executor Executor, const std::size_t Blocks = 4)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        boost::system::error_code Error;
        Second[1].set_option(Net::socket_base::send_buffer_size(4096), Error);
        EXPECT_FALSE(Error);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = Blocks});
        Prism::Transport::BufferPool Pool(Backing);
        std::size_t FirstLeases = 0;
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor),
            .BufferSize = 2U * Prism::Transport::BufferPool::BlockSize,
            .FirstTransfer = [&Pool, &FirstLeases](std::size_t Direction)
            {
                if (Direction == 0U)
                    FirstLeases = Pool.ActiveLeases();
            }};
        const std::vector<std::byte> Payload(1024U * 1024U, std::byte{0x5a});
        const auto Result =
            co_await (TransferPeer(First[0], Payload, true) && TransferPeer(Second[0], Payload, false) &&
                      Prism::Test::Transport::RunLaneWithDirections(std::move(Input)));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Total[0], Payload.size());
        EXPECT_EQ(Result.Total[1], Payload.size());
        if (Blocks == 5U)
            EXPECT_EQ(FirstLeases, 3U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    [[nodiscard]] auto ReadLimitScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        boost::system::error_code Error;
        First[1].set_option(Net::socket_base::receive_buffer_size(256U * 1024U), Error);
        EXPECT_FALSE(Error);
        First[0].set_option(Net::socket_base::send_buffer_size(256U * 1024U), Error);
        EXPECT_FALSE(Error);
        constexpr std::size_t Limit = 32U * 1024U;
        const std::vector<std::byte> Payload(48U * 1024U, std::byte{0x5a});
        EXPECT_EQ(co_await Net::async_write(First[0], Net::buffer(Payload), Net::use_awaitable),
                  Payload.size());
        co_await First[1].async_wait(Net::socket_base::wait_read, Net::use_awaitable);
        const auto Available = First[1].available(Error);
        EXPECT_FALSE(Error);
        EXPECT_GT(Available, Limit);
        if (Error || Available <= Limit)
            co_return;

        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 5});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor);
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool,
            .Lifetime = Lifetime,
            .BufferSize = Limit,
            .FirstTransfer = [Lifetime](std::size_t Direction)
            {
                if (Direction == 0U)
                    Lifetime->Cancel();
            }};
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_GT(Result.Total[0], 0U);
        EXPECT_LE(Result.Total[0], Limit);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        std::vector<std::byte> Received(Result.Total[0]);
        EXPECT_EQ(co_await Net::async_read(Second[0], Net::buffer(Received), Net::use_awaitable),
                  Received.size());
        EXPECT_TRUE(std::equal(Received.begin(), Received.end(), Payload.begin()));
    }

    TEST(ByteStreamResource, ScatterResetPreservesNativeFailureAndDrains)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, ResetScenario(Io.get_executor()),
                      [&Error](std::exception_ptr Value) { Error = std::move(Value); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ScatterBackpressurePreservesBytesAndHalfClose)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, BackpressureScenario(Io.get_executor()),
                      [&Error](std::exception_ptr Value) { Error = std::move(Value); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ScatterBackpressureWithHeadroomPreservesBytesAndHalfClose)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, BackpressureScenario(Io.get_executor(), 5),
                      [&Error](std::exception_ptr Value) { Error = std::move(Value); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TcpReadRespectsConfiguredLimit)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, ReadLimitScenario(Io.get_executor()),
                      [&Error](std::exception_ptr Value) { Error = std::move(Value); });
        Io.run();
        EXPECT_FALSE(Error);
    }
} // namespace
