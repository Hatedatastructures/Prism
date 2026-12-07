/** @file StreamFix.hpp @brief 字节流资源测试的 socket 与中继场景。 */
#pragma once
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Network/Transport/Relay/Lane.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <new>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

#include "SockProbe.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace TestSupport = Prism::Test::Transport;
    using Net::experimental::awaitable_operators::operator&&;

    /**
     * @brief 创建本地已连接的 TCP socket 对。
     * @param Executor 执行连接与接收操作的执行器。
     * @return 接收两个已连接 socket 的异步操作。
     */
    [[nodiscard]] auto ConnectedPair(Net::any_io_executor Executor)
        -> Net::awaitable<std::array<Net::ip::tcp::socket, 2>>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        auto Server = co_await (Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable) &&
            Acceptor.async_accept(Net::use_awaitable));
        co_return std::array<Net::ip::tcp::socket, 2>{std::move(Client), std::move(Server)};
    }

    /**
     * @brief 把 socket 包装为 TCP 字节流。
     * @param Socket 按值移交的已连接 socket。
     * @return 独占持有 socket 的字节流。
     */
    [[nodiscard]] auto MakeStream(Net::ip::tcp::socket Socket)
        -> std::unique_ptr<Prism::Transport::TcpStream>
    {
        return std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(Socket)});
    }

    /**
     * @brief 创建指定块数的中继缓冲池。
     * @param Blocks 底层字节池的块数。
     * @return 使用新字节池的缓冲池。
     */
    [[nodiscard]] auto MakePool(const std::size_t Blocks)
        -> Prism::Transport::BufferPool
    {
        return Prism::Transport::BufferPool(
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = Blocks}));
    }

    /**
     * @brief 读取并断言对端已经关闭发送方向。
     * @param Socket 须在操作结束前保持有效的 socket。
     * @return 完成 EOF 检查的异步操作。
     */
    [[nodiscard]] auto ReadEof(Net::ip::tcp::socket& Socket)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Byte{};
        boost::system::error_code Error;
        const auto Count = co_await Socket.async_read_some(Net::buffer(Byte),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Count, 0U);
        EXPECT_EQ(Error, Net::error::eof);
    }

    /**
     * @brief 发送固定载荷并在半关闭后读取回复。
     * @param Socket 须在操作结束前保持有效的客户端 socket。
     * @return 完成双向字节和 EOF 检查的异步操作。
     */
    [[nodiscard]] auto HalfClosedClient(Net::ip::tcp::socket& Socket)
        -> Net::awaitable<void>
    {
        const std::array Sent{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array Expected{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        std::array<std::byte, 4> Received{};
        EXPECT_EQ(co_await Net::async_write(Socket, Net::buffer(Sent), Net::use_awaitable), Sent.size());
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable),
            Received.size());
        EXPECT_EQ(Received, Expected);
        co_await ReadEof(Socket);
    }

    /**
     * @brief 读到 EOF 后发送固定回复并半关闭。
     * @param Socket 须在操作结束前保持有效的服务端 socket。
     * @return 完成双向字节和 EOF 检查的异步操作。
     */
    [[nodiscard]] auto HalfClosedServer(Net::ip::tcp::socket& Socket)
        -> Net::awaitable<void>
    {
        const std::array Expected{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array Sent{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        std::array<std::byte, 4> Received{};
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable),
            Received.size());
        EXPECT_EQ(Received, Expected);
        co_await ReadEof(Socket);
        EXPECT_EQ(co_await Net::async_write(Socket, Net::buffer(Sent), Net::use_awaitable), Sent.size());
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
    }

    /**
     * @brief 发送较大载荷并在半关闭后读取回显。
     * @param Socket 须在操作结束前保持有效的客户端 socket。
     * @param Payload 须在操作结束前保持有效的载荷。
     * @return 完成回显和 EOF 检查的异步操作。
     */
    [[nodiscard]] auto LargeHalfClosedClient(Net::ip::tcp::socket& Socket,
        const std::vector<std::byte>& Payload)
        -> Net::awaitable<void>
    {
        EXPECT_EQ(co_await Net::async_write(Socket, Net::buffer(Payload), Net::use_awaitable),
            Payload.size());
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        std::vector<std::byte> Received(Payload.size());
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable),
            Payload.size());
        EXPECT_EQ(Received, Payload);
        co_await ReadEof(Socket);
    }

    /**
     * @brief 读取较大载荷和 EOF 后回显并半关闭。
     * @param Socket 须在操作结束前保持有效的服务端 socket。
     * @param Payload 须在操作结束前保持有效的预期载荷。
     * @return 完成回显和 EOF 检查的异步操作。
     */
    [[nodiscard]] auto LargeHalfClosedServer(Net::ip::tcp::socket& Socket,
        const std::vector<std::byte>& Payload)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(Payload.size());
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable),
            Payload.size());
        EXPECT_EQ(Received, Payload);
        co_await ReadEof(Socket);
        EXPECT_EQ(co_await Net::async_write(Socket, Net::buffer(Payload), Net::use_awaitable),
            Payload.size());
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
    }

    /**
     * @brief 验证中继的半关闭、反向数据与缓冲归还。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @param Blocks 测试缓冲池的块数。
     * @return 完成半关闭场景的异步操作。
     */
    [[nodiscard]] auto HalfCloseScenario(Net::any_io_executor Executor, const std::size_t Blocks = 2)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(Blocks);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor)};
        const auto Result = co_await (HalfClosedClient(First[0]) && HalfClosedServer(Second[0]) &&
            Prism::Test::Transport::RunLaneWithDirections(std::move(Input)));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Total[0], 4U);
        EXPECT_EQ(Result.Total[1], 4U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    /**
     * @brief 运行中继并检查两个受观察流已销毁。
     * @param Input 按值移交的中继输入。
     * @param Probe 须在操作结束前保持有效的启动探针。
     * @return 交付中继结果的异步操作。
     */
    [[nodiscard]] auto ObservedRun(Prism::Transport::RelayLaneInput Input,
        TestSupport::PumpLaunchProbe& Probe)
        -> Net::awaitable<Prism::Transport::RelayLaneResult>
    {
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_TRUE(Probe.Destroyed[0]);
        EXPECT_TRUE(Probe.Destroyed[1]);
        co_return Result;
    }

    /**
     * @brief 检查不同缓冲尺寸和池压力下的真实中继。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @param UnderPressure 是否预先占用缓冲以制造池压力。
     * @return 完成尺寸和缓冲归还检查的异步操作。
     */
    [[nodiscard]] auto SizedRelayScenario(Net::any_io_executor Executor, const bool UnderPressure)
        -> Net::awaitable<void>
    {
        const std::array Sizes{std::size_t{2}, Prism::Transport::BufferPool::SmallSize,
            Prism::Transport::BufferPool::SmallSize + 1U, Prism::Transport::BufferPool::BlockSize,
            Prism::Transport::BufferPool::BlockSize + 1U, Prism::Transport::RelayLaneInput::MaxBufferSize};
        for (const auto Size : Sizes)
        {
            auto First = co_await ConnectedPair(Executor);
            auto Second = co_await ConnectedPair(Executor);
            unsigned int BlockCount;
            if (UnderPressure)
            {
                BlockCount = 1U;
            }
            else
            {
                BlockCount = 2U;
            }
            auto Pool = MakePool(BlockCount);
            std::array<std::optional<Prism::Transport::BufferLease>, 2> Existing;
            if (UnderPressure && Size == Prism::Transport::BufferPool::SmallSize + 1U)
            {
                for (auto& Lease : Existing)
                {
                    auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
                    EXPECT_TRUE(Acquired);
                    if (!Acquired)
                        co_return;
                    Lease.emplace(std::move(*Acquired));
                }
            }
            TestSupport::PumpLaunchProbe Probe;
            Probe.Pool = &Pool;
            Prism::Transport::RelayLaneInput Input{
                .First = std::make_unique<TestSupport::ObservedSocketStream>(
                    TestSupport::ObservedSocketInput{std::move(First[1]), Probe, 0U}),
                .Second = std::make_unique<TestSupport::ObservedSocketStream>(
                    TestSupport::ObservedSocketInput{std::move(Second[1]), Probe, 1U}),
                .Buffers = &Pool,
                .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor),
                .BufferSize = Size};
            Prism::Transport::RelayLaneResult Result;
            std::size_t ExpectedBytes = 4U;
            if (UnderPressure && Size == Prism::Transport::BufferPool::BlockSize)
            {
                const std::vector<std::byte> Payload(2U * Prism::Transport::BufferPool::SmallSize + 37U,
                    std::byte{0x5a});
                ExpectedBytes = Payload.size();
                Result = co_await (LargeHalfClosedClient(First[0], Payload) &&
                    LargeHalfClosedServer(Second[0], Payload) && ObservedRun(std::move(Input), Probe));
            }
            else
            {
                Result = co_await (HalfClosedClient(First[0]) && HalfClosedServer(Second[0]) &&
                    ObservedRun(std::move(Input), Probe));
            }
            EXPECT_TRUE(Result.Failure.Succeeded());
            EXPECT_EQ(Result.Total[0], ExpectedBytes);
            EXPECT_EQ(Result.Total[1], ExpectedBytes);
            std::size_t ExpectedSize;
            if (UnderPressure && Size > Prism::Transport::BufferPool::SmallSize)
            {
                ExpectedSize = Prism::Transport::BufferPool::SmallSize;
            }
            else
            {
                ExpectedSize = (std::min)(Size, Prism::Transport::BufferPool::BlockSize);
            }
            EXPECT_EQ(Probe.ReadSize[0], ExpectedSize);
            EXPECT_EQ(Probe.ReadSize[1], ExpectedSize);
            std::size_t ExpectedCapacity;
            if (UnderPressure || Size <= Prism::Transport::BufferPool::SmallSize)
            {
                ExpectedCapacity = Prism::Transport::BufferPool::BlockSize;
            }
            else
            {
                ExpectedCapacity = 2U * Prism::Transport::BufferPool::BlockSize;
            }
            EXPECT_EQ(Probe.PoolCapacity, ExpectedCapacity);
            unsigned int ExpectedLeases;
            if (Existing[0])
            {
                ExpectedLeases = 2U;
            }
            else
            {
                ExpectedLeases = 0U;
            }
            EXPECT_EQ(Pool.ActiveLeases(), ExpectedLeases);
            for (auto& Lease : Existing)
                Lease.reset();
            EXPECT_EQ(Pool.ActiveLeases(), 0U);
        }
    }

    /**
     * @brief 检查非法尺寸或池耗尽时中继不启动读取。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @param Size 请求的中继缓冲字节数。
     * @return 完成错误和资源检查的异步操作。
     */
    [[nodiscard]] auto RejectedSizeOrExhaustion(Net::any_io_executor Executor, const std::size_t Size)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(1);
        std::optional<Prism::Transport::BufferLease> Existing;
        if (Size == Prism::Transport::BufferPool::BlockSize)
        {
            auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            EXPECT_TRUE(Acquired);
            if (!Acquired)
                co_return;
            Existing.emplace(std::move(*Acquired));
        }
        TestSupport::PumpLaunchProbe Probe;
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(First[1]), Probe, 0U}),
            .Second = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(Second[1]), Probe, 1U}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor),
            .BufferSize = Size};
        const auto Result = co_await ObservedRun(std::move(Input), Probe);
        Prism::Fault::Code Failure;
        if (Size == Prism::Transport::BufferPool::BlockSize)
        {
            Failure = Prism::Fault::Code::ResourceUnavailable;
        }
        else
        {
            Failure = Prism::Fault::Code::InvalidArgument;
        }
        EXPECT_EQ(Result.Failure.Code, Failure);
        EXPECT_FALSE(Probe.ReadStarted);
        unsigned int ExpectedLeases;
        if (Existing)
        {
            ExpectedLeases = 1U;
        }
        else
        {
            ExpectedLeases = 0U;
        }
        EXPECT_EQ(Pool.ActiveLeases(), ExpectedLeases);
        Existing.reset();
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        co_await ReadEof(First[0]);
        co_await ReadEof(Second[0]);
    }

    /**
     * @brief 依次检查尺寸越界和缓冲池耗尽。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @return 完成三种拒绝场景的异步操作。
     */
    [[nodiscard]] auto RejectedSizeScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        co_await RejectedSizeOrExhaustion(Executor, 1U);
        co_await RejectedSizeOrExhaustion(Executor, Prism::Transport::RelayLaneInput::MaxBufferSize + 1U);
        co_await RejectedSizeOrExhaustion(Executor, Prism::Transport::BufferPool::BlockSize);
    }

    /**
     * @brief 检查第二个方向启动失败后的取消和排空。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @return 完成启动失败场景的异步操作。
     */
    [[nodiscard]] auto PartialLaunchFailureScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        TestSupport::PumpLaunchProbe Probe;
        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor);
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(First[1]), Probe, 0U}),
            .Second = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(Second[1]), Probe, 1U, true}),
            .Buffers = &Pool,
            .Lifetime = Lifetime};
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_TRUE(Probe.Injected);
        EXPECT_TRUE(Probe.ReadPendingAtFailure);
        EXPECT_TRUE(Probe.ReadReturned);
        EXPECT_EQ(Probe.ReadFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_TRUE(Lifetime->IsCanceled());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_TRUE(Probe.Destroyed[0]);
        EXPECT_TRUE(Probe.Destroyed[1]);
        co_await ReadEof(First[0]);
        co_await ReadEof(Second[0]);
    }

    /**
     * @brief 检查生命周期执行器不匹配时的拒绝行为。
     * @param Executor socket 与中继使用的执行器。
     * @param OtherExecutor 用于制造不匹配的生命周期执行器。
     * @return 完成执行器不匹配场景的异步操作。
     */
    [[nodiscard]] auto LifetimeExecutorMismatchScenario(Net::any_io_executor Executor,
        Net::any_io_executor OtherExecutor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        TestSupport::PumpLaunchProbe Probe;
        auto Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(OtherExecutor);
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(First[1]), Probe, 0U}),
            .Second = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(Second[1]), Probe, 1U}),
            .Buffers = &Pool,
            .Lifetime = Lifetime};
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_FALSE(Lifetime->IsCanceled());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_TRUE(Probe.Destroyed[0]);
        EXPECT_TRUE(Probe.Destroyed[1]);
        co_await ReadEof(First[0]);
        co_await ReadEof(Second[0]);
    }

    /**
     * @brief 检查取消挂起中继后泵退出并归还缓冲。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @return 完成取消场景的异步操作。
     */
    [[nodiscard]] auto CancelScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor)};
        Net::cancellation_signal Cancellation;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        Prism::Transport::RelayLaneResult Result;
        std::exception_ptr Error;
        Net::co_spawn(Executor, Prism::Test::Transport::RunLaneWithDirections(std::move(Input)),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Result, &Error](std::exception_ptr Failure, Prism::Transport::RelayLaneResult Value)
                {
                    Error = std::move(Failure);
                    Result = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                }));
        const std::array Sent{std::byte{0x5a}};
        std::array<std::byte, 1> Received{};
        EXPECT_EQ(co_await Net::async_write(First[0], Net::buffer(Sent), Net::use_awaitable), Sent.size());
        EXPECT_EQ(co_await Net::async_read(Second[0], Net::buffer(Received), Net::use_awaitable),
            Received.size());
        EXPECT_EQ(Received, Sent);
        Cancellation.emit(Net::cancellation_type::all);
        co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Result.Total[0], 1U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    /**
     * @brief 检查空闲超时后中继关闭并归还缓冲。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @return 完成超时场景的异步操作。
     */
    [[nodiscard]] auto IdleScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor),
            .IdleTimeout = std::chrono::milliseconds(25)};
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        co_await ReadEof(First[0]);
        co_await ReadEof(Second[0]);
    }

    /**
     * @brief 检查预读前缀、终态及反向写入的交付。
     * @param Executor 用于创建 socket 和执行 I/O 的执行器。
     * @return 完成前缀和终态检查的异步操作。
     */
    [[nodiscard]] auto PrefixScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        const auto Native = static_cast<std::error_code>(boost::system::error_code(Net::error::eof));
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof, Native};
        Prism::Transport::TcpStream Stream({.Socket = std::move(Pair[1]),
            .ReadSegments = {{.Bytes = {std::byte{1}, std::byte{2}, std::byte{3}}, .Terminal = Terminal}}});
        std::array<std::byte, 2> Buffer{};
        const auto First = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 2U);
        EXPECT_TRUE(First.Failure.Succeeded());
        EXPECT_EQ(Buffer[0], std::byte{1});
        EXPECT_EQ(Buffer[1], std::byte{2});
        const auto Last = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{3});
        EXPECT_EQ(Last.Failure.Code, Terminal.Code);
        EXPECT_EQ(Last.Failure.Native, Terminal.Native);
        const auto Repeated = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(Repeated.Bytes, 0U);
        EXPECT_EQ(Repeated.Failure.Code, Terminal.Code);
        EXPECT_EQ(Repeated.Failure.Native, Terminal.Native);
        const std::array Reply{std::byte{4}};
        const auto Written = co_await Stream.WriteSome(Reply);
        EXPECT_EQ(Written.Bytes, 1U);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(co_await Net::async_read(Pair[0], Net::buffer(Buffer.data(), 1), Net::use_awaitable), 1U);
        EXPECT_EQ(Buffer[0], Reply[0]);
        auto Other = co_await ConnectedPair(Executor);
        Prism::Transport::TcpStream Delayed({.Socket = std::move(Other[1]),
            .ReadSegments = {{.Bytes = {std::byte{5}},
                .Terminal = Terminal,
                .Delivery = Prism::Transport::TcpReadTerminalDelivery::AfterPrefix}}});
        const auto Prefix = co_await Delayed.ReadSome(Buffer);
        EXPECT_EQ(Prefix.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{5});
        EXPECT_TRUE(Prefix.Failure.Succeeded());
        const auto DelayedTerminal = co_await Delayed.ReadSome(Buffer);
        EXPECT_EQ(DelayedTerminal.Bytes, 0U);
        EXPECT_EQ(DelayedTerminal.Failure.Code, Terminal.Code);
        EXPECT_EQ(DelayedTerminal.Failure.Native, Terminal.Native);
    }

    /**
     * @brief 检查一侧提前失败时另一侧被取消并排空。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @param Blocks 测试缓冲池的块数。
     * @return 完成提前失败场景的异步操作。
     */
    [[nodiscard]] auto EarlyFailureScenario(Net::any_io_executor Executor, const std::size_t Blocks = 2)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(Blocks);
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1]),
                    .ReadSegments = {{.Terminal = {Prism::Fault::Code::ConnectionReset}}}}),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor)};
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(std::chrono::seconds(1));
        Deadline.async_wait(
            [&Second, &TimedOut](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                boost::system::error_code Ignored;
                Second[0].close(Ignored);
            });
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        (void)Deadline.cancel();
        EXPECT_FALSE(TimedOut);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    /**
     * @brief 在取消状态下检查读写不产生字节。
     * @param Stream 须在操作结束前保持有效的字节流。
     * @param Signal 须在操作结束前保持有效的取消信号。
     * @return 完成取消读写检查的异步操作。
     */
    [[nodiscard]] auto AlreadyCanceledStream(Prism::Transport::TcpStream& Stream,
        Net::cancellation_signal& Signal)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Signal.emit(Net::cancellation_type::all);
        std::array<std::byte, 1> Buffer{};
        const auto Read = co_await Stream.ReadSome(Buffer);
        const auto Write = co_await Stream.WriteSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Write.Bytes, 0U);
        EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::Canceled);
    }

    /**
     * @brief 运行预先取消的 socket 读写场景。
     * @param Executor 用于创建 socket 和执行 I/O 的执行器。
     * @return 完成取消读写场景的异步操作。
     */
    [[nodiscard]] auto AlreadyCanceledScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        auto Stream = MakeStream(std::move(Pair[1]));
        Net::cancellation_signal Cancellation;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        std::exception_ptr Exception;
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(std::chrono::seconds(1));
        Deadline.async_wait(
            [&Pair, &TimedOut](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                boost::system::error_code Ignored;
                Pair[0].close(Ignored);
            });
        Net::co_spawn(Executor, AlreadyCanceledStream(*Stream, Cancellation),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Exception](std::exception_ptr Value)
                {
                    Exception = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                }));
        co_await Done.async_receive(Net::use_awaitable);
        (void)Deadline.cancel();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Exception);
    }

    /**
     * @brief 先发出取消信号再运行双向中继。
     * @param Input 按值移交的中继输入。
     * @param Signal 须在操作结束前保持有效的取消信号。
     * @return 交付中继结果的异步操作。
     */
    [[nodiscard]] auto AlreadyCanceledLane(Prism::Transport::RelayLaneInput Input,
        Net::cancellation_signal& Signal)
        -> Net::awaitable<Prism::Transport::RelayLaneResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Signal.emit(Net::cancellation_type::all);
        co_return co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
    }

    /**
     * @brief 检查预先取消的中继不启动泵并释放资源。
     * @param Executor 用于创建 socket 和执行中继的执行器。
     * @return 完成预取消中继场景的异步操作。
     */
    [[nodiscard]] auto AlreadyCanceledLaneScenario(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        TestSupport::PumpLaunchProbe Probe;
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(First[1]), Probe, 0U}),
            .Second = std::make_unique<TestSupport::ObservedSocketStream>(
                TestSupport::ObservedSocketInput{std::move(Second[1]), Probe, 1U}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnLifetime>(Executor)};
        Net::cancellation_signal Cancellation;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        Prism::Transport::RelayLaneResult Result;
        std::exception_ptr Exception;
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(std::chrono::seconds(1));
        Deadline.async_wait(
            [&First, &Second, &TimedOut](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                boost::system::error_code Ignored;
                First[0].close(Ignored);
                Second[0].close(Ignored);
            });
        Net::co_spawn(Executor, AlreadyCanceledLane(std::move(Input), Cancellation),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Result, &Exception](std::exception_ptr Error,
                    Prism::Transport::RelayLaneResult Value)
                {
                    Exception = std::move(Error);
                    Result = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                }));
        co_await Done.async_receive(Net::use_awaitable);
        (void)Deadline.cancel();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Exception);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_TRUE(Probe.Destroyed[0]);
        EXPECT_TRUE(Probe.Destroyed[1]);
    }

} // namespace
