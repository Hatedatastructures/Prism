/** @file ByteStreamResourceTest.cpp @brief 真实 socket 半关闭、取消和缓冲池耗尽边界。 */
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>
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
#include "ByteStreamSocketProbe.hpp"
namespace
{
    namespace Net = boost::asio;
    namespace TestSupport = Prism::Test::Transport;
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
    [[nodiscard]] auto MakeStream(Net::ip::tcp::socket Socket) -> std::unique_ptr<Prism::Transport::TcpStream>
    {
        return std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(Socket)});
    }
    [[nodiscard]] auto MakePool(const std::size_t Blocks) -> Prism::Transport::BufferPool
    {
        return Prism::Transport::BufferPool(
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = Blocks}));
    }
    [[nodiscard]] auto ReadEof(Net::ip::tcp::socket& Socket) -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Byte{};
        boost::system::error_code Error;
        const auto Count = co_await Socket.async_read_some(Net::buffer(Byte),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Count, 0U);
        EXPECT_EQ(Error, Net::error::eof);
    }
    [[nodiscard]] auto HalfClosedClient(Net::ip::tcp::socket& Socket) -> Net::awaitable<void>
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
    [[nodiscard]] auto HalfClosedServer(Net::ip::tcp::socket& Socket) -> Net::awaitable<void>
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
    [[nodiscard]] auto LargeHalfClosedClient(Net::ip::tcp::socket& Socket,
        const std::vector<std::byte>& Payload) -> Net::awaitable<void>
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
    [[nodiscard]] auto LargeHalfClosedServer(Net::ip::tcp::socket& Socket,
        const std::vector<std::byte>& Payload) -> Net::awaitable<void>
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
    [[nodiscard]] auto HalfCloseScenario(Net::any_io_executor Executor, const std::size_t Blocks = 2)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(Blocks);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
        const auto Result = co_await (HalfClosedClient(First[0]) && HalfClosedServer(Second[0]) &&
            Prism::Test::Transport::RunLaneWithDirections(std::move(Input)));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Total[0], 4U);
        EXPECT_EQ(Result.Total[1], 4U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }
    [[nodiscard]] auto ObservedRun(Prism::Transport::RelayLaneInput Input,
        TestSupport::PumpLaunchProbe& Probe) -> Net::awaitable<Prism::Transport::RelayLaneResult>
    {
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_TRUE(Probe.Destroyed[0]);
        EXPECT_TRUE(Probe.Destroyed[1]);
        co_return Result;
    }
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
            auto Pool = MakePool(UnderPressure ? 1U : 2U);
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
                .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor),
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
            const auto ExpectedSize = UnderPressure && Size > Prism::Transport::BufferPool::SmallSize
                ? Prism::Transport::BufferPool::SmallSize
                : (std::min)(Size, Prism::Transport::BufferPool::BlockSize);
            EXPECT_EQ(Probe.ReadSize[0], ExpectedSize);
            EXPECT_EQ(Probe.ReadSize[1], ExpectedSize);
            EXPECT_EQ(Probe.PoolCapacity,
                UnderPressure || Size <= Prism::Transport::BufferPool::SmallSize
                    ? Prism::Transport::BufferPool::BlockSize
                    : 2U * Prism::Transport::BufferPool::BlockSize);
            EXPECT_EQ(Pool.ActiveLeases(), Existing[0] ? 2U : 0U);
            for (auto& Lease : Existing)
                Lease.reset();
            EXPECT_EQ(Pool.ActiveLeases(), 0U);
        }
    }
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
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor),
            .BufferSize = Size};
        const auto Result = co_await ObservedRun(std::move(Input), Probe);
        const auto Failure = Size == Prism::Transport::BufferPool::BlockSize
            ? Prism::Fault::Code::ResourceUnavailable
            : Prism::Fault::Code::InvalidArgument;
        EXPECT_EQ(Result.Failure.Code, Failure);
        EXPECT_FALSE(Probe.ReadStarted);
        EXPECT_EQ(Pool.ActiveLeases(), Existing ? 1U : 0U);
        Existing.reset();
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        co_await ReadEof(First[0]);
        co_await ReadEof(Second[0]);
    }
    [[nodiscard]] auto RejectedSizeScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        co_await RejectedSizeOrExhaustion(Executor, 1U);
        co_await RejectedSizeOrExhaustion(Executor, Prism::Transport::RelayLaneInput::MaxBufferSize + 1U);
        co_await RejectedSizeOrExhaustion(Executor, Prism::Transport::BufferPool::BlockSize);
    }
    [[nodiscard]] auto PartialLaunchFailureScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        TestSupport::PumpLaunchProbe Probe;
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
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
    [[nodiscard]] auto LifetimeExecutorMismatchScenario(Net::any_io_executor Executor,
        Net::any_io_executor OtherExecutor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        TestSupport::PumpLaunchProbe Probe;
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(OtherExecutor);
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
    [[nodiscard]] auto CancelScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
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
    [[nodiscard]] auto IdleScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Pool = MakePool(2);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor),
            .IdleTimeout = std::chrono::milliseconds(25)};
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        co_await ReadEof(First[0]);
        co_await ReadEof(Second[0]);
    }
    [[nodiscard]] auto PrefixScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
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
            .ReadSegments = {{.Bytes = {std::byte{5}}, .Terminal = Terminal,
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
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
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
    [[nodiscard]] auto AlreadyCanceledStream(Prism::Transport::TcpStream& Stream,
        Net::cancellation_signal& Signal) -> Net::awaitable<void>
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
    [[nodiscard]] auto AlreadyCanceledScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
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
    [[nodiscard]] auto AlreadyCanceledLane(Prism::Transport::RelayLaneInput Input,
        Net::cancellation_signal& Signal) -> Net::awaitable<Prism::Transport::RelayLaneResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Signal.emit(Net::cancellation_type::all);
        co_return co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
    }
    [[nodiscard]] auto AlreadyCanceledLaneScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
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
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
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
    [[nodiscard]] auto GuardedRead(Prism::Transport::TcpStream& Stream,
        Prism::Transport::ConnectionLifetime::IoGuard Guard) -> Net::awaitable<Prism::IoResult>
    {
        std::array<std::byte, 1> Buffer{};
        (void)Guard;
        co_return co_await Stream.ReadSome(Buffer);
    }
    [[nodiscard]] auto DrainScenario(Net::any_io_executor Executor, const bool RegisterAfterCompletion,
        const bool FailCancellation = false) -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        auto Stream = MakeStream(std::move(Pair[1]));
        Prism::Transport::ConnectionLifetime Lifetime(Executor);
        auto Directions = Lifetime.AcquireDirections();
        EXPECT_TRUE(Directions);
        if (!Directions) co_return;
        auto Guard = Directions->TakeFirst();
        auto Unused = Directions->TakeSecond();
        Unused.reset();
        EXPECT_TRUE(Guard);
        if (!Guard)
            co_return;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        Prism::IoResult Read;
        std::exception_ptr Exception;
        bool CallbackReturned = false;
        Net::co_spawn(Executor, GuardedRead(*Stream, std::move(*Guard)),
            Net::bind_cancellation_slot(Lifetime.Slot(Prism::Transport::ConnectionLifetime::Direction::First),
                [&Done, &Read, &Exception, &CallbackReturned](std::exception_ptr Error, Prism::IoResult Value)
                {
                    Exception = std::move(Error);
                    Read = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                    CallbackReturned = true;
                }));
        co_await Net::post(Executor, Net::use_awaitable);
        if (FailCancellation)
            Lifetime.Slot(Prism::Transport::ConnectionLifetime::Direction::Second)
                .assign([](Net::cancellation_type) { throw std::bad_alloc{}; });
        const auto Waiting = Lifetime.BeginDrain();
        EXPECT_TRUE(Waiting);
        EXPECT_TRUE(Waiting && *Waiting);
        if (!Waiting)
        {
            co_await Done.async_receive(Net::use_awaitable);
            co_return;
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        if (RegisterAfterCompletion)
            co_await Done.async_receive(Net::use_awaitable);
        if (*Waiting)
            co_await Lifetime.WaitForIdle();
        EXPECT_TRUE(CallbackReturned);
        if (!RegisterAfterCompletion)
            co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Exception);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Lifetime.CancellationFailure().Code,
            FailCancellation ? Prism::Fault::Code::ResourceUnavailable : Prism::Fault::Code::Success);
    }
    [[nodiscard]] auto SlowClientWrite(Net::ip::tcp::socket& Socket, const std::vector<std::byte>& Data)
        -> Net::awaitable<Prism::IoResult>
    {
        boost::system::error_code Error;
        const auto Bytes = co_await Net::async_write(Socket, Net::buffer(Data),
            Net::redirect_error(Net::use_awaitable, Error));
        co_return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }
    [[nodiscard]] auto SlowClientScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        boost::system::error_code Error;
        Second[1].set_option(Net::socket_base::send_buffer_size(4096), Error);
        EXPECT_FALSE(Error);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 2});
        Prism::Transport::BufferPool Pool(Backing);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
        std::vector<std::byte> Payload(16U * 1024U * 1024U, std::byte{0x5a});
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 2);
        Net::cancellation_signal Cancellation;
        Prism::Transport::RelayLaneResult Result;
        Prism::IoResult Write;
        std::exception_ptr RelayException;
        std::exception_ptr WriteException;
        bool WriterDone = false;
        bool WasBlocked = false;
        Net::co_spawn(Executor, Prism::Test::Transport::RunLaneWithDirections(std::move(Input)),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Result, &RelayException](std::exception_ptr Exception,
                    Prism::Transport::RelayLaneResult Value)
                {
                    RelayException = std::move(Exception);
                    Result = std::move(Value);
                    (void)Done.try_send(boost::system::error_code{});
                }));
        Net::co_spawn(Executor, SlowClientWrite(First[0], Payload),
            [&Done, &Write, &WriteException, &WriterDone](std::exception_ptr Exception, Prism::IoResult Value)
            {
                WriteException = std::move(Exception);
                Write = std::move(Value);
                WriterDone = true;
                (void)Done.try_send(boost::system::error_code{});
            });
        Net::steady_timer Stall(Executor);
        Stall.expires_after(std::chrono::milliseconds(100));
        Stall.async_wait(
            [&](const boost::system::error_code& TimerError)
            {
                if (TimerError)
                    return;
                WasBlocked = !WriterDone && Pool.ActiveLeases() == 2U;
                EXPECT_LE(Pool.CapacityBytes(), 2U * Prism::Transport::BufferPool::BlockSize);
                Cancellation.emit(Net::cancellation_type::all);
                boost::system::error_code Ignored;
                First[0].cancel(Ignored);
            });
        co_await Done.async_receive(Net::use_awaitable);
        co_await Done.async_receive(Net::use_awaitable);
        (void)Stall.cancel();
        EXPECT_TRUE(WasBlocked);
        EXPECT_FALSE(RelayException);
        EXPECT_FALSE(WriteException);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_LT(Write.Bytes, Payload.size());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
    }
    [[nodiscard]] auto ImmediateIoFairnessScenario(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        constexpr std::size_t Iterations = 64;
        auto Pair = co_await ConnectedPair(Executor);
        std::array<std::byte, Iterations> Payload{}, Read{}, Received{};
        Payload.fill(std::byte{42});
        co_await Net::async_write(Pair[0], Net::buffer(Payload), Net::use_awaitable);
        co_await Pair[1].async_wait(Net::ip::tcp::socket::wait_read, Net::use_awaitable);
        auto Stream = MakeStream(std::move(Pair[1]));
        for (const bool Reading : {true, false})
        {
            auto Yielded = std::make_shared<bool>(false);
            Net::post(Executor, [Yielded] { *Yielded = true; });
            std::size_t BeforeYield = 0;
            for (std::size_t Index = 0; Index < Iterations; ++Index)
            {
                const auto Result = Reading
                    ? co_await Stream->ReadSome(std::span(Read).subspan(Index, 1))
                    : co_await Stream->WriteSome(std::span<const std::byte>(Payload).subspan(Index, 1));
                const bool Succeeded = Result.Failure.Succeeded() && Result.Bytes == 1U;
                EXPECT_TRUE(Succeeded);
                if (!Succeeded) co_return;
                if (!*Yielded) ++BeforeYield;
            }
            EXPECT_GT(BeforeYield, 0U);
            EXPECT_LT(BeforeYield, Iterations);
        }
        co_await Net::async_read(Pair[0], Net::buffer(Received), Net::use_awaitable);
        EXPECT_TRUE(Read == Payload && Received == Payload);
    }
    auto RunScenario(Net::io_context& Io, Net::awaitable<void> Scenario) -> void
    {
        Net::cancellation_signal Cancellation;
        Net::steady_timer Deadline(Io);
        std::exception_ptr Error;
        bool TimedOut = false;
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&Cancellation, &TimedOut](const boost::system::error_code& Value)
            {
                if (Value)
                    return;
                TimedOut = true;
                Cancellation.emit(Net::cancellation_type::all);
            });
        Net::co_spawn(Io, std::move(Scenario),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Deadline, &Error](std::exception_ptr Value)
                {
                    Error = std::move(Value);
                    (void)Deadline.cancel();
                }));
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Error);
    }
    TEST(ByteStreamResource, ImmediateSocketIoYieldsEachDirection)
    {
        Net::io_context Io;
        RunScenario(Io, ImmediateIoFairnessScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, HalfClosePreservesReverseDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, HalfCloseScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, ScatterHalfClosePreservesReverseDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, HalfCloseScenario(Io.get_executor(), 4));
    }
    TEST(ByteStreamResource, BufferSizeAndSocketDestructionReceipt)
    {
        Net::io_context Io;
        RunScenario(Io, SizedRelayScenario(Io.get_executor(), false));
        Io.restart();
        RunScenario(Io, RejectedSizeScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, SharedPoolPressureFallsBackToSmallBuffers)
    {
        Net::io_context Io;
        RunScenario(Io, SizedRelayScenario(Io.get_executor(), true));
    }
    TEST(ByteStreamResource, SecondPumpLaunchFailureCancelsAndDrainsRealRead)
    {
        Net::io_context Io;
        RunScenario(Io, PartialLaunchFailureScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, RejectsLifetimeOnAnotherExecutorBeforeStartingIo)
    {
        Net::io_context Io;
        Net::io_context Other;
        RunScenario(Io, LifetimeExecutorMismatchScenario(Io.get_executor(), Other.get_executor()));
    }
    TEST(ByteStreamResource, CancelPendingReadWaitsForPumpsAndReleasesBuffers)
    {
        Net::io_context Io;
        RunScenario(Io, CancelScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, IdleTimeoutCancelsPendingIoAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, IdleScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, PrefixRetainsTerminalAndReverseWrites)
    {
        Net::io_context Io;
        RunScenario(Io, PrefixScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, EarlyFailureCancelsOtherDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, EarlyFailureScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, ScatterZeroByteFailureCancelsOtherDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, EarlyFailureScenario(Io.get_executor(), 4));
    }
    TEST(ByteStreamResource, AlreadyCanceledIoDoesNotStartSocketOperations)
    {
        Net::io_context Io;
        RunScenario(Io, AlreadyCanceledScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, AlreadyCanceledLaneDoesNotStartPumps)
    {
        Net::io_context Io;
        RunScenario(Io, AlreadyCanceledLaneScenario(Io.get_executor()));
    }
    TEST(ByteStreamResource, DrainWaitsForCanceledSocketRead)
    {
        Net::io_context Io;
        RunScenario(Io, DrainScenario(Io.get_executor(), false));
    }
    TEST(ByteStreamResource, DrainRegistrationAfterCompletionDoesNotLoseWake)
    {
        Net::io_context Io;
        RunScenario(Io, DrainScenario(Io.get_executor(), true));
    }
    TEST(ByteStreamResource, CancellationFailureStillWaitsForSocketRead)
    {
        Net::io_context Io;
        RunScenario(Io, DrainScenario(Io.get_executor(), false, true));
    }
    TEST(ByteStreamResource, SlowClientCancellationKeepsBuffersBounded)
    {
        Net::io_context Io;
        RunScenario(Io, SlowClientScenario(Io.get_executor()));
    }
} // namespace
