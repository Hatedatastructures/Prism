/** @file IdleTcpRelayTest.cpp @brief 真实 TCP 空闲连接不占用中继缓冲预算。 */
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <memory>
#include <optional>
#include <utility>
#include <vector>
#include "ByteStreamSocketProbe.hpp"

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

    [[nodiscard]] auto VerifyIdleWithExhaustedPool(Net::any_io_executor Executor, bool EmptySegments)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 1});
        Prism::Transport::BufferPool Pool(Backing);
        auto Reserved = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
        if (!Reserved)
        {
            ADD_FAILURE() << "failed to reserve the test buffer";
            co_return;
        }
        std::vector<Prism::Transport::TcpReadSegment> Segments;
        if (EmptySegments)
            Segments.emplace_back();
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1]),
                    .ReadSegments = std::move(Segments)}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor),
            .IdleTimeout = std::chrono::milliseconds(25)};
        const auto Result = co_await Prism::Test::Transport::RunLaneWithDirections(std::move(Input));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_EQ(Pool.ActiveLeases(), 1U);
        EXPECT_EQ(Pool.CapacityBytes(), Prism::Transport::BufferPool::BlockSize);
    }

    [[nodiscard]] auto VerifyReadableWithExhaustedPool(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 1});
        Prism::Transport::BufferPool Pool(Backing);
        auto Reserved = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
        if (!Reserved)
        {
            ADD_FAILURE() << "failed to reserve the test buffer";
            co_return;
        }
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
        const std::array Payload{std::byte{0x5a}};
        const auto [Written, Result] =
            co_await (Net::async_write(First[0], Net::buffer(Payload), Net::use_awaitable) &&
                Prism::Test::Transport::RunLaneWithDirections(std::move(Input)));
        EXPECT_EQ(Written, Payload.size());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Pool.ActiveLeases(), 1U);
    }

    [[nodiscard]] auto VerifyEmptyPeerHalfCloseDoesNotReservePool(
        Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 1});
        Prism::Transport::BufferPool Pool(Backing);
        auto Reserved = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
        EXPECT_TRUE(Reserved);
        if (!Reserved)
            co_return;
        Prism::Transport::RelayLaneInput Input{
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor)};
        auto Done =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                Executor, 1);
        std::exception_ptr TaskError;
        std::optional<Prism::Transport::RelayLaneResult> LaneResult;
        Net::co_spawn(Executor, Prism::Test::Transport::RunLaneWithDirections(std::move(Input)),
            [&TaskError, &LaneResult, Done](std::exception_ptr Error,
                Prism::Transport::RelayLaneResult Result)
            {
                TaskError = std::move(Error);
                LaneResult.emplace(std::move(Result));
                (void)Done->try_send(boost::system::error_code{});
            });

        boost::system::error_code Error;
        First[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        if (Error)
            co_return;
        std::array<std::byte, 1> Byte{};
        const auto Count = co_await Second[0].async_read_some(Net::buffer(Byte),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Count, 0U);
        EXPECT_EQ(Error, Net::error::eof);
        Error.clear();
        Second[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        if (Error)
            co_return;
        (void)co_await Done->async_receive(Net::use_awaitable);
        EXPECT_FALSE(TaskError);
        EXPECT_TRUE(LaneResult);
        if (!LaneResult)
            co_return;
        EXPECT_TRUE(LaneResult->Failure.Succeeded());
        EXPECT_EQ(LaneResult->Total[0], 0U);
        EXPECT_EQ(LaneResult->Total[1], 0U);
        EXPECT_EQ(Pool.ActiveLeases(), 1U);
    }

    struct RelayCompletions final
    {
        explicit RelayCompletions(Net::any_io_executor Executor) : Done(std::move(Executor), 8)
        {
        }
        Net::experimental::channel<void(boost::system::error_code, std::size_t)> Done;
        std::array<Prism::Transport::RelayLaneResult, 8> Results{};
        std::array<std::exception_ptr, 8> Errors{};
    };

    auto StartRelay(Prism::Transport::RelayLaneInput Input, const std::shared_ptr<RelayCompletions>& State,
        const std::size_t Index) -> void
    {
        const auto Executor = Input.First->Executor();
        Net::co_spawn(Executor, Prism::Test::Transport::RunLaneWithDirections(std::move(Input)),
            [State, Index](std::exception_ptr Error, Prism::Transport::RelayLaneResult Result)
            {
                State->Errors[Index] = std::move(Error);
                State->Results[Index] = std::move(Result);
                (void)State->Done.try_send(boost::system::error_code{}, Index);
            });
    }

    [[nodiscard]] auto VerifyTerminalOnlyPrefixWithExhaustedPool(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        constexpr std::size_t BlockCount = 12U;
        auto Backing = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = BlockCount});
        Prism::Transport::BufferPool Pool(Backing);
        std::vector<Prism::Transport::BufferLease> ExternalLeases;
        ExternalLeases.reserve(BlockCount);
        for (std::size_t Index = 0; Index < BlockCount; ++Index)
        {
            auto Lease = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            EXPECT_TRUE(Lease);
            if (!Lease)
                co_return;
            ExternalLeases.push_back(std::move(*Lease));
        }
        EXPECT_EQ(Pool.ActiveLeases(), BlockCount);

        std::vector<Prism::Transport::TcpReadSegment> Segments;
        Segments.push_back({.Terminal = Prism::Fault::Failure{Prism::Fault::Code::Eof},
            .Delivery = Prism::Transport::TcpReadTerminalDelivery::AfterPrefix});
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto State = std::make_shared<RelayCompletions>(Executor);
        StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(First[1]),
                            .ReadSegments = std::move(Segments)}),
                    .Second = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
                    .Buffers = &Pool,
                    .Lifetime = Lifetime,
                    .BufferSize = 4U * Prism::Transport::BufferPool::BlockSize},
            State, 0U);

        boost::system::error_code Error;
        std::array<std::byte, 1> Byte{};
        const auto ForwardEnd = co_await Second[0].async_read_some(Net::buffer(Byte),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(ForwardEnd, 0U);
        EXPECT_EQ(Error, Net::error::eof);
        EXPECT_EQ(Pool.ActiveLeases(), BlockCount);

        ExternalLeases.clear();
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);

        constexpr std::array Payload{std::byte{0x31}, std::byte{0x72}, std::byte{0x4b}};
        std::array<std::byte, Payload.size()> Received{};
        Error.clear();
        const auto Written = co_await Net::async_write(Second[0], Net::buffer(Payload),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Written, Payload.size());
        Error.clear();
        const auto Read = co_await Net::async_read(First[0], Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read, Payload.size());
        EXPECT_EQ(Received, Payload);

        Error.clear();
        Second[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        Error.clear();
        const auto ReverseEnd = co_await First[0].async_read_some(Net::buffer(Byte),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(ReverseEnd, 0U);
        EXPECT_EQ(Error, Net::error::eof);

        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Errors[0]);
        EXPECT_TRUE(State->Results[0].Failure.Succeeded());
        EXPECT_EQ(State->Results[0].Total[0], 0U);
        EXPECT_EQ(State->Results[0].Total[1], Payload.size());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
    }

    [[nodiscard]] auto VerifyEmptyHalfCloseReleasesBuffers(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 4});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto State = std::make_shared<RelayCompletions>(Executor);
        StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
                       .Second = std::make_unique<Prism::Transport::TcpStream>(
                           Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
                       .Buffers = &Pool,
                       .Lifetime = Lifetime},
            State, 0U);

        boost::system::error_code Error;
        First[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        std::array<std::byte, 1> Received{};
        const auto End = co_await Second[0].async_read_some(Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(End, 0U);
        EXPECT_EQ(Error, Net::error::eof);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);

        const std::array Payload{std::byte{0x37}};
        co_await Net::async_write(Second[0], Net::buffer(Payload), Net::use_awaitable);
        co_await Net::async_read(First[0], Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        Error.clear();
        Second[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Errors[0]);
        EXPECT_TRUE(State->Results[0].Failure.Succeeded());
        EXPECT_EQ(State->Results[0].Total[0], 0U);
        EXPECT_EQ(State->Results[0].Total[1], Payload.size());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    [[nodiscard]] auto VerifyTcpPrefixBeforeSocket(Net::any_io_executor Executor, const bool Terminal)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        const std::array SocketBytes{std::byte{0x33}};
        co_await Net::async_write(First[0], Net::buffer(SocketBytes), Net::use_awaitable);
        co_await First[1].async_wait(Net::socket_base::wait_read, Net::use_awaitable);
        boost::system::error_code Error;
        First[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        Second[0].shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);

        std::vector<Prism::Transport::TcpReadSegment> Segments;
        Segments.push_back({.Bytes = {std::byte{0x11}},
            .Terminal = Terminal ? Prism::Fault::Failure{Prism::Fault::Code::Eof} : Prism::Fault::Failure{},
            .Delivery = Prism::Transport::TcpReadTerminalDelivery::AfterPrefix});
        if (!Terminal)
            Segments.push_back({.Bytes = {std::byte{0x22}}});
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto State = std::make_shared<RelayCompletions>(Executor);
        StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(First[1]),
                            .ReadSegments = std::move(Segments)}),
                       .Second = std::make_unique<Prism::Transport::TcpStream>(
                           Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
                       .Buffers = &Pool,
                       .Lifetime = Lifetime,
                       .BufferSize = 2U * Prism::Transport::BufferPool::BlockSize},
            State, 0U);
        std::array<std::byte, 4> Received{};
        const auto Count = co_await Net::async_read(Second[0], Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        EXPECT_EQ(Count, Terminal ? 1U : 3U);
        EXPECT_EQ(Received[0], std::byte{0x11});
        if (!Terminal)
        {
            EXPECT_EQ(Received[1], std::byte{0x22});
            EXPECT_EQ(Received[2], std::byte{0x33});
        }
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Errors[0]);
        EXPECT_TRUE(State->Results[0].Failure.Succeeded());
        EXPECT_EQ(State->Results[0].Total[0], Terminal ? 1U : 3U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    [[nodiscard]] auto TransferOneByte(Net::ip::tcp::socket& Source, Net::ip::tcp::socket& Target)
        -> Net::awaitable<void>
    {
        const std::array Sent{std::byte{0x42}};
        std::array<std::byte, 1> Received{};
        boost::system::error_code Error;
        const auto Written = co_await Net::async_write(Source, Net::buffer(Sent),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Written, Sent.size());
        const auto Read = co_await Net::async_read(Target, Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read, Received.size());
        EXPECT_EQ(Received, Sent);
    }

    struct CompetingRelayOptions final
    {
        std::size_t Blocks;
        std::size_t FirstLeases;
        std::size_t ReverseLeases;
        std::size_t BufferSize;
        std::size_t WarmBlocks{0};
    };

    [[nodiscard]] auto VerifyCompetingRelays(Net::any_io_executor Executor, CompetingRelayOptions Options)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Third = co_await ConnectedPair(Executor);
        auto Fourth = co_await ConnectedPair(Executor);
        auto Backing = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = Options.Blocks});
        Prism::Transport::BufferPool Pool(Backing, Options.WarmBlocks ? Executor : Net::any_io_executor{});
        std::vector<Prism::Transport::BufferLease> Warm;
        const auto WarmCount = Options.WarmBlocks == 0U ? 0U : Options.WarmBlocks + 1U;
        for (std::size_t Index = 0; Index < WarmCount; ++Index)
        {
            auto Lease = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            EXPECT_TRUE(Lease);
            if (!Lease)
                co_return;
            Warm.push_back(std::move(*Lease));
        }
        std::optional<Prism::Transport::BufferLease> WarmHold;
        if (!Warm.empty())
        {
            WarmHold.emplace(std::move(Warm.back()));
            Warm.pop_back();
        }
        Warm.clear();
        auto State = std::make_shared<RelayCompletions>(Executor);
        auto FirstLifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto SecondLifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto TransferDone =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code, std::size_t)>>(
                Executor, 2);
        std::array<std::size_t, 2> Leases{};
        StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
                       .Second = std::make_unique<Prism::Transport::TcpStream>(
                           Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
                       .Buffers = &Pool,
                       .Lifetime = FirstLifetime,
                       .BufferSize = Options.BufferSize,
                       .FirstTransfer =
                           [&Pool, &Leases, TransferDone](std::size_t Direction)
                       {
                           Leases[Direction] = Pool.ActiveLeases();
                           (void)TransferDone->try_send(boost::system::error_code{}, Direction);
                       }},
            State, 0U);
        co_await TransferOneByte(First[0], Second[0]);
        EXPECT_EQ(co_await TransferDone->async_receive(Net::use_awaitable), 0U);
        EXPECT_EQ(Leases[0], Options.FirstLeases);
        co_await TransferOneByte(Second[0], First[0]);
        EXPECT_EQ(co_await TransferDone->async_receive(Net::use_awaitable), 1U);
        EXPECT_EQ(Leases[1], Options.ReverseLeases);
        StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(Third[1])}),
                       .Second = std::make_unique<Prism::Transport::TcpStream>(
                           Prism::Transport::TcpStreamInput{.Socket = std::move(Fourth[1])}),
                       .Buffers = &Pool,
                       .Lifetime = SecondLifetime,
                       .BufferSize = Options.BufferSize},
            State, 1U);
        co_await TransferOneByte(Third[0], Fourth[0]);
        EXPECT_FALSE(FirstLifetime->IsCanceled());
        FirstLifetime->Cancel();
        SecondLifetime->Cancel();
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Errors[0]);
        EXPECT_FALSE(State->Errors[1]);
        EXPECT_EQ(State->Results[0].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->Results[1].Failure.Code, Prism::Fault::Code::Canceled);
        WarmHold.reset();
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        Pool.Trim();
        EXPECT_EQ(Backing->UsedBytes(), 0U);
    }

    [[nodiscard]] auto VerifyCancelAfterFirstWrite(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 4});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto State = std::make_shared<RelayCompletions>(Executor);
        StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                        Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
                       .Second = std::make_unique<Prism::Transport::TcpStream>(
                           Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
                       .Buffers = &Pool,
                       .Lifetime = Lifetime,
                       .FirstTransfer =
                           [Lifetime](const std::size_t Direction)
                       {
                           if (Direction == 0U)
                               Lifetime->Cancel();
                       }},
            State, 0U);
        const std::array Payload{std::byte{0x42}};
        std::array<std::byte, 1> Received{};
        co_await Net::async_write(First[0], Net::buffer(Payload), Net::use_awaitable);
        co_await Net::async_read(Second[0], Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Errors[0]);
        EXPECT_EQ(State->Results[0].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->Results[0].Total[0], Payload.size());
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
    }

    [[nodiscard]] auto VerifyEightRelaysUnderPressure(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 32});
        Prism::Transport::BufferPool Pool(Backing);
        auto State = std::make_shared<RelayCompletions>(Executor);
        std::vector<std::array<Net::ip::tcp::socket, 2>> Peers;
        std::vector<std::shared_ptr<Prism::Transport::ConnectionLifetime>> Lifetimes;
        Peers.reserve(8);
        Lifetimes.reserve(8);
        for (std::size_t Index = 0; Index < 8U; ++Index)
        {
            auto First = co_await ConnectedPair(Executor);
            auto Second = co_await ConnectedPair(Executor);
            auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
            StartRelay({.First = std::make_unique<Prism::Transport::TcpStream>(
                            Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
                           .Second = std::make_unique<Prism::Transport::TcpStream>(
                               Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
                           .Buffers = &Pool,
                           .Lifetime = Lifetime,
                           .BufferSize = 4U * Prism::Transport::BufferPool::BlockSize},
                State, Index);
            co_await TransferOneByte(First[0], Second[0]);
            Peers.push_back({std::move(First[0]), std::move(Second[0])});
            Lifetimes.push_back(std::move(Lifetime));
        }
        for (const auto& Lifetime : Lifetimes)
            Lifetime->Cancel();
        for (std::size_t Index = 0; Index < 8U; ++Index)
            (void)co_await State->Done.async_receive(Net::use_awaitable);
        for (std::size_t Index = 0; Index < 8U; ++Index)
        {
            EXPECT_FALSE(State->Errors[Index]);
            EXPECT_EQ(State->Results[Index].Failure.Code, Prism::Fault::Code::Canceled);
        }
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
    }

    [[nodiscard]] auto VerifyHandshakeGuardTransfer(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 4});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto Directions = Lifetime->AcquireDirections();
        EXPECT_TRUE(Directions);
        if (!Directions) co_return;
        EXPECT_FALSE(Lifetime->AcquireDirections());
        auto Inbound = std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])});
        const std::array Marker{std::byte{0x37}};
        std::array<std::byte, 1> Received{};
        co_await Net::async_write(First[0], Net::buffer(Marker), Net::use_awaitable);
        const auto Handshake = co_await Inbound->ReadSome(Received);
        EXPECT_TRUE(Handshake.Failure.Succeeded());
        EXPECT_EQ(Handshake.Bytes, Marker.size());
        EXPECT_EQ(Received, Marker);
        Prism::Transport::RelayLaneInput Input{
            .First = std::move(Inbound),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool, .Lifetime = Lifetime, .Directions = std::move(Directions)};
        auto State = std::make_shared<RelayCompletions>(Executor);
        Net::co_spawn(Executor, Prism::Transport::RelayLane::Run(std::move(Input)),
            [State](std::exception_ptr Error, Prism::Transport::RelayLaneResult Result)
            {
                State->Errors[0] = std::move(Error);
                State->Results[0] = std::move(Result);
                (void)State->Done.try_send(boost::system::error_code{}, 0U);
            });
        co_await TransferOneByte(First[0], Second[0]);
        Lifetime->Cancel();
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Errors[0]);
        EXPECT_EQ(State->Results[0].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_FALSE(Lifetime->AcquireDirections());
    }

    [[nodiscard]] auto VerifyMismatchedDirectionOwner(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        auto Backing = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 2});
        Prism::Transport::BufferPool Pool(Backing);
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto Other = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        auto Directions = Other->AcquireDirections();
        EXPECT_TRUE(Directions);
        if (!Directions) co_return;
        const auto Result = co_await Prism::Transport::RelayLane::Run({
            .First = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(First[1])}),
            .Second = std::make_unique<Prism::Transport::TcpStream>(
                Prism::Transport::TcpStreamInput{.Socket = std::move(Second[1])}),
            .Buffers = &Pool, .Lifetime = Lifetime, .Directions = std::move(Directions)});
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::InvalidArgument);
        const auto Drained = Other->BeginDrain();
        EXPECT_TRUE(Drained);
        if (Drained) EXPECT_FALSE(*Drained);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);

        Prism::Transport::ConnectionLifetime Partial(Executor);
        auto PartialDirections = Partial.AcquireDirections();
        EXPECT_TRUE(PartialDirections);
        if (!PartialDirections) co_return;
        auto FirstGuard = PartialDirections->TakeFirst();
        EXPECT_TRUE(FirstGuard);
        EXPECT_FALSE(PartialDirections->IsFor(Partial));
        EXPECT_FALSE(Partial.AcquireDirections());
        FirstGuard.reset();
        PartialDirections.reset();
        const auto PartialDrain = Partial.BeginDrain();
        EXPECT_TRUE(PartialDrain);
        if (PartialDrain) EXPECT_FALSE(*PartialDrain);
    }

    auto RunIdleScenario(const bool EmptySegments) -> void
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyIdleWithExhaustedPool(Io.get_executor(), EmptySegments),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, IdleTcpRelayDoesNotReservePoolBuffers)
    {
        RunIdleScenario(false);
    }

    TEST(ByteStreamResource, EmptyHandshakeSegmentsDoNotReservePoolBuffers)
    {
        RunIdleScenario(true);
    }

    TEST(ByteStreamResource, EmptyPeerHalfCloseDoesNotReservePoolBuffers)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyEmptyPeerHalfCloseDoesNotReservePool(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TerminalOnlyPrefixWithExhaustedPoolPreservesReverseHalfClose)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyTerminalOnlyPrefixWithExhaustedPool(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ReadableTcpRelayReportsExhaustedPoolAndDrains)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyReadableWithExhaustedPool(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, SharedPoolAdmitsAnotherRelayDuringActiveTraffic)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {3, 2, 2, 2U * Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, CancelAfterFirstWriteDoesNotStartAnotherRead)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyCancelAfterFirstWrite(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, SpareBuffersLeaveCapacityForAnotherRelay)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {4, 3, 3, 2U * Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ScatterRetainsCapacityForAnotherRelay)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {5, 3, 4, 2U * Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ReusesWarmScatterBlockWithoutSpendingSharedHeadroom)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {5, 4, 4, 2U * Prism::Transport::BufferPool::BlockSize, 3}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, EightRelaysKeepMandatoryBuffersAvailableUnderPressure)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyEightRelaysUnderPressure(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TcpRelayPreservesLayeredPrefixBeforeSocketBytes)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyTcpPrefixBeforeSocket(Io.get_executor(), false),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, EmptyHalfCloseReleasesBuffersAndOppositeDirectionContinues)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyEmptyHalfCloseReleasesBuffers(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TcpRelayStopsAtTerminalAfterPrefix)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyTcpPrefixBeforeSocket(Io.get_executor(), true),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, SingleBlockReadLimitDoesNotReserveScatterBuffers)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(), {5, 2, 2, Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, PreacquiredDirectionsSpanHandshakeAndRelay)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyHandshakeGuardTransfer(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, MismatchedDirectionsAreRejectedAndReleased)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyMismatchedDirectionOwner(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

} // namespace
