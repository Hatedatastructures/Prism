/** @file NativeStreamRetirementTest.cpp @brief 原生 TCP 流的真实关闭、取消排空及重试。 */
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/NativeStreamRetirement.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <utility>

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

    [[nodiscard]] auto ReadEof(Net::ip::tcp::socket& Socket) -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Buffer{};
        boost::system::error_code Error;
        const auto Count = co_await Socket.async_read_some(Net::buffer(Buffer),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Count, 0U);
        EXPECT_EQ(Error, Net::error::eof);
    }

    [[nodiscard]] auto EarlyExitScenario(Net::any_io_executor Executor,
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage) -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        auto Unbound = Prism::Transport::NativeStreamRetirement::Create(Executor);
        EXPECT_TRUE(Unbound);
        if (!Unbound)
            co_return;
        auto UnusedRetirement = (*Unbound)->StreamRetirement();
        UnusedRetirement.reset();
        EXPECT_TRUE((*Unbound)->AbandonUnbound().Retired);
        EXPECT_EQ(Storage->Pending(), 0U);
        auto Created = Prism::Transport::NativeStreamRetirement::Create(Executor);
        EXPECT_TRUE(Created);
        if (!Created)
            co_return;
        auto Owner = std::move(*Created);
        auto Retirement = Owner->StreamRetirement();
        EXPECT_TRUE(Retirement);
        EXPECT_FALSE(Owner->StreamRetirement());
        auto Stream = std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(Pair[1]),
                .Retirement = std::move(Retirement)});
        const auto Early = co_await Owner->Retire();
        EXPECT_FALSE(Early.Retired);
        EXPECT_EQ(Early.Failure.Code, Prism::Fault::Code::Blocked);
        Storage->Retry();
        const std::array Payload{std::byte{42}};
        const auto Written = co_await Stream->WriteSome(Payload);
        EXPECT_EQ(Written.Bytes, Payload.size());
        EXPECT_TRUE(Written.Failure.Succeeded());
        std::array<std::byte, 1> Received{};
        EXPECT_EQ(co_await Net::async_read(Pair[0], Net::buffer(Received), Net::use_awaitable), 1U);
        EXPECT_EQ(Received, Payload);
        Stream.reset();
        EXPECT_TRUE(Owner->Arm());
        const auto Closed = co_await Owner->Retire();
        EXPECT_TRUE(Closed.Retired);
        EXPECT_EQ(Closed.Failure.Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Storage->Pending(), 0U);
        co_await ReadEof(Pair[0]);
    }

    [[nodiscard]] auto GuardedRead(Prism::Transport::TcpStream& Stream,
        Prism::Transport::ConnectionLifetime::IoGuard Guard) -> Net::awaitable<Prism::IoResult>
    {
        std::array<std::byte, 1> Buffer{};
        (void)Guard;
        co_return co_await Stream.ReadSome(Buffer);
    }

    [[nodiscard]] auto CancellationScenario(Net::any_io_executor Executor,
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage) -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        auto Created = Prism::Transport::NativeStreamRetirement::Create(Executor);
        EXPECT_TRUE(Created);
        if (!Created)
            co_return;
        auto Owner = std::move(*Created);
        auto Stream = std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(Pair[1]),
                .Retirement = Owner->StreamRetirement()});
        Prism::Transport::ConnectionLifetime Lifetime(Executor);
        auto Directions = Lifetime.AcquireDirections();
        EXPECT_TRUE(Directions);
        if (!Directions)
            co_return;
        auto Guard = Directions->TakeFirst();
        auto Unused = Directions->TakeSecond();
        Unused.reset();
        EXPECT_TRUE(Guard);
        if (!Guard)
            co_return;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        Prism::IoResult Read;
        std::exception_ptr Error;
        Net::co_spawn(Executor, GuardedRead(*Stream, std::move(*Guard)),
            Net::bind_cancellation_slot(Lifetime.Slot(Prism::Transport::ConnectionLifetime::Direction::First),
                [&Done, &Read, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                {
                    Error = std::move(Failure);
                    Read = std::move(Result);
                    (void)Done.try_send(boost::system::error_code{});
                }));
        co_await Net::post(Executor, Net::use_awaitable);
        const auto Waiting = Lifetime.BeginDrain();
        EXPECT_TRUE(Waiting);
        EXPECT_TRUE(Waiting && *Waiting);
        co_await Net::this_coro::throw_if_cancelled(false);
        if (Waiting && *Waiting)
            co_await Lifetime.WaitForIdle();
        co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
        Stream.reset();
        EXPECT_TRUE(Owner->Arm());
        const auto Closed = co_await Owner->Retire();
        EXPECT_TRUE(Closed.Retired);
        EXPECT_TRUE(Closed.Failure.Succeeded());
        EXPECT_EQ(Storage->Pending(), 0U);
        co_await ReadEof(Pair[0]);
    }

    struct RetryState final
    {
        std::weak_ptr<Prism::Transport::NativeStreamRetirement> Retirement;
        std::optional<Net::ip::tcp::socket> Peer;
    };

    [[nodiscard]] auto PrepareRetry(Net::any_io_executor Executor, RetryState& State) -> Net::awaitable<void>
    {
        auto Pair = co_await ConnectedPair(Executor);
        auto Created = Prism::Transport::NativeStreamRetirement::Create(Executor);
        EXPECT_TRUE(Created);
        if (!Created)
            co_return;
        auto Owner = std::move(*Created);
        auto Stream = std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(Pair[1]),
                .Retirement = Owner->StreamRetirement()});
        State.Retirement = Owner;
        State.Peer.emplace(std::move(Pair[0]));
        Stream.reset();
        EXPECT_TRUE(Owner->Arm());
    }

    [[nodiscard]] auto ObserveRetry(RetryState& State) -> Net::awaitable<void>
    {
        co_await ReadEof(*State.Peer);
        State.Peer.reset();
    }

    auto RunScenario(const std::shared_ptr<Prism::Executor::ContextOwner>& Context,
        Net::any_io_executor Executor, Net::awaitable<void> Scenario) -> void
    {
        std::exception_ptr Error;
        bool Completed = false;
        Net::co_spawn(Executor, std::move(Scenario),
            [&Error, &Completed](std::exception_ptr Failure)
            {
                Error = std::move(Failure);
                Completed = true;
            });
        Context->Io.run();
        EXPECT_TRUE(Completed);
        EXPECT_FALSE(Error);
    }

    TEST(NativeStreamRetirement, EarlyExitKeepsSocketUntilStreamIsDestroyed)
    {
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        RunScenario(Context, Executor, EarlyExitScenario(Executor, Storage));
    }

    TEST(NativeStreamRetirement, CanceledReadDrainsBeforeFinalClose)
    {
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        RunScenario(Context, Executor, CancellationScenario(Executor, Storage));
    }

    TEST(NativeStreamRetirement, ProcessAnchorRetainsStoppedWorkerForRetry)
    {
        auto Process = Prism::Executor::ClosingStorage::ProcessStorage();
        const auto InitialPending = Process->Pending();
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        std::weak_ptr<Prism::Executor::ClosingStorage> WeakStorage = Storage;
        auto Context = Prism::Executor::ContextOwner::Create(Storage);
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
        RetryState State;
        RunScenario(Context, Executor, PrepareRetry(Executor, State));
        EXPECT_EQ(Process->Pending(), InitialPending + 1U);
        Storage.reset();
        auto Owner = State.Retirement.lock();
        EXPECT_TRUE(Owner);
        EXPECT_FALSE(WeakStorage.expired());
        if (!Owner || !State.Peer)
            return;
        Process->Retry();
        EXPECT_FALSE(Owner->IsRetired());
        EXPECT_EQ(Owner->Failure().Code, Prism::Fault::Code::Blocked);
        Context->Io.restart();
        Process->Retry();
        RunScenario(Context, Executor, ObserveRetry(State));
        EXPECT_TRUE(Owner->IsRetired());
        EXPECT_EQ(Owner->Failure().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Process->Pending(), InitialPending);
        EXPECT_TRUE(WeakStorage.expired());
    }
} // namespace
