/** @file PrecommitFallbackTest.cpp @brief 第二方向准备失败后关闭两端并退休。 */
#include "TransferSessionTestSupport.hpp"

#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    struct Fixture final
    {
        explicit Fixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)),
              FirstClient(Executor), SecondClient(Executor), Done(Executor, 1),
              Bytes(std::make_shared<Prism::Memory::BytePool>()),
              Buffers(std::make_shared<Prism::Transport::BufferPool>(Bytes))
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket FirstClient;
        Tcp::socket SecondClient;
        Prism::Test::Relay::Signal Done;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::BufferPool> Buffers;
        std::shared_ptr<Prism::Transport::Reliable> First;
        std::shared_ptr<Prism::Transport::Reliable> Second;
        std::shared_ptr<Prism::Transmission> Preview;
        std::shared_ptr<Prism::Test::Relay::SecondTransferSnapshotFailure> Outbound;
        Prism::Network::Relay::Result Output;
        std::exception_ptr Error;
    };

    [[nodiscard]] auto ConnectPair(const std::shared_ptr<Fixture>& State)
        -> Net::awaitable<bool>
    {
        const auto Endpoint = State->Acceptor.local_endpoint();
        co_await State->FirstClient.async_connect(Endpoint, Net::use_awaitable);
        auto First = co_await State->Acceptor.async_accept(Net::use_awaitable);
        co_await State->SecondClient.async_connect(Endpoint, Net::use_awaitable);
        auto Second = co_await State->Acceptor.async_accept(Net::use_awaitable);
        State->First = std::make_shared<Prism::Transport::Reliable>(std::move(First));
        State->Second = std::make_shared<Prism::Transport::Reliable>(std::move(Second));
        co_return true;
    }

    auto CloseClients(const std::shared_ptr<Fixture>& State) -> void
    {
        boost::system::error_code Error;
        State->FirstClient.close(Error);
        Error.clear();
        State->SecondClient.close(Error);
    }

    [[nodiscard]] auto RunScenario(const std::shared_ptr<Fixture>& State)
        -> Net::awaitable<void>
    {
        if (!co_await ConnectPair(State))
        {
            CloseClients(State);
            co_return;
        }

        constexpr std::array Prefix{std::byte{0x51}, std::byte{0x52}};
        auto Preview = Prism::Transport::PreviewTransport::Create(
            State->Second, {Prefix, State->Bytes, {}});
        EXPECT_TRUE(Preview);
        if (!Preview)
        {
            CloseClients(State);
            co_return;
        }
        State->Preview = *Preview;
        Preview->reset();
        State->Outbound =
            std::make_shared<Prism::Test::Relay::SecondTransferSnapshotFailure>(State->Preview);

        const auto Executor = co_await Net::this_coro::executor;
        Prism::Network::Relay::Request Request{.Inbound = State->First,
            .Outbound = State->Outbound,
            .BufferSize = 16U * 1024U,
            .Bytes = State->Bytes,
            .RelayBuffers = State->Buffers};
        Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
            [State](std::exception_ptr Error, Prism::Network::Relay::Result Output)
            {
                State->Error = std::move(Error);
                State->Output = std::move(Output);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(State->Error, nullptr);
        EXPECT_EQ(State->Outbound->SnapshotCalls(), 2U);
        EXPECT_EQ(State->Output.Failure.Code, Prism::Fault::Code::NotSupported);
        EXPECT_EQ(State->Output.Total[0], 0U);
        EXPECT_EQ(State->Output.Total[1], 0U);
        std::array<std::byte, 1> Probe{};
        boost::system::error_code Error;
        const auto FirstCount = co_await State->FirstClient.async_read_some(
            Net::buffer(Probe), Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(FirstCount, 0U);
        EXPECT_TRUE(Error);
        Error.clear();
        const auto SecondCount = co_await State->SecondClient.async_read_some(
            Net::buffer(Probe), Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(SecondCount, 0U);
        EXPECT_TRUE(Error);
        EXPECT_TRUE(State->First->Activity()->IsRetired());
        EXPECT_TRUE(State->Outbound->Activity()->IsRetired());
        EXPECT_TRUE(State->Preview->Activity()->IsRetired());
        EXPECT_TRUE(State->Second->Activity()->IsRetired());
        EXPECT_TRUE(co_await State->First->Activity()->Drain());
        EXPECT_TRUE(co_await State->Outbound->Activity()->Drain());
        EXPECT_EQ(State->Buffers->ActiveLeases(), 0U);
        State->Outbound.reset();
        State->Preview.reset();
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);
        CloseClients(State);
    }
}

TEST(StreamRelayTransfer, PrecommitFailureClosesBothWithoutFallback)
{
    auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
    const auto InitialProcessPending = ProcessStorage->Pending();
    auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
    auto Context = Prism::Executor::ContextOwner::Create(Storage);
    auto Strand = Net::make_strand(Net::any_io_executor(Context->Io.get_executor()));
    auto State = std::make_shared<Fixture>(Strand);

    std::exception_ptr Error;
    Net::co_spawn(Strand, RunScenario(State),
        [&Error](std::exception_ptr Failure)
        {
            Error = std::move(Failure);
        });
    Context->Io.run();
    if (Error)
        std::rethrow_exception(Error);

    Storage->Retry();
    Context->Io.restart();
    Context->Io.run();
    EXPECT_EQ(Storage->Pending(), 0U);
    EXPECT_EQ(ProcessStorage->Pending(), InitialProcessPending);
}
