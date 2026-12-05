/** @file Direct.cpp @brief SOCKS5 中继交接、IPv6 和方法协商测试。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Socks5/Conn.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/RelaySess.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 持有 SOCKS5 直接转发测试的套接字、监听器和连接。 */
    struct Fixture final
    {
        explicit Fixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), Client(Executor)
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket Client;
        std::shared_ptr<Prism::Transport::Reliable> Socket;
        std::shared_ptr<Prism::Socks5::Conn<>> Conn;
    };

    [[nodiscard]] auto Prepare(Fixture& State, const bool IncludePayload)
        -> Net::awaitable<void>
    {
        co_await State.Client.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Accepted = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(Accepted));
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        const std::array<std::uint8_t, 15> Wire{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90, 0xa5, 0x5a};
        auto Length = Wire.size() - 2U;
        if (IncludePayload)
        {
            Length = Wire.size();
        }
        const auto Preview = Prism::Transport::PreviewIo::Create(
            State.Socket, {std::as_bytes(std::span(Wire).first(Length)), Pool, {}});
        EXPECT_TRUE(Preview.has_value());
        if (!Preview)
        {
            EXPECT_TRUE(State.Socket->Close());
            EXPECT_TRUE(co_await State.Socket->Activity()->Drain());
            co_return;
        }
        State.Conn = std::make_shared<Prism::Socks5::Conn<>>(*Preview);
        auto Before = co_await Prism::Transport::RelaySess::Open(State.Conn, State.Socket->Executor());
        EXPECT_EQ(Before, nullptr);
        const auto Handshake = co_await State.Conn->ReadHandshake(Prism::Socks5::ServerConfig{});
        EXPECT_TRUE(Handshake.has_value());
        if (Handshake)
            EXPECT_EQ(Handshake->Cmd, Prism::Socks5::Command::Connect);
    }

    [[nodiscard]] auto Verify(Fixture& State, const bool IncludePayload)
        -> Net::awaitable<void>
    {
        if (!State.Conn)
            co_return;
        auto Session = co_await Prism::Transport::RelaySess::Open(State.Conn, State.Socket->Executor());
        if (IncludePayload)
        {
            EXPECT_NE(Session, nullptr);
            std::array<std::byte, 2> Payload{};
            Prism::IoResult Read;
            if (Session)
            {
                Read = co_await Session->Read(Payload);
            }
            EXPECT_EQ(Read.Bytes, Payload.size());
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Payload[0], std::byte{0xa5});
            EXPECT_EQ(Payload[1], std::byte{0x5a});
        }
        else
        {
            EXPECT_NE(Session, nullptr);
            if (Session)
            {
                const std::array<std::byte, 2> Payload{std::byte{0x37}, std::byte{0x42}};
                co_await Net::async_write(State.Client, Net::buffer(Payload), Net::use_awaitable);
                std::array<std::byte, 2> Received{};
                const auto Read = co_await Session->Read(Received);
                EXPECT_EQ(Read.Bytes, Payload.size());
                EXPECT_FALSE(Read.Failure.Failed());
                EXPECT_EQ(Received, Payload);
            }
        }
        EXPECT_TRUE(State.Conn->Close());
        if (Session)
            EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await State.Conn->Activity()->Drain());
        boost::system::error_code Error;
        State.Client.close(Error);
    }

    auto RunPhase(Net::io_context& Io, Net::any_io_executor Executor, Net::awaitable<void> Work)
        -> void
    {
        std::exception_ptr Exception;
        Io.restart();
        Net::co_spawn(Executor, std::move(Work),
                      [&Exception](std::exception_ptr Error) { Exception = Error; });
        Io.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    auto RunSocks5Relay(const bool IncludePayload)
        -> void
    {
        Net::io_context Io;
        auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Fixture State{Strand};
        RunPhase(Io, Strand, Prepare(State, IncludePayload));
        RunPhase(Io, Strand, Verify(State, IncludePayload));
    }

    constexpr std::array<std::uint8_t, 16> Ipv6Bytes{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                                     0,    0,    0,    0,    0, 0, 0, 1};

    [[nodiscard]] auto VerifyIpv6Request(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await State.Client.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Accepted = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(Accepted));
        State.Conn = std::make_shared<Prism::Socks5::Conn<>>(State.Socket);
        std::array<std::uint8_t, 27> Wire{5, 1, 0, 5, 1, 0, 4};
        std::copy(Ipv6Bytes.begin(), Ipv6Bytes.end(), Wire.begin() + 7);
        Wire[23] = 0x1f;
        Wire[24] = 0x90;
        Wire[25] = 0xa5;
        Wire[26] = 0x5a;
        co_await Net::async_write(State.Client, Net::buffer(Wire), Net::use_awaitable);
        const auto Handshake = co_await State.Conn->ReadHandshake(Prism::Socks5::ServerConfig{});
        EXPECT_TRUE(Handshake.has_value());
        if (Handshake)
        {
            const std::string Expected(reinterpret_cast<const char*>(Ipv6Bytes.data()), Ipv6Bytes.size());
            EXPECT_EQ(Handshake->Target.Type, Prism::Socks5::AddressType::Ipv6);
            EXPECT_EQ(Handshake->Target.Host, Expected);
            EXPECT_EQ(Handshake->Target.Port, 8080U);
            std::array<std::byte, 2> Payload{};
            const auto Read = co_await State.Conn->ReadExact(Payload);
            EXPECT_EQ(Read.Bytes, Payload.size());
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Payload[0], std::byte{0xa5});
            EXPECT_EQ(Payload[1], std::byte{0x5a});
        }
        EXPECT_TRUE(State.Conn->Close());
        EXPECT_TRUE(co_await State.Conn->Activity()->Drain());
        boost::system::error_code Error;
        State.Client.close(Error);
    }

    [[nodiscard]] auto VerifyIpv6Reply(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await State.Client.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Peer = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(State.Client));
        State.Conn = std::make_shared<Prism::Socks5::Conn<>>(State.Socket);
        std::array<std::uint8_t, 24> Wire{5, 0, 5, 0, 0, 4};
        std::copy(Ipv6Bytes.begin(), Ipv6Bytes.end(), Wire.begin() + 6);
        Wire[22] = 0x23;
        Wire[23] = 0x45;
        co_await Net::async_write(Peer, Net::buffer(Wire), Net::use_awaitable);
        Prism::Socks5::Request Request;
        Request.Target = {Prism::Socks5::AddressType::Ipv4, "127.0.0.1", 80};
        const auto Handshake = co_await State.Conn->WriteHandshake(Request, Prism::Socks5::ClientConfig{});
        EXPECT_TRUE(Handshake.has_value());
        if (Handshake)
        {
            const std::string Expected(reinterpret_cast<const char*>(Ipv6Bytes.data()), Ipv6Bytes.size());
            EXPECT_EQ(State.Conn->BindEndpoint().Type, Prism::Socks5::AddressType::Ipv6);
            EXPECT_EQ(State.Conn->BindEndpoint().Host, Expected);
            EXPECT_EQ(State.Conn->BindEndpoint().Port, 0x2345U);
        }
        EXPECT_TRUE(State.Conn->Close());
        EXPECT_TRUE(co_await State.Conn->Activity()->Drain());
        boost::system::error_code Error;
        Peer.close(Error);
    }

    [[nodiscard]] auto VerifyEmptyMethods(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await State.Client.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Accepted = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(Accepted));
        State.Conn = std::make_shared<Prism::Socks5::Conn<>>(State.Socket);
        const std::array<std::uint8_t, 2> Greeting{5, 0};
        co_await Net::async_write(State.Client, Net::buffer(Greeting), Net::use_awaitable);
        const auto Handshake = co_await State.Conn->ReadHandshake(Prism::Socks5::ServerConfig{});
        EXPECT_FALSE(Handshake.has_value());
        std::array<std::uint8_t, 2> Reply{};
        co_await Net::async_read(State.Client, Net::buffer(Reply), Net::use_awaitable);
        EXPECT_EQ(Reply, (std::array<std::uint8_t, 2>{5, 0xff}));
        EXPECT_TRUE(State.Conn->Close());
        EXPECT_TRUE(co_await State.Conn->Activity()->Drain());
        boost::system::error_code Error;
        State.Client.close(Error);
    }
} // namespace

TEST(Socks5DirectRelay, OpensOnlyAfterHandshakeAndEmptyPrefix)
{
    RunSocks5Relay(false);
}

TEST(Socks5DirectRelay, KeepsPayloadReadDuringHandshake)
{
    RunSocks5Relay(true);
}

TEST(Socks5DirectRelay, Ipv6RequestAndReplyPreserveWireBytes)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    Fixture Server{Strand};
    RunPhase(Io, Strand, VerifyIpv6Request(Server));
    Fixture Client{Strand};
    RunPhase(Io, Strand, VerifyIpv6Reply(Client));
}

TEST(Socks5DirectRelay, EmptyMethodsReceiveNoAcceptableReply)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    Fixture Server{Strand};
    RunPhase(Io, Strand, VerifyEmptyMethods(Server));
}
