/** @file RelayTransferTerminalTest.cpp @brief 真实 socket 上的握手终态与唯一流移交。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Http1/Conn.hpp>
#include <Prism/Protocols/Socks5/Conn.hpp>
#include <Prism/Protocols/Vless/Conn.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/RelaySession.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    struct Fixture final
    {
        explicit Fixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), Peer(Executor),
              Bytes(std::make_shared<Prism::Memory::BytePool>())
        {
        }
        Tcp::acceptor Acceptor;
        Tcp::socket Peer;
        std::shared_ptr<Prism::Transport::Reliable> Socket;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
    };

    struct ExpectedTerminal final
    {
        Prism::Fault::Failure Failure;
        bool AfterPrefix{false};
    };

    [[nodiscard]] auto Connect(Fixture& State) -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
    }

    [[nodiscard]] auto Close(Fixture& State, Prism::SharedTransmission Root) -> Net::awaitable<void>
    {
        if (Root)
        {
            EXPECT_TRUE(Root->Close());
            EXPECT_TRUE(co_await Root->Activity()->Drain());
            EXPECT_TRUE(Root->Activity()->IsRetired());
        }
        boost::system::error_code Error;
        State.Peer.close(Error);
    }

    [[nodiscard]] auto Transfer(Fixture& State, Prism::SharedTransmission Root, ExpectedTerminal Expected)
        -> Net::awaitable<void>
    {
        const auto Executor = State.Socket->Executor();
        auto Session = co_await Prism::Transport::RelaySession::Open(Root, Executor);
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, std::move(Root)); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor);
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, std::move(Root));
            co_return;
        }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, std::move(Root));
            co_return;
        }
        auto Stream = std::move(*Committed);
        EXPECT_FALSE(State.Socket->IsOpen());
        EXPECT_EQ(Stream->Executor(), Executor);
        const auto EarlyRetirement = co_await Session->FinishTransferred();
        EXPECT_FALSE(EarlyRetirement);
        if (!EarlyRetirement) EXPECT_EQ(EarlyRetirement.error().Code, Prism::Fault::Code::Blocked);

        std::array<std::byte, 1> Buffer{};
        const auto First = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{0xa5});
        EXPECT_TRUE(First.Failure.Succeeded());
        const auto Last = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{0x5a});
        if (Expected.AfterPrefix) EXPECT_TRUE(Last.Failure.Succeeded());
        else
        {
            EXPECT_EQ(Last.Failure.Code, Expected.Failure.Code);
            EXPECT_EQ(Last.Failure.Native, Expected.Failure.Native);
        }
        const auto Sticky = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Sticky.Bytes, 0U);
        EXPECT_EQ(Sticky.Failure.Code, Expected.Failure.Code);
        EXPECT_EQ(Sticky.Failure.Native, Expected.Failure.Native);

        const std::array Reply{std::byte{0x42}};
        const auto Written = co_await Stream->WriteSome(Reply);
        EXPECT_EQ(Written.Bytes, Reply.size());
        EXPECT_TRUE(Written.Failure.Succeeded());
        co_await Net::async_read(State.Peer, Net::buffer(Buffer), Net::use_awaitable);
        EXPECT_EQ(Buffer[0], Reply[0]);
        EXPECT_TRUE(co_await Stream->ShutdownWrite());
        boost::system::error_code Error;
        co_await State.Peer.async_read_some(Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);

        Stream.reset();
        EXPECT_TRUE(co_await Session->FinishTransferred());
        co_await Close(State, std::move(Root));
    }

    [[nodiscard]] auto SocksTerminal(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array<std::uint8_t, 15> Wire{
            5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90, 0xa5, 0x5a};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Input = Prism::Transport::PreviewTransport::Create(
            State.Socket, {std::as_bytes(std::span(Wire)), State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input) { co_await Close(State, State.Socket); co_return; }
        auto Connection = std::make_shared<Prism::Socks5::Conn<>>(*Input);
        const auto Handshake = co_await Connection->ReadHandshake(Prism::Socks5::ServerConfig{});
        EXPECT_TRUE(Handshake);
        if (!Handshake) { co_await Close(State, Connection); co_return; }
        std::array<std::uint8_t, 12> Reply{};
        co_await Net::async_read(State.Peer, Net::buffer(Reply), Net::use_awaitable);
        constexpr std::array<std::uint8_t, 12> ExpectedReply{
            0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        EXPECT_EQ(Reply, ExpectedReply);
        co_await Transfer(State, Connection, {Terminal, true});
    }

    [[nodiscard]] auto VlessTerminal(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array<std::byte, 28> Wire{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{1}, std::byte{0x1f}, std::byte{0x90}, std::byte{1}, std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{0xa5}, std::byte{0x5a}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::ConnectionReset,
            std::make_error_code(std::errc::connection_reset)};
        auto Input = Prism::Transport::PreviewTransport::Create(State.Socket, {Wire, State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input) { co_await Close(State, State.Socket); co_return; }
        const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{};
        auto Connection = std::make_shared<Prism::Vless::Conn<>>(*Input, Uuid);
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        if (!Handshake) { co_await Close(State, Connection); co_return; }
        std::array<std::byte, 2> Reply{};
        co_await Net::async_read(State.Peer, Net::buffer(Reply), Net::use_awaitable);
        co_await Transfer(State, Connection, {Terminal, false});
    }

    [[nodiscard]] auto VlessLayeredPrefix(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        constexpr std::size_t HeaderSize = 26U;
        constexpr std::size_t HandshakeReadSize = 1024U;
        std::array<std::byte, 1050> Wire{};
        Wire[18] = std::byte{1};
        Wire[19] = std::byte{0x1f};
        Wire[20] = std::byte{0x90};
        Wire[21] = std::byte{1};
        Wire[22] = std::byte{127};
        Wire[25] = std::byte{1};
        for (std::size_t Index = HeaderSize; Index < Wire.size(); ++Index) Wire[Index] = std::byte{0xa5};
        Wire.back() = std::byte{0x5a};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::ConnectionReset,
            std::make_error_code(std::errc::connection_reset)};
        auto Input = Prism::Transport::PreviewTransport::Create(State.Socket, {Wire, State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input) { co_await Close(State, State.Socket); co_return; }
        const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{};
        auto Connection = std::make_shared<Prism::Vless::Conn<>>(*Input, Uuid);
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        if (!Handshake) { co_await Close(State, Connection); co_return; }
        std::array<std::byte, 2> Reply{};
        co_await Net::async_read(State.Peer, Net::buffer(Reply), Net::use_awaitable);
        auto Session = co_await Prism::Transport::RelaySession::Open(Connection, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, Connection); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared) { EXPECT_TRUE(Session->Finish()); co_await Close(State, Connection); co_return; }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed) { EXPECT_TRUE(Session->Finish()); co_await Close(State, Connection); co_return; }
        auto Stream = std::move(*Committed);
        std::array<std::byte, 2048> Buffer{};
        const auto First = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, HandshakeReadSize - HeaderSize);
        EXPECT_EQ(Buffer[0], std::byte{0xa5});
        EXPECT_TRUE(First.Failure.Succeeded());
        const auto Last = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, Wire.size() - HandshakeReadSize);
        if (Last.Bytes != 0 && Last.Bytes <= Buffer.size()) EXPECT_EQ(Buffer[Last.Bytes - 1U], std::byte{0x5a});
        EXPECT_EQ(Last.Failure.Code, Terminal.Code);
        EXPECT_EQ(Last.Failure.Native, Terminal.Native);
        const auto Sticky = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Sticky.Bytes, 0U);
        EXPECT_EQ(Sticky.Failure.Code, Terminal.Code);
        EXPECT_EQ(Sticky.Failure.Native, Terminal.Native);
        Stream.reset();
        EXPECT_TRUE(co_await Session->FinishTransferred());
        co_await Close(State, Connection);
    }

    [[nodiscard]] auto HttpTerminal(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        constexpr std::string_view Wire = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n\xa5\x5a";
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Input = Prism::Transport::PreviewTransport::Create(State.Socket,
            {std::as_bytes(std::span(Wire.data(), Wire.size())), State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input) { co_await Close(State, State.Socket); co_return; }
        Prism::Http11::ServerConn Server(*Input, State.Bytes);
        Prism::Http11::HttpRequest Request;
        const auto Read = co_await Server.ReadRequest(Request);
        EXPECT_TRUE(Read.Succeeded());
        if (Read.Failed()) { co_await Close(State, *Input); co_return; }
        auto Root = Server.Release();
        EXPECT_TRUE(Root);
        if (!Root) { co_await Close(State, *Input); co_return; }
        co_await Transfer(State, std::move(Root), {Terminal, false});
    }

    [[nodiscard]] auto ConflictingTerminals(Fixture& State, const bool SameCode) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const Prism::Fault::Failure InnerFailure{Prism::Fault::Code::ConnectionReset,
            std::make_error_code(std::errc::connection_reset)};
        const Prism::Fault::Failure OuterFailure = SameCode
            ? Prism::Fault::Failure{Prism::Fault::Code::ConnectionReset,
                  std::make_error_code(std::errc::connection_aborted)}
            : Prism::Fault::Failure{Prism::Fault::Code::Eof};
        auto Inner = Prism::Transport::PreviewTransport::Create(State.Socket, {{}, State.Bytes, InnerFailure});
        EXPECT_TRUE(Inner);
        if (!Inner) { co_await Close(State, State.Socket); co_return; }
        const std::array Prefix{std::byte{0xa5}, std::byte{0x5a}};
        auto Outer = Prism::Transport::PreviewTransport::Create(*Inner, {Prefix, State.Bytes, OuterFailure});
        EXPECT_TRUE(Outer);
        if (!Outer) { co_await Close(State, *Inner); co_return; }
        auto Session = co_await Prism::Transport::RelaySession::Open(*Outer, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, *Outer); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared) { EXPECT_TRUE(Session->Finish()); co_await Close(State, *Outer); co_return; }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed) { EXPECT_TRUE(Session->Finish()); co_await Close(State, *Outer); co_return; }
        auto Stream = std::move(*Committed);
        EXPECT_FALSE(State.Socket->IsOpen());
        std::array<std::byte, 2> Buffer{};
        const auto OuterRead = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(OuterRead.Bytes, Prefix.size());
        EXPECT_EQ(Buffer, Prefix);
        EXPECT_EQ(OuterRead.Failure.Code, OuterFailure.Code);
        EXPECT_EQ(OuterRead.Failure.Native, OuterFailure.Native);
        const auto Sticky = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Sticky.Bytes, 0U);
        EXPECT_EQ(Sticky.Failure.Code, OuterFailure.Code);
        EXPECT_EQ(Sticky.Failure.Native, OuterFailure.Native);
        Stream.reset();
        EXPECT_TRUE(co_await Session->FinishTransferred());
        co_await Close(State, *Outer);
    }

    [[nodiscard]] auto DifferentCodes(Fixture& State) -> Net::awaitable<void>
    {
        co_await ConflictingTerminals(State, false);
    }

    [[nodiscard]] auto DifferentNative(Fixture& State) -> Net::awaitable<void>
    {
        co_await ConflictingTerminals(State, true);
    }

    [[nodiscard]] auto LayeredPrefix(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array OuterBytes{std::byte{0x11}, std::byte{0x22}};
        const std::array InnerBytes{std::byte{0x33}, std::byte{0x44}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::ConnectionReset,
            std::make_error_code(std::errc::connection_reset)};
        auto Inner = Prism::Transport::PreviewTransport::Create(State.Socket, {InnerBytes, State.Bytes, Terminal});
        EXPECT_TRUE(Inner);
        if (!Inner) { co_await Close(State, State.Socket); co_return; }
        auto Outer = Prism::Transport::PreviewTransport::Create(*Inner, {OuterBytes, State.Bytes, {}});
        EXPECT_TRUE(Outer);
        if (!Outer) { co_await Close(State, *Inner); co_return; }
        auto Session = co_await Prism::Transport::RelaySession::Open(*Outer, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, *Outer); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared) { EXPECT_TRUE(Session->Finish()); co_await Close(State, *Outer); co_return; }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed) { EXPECT_TRUE(Session->Finish()); co_await Close(State, *Outer); co_return; }
        auto Stream = std::move(*Committed);
        std::array<std::byte, 8> Buffer{};
        const auto First = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, OuterBytes.size());
        EXPECT_EQ(Buffer[0], OuterBytes[0]);
        EXPECT_EQ(Buffer[1], OuterBytes[1]);
        EXPECT_TRUE(First.Failure.Succeeded());
        const auto Last = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, InnerBytes.size());
        EXPECT_EQ(Buffer[0], InnerBytes[0]);
        EXPECT_EQ(Buffer[1], InnerBytes[1]);
        EXPECT_EQ(Last.Failure.Code, Terminal.Code);
        EXPECT_EQ(Last.Failure.Native, Terminal.Native);
        const auto Sticky = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Sticky.Bytes, 0U);
        EXPECT_EQ(Sticky.Failure.Code, Terminal.Code);
        EXPECT_EQ(Sticky.Failure.Native, Terminal.Native);
        Stream.reset();
        EXPECT_TRUE(co_await Session->FinishTransferred());
        co_await Close(State, *Outer);
    }

    [[nodiscard]] auto CanceledBeforeCommit(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array Prefix{std::byte{0xa5}, std::byte{0x5a}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Root = Prism::Transport::PreviewTransport::Create(State.Socket, {Prefix, State.Bytes, Terminal});
        EXPECT_TRUE(Root);
        if (!Root) { co_await Close(State, State.Socket); co_return; }
        auto Session = co_await Prism::Transport::RelaySession::Open(*Root, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, *Root); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        Lifetime->Cancel();
        const auto Committed = Session->CommitStream();
        EXPECT_FALSE(Committed);
        if (!Committed) EXPECT_EQ(Committed.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(State.Socket->IsOpen());
        std::array<std::byte, 2> Buffer{};
        const auto Read = co_await (*Root)->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, Prefix.size());
        EXPECT_EQ(Buffer, Prefix);
        EXPECT_EQ(Read.Failure.Code, Terminal.Code);
        co_await Close(State, *Root);
    }

    [[nodiscard]] auto ChangedAfterPrepare(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array Prefix{std::byte{0xa5}, std::byte{0x5a}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Root = Prism::Transport::PreviewTransport::Create(State.Socket, {Prefix, State.Bytes, Terminal});
        EXPECT_TRUE(Root);
        if (!Root) { co_await Close(State, State.Socket); co_return; }
        auto Session = co_await Prism::Transport::RelaySession::Open(*Root, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, *Root); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        std::array<std::byte, 1> Buffer{};
        const auto First = co_await Session->Read(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(Buffer[0], Prefix[0]);
        EXPECT_TRUE(First.Failure.Succeeded());
        auto Committed = Session->CommitStream();
        EXPECT_FALSE(Committed);
        if (!Committed) EXPECT_EQ(Committed.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(State.Socket->IsOpen());
        const auto Last = co_await (*Root)->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, 1U);
        EXPECT_EQ(Buffer[0], Prefix[1]);
        EXPECT_EQ(Last.Failure.Code, Terminal.Code);
        co_await Close(State, *Root);
    }

    [[nodiscard]] auto ChangedUnreachableLayer(Fixture& State) -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array InnerBytes{std::byte{0x31}, std::byte{0x32}};
        const std::array OuterBytes{std::byte{0x41}, std::byte{0x42}};
        auto Inner = Prism::Transport::PreviewTransport::Create(
            State.Socket, {InnerBytes, State.Bytes, {Prism::Fault::Code::ConnectionReset}});
        EXPECT_TRUE(Inner);
        if (!Inner) { co_await Close(State, State.Socket); co_return; }
        auto Outer = Prism::Transport::PreviewTransport::Create(
            *Inner, {OuterBytes, State.Bytes, {Prism::Fault::Code::Eof}});
        EXPECT_TRUE(Outer);
        if (!Outer) { co_await Close(State, *Inner); co_return; }
        auto Session = co_await Prism::Transport::RelaySession::Open(*Outer, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session) { co_await Close(State, *Outer); co_return; }
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        std::array<std::byte, 1> One{};
        const auto InnerFirst = co_await (*Inner)->ReadSome(One);
        EXPECT_EQ(InnerFirst.Bytes, 1U);
        EXPECT_EQ(One[0], InnerBytes[0]);
        EXPECT_TRUE(InnerFirst.Failure.Succeeded());
        auto Committed = Session->CommitStream();
        EXPECT_FALSE(Committed);
        if (!Committed) EXPECT_EQ(Committed.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(State.Socket->IsOpen());
        std::array<std::byte, 2> Buffer{};
        const auto OuterRead = co_await (*Outer)->ReadSome(Buffer);
        EXPECT_EQ(OuterRead.Bytes, OuterBytes.size());
        EXPECT_EQ(Buffer, OuterBytes);
        EXPECT_EQ(OuterRead.Failure.Code, Prism::Fault::Code::Eof);
        const auto InnerLast = co_await (*Inner)->ReadSome(One);
        EXPECT_EQ(InnerLast.Bytes, 1U);
        EXPECT_EQ(One[0], InnerBytes[1]);
        EXPECT_EQ(InnerLast.Failure.Code, Prism::Fault::Code::ConnectionReset);
        co_await Close(State, *Outer);
    }

    using Scenario = Net::awaitable<void> (*)(Fixture&);

    auto RunScenario(Scenario Work) -> void
    {
        Net::io_context Io;
        auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Fixture State(Strand);
        std::exception_ptr Error;
        Net::co_spawn(Strand, Work(State), [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        if (Error) std::rethrow_exception(Error);
    }
}

TEST(RelayTransferTerminal, SocksKeepsTerminalAfterPrefix) { RunScenario(SocksTerminal); }
TEST(RelayTransferTerminal, VlessKeepsBytesAndNativeFailure) { RunScenario(VlessTerminal); }
TEST(RelayTransferTerminal, VlessPreservesTwoLayerPrefixAndFailureBoundary) { RunScenario(VlessLayeredPrefix); }
TEST(RelayTransferTerminal, HttpKeepsTerminalWithLastPrefix) { RunScenario(HttpTerminal); }
TEST(RelayTransferTerminal, DifferentLayerTerminalsKeepFirstReachableFailure) { RunScenario(DifferentCodes); }
TEST(RelayTransferTerminal, DifferentNativeFailuresKeepFirstReachableFailure) { RunScenario(DifferentNative); }
TEST(RelayTransferTerminal, LayeredPrefixesPreserveReadAndFailureBoundaries) { RunScenario(LayeredPrefix); }
TEST(RelayTransferTerminal, CancelBeforeCommitLeavesOriginalOwnerIntact) { RunScenario(CanceledBeforeCommit); }
TEST(RelayTransferTerminal, ChangedPrefixRejectsCommitWithoutConsumingRemainder) { RunScenario(ChangedAfterPrepare); }
TEST(RelayTransferTerminal, ChangedUnreachableLayerRejectsCommitWithoutLosingOuter) { RunScenario(ChangedUnreachableLayer); }
