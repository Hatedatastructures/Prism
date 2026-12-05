/** @file RelayEnd.cpp @brief 真实 socket 上的握手终态与唯一流移交。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Http1/ServerConn.hpp>
#include <Prism/Protocols/Socks5/Conn.hpp>
#include <Prism/Protocols/Vless/Conn.hpp>
#include <Prism/Transport/ConnLife.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/RelaySess.hpp>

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

    /** @brief 持有中继终态测试的 socket 和字节池。 */
    struct Fixture final
    {
        /**
         * @brief 创建回环 socket 场景和字节池。
         * @param Executor 监听器和对端使用的执行器。
         */
        explicit Fixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), Peer(Executor),
              Bytes(std::make_shared<Prism::Memory::BytePool>())
        {
        }

        /** @brief 绑定动态端口的回环监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 主动连接的对端 socket。 */
        Tcp::socket Peer;
        /** @brief 接收连接后持有的服务端载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Socket;
        /** @brief 预读载体使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
    };

    /** @brief 描述预期终态及其相对前缀的交付时机。 */
    struct ExpectedTerminal final
    {
        /** @brief 移交后预期交付的终态错误。 */
        Prism::Fault::Failure Failure;
        /** @brief 是否先交付完整前缀再交付终态。 */
        bool AfterPrefix{false};
    };

    /**
     * @brief 建立回环连接并保存服务端载体。
     * @param[in,out] State 保存连接两端的场景，须保持有效至协程结束。
     * @return 等待连接和接收完成；网络失败通过协程抛出异常。
     */
    [[nodiscard]] auto Connect(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
    }

    /**
     * @brief 请求关闭根载体、检查其排空并关闭对端 socket。
     * @param[in,out] State 包含对端 socket 的场景，须保持有效至协程结束。
     * @param Root 按值持有的根载体；为空时仅关闭对端。
     * @return 等待根载体排空检查及对端关闭调用完成。
     */
    [[nodiscard]] auto Close(Fixture& State, Prism::SharedIoCarrier Root)
        -> Net::awaitable<void>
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

    /**
     * @brief 检查流移交后的前缀、终态、回写与半关闭。
     * @param State 借用的 socket 场景状态。
     * @param Root 共享持有的待移交根载体。
     * @param Expected 预期终态及其出现位置。
     * @return 等待移交、读写和关闭检查结束；准备失败时执行关闭后返回。
     * @note State 须保持有效直至任务完成。
     */
    [[nodiscard]] auto Transfer(Fixture& State, Prism::SharedIoCarrier Root, ExpectedTerminal Expected)
        -> Net::awaitable<void>
    {
        const auto Executor = State.Socket->Executor();
        auto Session = co_await Prism::Transport::RelaySess::Open(Root, Executor);
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, std::move(Root));
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(Executor);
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
        if (!EarlyRetirement)
            EXPECT_EQ(EarlyRetirement.error().Code, Prism::Fault::Code::Blocked);

        std::array<std::byte, 1> Buffer{};
        const auto First = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{0xa5});
        EXPECT_TRUE(First.Failure.Succeeded());
        const auto Last = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{0x5a});
        if (Expected.AfterPrefix)
            EXPECT_TRUE(Last.Failure.Succeeded());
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
        co_await State.Peer.async_read_some(Net::buffer(Buffer),
                                            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);

        Stream.reset();
        EXPECT_TRUE(co_await Session->FinishTransferred());
        co_await Close(State, std::move(Root));
    }

    /**
     * @brief 检查 SOCKS 握手后的前缀和 EOF 在移交后保留。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待握手、移交和关闭检查完成。
     */
    [[nodiscard]] auto SocksTerminal(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array<std::uint8_t, 15> Wire{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90, 0xa5, 0x5a};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Input = Prism::Transport::PreviewIo::Create(
            State.Socket, {std::as_bytes(std::span(Wire)), State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        auto Connection = std::make_shared<Prism::Socks5::Conn<>>(*Input);
        const auto Handshake = co_await Connection->ReadHandshake(Prism::Socks5::ServerConfig{});
        EXPECT_TRUE(Handshake);
        if (!Handshake)
        {
            co_await Close(State, Connection);
            co_return;
        }
        std::array<std::uint8_t, 12> Reply{};
        co_await Net::async_read(State.Peer, Net::buffer(Reply), Net::use_awaitable);
        constexpr std::array<std::uint8_t, 12> ExpectedReply{0x05, 0x00, 0x05, 0x00, 0x00, 0x01,
                                                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        EXPECT_EQ(Reply, ExpectedReply);
        co_await Transfer(State, Connection, {Terminal, true});
    }

    /**
     * @brief 检查 VLESS 握手后的前缀和连接重置在移交后保留。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待握手、移交和关闭检查完成。
     */
    [[nodiscard]] auto VlessTerminal(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array<std::byte, 28> Wire{
            std::byte{0}, std::byte{0},    std::byte{0},    std::byte{0},   std::byte{0},   std::byte{0},
            std::byte{0}, std::byte{0},    std::byte{0},    std::byte{0},   std::byte{0},   std::byte{0},
            std::byte{0}, std::byte{0},    std::byte{0},    std::byte{0},   std::byte{0},   std::byte{0},
            std::byte{1}, std::byte{0x1f}, std::byte{0x90}, std::byte{1},   std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1},    std::byte{0xa5}, std::byte{0x5a}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::ConnectionReset,
                                             std::make_error_code(std::errc::connection_reset)};
        auto Input = Prism::Transport::PreviewIo::Create(State.Socket, {Wire, State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{};
        auto Connection = std::make_shared<Prism::Vless::Conn<>>(*Input, Uuid);
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        if (!Handshake)
        {
            co_await Close(State, Connection);
            co_return;
        }
        std::array<std::byte, 2> Reply{};
        co_await Net::async_read(State.Peer, Net::buffer(Reply), Net::use_awaitable);
        co_await Transfer(State, Connection, {Terminal, false});
    }

    /**
     * @brief 检查 VLESS 握手后分层前缀和终态的交付边界。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待握手、分层读取和关闭检查完成。
     */
    [[nodiscard]] auto VlessLayeredPrefix(Fixture& State)
        -> Net::awaitable<void>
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
        for (std::size_t Index = HeaderSize; Index < Wire.size(); ++Index)
            Wire[Index] = std::byte{0xa5};
        Wire.back() = std::byte{0x5a};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::ConnectionReset,
                                             std::make_error_code(std::errc::connection_reset)};
        auto Input = Prism::Transport::PreviewIo::Create(State.Socket, {Wire, State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{};
        auto Connection = std::make_shared<Prism::Vless::Conn<>>(*Input, Uuid);
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        if (!Handshake)
        {
            co_await Close(State, Connection);
            co_return;
        }
        std::array<std::byte, 2> Reply{};
        co_await Net::async_read(State.Peer, Net::buffer(Reply), Net::use_awaitable);
        auto Session = co_await Prism::Transport::RelaySess::Open(Connection, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, Connection);
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, Connection);
            co_return;
        }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, Connection);
            co_return;
        }
        auto Stream = std::move(*Committed);
        std::array<std::byte, 2048> Buffer{};
        const auto First = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, HandshakeReadSize - HeaderSize);
        EXPECT_EQ(Buffer[0], std::byte{0xa5});
        EXPECT_TRUE(First.Failure.Succeeded());
        const auto Last = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, Wire.size() - HandshakeReadSize);
        if (Last.Bytes != 0 && Last.Bytes <= Buffer.size())
            EXPECT_EQ(Buffer[Last.Bytes - 1U], std::byte{0x5a});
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

    /**
     * @brief 检查 HTTP CONNECT 请求后的前缀和 EOF 在移交后保留。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待请求读取、移交和关闭检查完成。
     */
    [[nodiscard]] auto HttpTerminal(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        constexpr std::string_view Wire =
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n\xa5\x5a";
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Input = Prism::Transport::PreviewIo::Create(
            State.Socket, {std::as_bytes(std::span(Wire.data(), Wire.size())), State.Bytes, Terminal});
        EXPECT_TRUE(Input);
        if (!Input)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        Prism::Http11::ServerConn Server(*Input, State.Bytes);
        Prism::Http11::HttpRequest Request;
        const auto Read = co_await Server.ReadRequest(Request);
        EXPECT_TRUE(Read.Succeeded());
        if (Read.Failed())
        {
            co_await Close(State, *Input);
            co_return;
        }
        auto Root = Server.Release();
        EXPECT_TRUE(Root);
        if (!Root)
        {
            co_await Close(State, *Input);
            co_return;
        }
        co_await Transfer(State, std::move(Root), {Terminal, false});
    }

    /**
     * @brief 构造外层预读载体的测试终态。
     * @param SameCode 为 true 时与内层使用相同领域错误，但原生错误不同。
     * @return 同码时返回连接重置及中止错误，否则返回 EOF。
     */
    [[nodiscard]] auto MakeOuterFailure(const bool SameCode)
        -> Prism::Fault::Failure
    {
        if (SameCode)
        {
            return {Prism::Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_aborted)};
        }
        return {Prism::Fault::Code::Eof};
    }

    /**
     * @brief 检查外层和内层终态不一致时外层结果优先交付。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @param SameCode 为 true 时两层领域错误相同但原生错误不同。
     * @return 等待移交、终态及关闭检查完成。
     */
    [[nodiscard]] auto ConflictingTerminals(Fixture& State, const bool SameCode)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const Prism::Fault::Failure InnerFailure{Prism::Fault::Code::ConnectionReset,
                                                 std::make_error_code(std::errc::connection_reset)};
        const Prism::Fault::Failure OuterFailure = MakeOuterFailure(SameCode);
        auto Inner = Prism::Transport::PreviewIo::Create(State.Socket, {{}, State.Bytes, InnerFailure});
        EXPECT_TRUE(Inner);
        if (!Inner)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        const std::array Prefix{std::byte{0xa5}, std::byte{0x5a}};
        auto Outer = Prism::Transport::PreviewIo::Create(*Inner, {Prefix, State.Bytes, OuterFailure});
        EXPECT_TRUE(Outer);
        if (!Outer)
        {
            co_await Close(State, *Inner);
            co_return;
        }
        auto Session = co_await Prism::Transport::RelaySess::Open(*Outer, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, *Outer);
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, *Outer);
            co_return;
        }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, *Outer);
            co_return;
        }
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

    /**
     * @brief 检查内外层领域错误不同时的终态优先级。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待终态和关闭检查完成。
     */
    [[nodiscard]] auto DifferentCodes(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await ConflictingTerminals(State, false);
    }

    /**
     * @brief 检查领域错误相同但原生错误不同时的终态优先级。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待终态和关闭检查完成。
     */
    [[nodiscard]] auto DifferentNative(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await ConflictingTerminals(State, true);
    }

    /**
     * @brief 检查移交后外层和内层前缀及终态的顺序。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待分层读取、终态和关闭检查完成。
     */
    [[nodiscard]] auto LayeredPrefix(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array OuterBytes{std::byte{0x11}, std::byte{0x22}};
        const std::array InnerBytes{std::byte{0x33}, std::byte{0x44}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::ConnectionReset,
                                             std::make_error_code(std::errc::connection_reset)};
        auto Inner = Prism::Transport::PreviewIo::Create(State.Socket, {InnerBytes, State.Bytes, Terminal});
        EXPECT_TRUE(Inner);
        if (!Inner)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        auto Outer = Prism::Transport::PreviewIo::Create(*Inner, {OuterBytes, State.Bytes, {}});
        EXPECT_TRUE(Outer);
        if (!Outer)
        {
            co_await Close(State, *Inner);
            co_return;
        }
        auto Session = co_await Prism::Transport::RelaySess::Open(*Outer, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, *Outer);
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        if (!Prepared)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, *Outer);
            co_return;
        }
        auto Committed = Session->CommitStream();
        EXPECT_TRUE(Committed);
        if (!Committed)
        {
            EXPECT_TRUE(Session->Finish());
            co_await Close(State, *Outer);
            co_return;
        }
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

    /**
     * @brief 检查提交前取消会拒绝移交并保留原载体前缀。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待取消、读取和关闭检查完成。
     */
    [[nodiscard]] auto CanceledBeforeCommit(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array Prefix{std::byte{0xa5}, std::byte{0x5a}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Root = Prism::Transport::PreviewIo::Create(State.Socket, {Prefix, State.Bytes, Terminal});
        EXPECT_TRUE(Root);
        if (!Root)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        auto Session = co_await Prism::Transport::RelaySess::Open(*Root, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, *Root);
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        Lifetime->Cancel();
        const auto Committed = Session->CommitStream();
        EXPECT_FALSE(Committed);
        if (!Committed)
            EXPECT_EQ(Committed.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(State.Socket->IsOpen());
        std::array<std::byte, 2> Buffer{};
        const auto Read = co_await (*Root)->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, Prefix.size());
        EXPECT_EQ(Buffer, Prefix);
        EXPECT_EQ(Read.Failure.Code, Terminal.Code);
        co_await Close(State, *Root);
    }

    /**
     * @brief 检查准备后读取改变状态会拒绝移交。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待状态变化、读取和关闭检查完成。
     */
    [[nodiscard]] auto ChangedAfterPrepare(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array Prefix{std::byte{0xa5}, std::byte{0x5a}};
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        auto Root = Prism::Transport::PreviewIo::Create(State.Socket, {Prefix, State.Bytes, Terminal});
        EXPECT_TRUE(Root);
        if (!Root)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        auto Session = co_await Prism::Transport::RelaySess::Open(*Root, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, *Root);
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        std::array<std::byte, 1> Buffer{};
        const auto First = co_await Session->Read(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(Buffer[0], Prefix[0]);
        EXPECT_TRUE(First.Failure.Succeeded());
        auto Committed = Session->CommitStream();
        EXPECT_FALSE(Committed);
        if (!Committed)
            EXPECT_EQ(Committed.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(State.Socket->IsOpen());
        const auto Last = co_await (*Root)->ReadSome(Buffer);
        EXPECT_EQ(Last.Bytes, 1U);
        EXPECT_EQ(Buffer[0], Prefix[1]);
        EXPECT_EQ(Last.Failure.Code, Terminal.Code);
        co_await Close(State, *Root);
    }

    /**
     * @brief 检查准备后下层预读状态变化会拒绝移交。
     * @param[in,out] State 场景状态，须保持有效至协程结束。
     * @return 等待状态变化、分层读取和关闭检查完成。
     */
    [[nodiscard]] auto ChangedUnreachableLayer(Fixture& State)
        -> Net::awaitable<void>
    {
        co_await Connect(State);
        const std::array InnerBytes{std::byte{0x31}, std::byte{0x32}};
        const std::array OuterBytes{std::byte{0x41}, std::byte{0x42}};
        auto Inner = Prism::Transport::PreviewIo::Create(
            State.Socket, {InnerBytes, State.Bytes, {Prism::Fault::Code::ConnectionReset}});
        EXPECT_TRUE(Inner);
        if (!Inner)
        {
            co_await Close(State, State.Socket);
            co_return;
        }
        auto Outer =
            Prism::Transport::PreviewIo::Create(*Inner, {OuterBytes, State.Bytes, {Prism::Fault::Code::Eof}});
        EXPECT_TRUE(Outer);
        if (!Outer)
        {
            co_await Close(State, *Inner);
            co_return;
        }
        auto Session = co_await Prism::Transport::RelaySess::Open(*Outer, State.Socket->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            co_await Close(State, *Outer);
            co_return;
        }
        auto Lifetime = std::make_shared<Prism::Transport::ConnLife>(State.Socket->Executor());
        const auto Prepared = Session->PrepareStream(Lifetime);
        EXPECT_TRUE(Prepared);
        std::array<std::byte, 1> One{};
        const auto InnerFirst = co_await (*Inner)->ReadSome(One);
        EXPECT_EQ(InnerFirst.Bytes, 1U);
        EXPECT_EQ(One[0], InnerBytes[0]);
        EXPECT_TRUE(InnerFirst.Failure.Succeeded());
        auto Committed = Session->CommitStream();
        EXPECT_FALSE(Committed);
        if (!Committed)
            EXPECT_EQ(Committed.error().Code, Prism::Fault::Code::Blocked);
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

    /** @brief 接收场景状态并异步执行断言的函数指针。 */
    using Scenario = Net::awaitable<void> (*)(Fixture&);

    /**
     * @brief 驱动场景协程并在事件循环退出后传播异常。
     * @param Work 接收场景状态的测试协程函数。
     */
    auto RunScenario(Scenario Work)
        -> void
    {
        Net::io_context Io;
        auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Fixture State(Strand);
        std::exception_ptr Error;
        Net::co_spawn(Strand, Work(State),
                      [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        if (Error)
            std::rethrow_exception(Error);
    }
}

TEST(RelayTransferTerminal, SocksKeepsTerminalAfterPrefix)
{
    RunScenario(SocksTerminal);
}

TEST(RelayTransferTerminal, VlessKeepsBytesAndNativeFailure)
{
    RunScenario(VlessTerminal);
}

TEST(RelayTransferTerminal, VlessPreservesTwoLayerPrefixAndFailureBoundary)
{
    RunScenario(VlessLayeredPrefix);
}

TEST(RelayTransferTerminal, HttpKeepsTerminalWithLastPrefix)
{
    RunScenario(HttpTerminal);
}

TEST(RelayTransferTerminal, DifferentLayerTerminalsKeepFirstReachableFailure)
{
    RunScenario(DifferentCodes);
}

TEST(RelayTransferTerminal, DifferentNativeFailuresKeepFirstReachableFailure)
{
    RunScenario(DifferentNative);
}

TEST(RelayTransferTerminal, LayeredPrefixesPreserveReadAndFailureBoundaries)
{
    RunScenario(LayeredPrefix);
}

TEST(RelayTransferTerminal, CancelBeforeCommitLeavesOriginalOwnerIntact)
{
    RunScenario(CanceledBeforeCommit);
}

TEST(RelayTransferTerminal, ChangedPrefixRejectsCommitWithoutConsumingRemainder)
{
    RunScenario(ChangedAfterPrepare);
}

TEST(RelayTransferTerminal, ChangedUnreachableLayerRejectsCommitWithoutLosingOuter)
{
    RunScenario(ChangedUnreachableLayer);
}
