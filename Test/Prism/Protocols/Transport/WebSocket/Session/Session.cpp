/**
 * @file Session.cpp
 * @brief 验证 WebSocket 建连后的双向会话回显。
 */
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Protocols/Transport/WebSocket.hpp>
#include <Prism/Protocols/Transport/WebSocket/Framing.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

#include "../Codec/FactHelp.hpp"
#include "SessHelp.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Ws = Prism::Ws;
    namespace TestSupport = Prism::Tests::WsConnSessionSupport;
    using Prism::AsBytes;
    using Prism::AsU8;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using TestSupport::CloseAndWait;
    using TestSupport::EagerTask;
    using TestSupport::EchoRequest;
    using TestSupport::PairCompletion;
    using TestSupport::RunCoro;
    using TestSupport::SpawnEager;
    using TestSupport::TestKey;

    /**
     * @brief 服务端完成 Upgrade、接收并回显载荷。
     * @param Server 服务端内存流共享句柄。
     * @param Payload 预期的载荷。
     * @return 等待回显、关闭帧读取和活动排空完成。
     */
    auto RunEchoServer(std::shared_ptr<MemStream> Server, std::string Payload)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Prism::Ws::Accept(
            Prism::Tests::WsFactorySupport::MakeAcceptOptionsForTest(Server, Ws::ServerOptions{}));
        if (!Accepted)
        {
            EXPECT_TRUE(false) << "Accept failed: " << Prism::Fault::Describe(Accepted.error().Code);
            co_return;
        }
        EXPECT_EQ(Accepted->Key, TestKey);
        auto Connection = std::move(Accepted->Connection);
        std::array<std::byte, 1024> Buffer{};
        std::error_code ErrorCode;
        const auto Read = co_await Connection->ReadSome(Buffer);
        ErrorCode = Prism::Fault::ToNative(Read.Failure);
        const auto Count = Read.Bytes;
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(std::string(reinterpret_cast<const char*>(Buffer.data()), Count), Payload);
        const auto Write = co_await Connection->WriteSome(std::span<const std::byte>(Buffer.data(), Count));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        EXPECT_FALSE(ErrorCode);
        std::array<std::byte, 6> CloseWire{};
        const auto CloseFrame = co_await Server->ReadExact(CloseWire);
        EXPECT_FALSE(CloseFrame.Failure.Failed());
        EXPECT_EQ(CloseFrame.Bytes, CloseWire.size());
        EXPECT_EQ(CloseWire[0], std::byte{0x88});
        EXPECT_EQ(CloseWire[1], std::byte{0x80});
        const auto CloseResult = Connection->Close();
        EXPECT_TRUE(CloseResult);
        const auto DrainResult = co_await Connection->Activity()->Drain();
        EXPECT_TRUE(DrainResult);
    }

    /**
     * @brief 驱动客户端 Upgrade 与双向回显。
     * @param Request 测试传输对和回显载荷。
     * @return 等待客户端和服务端测试协程结束。
     */
    auto RunHandshakeClientServerEcho(EchoRequest Request)
        -> Net::awaitable<void>
    {
        auto Client = std::make_shared<MemStream>(std::move(Request.Pair.Client));
        auto Server = std::make_shared<MemStream>(std::move(Request.Pair.Server));
        auto ServerTask = SpawnEager(Server->Executor(), RunEchoServer(Server, Request.Payload));
        std::exception_ptr ParentFailure;
        try
        {
            const Ws::ClientOptions Config{"example.com", TestKey};
            auto ClientBytes = Prism::Tests::WsFactorySupport::WebSocketTestBytes();
            auto Connected =
                co_await Prism::Ws::Connect(Prism::Ws::ConnectOptions{Client, ClientBytes, Config});
            EXPECT_TRUE(Connected);
            if (Connected)
            {
                auto Connection = std::move(Connected->Connection);
                EXPECT_EQ(Connected->Accept, Ws::Detail::ComputeAccept(TestKey));
                std::error_code ErrorCode;
                const auto Write = co_await Connection->WriteSome(std::span<const std::byte>(
                    reinterpret_cast<const std::byte*>(Request.Payload.data()), Request.Payload.size()));
                ErrorCode = Prism::Fault::ToNative(Write.Failure);
                EXPECT_FALSE(ErrorCode);
                EXPECT_GT(ClientBytes->CapacityBytes(), 0U);
                EXPECT_EQ(ClientBytes->AvailableBlocks(),
                    ClientBytes->CapacityBytes() / ClientBytes->BlockSize());
                const auto ShutdownResult = co_await Connection->WriteShutdown();
                EXPECT_TRUE(ShutdownResult);
                EXPECT_EQ(ClientBytes->AvailableBlocks(),
                    ClientBytes->CapacityBytes() / ClientBytes->BlockSize());
                std::array<std::byte, 1024> Buffer{};
                const auto Read = co_await Connection->ReadSome(Buffer);
                ErrorCode = Prism::Fault::ToNative(Read.Failure);
                const auto Count = Read.Bytes;
                EXPECT_FALSE(ErrorCode);
                EXPECT_EQ(std::string(reinterpret_cast<const char*>(Buffer.data()), Count), Request.Payload);
                const auto CloseResult = Connection->Close();
                EXPECT_TRUE(CloseResult);
                const auto DrainResult = co_await Connection->Activity()->Drain();
                EXPECT_TRUE(DrainResult);
            }
        }
        catch (...)
        {
            ParentFailure = std::current_exception();
        }
        co_await CloseAndWait(PairCompletion{Client, Server, std::move(ServerTask)});
        if (ParentFailure)
        {
            std::rethrow_exception(ParentFailure);
        }
    }

    TEST(WsConnSession, HandshakeClientServerEcho)
    {
        Net::io_context IoContext;
        auto [Client, Server] = MakeMemoryPair(IoContext.get_executor());
        RunCoro(IoContext,
            RunHandshakeClientServerEcho(
                EchoRequest{{std::move(Client), std::move(Server)}, "ws echo payload"}));
    }
} // namespace
