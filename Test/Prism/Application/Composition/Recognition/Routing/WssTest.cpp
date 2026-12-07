/** @file WssTest.cpp @brief WSS 装配、激活及真实字节收发。 */
#include <Prism/Application/Composition/Recognition/Transport/TlsAdmission.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Transport/Tls/Handshake.hpp>
#include <Prism/Protocols/Transport/WebSocket.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/strand.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <filesystem>
#include <memory>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;
    using Tcp = Net::ip::tcp;

    /**
     * @brief 在 TLS 握手后建立 WebSocket 客户端连接。
     * @param Raw 按值移交的底层载体共享句柄。
     * @param Context 借用的 TLS 上下文，须活到相关 TLS 流销毁。
     * @param Bytes 共享持有的字节池。
     * @return 等待两次握手结束；成功返回连接结果，失败返回错误。
     */
    auto ConnectWs(Prism::SharedIoTransport Raw, Net::ssl::context& Context,
        std::shared_ptr<Prism::Memory::BytePool> Bytes)
        -> Net::awaitable<std::expected<Prism::Ws::ConnectResult, Prism::Fault::Failure>>
    {
        auto Tls = co_await Prism::Native::Connect({std::move(Raw), Context, "localhost"});
        if (!Tls)
            co_return std::unexpected(Tls.error());
        auto Encrypted = std::dynamic_pointer_cast<Prism::Transport::Encrypted>(*Tls);
        EXPECT_TRUE(Encrypted);
        if (!Encrypted)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        co_return co_await Prism::Ws::Connect({std::move(Encrypted), std::move(Bytes), {"localhost"}});
    }

    /**
     * @brief 检查 WSS 握手和双向字节交换。
     * @param Executor 驱动测试连接的执行器。
     * @return 等待握手和断言；握手成功时还等待交换及端点排空。
     */
    auto CheckWss(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto ServerContext = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext->use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext->use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        Tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Tcp::socket ClientSocket(Executor);
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerRaw = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientRaw = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        auto Bytes = std::make_shared<Prism::Memory::BytePool>();
        auto Accept = Prism::Composition::Recognition::MakeWebsocketServerAccept(ServerContext,
            Prism::Ws::ServerOptions{"/", "localhost"});
        auto [Server, Client] =
            co_await (Accept({ServerRaw, Bytes, {}}) && ConnectWs(ClientRaw, ClientContext, Bytes));
        EXPECT_EQ(Server.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Server.Transport);
        EXPECT_TRUE(Client);
        if (!Server.Transport || !Client)
            co_return;
        const std::array<std::byte, 1> Payload{std::byte{0x42}};
        for (auto* Carrier : {Server.Transport->NextLayer(), Client->Connection->NextLayer()})
        {
            EXPECT_NE(Carrier, nullptr);
            if (!Carrier)
                continue;
            const auto Rejected = co_await Carrier->WriteSome(Payload);
            EXPECT_EQ(Rejected.Bytes, 0U);
            EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        }
        std::array<std::byte, 1> Received{};
        const auto [Written, Read] =
            co_await (Server.Transport->WriteSome(Payload) && Client->Connection->ReadSome(Received));
        EXPECT_EQ(Written.Bytes, 1U);
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        const std::array<std::byte, 1> Reply{std::byte{0x31}};
        Received[0] = std::byte{0};
        const auto [ClientWritten, ServerRead] =
            co_await (Client->Connection->WriteSome(Reply) && Server.Transport->ReadSome(Received));
        EXPECT_EQ(ClientWritten.Bytes, 1U);
        EXPECT_FALSE(ClientWritten.Failure.Failed());
        EXPECT_EQ(ServerRead.Bytes, 1U);
        EXPECT_FALSE(ServerRead.Failure.Failed());
        EXPECT_EQ(Received, Reply);
        EXPECT_TRUE(Server.Transport->Close());
        EXPECT_TRUE(Client->Connection->Close());
        EXPECT_TRUE((co_await Server.Transport->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Connection->Activity()->Drain()).has_value());
    }
} // namespace

TEST(RecognitionCarrier, WebsocketTlsActivatesAndTransfersBytes)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckWss(Executor),
        [&Error, &Done](std::exception_ptr Value)
        {
            Error = Value;
            Done = true;
        });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}
