/** @file RelayTest.cpp @brief VLESS 握手携带载荷时的直通中继。 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /**
     * @brief 验证握手预读载荷的中继顺序。
     * @param Executor 测试连接使用的执行器。
     * @param Mux 为 true 时使用 Mux 请求，否则使用 TCP 请求。
     * @return 等待断言和连接排空完成。
     */
    [[nodiscard]] auto RunPreReadRelay(Net::any_io_executor Executor, bool Mux)
        -> Net::awaitable<void>
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
        auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        const std::array<std::byte, 29> TcpRequest{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{1}, std::byte{0x1f}, std::byte{0x90}, std::byte{1}, std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{0x41}, std::byte{0x42}, std::byte{0x43}};
        std::vector<std::byte> Request(TcpRequest.begin(), TcpRequest.end());
        if (Mux)
        {
            Request[18] = std::byte{3};
            Request.erase(Request.begin() + 19, Request.begin() + 26);
        }
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Preview = Prism::Transport::PreviewIo::Create(Reliable, {Request, Pool, {}});
        EXPECT_TRUE(Preview);
        if (!Preview)
        {
            (void)Reliable->Close();
            (void)co_await Reliable->Activity()->Drain();
            co_return;
        }
        const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{};
        auto Connection = std::make_shared<Prism::Vless::Conn<>>(*Preview, Uuid);
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        co_await Net::post(Executor, Net::use_awaitable);
        auto Session = co_await Prism::Transport::RelaySession::Open(Connection, Executor);
        EXPECT_TRUE(Session);
        if (Session)
        {
            std::array<std::byte, 2> Received{};
            auto Read = co_await Session->Read(Received);
            EXPECT_EQ(Read.Bytes, 2U);
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Received[0], std::byte{0x41});
            EXPECT_EQ(Received[1], std::byte{0x42});
            Read = co_await Session->Read(Received);
            EXPECT_EQ(Read.Bytes, 1U);
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Received[0], std::byte{0x43});
            EXPECT_TRUE(Connection->Close());
            EXPECT_TRUE(Session->Finish());
        }
        else
        {
            EXPECT_TRUE(Connection->Close());
        }
        EXPECT_TRUE(co_await Connection->Activity()->Drain());
        boost::system::error_code Error;
        Client.close(Error);
    }
} // namespace

TEST(VlessDirectRelay, HandshakePayloadRemainsInOrder)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    std::exception_ptr Exception;
    Net::co_spawn(Strand, RunPreReadRelay(Strand, false),
        [&Exception](std::exception_ptr Error) { Exception = Error; });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}

TEST(VlessDirectRelay, MuxHandshakePayloadRemainsInOrder)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    std::exception_ptr Exception;
    Net::co_spawn(Strand, RunPreReadRelay(Strand, true),
        [&Exception](std::exception_ptr Error) { Exception = Error; });
    Io.run();
    if (Exception)
        std::rethrow_exception(Exception);
}
