/** @file Direct.cpp @brief Trojan CONNECT 握手后的直接中继数据边界。 */

#include <Prism/Protocols/Trojan/Conn.hpp>
#include <Prism/Transport/RelaySess.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /**
     * @brief 构造本场景使用的 Trojan CONNECT 请求。
     * @return 请求的 wire 字节。
     */
    [[nodiscard]] auto RequestWire()
        -> std::vector<std::byte>
    {
        const auto Wire = Prism::Trojan::BuildRequest(
            Prism::Trojan::Credential("direct-relay"), Prism::Trojan::Command::Connect,
            Prism::Trojan::Address{Prism::Trojan::AddressType::Domain, "example.com", 443});
        const auto Bytes = std::as_bytes(std::span(Wire));
        return {Bytes.begin(), Bytes.end()};
    }

    /**
     * @brief 验证握手预读数据和后续数据按顺序进入中继。
     * @param Executor 驱动本地连接和中继的执行器。
     * @return 等待断言、连接关闭和活动排空结束。
     */
    auto RunDirectRelay(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);

        auto Header = RequestWire();
        Header.push_back(std::byte{0xA1});
        Header.push_back(std::byte{0xA2});
        Header.push_back(std::byte{0xA3});
        co_await Net::async_write(Client, Net::buffer(Header), Net::use_awaitable);

        auto Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Connection = std::make_shared<Prism::Trojan::Conn<>>(Carrier, "direct-relay");
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        if (!Handshake)
        {
            EXPECT_TRUE(Connection->Close());
            EXPECT_TRUE(co_await Connection->Activity()->Drain());
            boost::system::error_code Error;
            Client.close(Error);
            EXPECT_FALSE(Error);
            co_return;
        }
        EXPECT_EQ(Handshake->Cmd, Prism::Trojan::Command::Connect);

        const std::array<std::byte, 3> Tail{std::byte{0xB1}, std::byte{0xB2}, std::byte{0xB3}};
        co_await Net::async_write(Client, Net::buffer(Tail), Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);

        auto Session = co_await Prism::Transport::RelaySess::Open(Connection, Executor);
        EXPECT_TRUE(Session);
        if (!Session)
        {
            EXPECT_TRUE(Connection->Close());
            EXPECT_TRUE(co_await Connection->Activity()->Drain());
            boost::system::error_code Error;
            Client.close(Error);
            EXPECT_FALSE(Error);
            co_return;
        }

        std::array<std::byte, 6> Actual{};
        std::size_t Done = 0;
        while (Done < Actual.size())
        {
            const auto Part = co_await Session->Read(std::span(Actual).subspan(Done));
            EXPECT_FALSE(Part.Failure.Failed());
            EXPECT_GT(Part.Bytes, 0U);
            if (Part.Failure.Failed() || Part.Bytes == 0)
            {
                break;
            }
            Done += Part.Bytes;
        }
        const std::array<std::byte, 6> Expected{std::byte{0xA1}, std::byte{0xA2}, std::byte{0xA3},
                                                std::byte{0xB1}, std::byte{0xB2}, std::byte{0xB3}};
        EXPECT_EQ(Done, Actual.size());
        EXPECT_EQ(Actual, Expected);

        EXPECT_TRUE(Connection->Close());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Connection->Activity()->Drain());
        boost::system::error_code Error;
        Client.close(Error);
        EXPECT_FALSE(Error);
    }
} // namespace

TEST(TrojanDirectRelay, HandshakeProbeAndSocketTailRemainInOrder)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    std::exception_ptr Failure;
    Net::co_spawn(Strand, RunDirectRelay(Strand),
                  [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    if (Failure)
    {
        std::rethrow_exception(Failure);
    }
}
