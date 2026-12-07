/**
 * @file FormatTest.cpp
 * @brief 测试生产 DNS 查询编码与 TCP 帧收发。
 */

#include <Prism/Network/Dns/Detail/Message/Wire.hpp>
#include <Prism/Network/Dns/Detail/Upstream/TcpLink.hpp>
#include <Prism/Network/Dns/Message/QueryKey.hpp>

#include <boost/asio.hpp>
#include <boost/system/errc.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace
{
    namespace Dns = Prism::Network::Dns;
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 单线程事件循环拥有测试套接字及其完成结果。 */
    struct FrameCase final
    {
        explicit FrameCase(std::vector<std::uint8_t> Bytes)
            : Acceptor(Io, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), Transport(Io.get_executor()),
              Wire(std::move(Bytes))
        {
        }

        Net::io_context Io;
        Tcp::acceptor Acceptor;
        Dns::TcpLink Transport;
        std::vector<std::uint8_t> Wire;
        boost::system::error_code ConnectError;
        std::optional<Dns::EcResult<std::vector<std::uint8_t>>> ReceiveResult;
        std::exception_ptr ServerFailure;
        std::exception_ptr ClientFailure;
        bool ServerDone{false};
        bool ClientDone{false};
    };

    /**
     * @brief 发送指定帧后关闭本端，令接收方读到 EOF。
     * @param Case 持有 listener 和输入，存活至事件循环排空。
     * @return 写入协程退出后返回。
     */
    [[nodiscard]] auto SendFrame(FrameCase& Case)
        -> Net::awaitable<void>
    {
        auto Socket = co_await Case.Acceptor.async_accept(Net::use_awaitable);
        co_await Net::async_write(Socket, Net::buffer(Case.Wire), Net::use_awaitable);
    }

    /**
     * @brief 通过生产 TCP 传输连接并读取一个帧。
     * @param Case 持有传输和结果，存活至事件循环排空。
     * @return 连接或接收退出后返回。
     */
    [[nodiscard]] auto ReceiveFrame(FrameCase& Case)
        -> Net::awaitable<void>
    {
        const auto Deadline = Dns::Detail::TryExpiry::FromBudget(std::chrono::seconds(2));
        const auto Endpoint = Case.Acceptor.local_endpoint();
        const Dns::Server Server;
        Case.ConnectError = co_await Case.Transport.Connect(Endpoint, Server, Deadline);
        if (Case.ConnectError)
        {
            co_return;
        }
        Case.ReceiveResult.emplace(co_await Case.Transport.Receive(Deadline));
    }

    /**
     * @brief 等待帧收发和两个完成回调退出。
     * @param Case 拥有本次收发资源和结果。
     */
    auto RunFrameCase(FrameCase& Case)
        -> void
    {
        Net::co_spawn(Case.Io, SendFrame(Case),
            [&Case](std::exception_ptr Error)
            {
                Case.ServerFailure = std::move(Error);
                Case.ServerDone = true;
            });
        Net::co_spawn(Case.Io, ReceiveFrame(Case),
            [&Case](std::exception_ptr Error)
            {
                Case.ClientFailure = std::move(Error);
                Case.ClientDone = true;
                Case.Transport.Close();
                boost::system::error_code Ignore;
                Case.Acceptor.close(Ignore);
            });
        Case.Io.run();
    }
} // namespace

TEST(DnsFormat, EncodesCanonicalQueryBytes)
{
    auto Domain = Prism::Network::DomainName::Parse("WWW.Example.COM.");
    ASSERT_TRUE(Domain);
    Dns::QueryKey Query(std::move(*Domain), {.Id = 0x1234, .Type = Dns::QType::Aaaa});
    constexpr std::array<std::uint8_t, 33> Expected{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w',
        'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0, 1};
    std::array<std::uint8_t, 64> Output;
    Output.fill(0xA5);
    const auto Encoded = Query.Encode(Output);
    ASSERT_TRUE(Encoded);
    ASSERT_EQ(*Encoded, Expected.size());
    EXPECT_TRUE(std::equal(Expected.begin(), Expected.end(), Output.begin()));
    EXPECT_EQ(Output[Expected.size()], 0xA5);
}

TEST(DnsFormat, RejectsShortBufferWithoutPartialWrite)
{
    auto Domain = Prism::Network::DomainName::Parse("www.example.com");
    ASSERT_TRUE(Domain);
    Dns::QueryKey Query(std::move(*Domain), {.Id = 0x1234, .Type = Dns::QType::A});
    std::array<std::uint8_t, 32> Output;
    Output.fill(0xA5);
    const auto Encoded = Query.Encode(Output);
    ASSERT_FALSE(Encoded);
    EXPECT_EQ(Encoded.error().Code, Prism::Fault::Code::ResourceUnavailable);
    EXPECT_TRUE(std::all_of(Output.begin(), Output.end(), [](auto Byte) { return Byte == 0xA5; }));
}

TEST(DnsFormat, RejectsUnsupportedClassAndOpcode)
{
    auto Domain = Prism::Network::DomainName::Parse("www.example.com");
    ASSERT_TRUE(Domain);
    Dns::QueryKey Query(std::move(*Domain), {.Id = 0x1234, .Type = Dns::QType::A});
    std::array<std::uint8_t, 64> Output;
    Output.fill(0xA5);
    Query.Parameters.Class = 2;
    const auto WrongClass = Query.Encode(Output);
    ASSERT_FALSE(WrongClass);
    EXPECT_EQ(WrongClass.error().Code, Prism::Fault::Code::InvalidArgument);
    Query.Parameters.Class = 1;
    Query.Parameters.Opcode = 1;
    const auto WrongOpcode = Query.Encode(Output);
    ASSERT_FALSE(WrongOpcode);
    EXPECT_EQ(WrongOpcode.error().Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_TRUE(std::all_of(Output.begin(), Output.end(), [](auto Byte) { return Byte == 0xA5; }));
}

TEST(DnsFormat, EncodesMaximumDomainWithoutOverwritingTail)
{
    const auto Text = std::string(63, 'a') + '.' + std::string(63, 'b') + '.' + std::string(63, 'c') + '.' +
        std::string(61, 'd');
    ASSERT_EQ(Text.size(), 253U);
    auto Domain = Prism::Network::DomainName::Parse(Text);
    ASSERT_TRUE(Domain);
    Dns::QueryKey Query(std::move(*Domain), {.Id = 0xABCD, .Type = Dns::QType::A});
    std::array<std::uint8_t, 272> Output;
    Output.fill(0xA5);
    const auto Encoded = Query.Encode(Output);
    ASSERT_TRUE(Encoded);
    EXPECT_EQ(*Encoded, 271U);
    EXPECT_EQ(Output[12], 63U);
    EXPECT_EQ(Output[76], 63U);
    EXPECT_EQ(Output[140], 63U);
    EXPECT_EQ(Output[204], 61U);
    EXPECT_EQ(Output[271], 0xA5);
}

TEST(DnsFormat, EncodesTcpLengthAndPayload)
{
    const std::vector<std::uint8_t> Wire{1, 2, 3};
    const std::vector<std::uint8_t> Expected{0, 3, 1, 2, 3};
    const auto Frame = Dns::Detail::MakeTcpFrame(Wire);
    ASSERT_TRUE(Frame);
    EXPECT_EQ(*Frame, Expected);
}

TEST(DnsFormat, TcpReceiveCompletesOrRejectsTruncatedFrames)
{
    const std::array<std::vector<std::uint8_t>, 4> Wires{std::vector<std::uint8_t>{0},
        std::vector<std::uint8_t>{0, 4, 1, 2}, std::vector<std::uint8_t>{0, 0},
        std::vector<std::uint8_t>{0, 3, 1, 2, 3}};
    for (std::size_t Index = 0; Index < Wires.size(); ++Index)
    {
        SCOPED_TRACE(Index);
        FrameCase Case(Wires[Index]);
        RunFrameCase(Case);
        ASSERT_TRUE(Case.ClientDone);
        ASSERT_TRUE(Case.ServerDone);
        ASSERT_FALSE(Case.ClientFailure);
        ASSERT_FALSE(Case.ServerFailure);
        ASSERT_FALSE(Case.ConnectError);
        ASSERT_TRUE(Case.ReceiveResult);
        if (Index < 2)
        {
            ASSERT_FALSE(*Case.ReceiveResult);
            EXPECT_EQ(Case.ReceiveResult->error(), Net::error::eof);
        }
        else if (Index == 2)
        {
            ASSERT_FALSE(*Case.ReceiveResult);
            EXPECT_EQ(Case.ReceiveResult->error(),
                boost::system::errc::make_error_code(boost::system::errc::bad_message));
        }
        else
        {
            ASSERT_TRUE(*Case.ReceiveResult);
            EXPECT_EQ(Case.ReceiveResult->value(), (std::vector<std::uint8_t>{1, 2, 3}));
        }
        EXPECT_FALSE(Case.Transport.IsOpen());
        EXPECT_FALSE(Case.Acceptor.is_open());
    }
}
