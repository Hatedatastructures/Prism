/**
 * @file ParserTest.cpp
 * @brief VLESS 请求构造与解析行为测试。
 */

#include <boost/asio/buffer.hpp>
#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <system_error>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Vless = Prism::Vless;
    using Prism::Error;
} // namespace

TEST(VlessParser, RequestParserRoundtrip)
{
    const auto Uuid = std::array<std::uint8_t, 16>{0x12, 0x3E, 0x45, 0x67, 0xE8, 0x9B, 0x12, 0xD3,
                                                   0xA4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
    Vless::RequestHeader Request;
    Request.Uuid = Uuid;
    Request.Cmd = Vless::Command::Tcp;
    Request.Target.Type = Vless::AddressType::Ipv4;
    Request.Target.Host = "127.0.0.1";
    Request.Target.Port = 8080;

    const auto Wire = Vless::BuildRequest(Request);
    ASSERT_FALSE(Wire.empty());
    std::error_code ErrorCode;

    Vless::Parser Parser(Uuid);
    const auto BytesRead = Parser.Put(Net::buffer(Wire), ErrorCode);
    EXPECT_FALSE(ErrorCode);
    EXPECT_EQ(BytesRead, Wire.size());
    EXPECT_TRUE(Parser.IsDone());
    EXPECT_TRUE(Parser.Get().valid);
    EXPECT_EQ(Parser.Get().cmd, Vless::CmdTcp);
    EXPECT_EQ(Parser.Get().dst.Host, "127.0.0.1");
    EXPECT_EQ(Parser.Get().dst.Port, 8080);
}

TEST(VlessParser, WrongUuidRejected)
{
    const auto GoodUuid = std::array<std::uint8_t, 16>{0x12, 0x3E, 0x45, 0x67, 0xE8, 0x9B, 0x12, 0xD3,
                                                       0xA4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
    const auto BadUuid = std::array<std::uint8_t, 16>{0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22,
                                                      0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44};
    Vless::RequestHeader Request;
    Request.Uuid = BadUuid;
    Request.Cmd = Vless::Command::Tcp;
    Request.Target.Type = Vless::AddressType::Ipv4;
    Request.Target.Host = "127.0.0.1";
    Request.Target.Port = 8080;

    const auto Wire = Vless::BuildRequest(Request);
    ASSERT_FALSE(Wire.empty());
    std::error_code ErrorCode;

    Vless::Parser Parser(GoodUuid);
    EXPECT_EQ(Parser.Put(Net::buffer(Wire), ErrorCode), 0U);
    EXPECT_EQ(ErrorCode, Error::BadAuth);
}

TEST(VlessParser, MuxCommand)
{
    const auto Uuid = std::array<std::uint8_t, 16>{0x12, 0x3E, 0x45, 0x67, 0xE8, 0x9B, 0x12, 0xD3,
                                                   0xA4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
    Vless::RequestHeader Request;
    Request.Uuid = Uuid;
    Request.Cmd = Vless::Command::Mux;
    const auto Wire = Vless::BuildRequest(Request);
    ASSERT_FALSE(Wire.empty());
    std::error_code ErrorCode;
    Vless::Parser Parser(Uuid);
    EXPECT_EQ(Parser.Put(Net::buffer(Wire), ErrorCode), Wire.size());
    EXPECT_FALSE(ErrorCode);
    EXPECT_TRUE(Parser.IsDone());
    EXPECT_EQ(Parser.Get().cmd, Vless::CmdMux);
}
