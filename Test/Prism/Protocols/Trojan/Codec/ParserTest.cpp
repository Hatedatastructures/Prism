/**
 * @file ParserTest.cpp
 * @brief Trojan 请求构造与解析行为测试。
 */

#include <boost/asio/buffer.hpp>
#include <gtest/gtest.h>
#include <cstdint>
#include <string>
#include <system_error>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Trojan = Prism::Trojan;
    using Prism::Error;
} // namespace

TEST(TrojanParser, RequestParserRoundtrip)
{
    const std::string Password = "prism";
    Trojan::Address Target;
    Target.Type = Trojan::AddressType::Ipv4;
    Target.Host = "127.0.0.1";
    Target.Port = 8080;

    const auto Wire = Trojan::BuildRequest(
        Trojan::Credential(Password), Trojan::Command::Connect, Target);
    ASSERT_FALSE(Wire.empty());
    std::error_code ErrorCode;

    Trojan::Parser Parser(Password);
    const auto BytesRead = Parser.Put(Net::buffer(Wire), ErrorCode);
    EXPECT_FALSE(ErrorCode);
    EXPECT_EQ(BytesRead, Wire.size());
    EXPECT_TRUE(Parser.IsDone());
    EXPECT_EQ(Parser.Get().Cmd, Trojan::Command::Connect);
    EXPECT_EQ(Parser.Get().Target.Host, "127.0.0.1");
    EXPECT_EQ(Parser.Get().Target.Port, 8080);
}

TEST(TrojanParser, WrongPasswordRejected)
{
    const std::string Password = "prism";
    Trojan::Address Target;
    Target.Type = Trojan::AddressType::Ipv4;
    Target.Host = "127.0.0.1";
    Target.Port = 8080;

    const auto Wire = Trojan::BuildRequest(
        Trojan::Credential("wrong"), Trojan::Command::Connect, Target);
    ASSERT_FALSE(Wire.empty());
    std::error_code ErrorCode;

    Trojan::Parser Parser(Password);
    EXPECT_EQ(Parser.Put(Net::buffer(Wire), ErrorCode), 0U);
    EXPECT_EQ(ErrorCode, Error::BadAuth);
}

TEST(TrojanParser, UdpHeader)
{
    const std::string Password = "prism";
    Trojan::Address Target;
    Target.Type = Trojan::AddressType::Domain;
    Target.Host = "example.com";
    Target.Port = 53;

    const auto Wire = Trojan::BuildRequest(
        Trojan::Credential(Password), Trojan::Command::UdpAssociate, Target);
    ASSERT_FALSE(Wire.empty());
    std::error_code ErrorCode;

    Trojan::Parser Parser(Password);
    EXPECT_EQ(Parser.Put(Net::buffer(Wire), ErrorCode), Wire.size());
    EXPECT_FALSE(ErrorCode);
    EXPECT_TRUE(Parser.IsDone());
    EXPECT_EQ(Parser.Get().Cmd, Trojan::Command::UdpAssociate);
    EXPECT_EQ(Parser.Get().Target.Host, "example.com");
    EXPECT_EQ(Parser.Get().Target.Port, 53);
}
