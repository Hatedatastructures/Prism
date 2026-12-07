/**
 * @file GoldTest.cpp
 * @brief VMess 请求头和分块加解密往返测试。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Kdf.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Chunk.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Response.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

namespace
{
    namespace Vmess = Prism::Vmess;
    using Prism::Error;
    using Prism::make_error_code;

} // namespace

TEST(GoldenVector, VmessRequestHeaderRoundtrip)
{
    Vmess::RequestHeader Header;
    Header.Version = Vmess::ProtocolVersion;
    Header.Cmd = static_cast<std::uint8_t>(static_cast<std::uint8_t>(Vmess::Command::Tcp));
    Header.Target.Type = Vmess::AddressType::Domain;
    Header.Target.Host = "example.com";
    Header.Target.Port = 443;
    std::array<std::uint8_t, 16> Iv{};
    std::array<std::uint8_t, 16> Key{};
    for (std::size_t Index = 0; Index < 16; ++Index)
    {
        Iv[Index] = static_cast<std::uint8_t>(Index);
        Key[Index] = static_cast<std::uint8_t>(Index + 16);
    }
    const auto Wire = Vmess::BuildRequestHeader(Header, Vmess::RequestMeta{Iv, Key, 0x5A, 0});
    ASSERT_FALSE(Wire.empty());
    Vmess::RequestHeader Parsed;
    Vmess::RequestMetaOut Meta;
    const auto ErrorValue = Vmess::ParseRequestHeader(std::span<const std::uint8_t>(Wire), Parsed, Meta);
    EXPECT_EQ(ErrorValue, Error::None);
    EXPECT_EQ(Parsed.Target.Host, "example.com");
    EXPECT_EQ(Parsed.Target.Port, 443u);
    EXPECT_EQ(Parsed.Cmd, static_cast<std::uint8_t>(Vmess::Command::Tcp));
}

TEST(GoldenVector, VmessChunkRoundtrip)
{
    std::array<std::uint8_t, 16> Key{};
    std::array<std::uint8_t, 16> Nonce{};
    for (std::size_t Index = 0; Index < 16; ++Index)
    {
        Key[Index] = static_cast<std::uint8_t>(Index);
    }
    for (std::size_t Index = 0; Index < 12; ++Index)
    {
        Nonce[Index] = static_cast<std::uint8_t>(Index + 1);
    }
    constexpr auto Options = static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength);
    Vmess::ChunkEncryptor Encryptor{Key, Nonce, Options};
    Vmess::ChunkDecryptor Decryptor{Key, Nonce, Options};
    const std::vector<std::uint8_t> Plain = {0x01, 0x02, 0x03, 0x04};
    std::vector<std::uint8_t> Encrypted(Plain.size() + Vmess::ChunkEncryptor::Overhead);
    const auto Written = Encryptor.Seal(Plain, Encrypted);
    ASSERT_GT(Written, 0u);
    std::vector<std::uint8_t> Decrypted(Written);
    std::size_t Consumed = 0;
    const auto ErrorValue =
        Decryptor.Open(std::span<const std::uint8_t>(Encrypted.data(), Written), Decrypted, Consumed);
    EXPECT_EQ(ErrorValue, Error::None);
    EXPECT_EQ(Consumed, Written);
    // Open() 写入定长 span（不 resize），比对解密出的明文内容
    ASSERT_GE(Decrypted.size(), Plain.size());
    EXPECT_EQ(std::memcmp(Decrypted.data(), Plain.data(), Plain.size()), 0);
}
