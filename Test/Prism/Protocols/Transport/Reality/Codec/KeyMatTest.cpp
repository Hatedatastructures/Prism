/**
 * @file KeyMatTest.cpp
 * @brief Reality 密钥材料与会话标识的纯函数测试。
 */

#include <Prism/Infra/Crypto/Base64.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Reality/Crypto/KeyMaterial.hpp>
#include <Prism/Protocols/Transport/Reality/Crypto/SessionId.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace
{

    namespace Reality = Prism::Reality;
    using Prism::Error;

    /**
     * @brief 在测试中将字节转换为无填充的 base64url 文本。
     * @param Bytes 同步借用的字节。
     * @return 转换后的文本。
     */
    [[nodiscard]] auto EncodeUrl(std::span<const std::uint8_t> Bytes)
        -> std::string
    {
        auto Output = Prism::Crypto::Base64Encode(Bytes);
        for (auto& Character : Output)
        {
            if (Character == '+')
            {
                Character = '-';
            }
            else if (Character == '/')
            {
                Character = '_';
            }
        }
        while (!Output.empty() && Output.back() == '=')
        {
            Output.pop_back();
        }
        return Output;
    }

    /**
     * @brief 将字节序列编码为小写十六进制文本。
     * @tparam ByteRange 可遍历的字节序列类型。
     * @param Bytes 待编码的字节序列。
     * @return 编码后的文本。
     */
    template <typename ByteRange>
    auto Hex(const ByteRange& Bytes)
        -> std::string
    {
        static constexpr char Digits[] = "0123456789abcdef";
        std::string Output;
        Output.reserve(Bytes.size() * 2);
        for (const auto Byte : Bytes)
        {
            const auto Value = static_cast<std::uint8_t>(Byte);
            Output.push_back(Digits[Value >> 4]);
            Output.push_back(Digits[Value & 0x0f]);
        }
        return Output;
    }

    TEST(RealityBeast, KeypairAndBase64)
    {
        std::array<std::uint8_t, 32> PrivateKey{};
        std::array<std::uint8_t, 32> PublicKey{};
        EXPECT_FALSE(Reality::Detail::GenerateKeypair(PrivateKey, PublicKey));
        std::array<std::uint8_t, 32> Derived{};
        EXPECT_FALSE(Reality::Detail::DerivePublicKey(PrivateKey, Derived));
        EXPECT_EQ(Derived, PublicKey);

        const std::string Encoded = EncodeUrl(PrivateKey);
        std::array<std::uint8_t, 32> Parsed{};
        EXPECT_FALSE(Reality::Detail::ParsePrivateKey(Encoded, Parsed));
        EXPECT_EQ(Parsed, PrivateKey);

        std::array<std::uint8_t, 8> ShortId{};
        EXPECT_FALSE(Reality::Detail::ParseShortId("45587ac66ce007e4", ShortId));
        EXPECT_EQ(ShortId[0], 0x45);
        EXPECT_EQ(ShortId[7], 0xE4);
        EXPECT_TRUE(Reality::Detail::ParseShortId("xyz", ShortId));
    }

    TEST(CarrierWireVector, RealitySessionIdSealIsExactAndReversible)
    {
        std::array<std::uint8_t, Prism::Reality::KeyLen> AuthKey{};
        std::array<std::uint8_t, 32> ClientRandom{};
        std::array<std::uint8_t, 16> Plain{};
        std::array<std::uint8_t, 80> Hello{};
        for (std::size_t Index = 0; Index < AuthKey.size(); ++Index)
        {
            AuthKey[Index] = static_cast<std::uint8_t>(Index);
        }
        for (std::size_t Index = 0; Index < ClientRandom.size(); ++Index)
        {
            ClientRandom[Index] = static_cast<std::uint8_t>(0x20 + Index);
        }
        for (std::size_t Index = 0; Index < Plain.size(); ++Index)
        {
            Plain[Index] = static_cast<std::uint8_t>(0xa0 + Index);
        }
        for (std::size_t Index = 0; Index < Hello.size(); ++Index)
        {
            Hello[Index] = static_cast<std::uint8_t>(0x50 + Index);
        }

        std::array<std::uint8_t, Prism::Reality::SessionIdAuthLen> Cipher{};
        EXPECT_FALSE(Prism::Reality::Detail::SealSessionId(
            Prism::Reality::Detail::SessionIdSealInput{AuthKey, ClientRandom, Plain, Hello}, Cipher));
        EXPECT_EQ(Hex(Cipher), "14de7405fa407357f5a59da17324b09810056b629dce0605d66f9562259afe76");

        std::array<std::uint8_t, 16> Opened{};
        EXPECT_FALSE(Prism::Reality::Detail::OpenSessionId(
            Prism::Reality::Detail::SessionIdOpenInput{AuthKey, ClientRandom, Cipher, Hello}, Opened));
        EXPECT_EQ(Opened, Plain);
    }

} // namespace
