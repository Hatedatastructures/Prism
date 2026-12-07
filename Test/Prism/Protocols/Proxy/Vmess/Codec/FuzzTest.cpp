/**
 * @file FuzzTest.cpp
 * @brief VMess 编解码器随机输入测试。
 */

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
#include <random>
#include <span>
#include <vector>

namespace
{
    namespace Vmess = Prism::Vmess;
    using Prism::Error;

    /**
     * @brief 使用固定种子构造测试随机数生成器。
     * @param Seed 随机数种子。
     * @return 已初始化的生成器。
     */
    auto MakeRng(std::uint32_t Seed)
        -> std::mt19937
    {
        return std::mt19937(Seed);
    }

    /**
     * @brief 生成随机长度的测试字节序列。
     * @param[in,out] RandomGenerator 提供随机数并推进状态的生成器。
     * @return 长度为 0 至 256 字节的序列。
     */
    auto RandomBytes(std::mt19937& RandomGenerator)
        -> std::vector<std::uint8_t>
    {
        std::uniform_int_distribution<int> LengthDistribution(0, 256);
        std::uniform_int_distribution<int> ByteDistribution(0, 255);
        std::vector<std::uint8_t> Output(LengthDistribution(RandomGenerator));
        for (auto& Byte : Output)
        {
            Byte = static_cast<std::uint8_t>(ByteDistribution(RandomGenerator));
        }
        return Output;
    }
} // namespace

TEST(CodecFuzz, VmessParseNeverCrashes)
{
    auto RandomGenerator = MakeRng(45);
    const auto Key = std::array<std::uint8_t, 16>{};
    std::size_t ShortInputs = 0;
    std::size_t InvalidTags = 0;
    for (int Index = 0; Index < 500; ++Index)
    {
        const auto Data = RandomBytes(RandomGenerator);
        const auto Nonce = std::array<std::uint8_t, 16>{};
        Vmess::ChunkDecryptor Decryptor(Key, Nonce,
            static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength));
        constexpr std::size_t GuardSize = 8;
        std::size_t PlainLength = 0;
        if (Data.size() >= 16U)
        {
            PlainLength = Data.size() - 16U;
        }
        std::vector<std::uint8_t> Plaintext(PlainLength + GuardSize, 0xA5U);
        const auto Result = Decryptor.OpenPayload(Data, std::span(Plaintext).first(PlainLength));
        if (Data.size() < 16U)
        {
            EXPECT_EQ(Result, Error::NeedMore);
            ++ShortInputs;
        }
        else
        {
            EXPECT_EQ(Result, Error::BadAuth);
            ++InvalidTags;
        }
        const auto Guard = std::span(Plaintext).last(GuardSize);
        EXPECT_TRUE(std::all_of(Guard.begin(), Guard.end(), [](std::uint8_t Byte) { return Byte == 0xA5U; }));
    }
    EXPECT_GT(ShortInputs, 0U);
    EXPECT_GT(InvalidTags, 0U);
}
