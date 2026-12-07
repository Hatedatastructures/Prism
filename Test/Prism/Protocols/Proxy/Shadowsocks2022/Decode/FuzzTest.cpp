/**
 * @file FuzzTest.cpp
 * @brief Shadowsocks 2022 编解码器随机输入测试。
 */

#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/KeyDerive.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Response.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

namespace
{
    namespace Shadowsocks2022 = Prism::Shadowsocks2022;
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

TEST(CodecFuzz, Ss2022ParseNeverCrashes)
{
    auto RandomGenerator = MakeRng(46);
    const auto Key = std::array<std::uint8_t, 16>{};
    for (int Index = 0; Index < 500; ++Index)
    {
        const auto Data = RandomBytes(RandomGenerator);
        Shadowsocks2022::ChunkCodec Codec(Key);
        std::vector<std::uint8_t> Output;
        (void)Codec.OpenPayload(Data, Output);
        EXPECT_LE(Output.size(), Data.size()); // AEAD 解密不膨胀

        if (Data.size() >= 18)
        {
            (void)Codec.OpenLen(std::span<const std::uint8_t>(Data).first(18));
        }
    }
}
