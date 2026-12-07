/**
 * @file FuzzTest.cpp
 * @brief TUIC 编解码器随机输入测试。
 */

#include <Prism/Protocols/Proxy/Tuic/Wire.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

namespace
{
    namespace Tuic = Prism::Tuic;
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

TEST(CodecFuzz, TuicParseNeverCrashes)
{
    auto RandomGenerator = MakeRng(48);
    for (int Index = 0; Index < 500; ++Index)
    {
        const auto Data = RandomBytes(RandomGenerator);
        Tuic::Message Message;
        std::size_t Consumed = 0;
        (void)Tuic::Parse(Data, Message, Consumed);
        EXPECT_LE(Consumed, Data.size());
    }
}
