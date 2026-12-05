/**
 * @file FuzzTest.cpp
 * @brief Hysteria2 编解码器 fuzz 及边界测试。
 */

#include <gtest/gtest.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <vector>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>

namespace
{
    namespace HysteriaDatagram = Prism::Hysteria2::Detail;

    auto MakeRng(std::uint32_t Seed)
        -> std::mt19937
    {
        return std::mt19937(Seed);
    }

    auto RandomBytes(std::mt19937& RandomGenerator)
        -> std::vector<std::uint8_t>
    {
        std::uniform_int_distribution<int> LengthDistribution(0, 256);
        std::uniform_int_distribution<int> ByteDistribution(0, 255);
        std::vector<std::uint8_t> Output(LengthDistribution(RandomGenerator));
        for (auto &Byte : Output)
        {
            Byte = static_cast<std::uint8_t>(ByteDistribution(RandomGenerator));
        }
        return Output;
    }
} // namespace

TEST(CodecFuzz, Hysteria2DatagramMutationPreservesBounds)
{
    constexpr std::array<std::uint8_t, 15> Valid{
        0x00, 0x00, 0x00, 0x2a, 0x00, 0x07, 0x00, 0x01,
        0x05, 'a', ':', '4', '4', '3', 0xaa};
    const auto Golden = HysteriaDatagram::ParseReferenceUdpFragment(Valid);
    ASSERT_TRUE(Golden.has_value());
    EXPECT_EQ(Golden->SessionId, 42U);
    EXPECT_EQ(Golden->PacketId, 7U);
    EXPECT_EQ(Golden->FragmentId, 0U);
    EXPECT_EQ(Golden->FragmentCount, 1U);
    EXPECT_EQ(Golden->Address, "a:443");
    ASSERT_EQ(Golden->Payload.size(), 1U);
    EXPECT_EQ(Golden->Payload[0], 0xaaU);

    auto RandomGenerator = MakeRng(47);
    for (int Index = 0; Index < 500; ++Index)
    {
        auto Data = RandomBytes(RandomGenerator);
        if (Index % 3 != 0)
        {
            Data.assign(Valid.begin(), Valid.end());
            if (Index % 3 == 1)
            {
                const auto Position = static_cast<std::size_t>(RandomGenerator()) % Data.size();
                Data[Position] = static_cast<std::uint8_t>(RandomGenerator());
            }
            else
            {
                Data.resize(static_cast<std::size_t>(RandomGenerator()) % Data.size());
            }
        }
        const auto Parsed = HysteriaDatagram::ParseReferenceUdpFragment(Data);
        if (!Parsed)
        {
            continue;
        }
        EXPECT_GT(Parsed->FragmentCount, 0U);
        EXPECT_LT(Parsed->FragmentId, Parsed->FragmentCount);
        EXPECT_FALSE(Parsed->Address.empty());
        ASSERT_LE(Parsed->Address.size(), Data.size());
        EXPECT_LE(Parsed->Payload.size(), Data.size() - Parsed->Address.size());
    }
}
