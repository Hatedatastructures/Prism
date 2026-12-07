/**
 * @file FuzzTest.cpp
 * @brief Trojan 编解码器 fuzz 及边界测试。
 */

#include <Prism/Protocols/Proxy/Trojan/Types.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Address.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Credential.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Packet.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Request.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

namespace
{
    namespace Trojan = Prism::Trojan;
    using Prism::Error;

    /**
     * @brief 创建固定种子的测试随机数生成器。
     * @param Seed 生成器种子。
     * @return 已初始化的生成器。
     */
    auto MakeRng(std::uint32_t Seed)
        -> std::mt19937
    {
        return std::mt19937(Seed);
    }

    /**
     * @brief 生成长度和内容随机的测试字节。
     * @param[in,out] RandomGenerator 用于生成长度和字节的随机源。
     * @return 生成的字节向量。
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

TEST(CodecFuzz, TrojanParseNeverCrashes)
{
    auto RandomGenerator = MakeRng(43);
    for (int Index = 0; Index < 500; ++Index)
    {
        const auto Data = RandomBytes(RandomGenerator);
        Trojan::RequestHeader Header;
        std::size_t Consumed = 0;
        (void)Trojan::ParseRequest(Data, Header, Consumed);
        EXPECT_LE(Consumed, Data.size());

        Trojan::Address Address;
        Consumed = 0;
        (void)Trojan::ParseAddress(Data, Address, Consumed);
        EXPECT_LE(Consumed, Data.size());

        Trojan::Address Destination;
        std::span<const std::uint8_t> Payload;
        (void)Trojan::ParseUdpPkt(Data, Destination, Payload);
        EXPECT_LE(Payload.size(), Data.size()); // 载荷视图不得超出输入
    }
}
