/**
 * @file FuzzTest.cpp
 * @brief VLESS 编解码器随机输入测试。
 */

#include <Prism/Protocols/Proxy/Vless/Packet/LengthFrame.hpp>
#include <Prism/Protocols/Proxy/Vless/Types.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Address.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Request.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

namespace
{
    namespace Vless = Prism::Vless;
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

TEST(CodecFuzz, VlessParseNeverCrashes)
{
    auto RandomGenerator = MakeRng(44);
    std::vector<std::uint8_t> Prefix{Vless::ProtocolVersion};
    Prefix.insert(Prefix.end(), 16U, 0U);
    Prefix.insert(Prefix.end(), {0U, static_cast<std::uint8_t>(Vless::Command::Tcp), 0x01U, 0xBBU});
    constexpr std::array AddressTypes{Vless::AddressType::Ipv4, Vless::AddressType::Ipv6,
        Vless::AddressType::Domain};
    for (int Index = 0; Index < 500; ++Index)
    {
        const auto Data = RandomBytes(RandomGenerator);
        Vless::RequestHeader Header;
        std::size_t Consumed = 0;
        (void)Vless::ParseRequest(Data, Header, Consumed);
        EXPECT_LE(Consumed, Data.size());

        for (const auto Type : AddressTypes)
        {
            auto Request = Prefix;
            Request.push_back(static_cast<std::uint8_t>(Type));
            Request.insert(Request.end(), Data.begin(), Data.end());
            Vless::RequestHeader Parsed;
            std::size_t RequestConsumed = 0;
            const auto Result = Vless::ParseRequest(Request, Parsed, RequestConsumed);
            EXPECT_LE(RequestConsumed, Request.size());
            if (Result != Error::None)
            {
                EXPECT_EQ(RequestConsumed, 0U);
            }
        }

        std::span<const std::uint8_t> Payload;
        (void)Vless::ParseUdpPkt(Data, Payload);
        EXPECT_LE(Payload.size(), Data.size());
    }
}
