/**
 * @file MutateTest.cpp
 * @brief 跨协议编解码器结构化 mutation fuzz 测试。
 */

#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <vector>
#include <Prism/Protocols/Http2/Detail/Codec.hpp>
#include <Prism/Protocols/Http2/Detail/Frame.hpp>
#include <Prism/Protocols/Http3/Qpack.hpp>
#include <Prism/Protocols/Hysteria2/Detail/StreamWire.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <Prism/Foundation/Error.hpp>

namespace
{
    namespace Http2 = Prism::Http2;
    namespace HysteriaStream = Prism::Hysteria2::StreamDetail;
    namespace Memory = Prism::Memory;
    namespace Qpack = Prism::Http3::Qpack;
    namespace Shadowsocks2022 = Prism::Shadowsocks2022;
    namespace Socks5 = Prism::Socks5;
    namespace Trojan = Prism::Trojan;
    namespace Tuic = Prism::Tuic;
    namespace Vless = Prism::Vless;
    namespace Vmess = Prism::Vmess;
    using Prism::Error;

    /**
     * @brief 创建使用指定种子的随机数引擎。
     * @param Seed 引擎种子。
     * @return 已初始化的随机数引擎。
     */
    auto MakeRng(std::uint32_t Seed)
        -> std::mt19937
    {
        return std::mt19937(Seed);
    }

    /**
     * @brief 生成长度为零至 512 字节的随机输入。
     * @param[in,out] Rng 生成长度和字节的随机数引擎。
     * @return 拥有型随机字节序列。
     */
    auto RandomBytes(std::mt19937 &Rng)
        -> std::vector<std::uint8_t>
    {
        std::uniform_int_distribution<int> LengthDistribution(0, 512);
        std::uniform_int_distribution<int> ByteDistribution(0, 255);
        std::vector<std::uint8_t> Output(LengthDistribution(Rng));
        for (auto &Byte : Output)
        {
            Byte = static_cast<std::uint8_t>(ByteDistribution(Rng));
        }
        return Output;
    }

    constexpr std::array<std::uint8_t, 24> EdgeBytes = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08, 0x0D, 0x0A, 0x0F, 0x10,
        0x1F, 0x20, 0x3F, 0x40, 0x7F, 0x80, 0xFE, 0xFF, 0x00, 0x00, 0xFF, 0xFF};

    /**
     * @brief 随机生成输入，并选择截断、替换、前插或保留。
     * @param[in,out] Rng 生成输入及变异选择的随机数引擎。
     * @return 变异后的拥有型字节序列。
     */
    auto MutateBytes(std::mt19937 &Rng)
        -> std::vector<std::uint8_t>
    {
        auto Data = RandomBytes(Rng);
        if (Data.empty())
        {
            Data.push_back(static_cast<std::uint8_t>(Rng() & 0xFF));
        }
        std::uniform_int_distribution<int> Operation(0, 3);
        const auto Mode = Operation(Rng);
        if (Mode == 0)
        {
            // 截断
            std::uniform_int_distribution<std::size_t> Cut(0, Data.size());
            Data.resize(Cut(Rng));
        }
        else if (Mode == 1)
        {
            // 边界字典注入
            std::uniform_int_distribution<std::size_t> Position(0, Data.size() - 1);
            std::uniform_int_distribution<std::size_t> Edge(0, EdgeBytes.size() - 1);
            const auto PositionValue = Position(Rng);
            const auto EdgeValue = EdgeBytes[Edge(Rng)];
            if (PositionValue < Data.size())
            {
                Data[PositionValue] = EdgeValue;
            }
        }
        else if (Mode == 2)
        {
            // 头部插入边界字典
            std::uniform_int_distribution<std::size_t> Count(1, 8);
            const auto CountValue = Count(Rng);
            Data.insert(Data.begin(), EdgeBytes.begin(),
                        EdgeBytes.begin() + static_cast<std::ptrdiff_t>(CountValue));
        }
        // mode 3：原样（随机字节）
        return Data;
    }

    /**
     * @brief 检查真实 Hysteria2 流请求解析的消费边界。
     * @param Input 调用期间借用的请求字节。
     */
    auto CheckHysteriaRequest(std::span<const std::uint8_t> Input)
        -> void
    {
        HysteriaStream::RawRequest Request;
        const auto Result = HysteriaStream::ParseRawRequest(std::as_bytes(Input), Request);
        if (Result == HysteriaStream::ParseResult::Ready)
        {
            EXPECT_GT(Request.Consumed, 0U);
            EXPECT_LE(Request.Consumed, Input.size());
            EXPECT_NE(Request.Target.Port, 0U);
        }
    }
} // namespace

TEST(FuzzExtended, CodecStructuredMutation)
    {
        auto Rng = MakeRng(12);
        auto HysteriaRng = MakeRng(47);
        const auto Key = std::array<std::uint8_t, 16>{};
        for (int I = 0; I < 1000; ++I)
        {
            const auto Data = MutateBytes(Rng);
            std::span<const std::uint8_t> Input(Data);

            Socks5::Greeting Greeting;
            std::size_t Consumed = 0;
            (void)Socks5::ParseGreeting(Input, Greeting, Consumed);
            EXPECT_LE(Consumed, Input.size()); // 解析游标不得越过输入

            Trojan::RequestHeader RequestHeader;
            Consumed = 0;
            (void)Trojan::ParseRequest(Input, RequestHeader, Consumed);
            EXPECT_LE(Consumed, Input.size());

            Vless::RequestHeader VlessHeader;
            Consumed = 0;
            (void)Vless::ParseRequest(Input, VlessHeader, Consumed);
            EXPECT_LE(Consumed, Input.size());

            Vmess::ChunkDecryptor VmessDecoder(Key, std::array<std::uint8_t, 16>{},
                static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength));
            constexpr std::size_t GuardSize = 8;
            std::size_t PlainLength = 0;
            if (Data.size() >= 16U)
            {
                PlainLength = Data.size() - 16U;
            }
            std::vector<std::uint8_t> Plain(PlainLength + GuardSize, 0xA5U);
            const auto VmessResult = VmessDecoder.OpenPayload(
                Data, std::span(Plain).first(PlainLength));
            if (Data.size() < 16U)
            {
                EXPECT_EQ(VmessResult, Error::NeedMore);
            }
            else
            {
                EXPECT_EQ(VmessResult, Error::BadAuth);
            }
            const auto Guard = std::span(Plain).last(GuardSize);
            EXPECT_TRUE(std::all_of(Guard.begin(), Guard.end(),
                [](std::uint8_t Byte) { return Byte == 0xA5U; }));

            Shadowsocks2022::ChunkCodec ShadowsocksCodec(Key);
            std::vector<std::uint8_t> ShadowsocksPlain;
            (void)ShadowsocksCodec.OpenPayload(Data, ShadowsocksPlain);
            EXPECT_LE(ShadowsocksPlain.size(), Data.size());

            CheckHysteriaRequest(Input);

            // 从有效 TCPRequest 出发，覆盖头部变异、截断和附带载荷。
            std::vector<std::uint8_t> HysteriaInput{
                0x44, 0x01, 0x05, 'a', ':', '4', '4', '3', 0x00};
            if (I % 3 == 0)
            {
                HysteriaInput.resize(static_cast<std::size_t>(HysteriaRng()) % HysteriaInput.size());
                HysteriaStream::RawRequest Request;
                EXPECT_EQ(HysteriaStream::ParseRawRequest(std::as_bytes(std::span(HysteriaInput)), Request),
                    HysteriaStream::ParseResult::NeedMore);
            }
            else if (I % 3 == 1)
            {
                const auto Position = static_cast<std::size_t>(HysteriaRng()) % HysteriaInput.size();
                HysteriaInput[Position] = EdgeBytes[static_cast<std::size_t>(HysteriaRng()) % EdgeBytes.size()];
            }
            else
            {
                HysteriaInput.insert(HysteriaInput.end(), Data.begin(), Data.end());
                HysteriaStream::RawRequest Request;
                ASSERT_EQ(HysteriaStream::ParseRawRequest(std::as_bytes(std::span(HysteriaInput)), Request),
                    HysteriaStream::ParseResult::Ready);
                EXPECT_EQ(Request.Consumed, 9U);
            }
            CheckHysteriaRequest(HysteriaInput);

            Tuic::Message TuicMessage;
            Consumed = 0;
            (void)Tuic::Parse(Input, TuicMessage, Consumed);
            EXPECT_LE(Consumed, Input.size());
        }
    }
