/**
 * @file DeepTest.cpp
 * @brief TUIC 地址和解析器边界测试。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Proxy/Tuic/Packet/Fragment.hpp>
#include <Prism/Protocols/Proxy/Tuic/Wire.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    namespace Tuic = Prism::Tuic;
    using Prism::Error;

    /**
     * @brief 将测试字节列表复制为序列。
     * @param List 待复制的字节。
     * @return 拥有字节的序列。
     */
    auto MakeBytes(std::initializer_list<std::uint8_t> List)
        -> std::vector<std::uint8_t>
    {
        return std::vector<std::uint8_t>(List);
    }
} // namespace

TEST(TuicCodecDeep, ParseAddressBranches)
{
    Tuic::Address Address{};
    std::size_t Consumed = 0;
    // ipv4 不足
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x01, 1, 2})), Address, Consumed),
        Error::NeedMore);
    // ipv6 不足
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x02, 1})), Address, Consumed),
        Error::NeedMore);
    // ipv6 成功
    std::vector<std::uint8_t> V6{0x02};
    V6.insert(V6.end(), 16, 0x42);
    V6.push_back(0x00);
    V6.push_back(0x50);
    EXPECT_EQ(Tuic::ParseAddress(V6, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, "4242:4242:4242:4242:4242:4242:4242:4242");
    EXPECT_EQ(Address.Port, 80u);
    EXPECT_EQ(Tuic::EncodeAddress(Address), V6);
    // domain 缺长度
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x00})), Address, Consumed),
        Error::NeedMore);
    // domain 不足
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x00, 3, 'a'})), Address, Consumed),
        Error::NeedMore);
    // domain 成功
    std::vector<std::uint8_t> Domain{0x00, 3};
    const std::string_view Name = "abc";
    Domain.insert(Domain.end(), Name.begin(), Name.end());
    Domain.push_back(0x01);
    Domain.push_back(0xBB);
    EXPECT_EQ(Tuic::ParseAddress(Domain, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, "abc");
    EXPECT_EQ(Address.Port, 443u);
}

TEST(TuicCodecDeep, ParseFrameErrorsAndSuccess)
{
    Tuic::Message Message{};
    std::size_t Consumed = 0;
    std::vector<std::uint8_t> Bad{0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0x00, 0x0A, 'a', 'b'};
    EXPECT_EQ(Tuic::Parse(Bad, Message, Consumed), Error::NeedMore);
    EXPECT_EQ(Consumed, 0U);
    EXPECT_EQ(Tuic::Parse(MakeBytes({0x05}), Message, Consumed), Error::NeedMore);
    EXPECT_EQ(Consumed, 0U);
    EXPECT_EQ(Tuic::Parse(MakeBytes({0x03, 0x02, 0, 0, 0, 0, 1, 0, 0, 0}), Message, Consumed),
        Error::BadMagic);
    EXPECT_EQ(Consumed, 0U);
    std::vector<std::uint8_t> Ok{0x05, 0x02, 0, 0, 0, 1, 1, 0, 0, 1, 0x01, 8, 8, 8, 8, 0x00, 0x35, 'x'};
    ASSERT_EQ(Tuic::Parse(Ok, Message, Consumed), Error::None);
    EXPECT_EQ(Consumed, Ok.size());
    EXPECT_EQ(Message.Cmd, Tuic::CmdPacket);
    EXPECT_EQ(Message.PktId, 1u);
    EXPECT_EQ(Message.dst.Host, "8.8.8.8");
}

TEST(TuicCodecDeep, PropertyReassemblerWrapAroundOutOfOrderAndDuplicates)
{
    Tuic::Detail::DatagramReassembler Reassembler;
    std::mt19937_64 Rng(0x54554943ULL);
    for (int PacketIndex = 0; PacketIndex < 60; ++PacketIndex)
    {
        const auto AssocId = static_cast<std::uint16_t>((PacketIndex % 2) + 1);
        const auto PktId = static_cast<std::uint16_t>(0xFFF8U + PacketIndex);
        const auto FragTotal = static_cast<std::uint8_t>((Rng() % 4U) + 2U);
        Tuic::Address Dst{Tuic::AddressType::Ipv4, "1.2.3." + std::to_string((PacketIndex % 200) + 1),
            static_cast<std::uint16_t>(1000 + PacketIndex)};
        std::vector<Tuic::Message> Frags;
        std::vector<std::uint8_t> ExpectedPayload;
        std::vector<std::vector<std::uint8_t>> Pieces(FragTotal);
        for (std::uint8_t F = 0; F < FragTotal; ++F)
        {
            const std::size_t Size = static_cast<std::size_t>((Rng() % 32U) + 1U);
            Pieces[F].assign(Size, static_cast<std::uint8_t>(PacketIndex + F));
            ExpectedPayload.insert(ExpectedPayload.end(), Pieces[F].begin(), Pieces[F].end());
            Tuic::Message Frag{};
            Frag.Cmd = Tuic::CmdPacket;
            Frag.AssocId = AssocId;
            Frag.PktId = PktId;
            Frag.FragTotal = FragTotal;
            Frag.FragId = F;
            if (F == 0U)
            {
                Frag.dst = Dst;
            }
            else
            {
                Frag.dst.Type = Tuic::AddressType::None;
            }
            Frag.payload.assign(Pieces[F].begin(), Pieces[F].end());
            Frags.push_back(std::move(Frag));
        }
        std::shuffle(Frags.begin(), Frags.end(), Rng);
        std::optional<Tuic::Message> Completed;
        for (std::size_t I = 0; I < Frags.size(); ++I)
        {
            if (I == 0U && FragTotal >= 2U)
            {
                auto FirstOut = Reassembler.Accept(Frags[I]);
                ASSERT_TRUE(FirstOut);
                EXPECT_FALSE(FirstOut->has_value());
                // Duplicate of already received fragment must not fail or double-assemble.
                auto DupOut = Reassembler.Accept(Frags[I]);
                ASSERT_TRUE(DupOut);
                EXPECT_FALSE(DupOut->has_value());
                continue;
            }
            auto Out = Reassembler.Accept(Frags[I]);
            ASSERT_TRUE(Out);
            if (Out->has_value())
            {
                ASSERT_FALSE(Completed.has_value());
                Completed = std::move(**Out);
            }
        }
        ASSERT_TRUE(Completed.has_value());
        EXPECT_EQ(Completed->dst.Host, Dst.Host);
        EXPECT_EQ(Completed->dst.Port, Dst.Port);
        EXPECT_EQ(Completed->payload.size(), ExpectedPayload.size());
        EXPECT_EQ(std::vector<std::uint8_t>(Completed->payload.begin(), Completed->payload.end()),
            ExpectedPayload);
    }
}
