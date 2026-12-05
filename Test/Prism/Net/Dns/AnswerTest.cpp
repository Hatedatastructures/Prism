/**
 * @file AnswerTest.cpp
 * @brief 测试 DNS 应答校验、地址关联和错误输入处理。
 * @details 核对压缩指针、TTL 和解析结果。
 * @note 全部使用离线字节输入。
 */

#include <Prism/Net/Dns/Answer.hpp>
#include <Prism/Net/Dns/QueryKey.hpp>

#include <boost/asio/ip/address.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    using Prism::Network::Dns::QType;

    /** @brief 持有当前问题和独立字节池的应答测试夹具。 */
    class AnswerTest : public ::testing::Test
    {
    protected:
        AnswerTest()
            : Query_(MakeQuery()), Pool_({.BlockSize = 64 * 1024, .BlockCount = 2})
        {
        }

        /**
         * @brief 创建与黄金应答匹配的查询身份。
         * @return 拥有域名和查询参数的身份。
         */
        [[nodiscard]] static auto MakeQuery()
            -> Prism::Network::Dns::QueryKey
        {
            auto Domain = Prism::Network::DomainName::Parse("www.example.com");
            if (!Domain)
            {
                throw std::logic_error("Invalid DNS test domain");
            }
            return {std::move(*Domain), {.Id = 0x1234, .Type = QType::A}};
        }

        /** @brief 当前 A 查询的拥有型身份。 */
        Prism::Network::Dns::QueryKey Query_;
        /** @brief 当前用例独占的字节池。 */
        Prism::Memory::BytePool Pool_;
    };

    void PutU16(std::vector<std::uint8_t>& out, const std::uint16_t v)
    {
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }

    void PutU32(std::vector<std::uint8_t>& out, const std::uint32_t v)
    {
        out.push_back(static_cast<std::uint8_t>(v >> 24));
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        out.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }

    /// 追加 "www.example.com" 的标签编码（16 字节，末尾不含根零）
    void PutQuestionName(std::vector<std::uint8_t>& out)
    {
        out.push_back(3);
        out.insert(out.end(), {'w', 'w', 'w'});
        out.push_back(7);
        out.insert(out.end(), {'e', 'x', 'a', 'm', 'p', 'l', 'e'});
        out.push_back(3);
        out.insert(out.end(), {'c', 'o', 'm'});
    }

    /**
     * @brief 构造包含压缩名称和 A 记录的测试应答。
     * @param Rcode 合并到标志字段的响应码。
     * @param Truncated 是否设置截断标志。
     * @param AnswerCount 要写入的应答记录数。
     * @return 编码后的 DNS 报文字节。
     */
    auto MakeGoldenAnswer(const std::uint8_t Rcode = 0, const bool Truncated = false,
                          const std::uint16_t AnswerCount = 1)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> out;
        PutU16(out, 0x1234); // id
        std::uint16_t Flags = 0x8180u | Rcode;
        if (Truncated)
        {
            Flags |= 0x0200u;
        }
        PutU16(out, Flags);       // QR|RD|RA|TC|rcode
        PutU16(out, 1);           // qdcount
        PutU16(out, AnswerCount); // ancount
        PutU16(out, 0);           // nscount
        PutU16(out, 0);           // arcount
        PutQuestionName(out);
        out.push_back(0); // 根零
        PutU16(out, 1);   // qtype A
        PutU16(out, 1);   // qclass IN
        for (std::uint16_t Index = 0; Index < AnswerCount; ++Index)
        {
            PutU16(out, 0xC00Cu);                // 压缩指针 → 问题名（偏移 12）
            PutU16(out, 1);                      // type A
            PutU16(out, 1);                      // class IN
            PutU32(out, 60);                     // ttl
            PutU16(out, 4);                      // rdlength
            out.insert(out.end(), {1, 2, 3, 4}); // 1.2.3.4
        }
        return out;
    }
} // namespace

TEST_F(AnswerTest, AcceptsGoldenResponse)
{
    const auto Wire = MakeGoldenAnswer();
    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool_});
    ASSERT_TRUE(Result);
    EXPECT_EQ(Result->Id, 0x1234U);
    ASSERT_EQ(Result->Ips.Size(), 1U);
    EXPECT_EQ(Result->Ips[0], Net::ip::make_address_v4("1.2.3.4"));
    EXPECT_TRUE(Result->HasTtl);
    EXPECT_EQ(Result->MinTtl, 60U);
}

TEST_F(AnswerTest, AcceptsMultipleCompressedAnswers)
{
    auto Wire = MakeGoldenAnswer(0, false, 2);
    Wire.back() = 5;
    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool_});
    ASSERT_TRUE(Result);
    ASSERT_EQ(Result->Ips.Size(), 2U);
    EXPECT_EQ(Result->Ips[0], Net::ip::make_address_v4("1.2.3.4"));
    EXPECT_EQ(Result->Ips[1], Net::ip::make_address_v4("1.2.3.5"));
}

TEST_F(AnswerTest, RejectsEveryTruncatedGoldenResponse)
{
    const auto Wire = MakeGoldenAnswer();
    for (std::size_t Length = 0; Length < Wire.size(); ++Length)
    {
        SCOPED_TRACE(Length);
        const auto Result = Prism::Network::Dns::CheckAnswers(
            std::span<const std::uint8_t>(Wire).first(Length), {Query_, Pool_});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ProtocolError);
    }
}

TEST_F(AnswerTest, RejectsWrongQuestionIdentity)
{
    auto Domain = Prism::Network::DomainName::Parse("other.example.com");
    ASSERT_TRUE(Domain);
    const Prism::Network::Dns::QueryKey WrongName(
        std::move(*Domain), {.Id = 0x1234, .Type = QType::A});
    const auto Wire = MakeGoldenAnswer();
    const auto WrongNameResult = Prism::Network::Dns::CheckAnswers(Wire, {WrongName, Pool_});
    ASSERT_FALSE(WrongNameResult);
    EXPECT_EQ(WrongNameResult.error().Code, Prism::Fault::Code::ProtocolError);

    auto CorrectDomain = Prism::Network::DomainName::Parse("www.example.com");
    ASSERT_TRUE(CorrectDomain);
    const Prism::Network::Dns::QueryKey WrongType(
        std::move(*CorrectDomain), {.Id = 0x1234, .Type = QType::Aaaa});
    const auto WrongTypeResult = Prism::Network::Dns::CheckAnswers(Wire, {WrongType, Pool_});
    ASSERT_FALSE(WrongTypeResult);
    EXPECT_EQ(WrongTypeResult.error().Code, Prism::Fault::Code::ProtocolError);
}

TEST_F(AnswerTest, RejectsMalformedAndUnrelatedResponses)
{

    auto WrongId = MakeGoldenAnswer();
    WrongId[1] ^= 1U;
    auto NoQuestion = MakeGoldenAnswer();
    NoQuestion[5] = 0;
    auto TrailingByte = MakeGoldenAnswer();
    TrailingByte.push_back(0);
    auto InvalidAddressLength = MakeGoldenAnswer();
    InvalidAddressLength[44] = 3;
    InvalidAddressLength.pop_back();
    auto SelfAlias = MakeGoldenAnswer();
    PutU16(SelfAlias, 0xC00CU);
    PutU16(SelfAlias, 5);
    PutU16(SelfAlias, 1);
    PutU32(SelfAlias, 30);
    PutU16(SelfAlias, 2);
    PutU16(SelfAlias, 0xC00CU);
    SelfAlias[7] = 2;

    auto MalformedOpt = MakeGoldenAnswer();
    PutU16(MalformedOpt, 0);
    PutU16(MalformedOpt, 41);
    PutU16(MalformedOpt, 4096);
    PutU32(MalformedOpt, 0x00008000U);
    PutU16(MalformedOpt, 0);
    MalformedOpt[11] = 1;

    const std::array Cases{WrongId, NoQuestion, TrailingByte, InvalidAddressLength, SelfAlias, MalformedOpt};
    for (std::size_t Index = 0; Index < Cases.size(); ++Index)
    {
        SCOPED_TRACE(Index);
        const auto Result = Prism::Network::Dns::CheckAnswers(Cases[Index], {Query_, Pool_});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ProtocolError);
    }
}

TEST_F(AnswerTest, ReportsNegativeAndTruncatedResponses)
{
    const auto NegativeWire = MakeGoldenAnswer(3, false, 0);
    const auto Negative = Prism::Network::Dns::CheckAnswers(NegativeWire, {Query_, Pool_});
    ASSERT_TRUE(Negative);
    EXPECT_EQ(Negative->Rcode, 3U);
    EXPECT_TRUE(Negative->Ips.Empty());

    const auto TruncatedWire = MakeGoldenAnswer(0, true, 0);
    const auto Truncated = Prism::Network::Dns::CheckAnswers(TruncatedWire, {Query_, Pool_});
    ASSERT_TRUE(Truncated);
    EXPECT_TRUE(Truncated->Truncated);
}

TEST_F(AnswerTest, AcceptsAaaaAnswer)
{
    auto Domain = Prism::Network::DomainName::Parse("www.example.com");
    ASSERT_TRUE(Domain);
    const Prism::Network::Dns::QueryKey Query(
        std::move(*Domain), {.Id = 0x1234, .Type = QType::Aaaa});
    std::vector<std::uint8_t> Wire;
    PutU16(Wire, 0x1234);
    PutU16(Wire, 0x8180);
    PutU16(Wire, 1);
    PutU16(Wire, 1);
    PutU16(Wire, 0);
    PutU16(Wire, 0);
    PutQuestionName(Wire);
    Wire.push_back(0);
    PutU16(Wire, 28);
    PutU16(Wire, 1);
    PutU16(Wire, 0xC00CU);
    PutU16(Wire, 28);
    PutU16(Wire, 1);
    PutU32(Wire, 3600);
    PutU16(Wire, 16);
    Wire.insert(Wire.end(), {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                             0, 0, 0, 0, 0, 0, 0, 1});

    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query, Pool_});
    ASSERT_TRUE(Result);
    ASSERT_EQ(Result->Ips.Size(), 1U);
    EXPECT_EQ(Result->Ips[0], Net::ip::make_address_v6("2001:db8::1"));
    EXPECT_EQ(Result->MinTtl, 3600U);
}

TEST_F(AnswerTest, ResolvesCnameOwnerAndKeepsMinimumTtl)
{
    auto Wire = MakeGoldenAnswer(0, false, 0);
    Wire[7] = 2;
    PutU16(Wire, 0xC00CU);
    PutU16(Wire, 5);
    PutU16(Wire, 1);
    PutU32(Wire, 30);
    PutU16(Wire, 8);
    const auto AliasOffset = Wire.size();
    Wire.push_back(5);
    Wire.insert(Wire.end(), {'a', 'l', 'i', 'a', 's'});
    PutU16(Wire, 0xC010U);
    PutU16(Wire, static_cast<std::uint16_t>(0xC000U | AliasOffset));
    PutU16(Wire, 1);
    PutU16(Wire, 1);
    PutU32(Wire, 42);
    PutU16(Wire, 4);
    Wire.insert(Wire.end(), {9, 8, 7, 6});

    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool_});
    ASSERT_TRUE(Result);
    ASSERT_EQ(Result->Ips.Size(), 1U);
    EXPECT_EQ(Result->Ips[0], Net::ip::make_address_v4("9.8.7.6"));
    EXPECT_EQ(Result->MinTtl, 30U);
}

TEST_F(AnswerTest, ObservesAllSectionTtlButIgnoresAdditionalAddress)
{
    auto Wire = MakeGoldenAnswer();
    Wire[42] = 120;
    PutU16(Wire, 0xC00CU);
    PutU16(Wire, 2);
    PutU16(Wire, 1);
    PutU32(Wire, 30);
    PutU16(Wire, 2);
    PutU16(Wire, 0xC010U);
    PutU16(Wire, 0xC00CU);
    PutU16(Wire, 1);
    PutU16(Wire, 1);
    PutU32(Wire, 300);
    PutU16(Wire, 4);
    Wire.insert(Wire.end(), {9, 8, 7, 6});
    Wire[9] = 1;
    Wire[11] = 1;

    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool_});
    ASSERT_TRUE(Result);
    EXPECT_EQ(Result->MinTtl, 30U);
    ASSERT_EQ(Result->Ips.Size(), 1U);
    EXPECT_EQ(Result->Ips[0], Net::ip::make_address_v4("1.2.3.4"));
}

TEST_F(AnswerTest, ExcludesOptFlagsFromTtl)
{
    auto Wire = MakeGoldenAnswer();
    Wire.push_back(0);
    PutU16(Wire, 41);
    PutU16(Wire, 4096);
    PutU32(Wire, 0x00008000U);
    PutU16(Wire, 0);
    Wire[11] = 1;

    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool_});
    ASSERT_TRUE(Result);
    EXPECT_EQ(Result->MinTtl, 60U);
    ASSERT_EQ(Result->Ips.Size(), 1U);
}

TEST_F(AnswerTest, RejectsTruncationAndCompressionLoop)
{
    const std::vector<std::uint8_t> Short{1, 2, 3};
    const std::vector<std::uint8_t> HeaderOnly{
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0};
    auto Overrun = MakeGoldenAnswer();
    Overrun[43] = 0xFF;
    Overrun[44] = 0xFF;
    auto Loop = HeaderOnly;
    PutU16(Loop, 0xC00CU);
    PutU16(Loop, 1);
    PutU16(Loop, 1);
    const std::array Cases{Short, HeaderOnly, Overrun, Loop};
    for (const auto& Wire : Cases)
    {
        EXPECT_FALSE(Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool_}));
    }
}

TEST_F(AnswerTest, ReturnsAddressLeaseAfterResultRetires)
{
    Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 2});
    const auto Before = Pool.Snapshot();
    const auto Wire = MakeGoldenAnswer(0, false, 9);
    {
        const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool});
        ASSERT_TRUE(Result);
        ASSERT_EQ(Result->Ips.Size(), 9U);
        EXPECT_GT(Pool.Snapshot().UsedBytes, Before.UsedBytes);
    }
    const auto After = Pool.Snapshot();
    EXPECT_EQ(After.UsedBytes, Before.UsedBytes);
    EXPECT_GT(After.AllocationCount, Before.AllocationCount);
    EXPECT_EQ(After.AllocationCount - Before.AllocationCount,
              After.ReleaseCount - Before.ReleaseCount);
}

TEST_F(AnswerTest, ReturnsAliasLeaseAfterMalformedRecord)
{
    Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 2});
    const auto Before = Pool.Snapshot();
    auto Wire = MakeGoldenAnswer(0, false, 0);
    Wire[7] = 10;
    for (std::size_t Index = 0; Index < 9; ++Index)
    {
        PutU16(Wire, 0xC00CU);
        PutU16(Wire, 5);
        PutU16(Wire, 1);
        PutU32(Wire, 60);
        PutU16(Wire, 2);
        PutU16(Wire, 0xC010U);
    }
    PutU16(Wire, 0xC00CU);
    PutU16(Wire, 1);
    PutU16(Wire, 1);
    PutU32(Wire, 60);
    PutU16(Wire, 3);
    Wire.insert(Wire.end(), {1, 2, 3});

    const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool});
    ASSERT_FALSE(Result);
    EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ProtocolError);
    const auto After = Pool.Snapshot();
    EXPECT_GT(After.AllocationCount, Before.AllocationCount);
    EXPECT_EQ(After.UsedBytes, Before.UsedBytes);
    EXPECT_EQ(After.AllocationCount - Before.AllocationCount,
              After.ReleaseCount - Before.ReleaseCount);
}

TEST_F(AnswerTest, ReportsPoolExhaustionWithoutLeaking)
{
    Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 1});
    const auto Wire = MakeGoldenAnswer(0, false, 9);
    {
        auto Held = Pool.TryAcquire(0);
        ASSERT_TRUE(Held);
        const auto Result = Prism::Network::Dns::CheckAnswers(Wire, {Query_, Pool});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Pool.Snapshot().UsedBytes, Pool.BlockSize());
    }
    EXPECT_EQ(Pool.Snapshot().UsedBytes, 0U);
}
