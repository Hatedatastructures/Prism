/**
 * @file Fuzz.cpp
 * @brief 测试 DNS 生产应答校验的随机输入。
 * @details 固定种子生成变异、随机字节和指针模式。
 */

#include <Prism/Net/Dns/Answer.hpp>
#include <Prism/Net/Dns/QueryKey.hpp>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <random>
#include <vector>

#include <gtest/gtest.h>

namespace
{
    using Prism::Network::Dns::QType;

    /** @brief 构造与变异报文匹配的真实查询身份。 */
    auto MakeIdentity()
        -> Prism::Network::Dns::QueryKey
    {
        auto Domain = Prism::Network::DomainName::Parse("fuzz.example.com");
        if (!Domain)
        {
            throw std::logic_error("Invalid DNS test domain");
        }
        return {std::move(*Domain), {.Id = 0xBEEF, .Type = QType::A}};
    }

    /**
     * @brief 构造包含 A、AAAA 和 NS 记录的变异基底。
     * @return 编码后的 DNS 响应字节。
     */
    auto MakeBaseResponse()
        -> std::vector<std::uint8_t>
    {
        return {
            0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 2, 0, 1, 0, 0,
            4, 'f', 'u', 'z', 'z', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
            3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 1, 2, 3, 4,
            3, 'a', 'l', 't', 0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16,
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
            0xC0, 0x0C, 0, 2, 0, 1, 0, 0, 0x0E, 0x10, 0, 5, 3, 'n', 's', '1', 0};
    }
} // namespace

TEST(DnsFuzz, TestCheckedAnswerMutationTorture)
{
    const auto Query = MakeIdentity();
    Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 2});
    const auto base = MakeBaseResponse();
    const auto Baseline = Prism::Network::Dns::CheckAnswers(base, {Query, Pool});
    ASSERT_TRUE(Baseline);
    ASSERT_EQ(Baseline->Ips.Size(), 1U);
    EXPECT_EQ(Baseline->Ips[0], boost::asio::ip::make_address_v4("1.2.3.4"));
    std::mt19937 rng(20260829U);

    constexpr int kIters = 5000;
    for (int iter = 0; iter < kIters; ++iter)
    {
        std::vector<std::uint8_t> buf = base;
        // 随机截断（至少保留 1 字节）
        buf.resize(1 + rng() % buf.size());
        // 随机位翻转（1-4 处）
        const int flips = 1 + static_cast<int>(rng() % 4);
        for (int f = 0; f < flips; ++f)
        {
            const auto pos = rng() % buf.size();
            buf[pos] ^= static_cast<std::uint8_t>(1U << (rng() % 8));
        }

        // 不崩溃 / 不死循环即通过；成功与否均为合法结果
        auto scanned = Prism::Network::Dns::CheckAnswers(buf, {Query, Pool});
        if (scanned)
        {
            EXPECT_EQ(scanned->Id, 0xBEEFU);
        }
    }
}

TEST(DnsFuzz, TestCheckedAnswersRandomBytes)
{
    const auto Query = MakeIdentity();
    Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 2});
    std::mt19937 rng(424242U);
    for (int iter = 0; iter < 5000; ++iter)
    {
        const auto len = 1 + rng() % 64;
        std::vector<std::uint8_t> buf(len);
        for (auto& b : buf)
        {
            b = static_cast<std::uint8_t>(rng());
        }
        const auto Result = Prism::Network::Dns::CheckAnswers(buf, {Query, Pool});
        if (Result)
        {
            EXPECT_EQ(Result->Id, 0xBEEFU);
        }
    }
}

TEST(DnsFuzz, TestSelfReferentialPointerFamilies)
{
    const auto Query = MakeIdentity();
    Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 2});
    // 全 0xC0-0xCF 开头的缓冲：构造指针自指/互指的最恶劣形态
    std::mt19937 rng(777U);
    for (int iter = 0; iter < 2000; ++iter)
    {
        const auto len = 4 + rng() % 128;
        std::vector<std::uint8_t> buf(len);
        for (auto& b : buf)
        {
            b = static_cast<std::uint8_t>(0xC0 | (rng() % 16));
        }
        // 保留有效查询头，再让问题名称指针指向自身。
        if (buf.size() < 18U)
        {
            buf.resize(18U);
        }
        buf[0] = 0xBE;
        buf[1] = 0xEF;
        buf[2] = 0x81;
        buf[3] = 0x80;
        buf[4] = 0;
        buf[5] = 1;
        std::fill(buf.begin() + 6, buf.begin() + 12, 0);
        buf[12] = 0xC0;
        buf[13] = 0x0C;
        const auto Result = Prism::Network::Dns::CheckAnswers(buf, {Query, Pool});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ProtocolError);
    }
}
