/**
 * @file CacheTest.cpp
 * @brief 测试 DNS 缓存命中、过期和淘汰。
 * @details 命中和覆盖会更新淘汰顺序。
 */

#include <Prism/Network/Dns/Cache.hpp>

#include <boost/asio/ip/address.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <random>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Prism::Network::Dns::Cache;
    using Prism::Network::Dns::CacheOptions;
    using Prism::Network::Dns::PutInput;

    constexpr std::uint16_t QtA = 1;

    /**
     * @brief 将地址文本转换为 Asio 地址。
     * @param AddressText 有效的地址文本。
     * @return 解析出的地址；解析失败时异常向调用方传播。
     */
    auto V4(const char* AddressText)
        -> Net::ip::address
    {
        return Net::ip::make_address(AddressText);
    }

    /**
     * @brief 构造单地址 A 记录缓存输入。
     * @param Domain 缓存域名。
     * @param Ip 待解析的 IP 地址文本。
     * @param Ttl 缓存生存时间。
     * @return 包含域名、地址和 TTL 的输入。
     */
    auto MakePut(const std::string& Domain, const char* Ip, std::chrono::seconds Ttl)
        -> PutInput
    {
        PutInput Input;
        Input.Domain = Domain;
        Input.QType = QtA;
        Input.Ips = {V4(Ip)};
        Input.Ttl = Ttl;
        return Input;
    }
} // namespace

TEST(DnsCache, TestThreeStateGet)
{
    Cache c(CacheOptions{});

    // 未命中 → nullopt
    EXPECT_FALSE(c.Get("miss.com", QtA).has_value());

    // 正缓存 → 非空 vector
    c.Put(MakePut("hit.com", "1.1.1.1", std::chrono::seconds(60)));
    auto hit = c.Get("hit.com", QtA);
    ASSERT_TRUE(hit.has_value());
    ASSERT_EQ(hit->size(), 1u);
    EXPECT_EQ((*hit)[0], V4("1.1.1.1"));

    // 负缓存 → 空 vector（与未命中区分）
    c.PutNegative("neg.com", QtA);
    auto neg = c.Get("neg.com", QtA);
    ASSERT_TRUE(neg.has_value());
    EXPECT_TRUE(neg->empty());

    // PutInput.Failed=true 也必须保持负缓存语义
    PutInput failed;
    failed.Domain = "failed.com";
    failed.QType = QtA;
    failed.Ttl = std::chrono::seconds(60);
    failed.Failed = true;
    c.Put(failed);
    auto failedHit = c.Get("failed.com", QtA);
    ASSERT_TRUE(failedHit.has_value());
    EXPECT_TRUE(failedHit->empty());

    // 键按 qtype 区分
    EXPECT_FALSE(c.Get("hit.com", 28).has_value());
}

TEST(DnsCache, TestTtlClamp)
{
    CacheOptions opts;
    opts.TtlMin = std::chrono::seconds(2);
    opts.TtlMax = std::chrono::seconds(3600);
    Cache c(opts);

    // TTL=0 被下限抬升到 2s：立即查询仍命中（无钳制时 Expire=now 必然过期）
    c.Put(MakePut("floor.com", "2.2.2.2", std::chrono::seconds(0)));
    EXPECT_TRUE(c.Get("floor.com", QtA).has_value());
}

TEST(DnsCache, TestFifoEvictionRefreshesOnOverwrite)
{
    CacheOptions opts;
    opts.MaxEntries = 2;
    Cache c(opts);

    c.Put(MakePut("a.com", "1.0.0.1", std::chrono::seconds(60)));
    c.Put(MakePut("b.com", "1.0.0.2", std::chrono::seconds(60)));
    // 覆盖写入 a.com 刷新其插入时间
    c.Put(MakePut("a.com", "1.0.0.9", std::chrono::seconds(60)));
    c.Put(MakePut("c.com", "1.0.0.3", std::chrono::seconds(60)));

    // b.com 最旧被淘汰；a.com 因覆盖保留且值已更新
    EXPECT_FALSE(c.Get("b.com", QtA).has_value());
    auto a = c.Get("a.com", QtA);
    ASSERT_TRUE(a.has_value());
    EXPECT_EQ((*a)[0], V4("1.0.0.9"));
    EXPECT_TRUE(c.Get("c.com", QtA).has_value());
    EXPECT_EQ(c.Size(), 2u);
}

TEST(DnsCache, TestServeStalePolicy)
{
    CacheOptions staleOpts;
    staleOpts.NegativeTtl = std::chrono::seconds(1);
    staleOpts.Policy = Prism::Network::Dns::StalePolicy::Serve;
    Cache stale(staleOpts);

    stale.Put(MakePut("old.com", "3.3.3.3", std::chrono::seconds(1)));
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    // Serve 策略：过期仍返回旧数据
    auto served = stale.Get("old.com", QtA);
    ASSERT_TRUE(served.has_value());
    EXPECT_EQ((*served)[0], V4("3.3.3.3"));

    CacheOptions discardOpts;
    discardOpts.NegativeTtl = std::chrono::seconds(1);
    discardOpts.Policy = Prism::Network::Dns::StalePolicy::Discard;
    Cache discard(discardOpts);

    discard.Put(MakePut("old.com", "3.3.3.3", std::chrono::seconds(1)));
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    // Discard 策略：过期擦除并返回未命中
    EXPECT_FALSE(discard.Get("old.com", QtA).has_value());
    EXPECT_EQ(discard.Size(), 0u);
}

TEST(DnsCache, TestNegativeExpiry)
{
    CacheOptions opts;
    opts.NegativeTtl = std::chrono::seconds(1);
    Cache c(opts);

    c.PutNegative("gone.com", QtA);
    EXPECT_TRUE(c.Get("gone.com", QtA).has_value());

    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    EXPECT_FALSE(c.Get("gone.com", QtA).has_value());
}

TEST(DnsCache, TestClearAndSize)
{
    Cache c(CacheOptions{});
    c.Put(MakePut("x.com", "1.1.1.1", std::chrono::seconds(60)));
    c.PutNegative("y.com", QtA);
    EXPECT_EQ(c.Size(), 2u);

    c.Clear();
    EXPECT_EQ(c.Size(), 0u);
    EXPECT_FALSE(c.Get("x.com", QtA).has_value());
}

TEST(DnsCache, GrowsEvictsAndReusesAfterClear)
{
    CacheOptions Options;
    Options.MaxEntries = 64;
    Cache Value(Options);
    for (std::size_t Index = 0; Index < Options.MaxEntries; ++Index)
    {
        Value.Put(MakePut(std::to_string(Index) + ".test", "127.0.0.1", std::chrono::seconds(60)));
    }

    ASSERT_EQ(Value.Size(), Options.MaxEntries);
    ASSERT_TRUE(Value.Get("0.test", QtA).has_value());
    Value.Put(MakePut("new.test", "127.0.0.2", std::chrono::seconds(60)));
    EXPECT_FALSE(Value.Get("1.test", QtA).has_value());
    EXPECT_TRUE(Value.Get("0.test", QtA).has_value());
    EXPECT_TRUE(Value.Get("new.test", QtA).has_value());

    Value.Clear();
    EXPECT_EQ(Value.Size(), 0u);
    EXPECT_FALSE(Value.Get("0.test", QtA).has_value());
    Value.Put(MakePut("after-clear.test", "127.0.0.3", std::chrono::seconds(60)));
    ASSERT_TRUE(Value.Get("after-clear.test", QtA).has_value());
    EXPECT_EQ(Value.Size(), 1u);
}

TEST(DnsCache, ExpiredCacheCanBeReusedAfterMaintenance)
{
    CacheOptions Options;
    Options.NegativeTtl = std::chrono::seconds(0);
    Cache Value(Options);
    for (std::size_t Index = 0; Index < 64; ++Index)
    {
        Value.PutNegative(std::to_string(Index) + ".test", QtA);
    }
    EXPECT_EQ(Value.EvictExpired(), 64u);
    EXPECT_EQ(Value.Size(), 0u);
    Value.Put(MakePut("new.test", "127.0.0.1", std::chrono::seconds(60)));
    EXPECT_TRUE(Value.Get("new.test", QtA).has_value());
}

TEST(DnsCache, TestMaxEntriesZeroUnlimited)
{
    // MaxEntries==0 视为无限：永不淘汰，所有写入均可命中
    CacheOptions opts;
    opts.MaxEntries = 0;
    Cache c(opts);

    for (char i = 'a'; i <= 'z'; ++i)
    {
        c.Put(MakePut(std::string(1, i) + ".com", "9.9.9.9", std::chrono::seconds(60)));
    }
    EXPECT_EQ(c.Size(), 26u);
    for (char i = 'a'; i <= 'z'; ++i)
    {
        EXPECT_TRUE(c.Get(std::string(1, i) + ".com", QtA).has_value());
    }
}

TEST(DnsCache, TestFifoEvictionOldestOrder)
{
    // 没有中间访问时，超额淘汰最早插入的条目。
    CacheOptions opts;
    opts.MaxEntries = 3;
    Cache c(opts);

    c.Put(MakePut("a.com", "1.0.0.1", std::chrono::seconds(60)));
    c.Put(MakePut("b.com", "1.0.0.2", std::chrono::seconds(60)));
    c.Put(MakePut("c.com", "1.0.0.3", std::chrono::seconds(60)));
    // 第 4 条触发淘汰：a.com（最旧）出局
    c.Put(MakePut("d.com", "1.0.0.4", std::chrono::seconds(60)));

    EXPECT_FALSE(c.Get("a.com", QtA).has_value());
    EXPECT_TRUE(c.Get("b.com", QtA).has_value());
    EXPECT_TRUE(c.Get("c.com", QtA).has_value());
    EXPECT_TRUE(c.Get("d.com", QtA).has_value());
    EXPECT_EQ(c.Size(), 3u);
}

TEST(DnsCache, TestOverwriteKeepsFifoPosition)
{
    // 覆盖已有键会更新值，并将条目移到最新位置。
    CacheOptions opts;
    opts.MaxEntries = 2;
    Cache c(opts);

    c.Put(MakePut("keep.com", "1.0.0.1", std::chrono::seconds(60)));
    c.Put(MakePut("old.com", "1.0.0.2", std::chrono::seconds(60)));
    // 覆盖 keep.com 刷新位置，再插入新键触发淘汰。
    c.Put(MakePut("keep.com", "1.0.0.9", std::chrono::seconds(60)));
    c.Put(MakePut("new.com", "1.0.0.3", std::chrono::seconds(60)));

    // old.com 是最旧且未被覆盖 → 被淘汰；keep.com 因覆盖保留
    EXPECT_FALSE(c.Get("old.com", QtA).has_value());
    auto keep = c.Get("keep.com", QtA);
    ASSERT_TRUE(keep.has_value());
    EXPECT_EQ((*keep)[0], V4("1.0.0.9"));
    EXPECT_TRUE(c.Get("new.com", QtA).has_value());
}

TEST(DnsCache, PropertyMatchesLruModelAcrossRandomOps)
{
    std::mt19937_64 Rng(0xD15CA9E5ULL);
    for (const std::size_t Capacity : {std::size_t{1}, std::size_t{2}, std::size_t{5}, std::size_t{12}})
    {
        CacheOptions Options;
        Options.MaxEntries = Capacity;
        Options.TtlMin = std::chrono::seconds{1};
        Options.TtlMax = std::chrono::seconds{600};
        Options.NegativeTtl = std::chrono::seconds{60};
        Cache Subject(Options);

        struct OracleEntry
        {
            std::string Domain;
            bool Failed{false};
            std::string IpText;
        };

        std::vector<OracleEntry> Model;

        for (int Step = 0; Step < 400; ++Step)
        {
            const auto Domain = "k" + std::to_string(Rng() % 18) + ".test";
            const auto Op = Rng() % 10;
            if (Op < 5)
            {
                const auto IpText = "10.0.0." + std::to_string((Rng() % 200) + 1);
                Subject.Put(MakePut(Domain, IpText.c_str(), std::chrono::seconds{120}));
                std::erase_if(Model, [&](const OracleEntry& E) { return E.Domain == Domain; });
                if (Model.size() == Capacity)
                {
                    Model.erase(Model.begin());
                }
                Model.push_back({Domain, false, IpText});
            }
            else if (Op == 5)
            {
                Subject.PutNegative(Domain, QtA);
                std::erase_if(Model, [&](const OracleEntry& E) { return E.Domain == Domain; });
                if (Model.size() == Capacity)
                {
                    Model.erase(Model.begin());
                }
                Model.push_back({Domain, true, {}});
            }
            else if (Op < 9)
            {
                const auto Got = Subject.Get(Domain, QtA);
                const auto It = std::find_if(Model.begin(), Model.end(),
                    [&](const OracleEntry& E) { return E.Domain == Domain; });
                if (It == Model.end())
                {
                    EXPECT_FALSE(Got.has_value());
                }
                else
                {
                    ASSERT_TRUE(Got.has_value());
                    if (It->Failed)
                    {
                        EXPECT_TRUE(Got->empty());
                    }
                    else
                    {
                        ASSERT_EQ(Got->size(), 1U);
                        EXPECT_EQ((*Got)[0], V4(It->IpText.c_str()));
                    }
                    auto Entry = *It;
                    Model.erase(It);
                    Model.push_back(std::move(Entry));
                }
            }
            else if (Op == 9 && (Rng() % 8) == 0)
            {
                Subject.Clear();
                Model.clear();
            }
            EXPECT_EQ(Subject.Size(), Model.size());
            EXPECT_LE(Subject.Size(), Capacity);
        }
    }
}
