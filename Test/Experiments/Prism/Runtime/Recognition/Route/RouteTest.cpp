/**
 * @file RouteTest.cpp
 * @brief SNI 路由 Experiment 的行为契约。
 */

#include <Test/Experiments/Prism/Runtime/Recognition/Pipeline/RecSupport.hpp>

#include <array>
#include <atomic>
#include <thread>

namespace
{
    /** @brief 向并发路由读写任务传递共享测试状态。 */
    struct RouteMutationRequest final
    {
        /** @brief 由测试持有并在任务结束前保持有效的路由表。 */
        rec::Experiment::SniRouteTable& Routes;
        /** @brief 由读任务设置的异常结果标志。 */
        std::atomic<bool>& Failed;
    };

    /**
     * @brief 并发修改通配路由及默认路由。
     * @param Request 借用路由表和测试结果的共享状态。
     */
    auto RunRouteWriter(RouteMutationRequest Request)
        -> void
    {
        for (int Index = 0; Index < 500; ++Index)
        {
            const char* CandidateName = "second";
            if (Index % 2 == 0)
            {
                CandidateName = "first";
            }
            Request.Routes.Add("*.example.com", CandidateName);
            Request.Routes.SetDefault(CandidateName);
            if (Index % 3 == 0)
            {
                Request.Routes.ClearDefault();
            }
        }
    }

    /**
     * @brief 并发读取路由并记录不可接受的方案名。
     * @param Request 借用路由表和测试结果的共享状态。
     */
    auto RunRouteReader(RouteMutationRequest Request)
        -> void
    {
        for (int Index = 0; Index < 1000; ++Index)
        {
            const auto Value = Request.Routes.LookupValue("node.example.com");
            if (Value && Value->Scheme != "initial" && Value->Scheme != "first" && Value->Scheme != "second")
            {
                Request.Failed.store(true, std::memory_order_release);
            }
        }
    }
} // namespace

TEST(RecognitionRoute, ExactMatch)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("example.com", "reality");
    EXPECT_EQ(Routes.Lookup("example.com"), "reality");
    EXPECT_EQ(Routes.Lookup("other.com"), "");
}

TEST(RecognitionRoute, WildcardMatch)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("*.example.com", "shadowtls");
    EXPECT_EQ(Routes.Lookup("sub.example.com"), "shadowtls");
    EXPECT_EQ(Routes.Lookup("example.com"), ""); // 通配不含根域
    EXPECT_EQ(Routes.Lookup("other.example.com"), "shadowtls");
}

TEST(RecognitionRoute, MultipleRoutes)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("a.com", "reality");
    Routes.Add("b.com", "shadowtls");
    EXPECT_EQ(Routes.Lookup("a.com"), "reality");
    EXPECT_EQ(Routes.Lookup("b.com"), "shadowtls");
    EXPECT_EQ(Routes.Size(), 2u);
    Routes.Clear();
    EXPECT_EQ(Routes.Size(), 0u);
}

TEST(RecognitionRoute, LookupNormalizesAsciiCase)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("Example.COM", "reality");
    EXPECT_EQ(Routes.Lookup("example.com"), "reality");
}

TEST(RecognitionRoute, LongestWildcardWins)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("*.example.com", "shadowtls");
    Routes.Add("*.deep.example.com", "reality");
    EXPECT_EQ(Routes.Lookup("node.deep.example.com"), "reality");
}

TEST(RecognitionRoute, WildcardMatchesSingleLabelOnly)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("*.example.com", "shadowtls");
    EXPECT_EQ(Routes.Lookup("a.b.example.com"), "");
}

TEST(RecognitionRoute, LookupEntryCarriesProtocolAndFallback)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("api.example.com", "native",
               rec::Experiment::RouteOptions{Prism::Contract::ProtocolType::Vless, true});
    const auto Entry = Routes.LookupEntry("API.EXAMPLE.COM.");
    ASSERT_TRUE(Entry.has_value());
    EXPECT_EQ(Entry->Scheme, "native");
    EXPECT_EQ(Entry->Protocol, Prism::Contract::ProtocolType::Vless);
    EXPECT_TRUE(Entry->AllowFallback);
}

TEST(RecognitionRoute, LookupEntryReturnsOwnedValue)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("example.com", "native");

    const auto Entry = Routes.LookupEntry("example.com");
    ASSERT_TRUE(Entry.has_value());
    Routes.Clear();

    EXPECT_EQ(Entry->Scheme, "native");
}

TEST(RecognitionRoute, ConcurrentLookupAndMutationUsesStableSnapshots)
{
    rec::Experiment::SniRouteTable Routes;
    Routes.Add("*.example.com", "initial");
    std::atomic<bool> Failed{false};

    std::thread Writer(RunRouteWriter, RouteMutationRequest{Routes, Failed});
    std::array<std::thread, 4> Readers;
    for (auto& Reader : Readers)
    {
        Reader = std::thread(RunRouteReader, RouteMutationRequest{Routes, Failed});
    }
    Writer.join();
    for (auto& Reader : Readers)
    {
        Reader.join();
    }

    EXPECT_FALSE(Failed.load());
    EXPECT_EQ(Routes.Size(), 1u);
}
