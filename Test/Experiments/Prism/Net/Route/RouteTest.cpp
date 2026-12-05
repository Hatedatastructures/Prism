/**
 * @file RouteTest.cpp
 * @brief 反向路由表实验测试。
 * @details 覆盖反向映射、正向端点、未命中、大小和清空。
 */

#include <Experiments/Prism/Net/Route/Route.hpp>

#include <gtest/gtest.h>

namespace
{
    namespace Routing = Prism::Experiments::Routing;

    TEST(RouteTable, ReverseMatch)
    {
        Routing::RouteTable Routes;
        Routes.AddReverse("internal.example", Routing::Endpoint{"10.0.0.1", 8080});
        EXPECT_TRUE(Routes.IsReverse("internal.example"));
        EXPECT_FALSE(Routes.IsReverse("other.example"));
        const auto Result = Routes.Lookup("internal.example");
        ASSERT_TRUE(Result.has_value());
        EXPECT_EQ(Result->Host, "10.0.0.1");
        EXPECT_EQ(Result->Port, 8080u);
    }

    TEST(RouteTable, PositiveFallback)
    {
        Routing::RouteTable Routes;
        Routes.SetPositive(Routing::Endpoint{"127.0.0.1", 443});
        const auto Result = Routes.Lookup("any.example");
        ASSERT_TRUE(Result.has_value());
        EXPECT_EQ(Result->Host, "127.0.0.1");
        EXPECT_EQ(Result->Port, 443u);
    }

    TEST(RouteTable, NoMatchNoPositive)
    {
        Routing::RouteTable Routes;
        EXPECT_FALSE(Routes.Lookup("unknown").has_value());
    }

    TEST(RouteTable, SizeAndClear)
    {
        Routing::RouteTable Routes;
        Routes.AddReverse("a", Routing::Endpoint{"1.1.1.1", 1});
        Routes.AddReverse("b", Routing::Endpoint{"2.2.2.2", 2});
        EXPECT_EQ(Routes.Size(), 2u);
        Routes.Clear();
        EXPECT_EQ(Routes.Size(), 0u);
        EXPECT_FALSE(Routes.Lookup("a").has_value());
    }
} // namespace
