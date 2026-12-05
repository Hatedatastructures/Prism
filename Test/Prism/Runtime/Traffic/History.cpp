/** @file History.cpp @brief 验证流量历史的归属与延迟观察。 */
#include <Prism/Runtime/Statistics/HistGather.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <tuple>
#include <utility>

namespace
{
    namespace Foundation = Prism::Foundation;
    namespace Statistics = Prism::Statistics;
    using HistGather = Prism::Runtime::Detail::HistGather;

    /** @brief 验证账户、协议和入口的已知及缺省归属。 */
    TEST(TrafficHistory, UsesCatalogAndFallbackIdentities)
    {
        HistGather Collector;
        Statistics::HistCat Catalog;
        Catalog.InstanceKey = "instance";
        Catalog.Incarnation = "run";
        Catalog.Generation = 7U;
        Catalog.Accounts = {{11U, "alice", ""}, {12U, "bob", "team"}};
        Catalog.Protocols = {{3U, "proxy", 42U}};
        Catalog.Ingresses = {{4U, "entry", static_cast<std::uint8_t>(Foundation::TrafficTransport::Tcp)}};
        Collector.Configure(std::move(Catalog));

        Foundation::TrafficEvent Known;
        Known.Generation = Prism::GenerationId{7U};
        Known.Worker = Prism::WorkerId{1U};
        Known.Account = Prism::AccountId{11U};
        Known.Up = 10U;
        Known.Down = 12U;
        Known.ProtocolInstance = 3U;
        Known.Ingress = 4U;
        Known.Transport = Foundation::TrafficTransport::Tcp;
        ASSERT_TRUE(Collector.Record(Known));

        auto Unknown = Known;
        Unknown.Account = Prism::AccountId{12U};
        Unknown.Up = 30U;
        Unknown.Down = 32U;
        Unknown.Protocol = 77U;
        Unknown.ProtocolInstance = 99U;
        Unknown.Ingress = 99U;
        ASSERT_TRUE(Collector.Record(Unknown));
        Collector.Sample(10'000U, {});

        const std::array Expected{
            std::tuple{Statistics::HistoryScope::Group, "ungrouped", std::uint64_t{10U}},
            std::tuple{Statistics::HistoryScope::Group, "team", std::uint64_t{30U}},
            std::tuple{Statistics::HistoryScope::ProtocolInstance, "proxy", std::uint64_t{10U}},
            std::tuple{Statistics::HistoryScope::ProtocolInstance, "unattributed", std::uint64_t{30U}},
            std::tuple{Statistics::HistoryScope::ProtocolType, "42", std::uint64_t{10U}},
            std::tuple{Statistics::HistoryScope::ProtocolType, "77", std::uint64_t{30U}},
            std::tuple{Statistics::HistoryScope::Ingress, "entry", std::uint64_t{10U}},
            std::tuple{Statistics::HistoryScope::Ingress, "unattributed", std::uint64_t{30U}}};
        for (const auto& [Scope, Key, Bytes] : Expected)
        {
            SCOPED_TRACE(Key);
            Statistics::HistoryQuery Query;
            Query.Scope = Scope;
            Query.Key = Key;
            Query.From = 9'000U;
            Query.To = 10'000U;
            const auto Result = Collector.Query(Query, 10'000U);
            ASSERT_TRUE(Result.Available);
            ASSERT_EQ(Result.Items.size(), 1U);
            EXPECT_EQ(Result.Items[0].UpBytes, Bytes);
            EXPECT_EQ(Result.Items[0].DownBytes, Bytes + 2U);
            EXPECT_EQ(Result.Items[0].Events, 1U);
            EXPECT_EQ(Result.Items[0].Generation, 7U);
        }
    }

    /** @brief 验证网络延迟使用最新目录并分别记录 DNS 与 TCP 指标。 */
    TEST(TrafficHistory, UsesLatestCatalogForNetworkLatency)
    {
        HistGather Collector;
        Foundation::TrafficEvent Event;
        Event.Generation = Prism::GenerationId{99U};
        Event.Worker = Prism::WorkerId{1U};
        Event.Kind = Foundation::TrafficEventKind::NetworkLatency;
        Event.DurationMicroseconds = 125U;
        EXPECT_FALSE(Collector.Record(Event));

        Statistics::HistCat Catalog;
        Catalog.InstanceKey = "older";
        Catalog.Incarnation = "run";
        Catalog.Generation = 7U;
        Collector.Configure(Catalog);
        Catalog.InstanceKey = "latest";
        Catalog.Generation = 8U;
        Collector.Configure(std::move(Catalog));

        Event.NetworkStage = Foundation::NetworkLatencyStage::DnsResolution;
        ASSERT_TRUE(Collector.Record(Event));
        Event.NetworkStage = Foundation::NetworkLatencyStage::TcpConnect;
        Event.DurationMicroseconds = 250U;
        ASSERT_TRUE(Collector.Record(Event));
        Collector.Sample(10'000U, {});

        const std::array Expected{std::pair{Statistics::HistoryMetric::DnsResolution, std::uint64_t{125U}},
                                  std::pair{Statistics::HistoryMetric::TcpConnect, std::uint64_t{250U}}};
        for (const auto& [Metric, Duration] : Expected)
        {
            Statistics::HistoryQuery Query;
            Query.Scope = Statistics::HistoryScope::Process;
            Query.Key = "process";
            Query.From = 9'000U;
            Query.To = 10'000U;
            Query.Metric = Metric;
            const auto Result = Collector.Query(Query, 10'000U);
            ASSERT_TRUE(Result.Available);
            ASSERT_EQ(Result.Items.size(), 1U);
            EXPECT_EQ(Result.Items[0].InstanceKey, "latest");
            EXPECT_EQ(Result.Items[0].Generation, 0U);
            EXPECT_EQ(Result.Items[0].Latency.Count(), 1U);
            EXPECT_EQ(Result.Items[0].Latency.Maximum, Duration);
        }
    }
} // namespace
