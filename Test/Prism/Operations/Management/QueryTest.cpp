/** @file QueryTest.cpp @brief 管理面真实游标、过滤与安全配置往返契约。 */
#include <gtest/gtest.h>
#include <Prism/Application/Operations/Config.hpp>
#include <Prism/Application/Operations/Management/Detail/QueryHelp.hpp>
#include <Prism/Operations/HttpReq.hpp>
#include <Prism/Operations/Routes/Dispatch.hpp>
#include <Prism/Operations/Routes/AdminJson.hpp>
#include <atomic>
#include <string>
#include <variant>

TEST(ManagementQueryContract, CollectionCursorIsNotDiscarded)
{
    Prism::Operations::HttpReq Request;
    Request.Method = "GET";
    Request.Target = "/Operations/Groups?cursor=17&limit=2";
    std::atomic<std::uint64_t> Next{1};
    const auto Route = Prism::Operations::RouteDispatch::BuildRoute(Request, Next);
    ASSERT_TRUE(Route.has_value());
    const auto* Query = std::get_if<Prism::Operations::Query>(&*Route);
    ASSERT_NE(Query, nullptr);
    const auto* Management = std::get_if<Prism::Operations::ManagementQuery>(&Query->Value);
    ASSERT_NE(Management, nullptr);
    const auto* Groups = std::get_if<Prism::Operations::GroupsRead>(&Management->Value);
    ASSERT_NE(Groups, nullptr);
    EXPECT_EQ(Groups->Page.Cursor, 17U);
    EXPECT_EQ(Groups->Page.Limit, 2U);
}

TEST(ManagementQueryContract, TcpIngressReportsItsOwnConfiguredCandidate)
{
    Prism::Application::Configuration::PrismCfg Configuration;
    Configuration.Protocols.push_back({"http-id", "http", "http"});
    Configuration.Protocols.push_back({"socks-id", "socks5", "socks5"});
    Configuration.ProtocolBindings.push_back({"http-binding", "http-id"});
    Configuration.ProtocolBindings.push_back({"socks-binding", "socks-id"});
    Prism::Application::Configuration::ListenerEndpoint First;
    First.Id = "first";
    First.Recognition.ConfiguredCandidate = 1;
    auto Second = First;
    Second.Id = "second";
    Second.Recognition.ConfiguredCandidate = 2;
    std::vector<Prism::Operations::IngressSnapshot> Values;
    const Prism::Application::OperationsManagementQueries::IngressSnapshotBuilder Builder{Configuration,
                                                                                          Values};
    const Prism::Application::OperationsManagementQueries::IngressTransportSnapshot Runtime{
        "tcp", false, std::nullopt, std::nullopt};
    Builder.AppendOne(First, Runtime);
    Builder.AppendOne(Second, Runtime);
    ASSERT_EQ(Values.size(), 2U);
    EXPECT_EQ(Values[0].Protocols, (std::vector<std::string>{"http"}));
    EXPECT_EQ(Values[1].Protocols, (std::vector<std::string>{"socks5"}));
}

TEST(ManagementQueryContract, ConfiguredListenerKeepsOnlySameCarrierRoutes)
{
    Prism::Composition::Recognition::RecognitionDefinition Definition;
    for (const auto Id : {1U, 2U, 3U})
    {
        Prism::Composition::Recognition::CandidateDefinition Candidate;
        Candidate.Id = static_cast<Prism::Recognition::CandidateId>(Id);
        Candidate.Scheme = "native";
        if (Id == 3U)
        {
            Candidate.CarrierId = "different";
        }
        else
        {
            Candidate.CarrierId = "shared";
        }
        Definition.Candidates.push_back(std::move(Candidate));
        Definition.Routes.emplace_back("host" + std::to_string(Id) + ".example", Id);
    }
    Definition.DefaultCandidate = 1;
    Prism::Application::Configuration::ListenerEndpoint Endpoint;
    Endpoint.Recognition.ConfiguredCandidate = 2;
    ASSERT_TRUE(Prism::Application::ProtocolProfile::ApplyListenerRecognition(Definition, Endpoint, 0));
    ASSERT_EQ(Definition.Candidates.size(), 2U);
    EXPECT_EQ(Definition.Candidates[0].Id, 2U);
    EXPECT_EQ(Definition.Candidates[1].Id, 1U);
    ASSERT_EQ(Definition.Routes.size(), 2U);
    EXPECT_EQ(Definition.DefaultCandidate, 1U);
}

TEST(ManagementQueryContract, TraceRetainsIndependentWorkerCursors)
{
    Prism::Operations::HttpReq Request;
    Request.Method = "GET";
    Request.Target = "/Operations/Processes/1/Sessions/9/Trace?cursor=1:7,2:11&limit=3";
    std::atomic<std::uint64_t> Next{1};
    const auto Route = Prism::Operations::RouteDispatch::BuildRoute(Request, Next);
    ASSERT_TRUE(Route.has_value());
    const auto* Query = std::get_if<Prism::Operations::Query>(&*Route);
    ASSERT_NE(Query, nullptr);
    const auto* Management = std::get_if<Prism::Operations::ManagementQuery>(&Query->Value);
    ASSERT_NE(Management, nullptr);
    const auto* Trace = std::get_if<Prism::Operations::SessionTraceRead>(&Management->Value);
    ASSERT_NE(Trace, nullptr);
    ASSERT_EQ(Trace->Cursors.size(), 2U);
    EXPECT_EQ(Trace->Cursors[0].Sequence, 7U);
    EXPECT_EQ(Trace->Cursors[1].Sequence, 11U);
}

TEST(ManagementQueryContract, EventsAcceptProcessAndSeverityTogether)
{
    Prism::Operations::HttpReq Request;
    Request.Method = "GET";
    Request.Target = "/Operations/Events?process_id=5&severity=warning";
    std::atomic<std::uint64_t> Next{1};
    const auto Route = Prism::Operations::RouteDispatch::BuildRoute(Request, Next);
    ASSERT_TRUE(Route.has_value());
    const auto* Query = std::get_if<Prism::Operations::Query>(&*Route);
    ASSERT_NE(Query, nullptr);
    const auto* Management = std::get_if<Prism::Operations::ManagementQuery>(&Query->Value);
    ASSERT_NE(Management, nullptr);
    const auto* Events = std::get_if<Prism::Operations::EventsRead>(&Management->Value);
    ASSERT_NE(Events, nullptr);
    ASSERT_TRUE(Events->Process.has_value());
    EXPECT_EQ(*Events->Process, Prism::ProcessId{5});
    EXPECT_EQ(Events->Severity, Prism::Statistics::EventSeverity::Warning);
}

TEST(ManagementQueryContract, SafeConfigurationPreservesGroupMembership)
{
    Prism::Application::Configuration::PrismCfg Source;
    Source.AccountGroups.push_back({"team-a", "研发"});
    Prism::Application::Configuration::AccountConfiguration Account;
    Account.Id = "alice";
    Account.GroupId = "team-a";
    Account.Credential = "must-never-appear";
    Source.Accounts.push_back(std::move(Account));
    const auto Serialized = Prism::Application::OperationsConfiguration::SerializePublicConfiguration(Source);
    ASSERT_TRUE(Serialized.has_value());
    EXPECT_NE(Serialized->find("\"AccountGroups\""), std::string::npos);
    EXPECT_NE(Serialized->find("\"GroupId\":\"team-a\""), std::string::npos);
    EXPECT_EQ(Serialized->find("must-never-appear"), std::string::npos);
}

TEST(ManagementQueryContract, OverviewSerializesRealSampleInterval)
{
    Prism::Operations::OverviewSnapshot Snapshot;
    Snapshot.SampleIntervalMilliseconds = 1000U;
    Prism::Operations::HttpDetail::JsonWriter Writer(65536U);
    EXPECT_TRUE(Prism::Operations::HttpDetail::AppendOverview(Writer, Snapshot));
    EXPECT_NE(std::move(Writer).Take().find("\"sample_interval_ms\":\"1000\""), std::string::npos);
}
