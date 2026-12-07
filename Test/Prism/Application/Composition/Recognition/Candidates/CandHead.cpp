/**
 * @file CandHead.cpp
 * @brief Candidate model/helper 头文件的独立包含与选择合同测试。
 */

#include <Prism/Application/Composition/Recognition/CandidateModel.hpp>
#include <Prism/Application/Composition/Recognition/Detail/CandidatePrepare.hpp>
#include <Prism/Application/Composition/Recognition/Detail/TlsProbe.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsAdmission.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsModel.hpp>

#include <gtest/gtest.h>

#include <utility>

namespace
{

    namespace Composition = Prism::Composition::Recognition;
    namespace Core = Prism::Recognition;

} // namespace

/** @brief 验证候选模型保留身份、优先级、层级和回落标志。 */
TEST(CandidateHeaderContract, ModelKeepsCandidateIdentityAndPriority)
{
    const Composition::CandidateOptions Options{17, "edge", 9, 2, true};
    EXPECT_EQ(Options.Id, 17);
    EXPECT_EQ(Options.Name, "edge");
    EXPECT_EQ(Options.Priority, 9);
    EXPECT_EQ(Options.Tier, 2);
    EXPECT_TRUE(Options.Fallback);

    Composition::CandidateBinding Binding;
    Binding.Spec.Id = Options.Id;
    Binding.Spec.Name = Options.Name;
    Binding.Spec.Priority = Options.Priority;
    Binding.Spec.Tier = Options.Tier;
    Binding.Spec.Fallback = Options.Fallback;
    EXPECT_EQ(Binding.Spec.Id, Options.Id);
    EXPECT_EQ(Binding.Spec.Priority, Options.Priority);
    EXPECT_EQ(Binding.Spec.Tier, Options.Tier);
    EXPECT_TRUE(Binding.Spec.Fallback);
}

/** @brief 验证 TLS 选择要求服务端名称和 ALPN 同时匹配。 */
TEST(CandidateHeaderContract, TlsSelectionRequiresConfiguredSniAndAlpn)
{
    const auto Binding = Composition::TlsFactory::Make(Composition::TlsCandidateOptions{.Id = 18,
                                                           .Name = "edge",
                                                           .Scheme = "native",
                                                           .ServerNames = {"edge.example"},
                                                           .Alpn = {"h2"}},
        [](Core::CarrierAcceptInput Input)
            -> boost::asio::awaitable<Prism::Recognition::TransportAcceptResult>
        {
            Prism::Recognition::TransportAcceptResult Result;
            Result.Transport = std::move(Input.Inbound);
            co_return Result;
        });

    Core::ClientHelloFeatures Features;
    Features.ServerName = "edge.example";
    Features.AlpnProtocols = {"http/1.1", "h2"};
    EXPECT_EQ(Binding.Inspect(Features), Core::MatchState::Structural);

    Features.ServerName = "other.example";
    EXPECT_EQ(Binding.Inspect(Features), Core::MatchState::Rejected);

    Features.ServerName = "edge.example";
    Features.AlpnProtocols = {"http/1.1"};
    EXPECT_EQ(Binding.Inspect(Features), Core::MatchState::Rejected);
}

/** @brief 验证 VMess 待预读边界取最小值、未知边界和已认证结果的优先关系。 */
TEST(CandidateHeaderContract, VmessCredentialBoundariesKeepEarliestSafeProgress)
{
    Composition::detail::VmessRequestInspection State;
    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, 140U});
    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, 90U});
    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, 110U});
    Composition::detail::UpdateVmessTrial(State, {});
    ASSERT_EQ(State.State, Core::MatchState::NeedMore);
    ASSERT_TRUE(State.RequiredBytes);
    EXPECT_EQ(*State.RequiredBytes, 90U);

    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, std::nullopt});
    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, 80U});
    EXPECT_FALSE(State.RequiredBytes);

    Composition::detail::UpdateVmessTrial(State,
        {Core::MatchState::Authenticated, Prism::Vmess::Command::Tcp, std::nullopt});
    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, 70U});
    EXPECT_EQ(State.State, Core::MatchState::Authenticated);
    ASSERT_TRUE(State.Command);
    EXPECT_EQ(*State.Command, Prism::Vmess::Command::Tcp);
    EXPECT_FALSE(State.RequiredBytes);
}
