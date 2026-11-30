/**
 * @file CandidateHeaderTest.cpp
 * @brief Candidate model/helper 头文件的独立包含与选择合同测试。
 */

#include <gtest/gtest.h>

#include <utility>

#include <Prism/Composition/Recognition/Detail/CandidateFactory.hpp>
#include <Prism/Composition/Recognition/CandidateModel.hpp>
#include <Prism/Composition/Recognition/TlsCandidateFactory.hpp>
#include <Prism/Composition/Recognition/TlsCandidateModel.hpp>
#include <Prism/Composition/Recognition/TlsCarrierHelpers.hpp>
#include <Prism/Composition/Recognition/Detail/Helpers.hpp>

namespace
{

    namespace Composition = Prism::Composition::Recognition;
    namespace Core = Prism::Recognition;

} // namespace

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

TEST(CandidateHeaderContract, TlsSelectionRequiresConfiguredSniAndAlpn)
{
    const auto Binding = Composition::TlsCandidateFactory::Make(
        Composition::TlsCandidateOptions{
            .Id = 18,
            .Name = "edge",
            .Scheme = "native",
            .ServerNames = {"edge.example"},
            .Alpn = {"h2"}},
        [](Core::CarrierAcceptInput Input)
            -> boost::asio::awaitable<Prism::Recognition::CarrierAcceptResult>
    {
        Prism::Recognition::CarrierAcceptResult Result;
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

    Composition::detail::UpdateVmessTrial(
        State, {Core::MatchState::Authenticated, Prism::Vmess::Command::Tcp, std::nullopt});
    Composition::detail::UpdateVmessTrial(State, {Core::MatchState::NeedMore, std::nullopt, 70U});
    EXPECT_EQ(State.State, Core::MatchState::Authenticated);
    ASSERT_TRUE(State.Command);
    EXPECT_EQ(*State.Command, Prism::Vmess::Command::Tcp);
    EXPECT_FALSE(State.RequiredBytes);
}
