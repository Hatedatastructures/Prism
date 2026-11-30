/** @file DependenciesTest.cpp @brief 会话共享依赖的生命周期契约。 */
#include "LifecycleSupport.hpp"

namespace
{
    struct SharedDependencyState final
    {
        std::weak_ptr<const Prism::Recognition::Profile> WeakProfile;
        std::weak_ptr<Prism::Contract::StreamFactory> WeakFactory;
        std::weak_ptr<Prism::Middleware::Context::PadConfig> WeakPad;
        std::weak_ptr<OwnedTrafficSink> WeakTraffic;
    };

    auto BuildSharedDependencySession(const std::shared_ptr<SharedDependencyState>& State)
        -> std::unique_ptr<Prism::Runtime::Session>
    {
        auto Services = std::make_shared<Prism::Runtime::SessionServices>();
        Prism::Recognition::CandidateSpec Candidate;
        Candidate.Id = 1;
        Candidate.Name = "owned-profile";
        Candidate.Protocol = Prism::Contract::ProtocolType::Socks5;
        Candidate.MinimumBytes = 1;
        Candidate.Inspect = [](const Prism::Recognition::ProbeSnapshot&)
        { return Prism::Recognition::MatchState::Structural; };
        Candidate.Commit =
            [](Prism::Recognition::CommitContext Context) -> Net::awaitable<Prism::Recognition::CommitResult>
        {
            Prism::Recognition::CommitResult Result;
            Result.Candidate = Context.Candidate;
            Result.Transport = std::move(Context.Inbound);
            Result.Status = Prism::Recognition::RecognitionStatus::Accepted;
            co_return Result;
        };
        Prism::Recognition::ProfileSpec Spec;
        Spec.ConfiguredCandidate = Candidate.Id;
        Spec.Candidates.push_back(std::move(Candidate));
        const auto Built = Prism::Recognition::Profile::Compile(std::move(Spec));
        EXPECT_TRUE(Built) << (Built ? "" : Prism::Recognition::ToStringView(Built.error()));
        auto Profile = Built ? *Built : Prism::Recognition::SharedProfile{};
        auto Factory = std::make_shared<Prism::Testing::StreamFactory>(
            [](Prism::Contract::StreamAcceptInput) -> Net::awaitable<Prism::Contract::AcceptOutcome>
            {
                co_return std::unexpected(
                    Prism::Contract::FailureFromProtocolError(Prism::Error::Unsupported));
            });
        auto Pad = std::make_shared<Prism::Middleware::Context::PadConfig>();
        auto Traffic = std::make_shared<OwnedTrafficSink>();
        State->WeakProfile = Profile;
        State->WeakFactory = Factory;
        State->WeakPad = Pad;
        State->WeakTraffic = Traffic;
        Services->Profile = std::move(Profile);
        Services->ResolveCandidate = [Factory = std::move(Factory)](Prism::Recognition::CandidateId)
            -> std::shared_ptr<Prism::Contract::StreamFactory> { return Factory; };
        Services->Pad = std::move(Pad);
        Services->Traffic = std::move(Traffic);
        Prism::Runtime::SessionOptions Options;
        Options.Services = std::move(Services);
        return std::make_unique<Prism::Runtime::Session>(std::move(Options));
    }

} // namespace

TEST(SessionServicesLifecycle, SharedDependenciesOutliveCallerScope)
{
    auto State = std::make_shared<SharedDependencyState>();
    auto Session = BuildSharedDependencySession(State);

    EXPECT_FALSE(State->WeakProfile.expired());
    EXPECT_FALSE(State->WeakFactory.expired());
    EXPECT_FALSE(State->WeakPad.expired());
    EXPECT_FALSE(State->WeakTraffic.expired());
    Session.reset();
    EXPECT_TRUE(State->WeakProfile.expired());
    EXPECT_TRUE(State->WeakFactory.expired());
    EXPECT_TRUE(State->WeakPad.expired());
    EXPECT_TRUE(State->WeakTraffic.expired());
}
