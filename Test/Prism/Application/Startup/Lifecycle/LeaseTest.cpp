/** @file LeaseTest.cpp @brief 生产 session 工厂复用 listener 的同代预约。 */
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Startup/Prep/BoundServices.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>

#include <boost/asio/io_context.hpp>

#include <memory>
#include <utility>

#include "../Shutdown/StartHelp.hpp"

TEST(PrismApplicationListener, SessionFactoryDoesNotAcquireAnotherGenerationLease)
{
    TemporaryConfiguration Configuration(FindFreePort());
    const auto Phase = Prism::Application::Startup::GenerationPhase::Build({Configuration.Path(), {}});
    ASSERT_TRUE(Phase);
    Prism::Recognition::CandidateSpec Candidate;
    Candidate.Id = 1;
    Candidate.Name = "test";
    Candidate.Protocol = Prism::Contract::ProtocolType::Http;
    Candidate.Inspect = [](const Prism::Recognition::ProbeSnapshot&)
    { return Prism::Recognition::MatchState::Structural; };
    Candidate.Commit = [](Prism::Recognition::CommitContext Context)
        -> boost::asio::awaitable<Prism::Recognition::CommitResult>
    {
        Prism::Recognition::CommitResult Result;
        Result.Candidate = Context.Candidate;
        Result.Transport = std::move(Context.Inbound);
        Result.Status = Prism::Recognition::RecognitionStatus::Accepted;
        co_return Result;
    };
    Prism::Recognition::ProfileSpec Spec;
    Spec.ConfiguredCandidate = 1;
    Spec.Candidates.push_back(std::move(Candidate));
    const auto Profile = Prism::Recognition::Profile::Compile(std::move(Spec));
    ASSERT_TRUE(Profile);

    auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
    auto Profiles = std::make_shared<Prism::Runtime::ListenerRecognitionCatalog>();
    Profiles->Entries.emplace("listener",
        Prism::Runtime::ListenerRecognitionBinding{*Profile, [](Prism::Recognition::CandidateId)
            { return std::shared_ptr<Prism::Contract::StreamFactory>{}; }});
    Prism::Application::RuntimeGenerationServices Services;
    Services.UseState = UseState;
    Services.WorkerSessions.emplace_back();
    Services.WorkerSessions.front().ListenerProfiles = Profiles;
    Services.WorkerSessions.front().GenerationUseState = UseState;
    const auto Snapshot = std::make_shared<Prism::Application::RunGenSnap>(Phase->Generation, Phase->Accounts,
        std::move(Services));
    boost::asio::io_context Io;
    auto Inbound = std::make_shared<Prism::MockTrans>(Io.get_executor());
    const auto Factory = Prism::Application::BoundaryStartup::MakeSessionFactory("listener");
    {
        auto Lease = Prism::Application::BoundaryStartup::AcquireListenerGenerationUse(Snapshot);
        ASSERT_TRUE(Lease);
        ASSERT_EQ(UseState->Outstanding(), 1U);
        EXPECT_FALSE(UseState->CloseAdmissionIfUnused());
        const auto InvalidWorker = Factory({Inbound, Prism::WorkerId{2}, "test", Snapshot, true});
        ASSERT_FALSE(InvalidWorker);
        EXPECT_EQ(InvalidWorker.error().Code, Prism::Fault::Code::InvalidArgument);
        auto Session = Factory({Inbound, Prism::WorkerId{1}, "test", Snapshot, true});
        ASSERT_TRUE(Session);
        EXPECT_EQ(UseState->Outstanding(), 1U);
        Session->reset();
        EXPECT_EQ(UseState->Outstanding(), 1U);
    }
    EXPECT_EQ(UseState->Outstanding(), 0U);
    EXPECT_TRUE(UseState->CloseAdmissionIfUnused());
    EXPECT_FALSE(Prism::Application::BoundaryStartup::AcquireListenerGenerationUse(Snapshot));
}
