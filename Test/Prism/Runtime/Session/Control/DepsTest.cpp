/** @file DepsTest.cpp @brief 会话共享依赖的生命周期契约。 */
#include <string_view>

#include "LifeHelp.hpp"

namespace
{
    /** @brief 用弱引用观察会话共享依赖的生命周期。 */
    struct SharedDependencyState final
    {
        /** @brief 观察识别配置存活期的弱引用。 */
        std::weak_ptr<const Prism::Recognition::Profile> WeakProfile;
        /** @brief 观察流工厂存活期的弱引用。 */
        std::weak_ptr<Prism::Contract::StreamFactory> WeakFactory;
        /** @brief 观察字节池存活期的弱引用。 */
        std::weak_ptr<Prism::Memory::BytePool> WeakBytes;
        /** @brief 观察流量接收器存活期的弱引用。 */
        std::weak_ptr<OwnedTrafficSink> WeakTraffic;
    };

    /**
     * @brief 构造持有共享服务的测试会话，并记录依赖的弱引用。
     * @param State 非空结果对象，调用期间写入弱引用。
     * @return 持有服务集合的会话；配置编译失败时记录测试失败。
     */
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
        std::string_view BuiltExplanation;
        if (Built)
        {
            BuiltExplanation = "";
        }
        else
        {
            BuiltExplanation = Prism::Recognition::ToStringView(Built.error());
        }
        EXPECT_TRUE(Built) << BuiltExplanation;
        Prism::Recognition::SharedProfile Profile;
        if (Built)
        {
            Profile = *Built;
        }
        auto Factory = std::make_shared<Prism::Testing::StreamFact>(
            [](Prism::Contract::StreamAcceptInput) -> Net::awaitable<Prism::Contract::AcceptOutcome>
            {
                co_return std::unexpected(
                    Prism::Contract::FailureFromProtocolError(Prism::Error::Unsupported));
            });
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8U});
        auto Traffic = std::make_shared<OwnedTrafficSink>();
        State->WeakProfile = Profile;
        State->WeakFactory = Factory;
        State->WeakBytes = Bytes;
        State->WeakTraffic = Traffic;
        Services->Profile = std::move(Profile);
        Services->ResolveCandidate = [Factory = std::move(Factory)](Prism::Recognition::CandidateId)
            -> std::shared_ptr<Prism::Contract::StreamFactory> { return Factory; };
        Services->Bytes = std::move(Bytes);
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
    EXPECT_FALSE(State->WeakBytes.expired());
    EXPECT_FALSE(State->WeakTraffic.expired());
    Session.reset();
    EXPECT_TRUE(State->WeakProfile.expired());
    EXPECT_TRUE(State->WeakFactory.expired());
    EXPECT_TRUE(State->WeakBytes.expired());
    EXPECT_TRUE(State->WeakTraffic.expired());
}
