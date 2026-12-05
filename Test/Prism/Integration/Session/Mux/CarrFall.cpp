/** @file CarrFall.cpp @brief 配置化 WebSocket carrier 的显式 fallback policy。 */
#include <TestSupport/Fixtures/RecogWire.hpp>
#include <TestSupport/Fixtures/StreamFact.hpp>
#include <TestSupport/Prism/GenPublish.hpp>

#include <Prism/Application/AcctCat.hpp>
#include <Prism/Application/Startup/Detail/Acceptors.hpp>
#include <Prism/Application/Startup/Detail/Generation.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Contract/Services/Datagram.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/this_coro.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Provider = Prism::Composition::Provider;
    namespace Application = Prism::Application;

    auto MakeUnavailableMuxServices()
        -> Prism::Contract::StreamServices
    {
        Prism::Contract::StreamServices Services;
        Services.Egress = Prism::Testing::UnavailableEgress();
        Services.Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 8});
        return Services;
    }

    /** @brief 记录承载回落候选、提交和退休结果。 */
    struct FallbackOutcome final
    {
        bool CandidateCount{false};
        bool Fallback{false};
        bool CandidateValid{false};
        bool HasCommit{false};
        bool Structural{false};
        bool Drained{false};
        bool Retired{false};
        std::string Failure;
        std::exception_ptr Exception;
    };

    /** @brief 持有回落测试的配置代际、账户目录和发布者。 */
    struct ConfiguredFallbackGeneration final
    {
        Prism::Application::Configuration::SharedConfigurationGeneration Generation;
        Application::AcctCat Accounts;
        std::shared_ptr<Prism::Runtime::GenPublish> Publication;
    };

    /**
     * @brief 在尚无失败文本时记录场景失败。
     * @param[in,out] Outcome 保存场景结果的位置。
     * @param Message 按值接收的失败文本。
     */
    auto SetFailure(FallbackOutcome& Outcome, std::string Message)
        -> void
    {
        if (Outcome.Failure.empty()) Outcome.Failure = std::move(Message);
    }

    /**
     * @brief 提取场景异常的诊断文本。
     * @param Exception 待检查的异常，可为空。
     * @return 无异常时返回空字符串，标准异常返回其消息，其他异常返回固定文本。
     */
    auto ExceptionMessage(const std::exception_ptr& Exception)
        -> std::string
    {
        if (!Exception) return {};
        try
        {
            std::rethrow_exception(Exception);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "unknown exception";
        }
    }

    /**
     * @brief 检查显式 WebSocket fallback 与 TLS ClientHello 结构匹配。
     * @param Generation 非空配置代次。
     * @param Accounts 已发布的账户目录。
     * @param Bound 已绑定的 provider catalog。
     * @return 候选匹配观察结果；配置构造失败时携带失败文本。
     */
    auto InspectFallbackCandidate(
        const Prism::Application::Configuration::SharedConfigurationGeneration& Generation,
        const Application::AcctCat& Accounts,
        Provider::BoundCat& Bound)
        -> FallbackOutcome
    {
        FallbackOutcome Outcome;
        auto NativeTls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
        Application::ProtocolProfile::ProtocolFactoryContext Context{
            Generation->Configuration(), *Generation, Accounts,
            std::move(NativeTls), {}, &Bound, {},
            {.Egress = Prism::Testing::UnavailableEgress()}};
        const auto Profiles = Application::ProtocolProfile::MakeTcpProfiles(Context);
        if (!Profiles)
        {
            SetFailure(Outcome, Profiles.error().Path + ": " + Profiles.error().Message);
            return Outcome;
        }
        if ((*Profiles)->Entries.size() != 1U)
        {
            SetFailure(Outcome, "configured listener did not publish exactly one profile");
            return Outcome;
        }
        const auto& Profile = (*Profiles)->Entries.begin()->second;
        Outcome.CandidateCount = Profile.Profile && Profile.Profile->CandidateCount() == 1U;
        if (!Profile.Profile || !Outcome.CandidateCount) return Outcome;

        const auto CandidateId = Profile.Profile->CandidateIdAt(0);
        Outcome.Fallback = Profile.Profile->FallbackCandidates().Test(CandidateId);
        const auto Candidate = Profile.Profile->FindCandidate(CandidateId);
        Outcome.CandidateValid = Candidate.IsValid();
        Outcome.HasCommit = Candidate.HasCommit();
        if (!Outcome.CandidateValid) return Outcome;

        auto Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Prism::Recognition::ProbeBuf Buffer(4096, std::move(Bytes));
        const auto Hello = Prism::Testing::RecognitionWire::MakeTlsClientHello(
            "wrong.example.com");
        const auto Seeded = Buffer.Seed(Hello);
        Outcome.Structural = Seeded &&
            Candidate.Inspect(Buffer.Snapshot()) == Prism::Recognition::MatchState::Structural;
        return Outcome;
    }

    /**
     * @brief 以显式 WebSocket carrier 构造配置代次和账户准入状态。
     * @return 成功时返回代次、账户及发布状态；配置或发布失败时返回错误文本。
     */
    auto BuildFallbackGeneration()
        -> std::expected<ConfiguredFallbackGeneration, std::string>
    {
        const auto Root = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        const auto Phase = Application::Startup::GenerationPhase::Build({
            Root / "Test/TestSupport/Prism/ConfiguredMux/socks5.json", {}});
        if (!Phase)
        {
            return std::unexpected(Phase.error().Path + ": " + Phase.error().Message);
        }

        auto Configuration = Phase->Generation->Configuration();
        Prism::Contract::CarrConfig Carrier;
        Carrier.Id = "carrier-ws-fallback";
        Carrier.Name = "websocket-fallback";
        Carrier.Builtin = "ws";
        Carrier.Match.ServerNames = {"edge.example.com"};
        Carrier.Match.Fallback = true;
        Carrier.Options = Prism::Contract::WebSocketOptions{"/ws", "edge.example.com"};
        Configuration.Carriers.push_back(std::move(Carrier));
        if (Configuration.ProtocolBindings.empty())
        {
            return std::unexpected("configured protocol binding is missing");
        }
        Configuration.ProtocolBindings.front().CarrierId = "carrier-ws-fallback";
        Configuration.ProtocolBindings.front().Recognition.Pattern.clear();
        Configuration.ProtocolBindings.front().Recognition.Fallback = false;

        const auto Generation = Prism::Application::Configuration::GenBuilder::Build({
            .Configuration = std::move(Configuration),
            .Builtins = Phase->Generation->Builtins(),
            .AvailableCapabilities = Phase->Generation->Capabilities(),
            .Generation = Prism::GenerationId{Phase->Generation->Id().Value() + 1U}});
        if (!Generation)
        {
            return std::unexpected(Generation.error().Path + ": " + Generation.error().Message);
        }

        auto CarrierPhase = *Phase;
        CarrierPhase.Generation = *Generation;
        const auto Accounts = Application::Startup::GenerationPhase::BuildAccounts(CarrierPhase);
        if (!Accounts)
        {
            return std::unexpected(Accounts.error().Path + ": " + Accounts.error().Message);
        }
        auto PublishedAccounts = Prism::Testing::PublishConfiguredAccountCatalog(
            CarrierPhase.Accounts, *Generation);
        if (!PublishedAccounts)
        {
            return std::unexpected("configured account publication failed");
        }
        return ConfiguredFallbackGeneration{
            *Generation, std::move(CarrierPhase.Accounts), std::move(*PublishedAccounts)};
    }

    /**
     * @brief 构造显式 WebSocket fallback profile 并尝试排空已绑定的 catalog。
     * @return 场景结束后返回观察结果；未捕获的异常向调用方传播。
     */
    auto RunExplicitWebsocketFallback()
        -> Net::awaitable<FallbackOutcome>
    {
        FallbackOutcome Outcome;
        const auto Executor = co_await Net::this_coro::executor;
        const auto Setup = BuildFallbackGeneration();
        if (!Setup)
        {
            SetFailure(Outcome, Setup.error());
            co_return Outcome;
        }

        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        Provider::ConfigurationInput Input{
            Setup->Generation, UseState, Setup->Generation->Configuration().Protocols,
            Setup->Generation->Configuration().ProtocolBindings, {}};
        const auto& Protocols = Setup->Generation->Configuration().Protocols;
        if (Protocols.empty())
        {
            SetFailure(Outcome, "configured protocol list is empty");
            co_return Outcome;
        }
        const auto ProtocolId = Protocols.front().Id;
        const auto* Authentication = Setup->Accounts.Find(ProtocolId);
        if (!Authentication)
        {
            SetFailure(Outcome, "configured account services are missing");
            co_return Outcome;
        }
        Input.Authentication.emplace(ProtocolId, *Authentication);
        Provider::BindingServices Services{.Executor = Executor,
            .Streams = MakeUnavailableMuxServices()};
        auto Prepared = Provider::Compile(std::move(Input), std::move(Services));
        if (!Prepared)
        {
            SetFailure(Outcome, Prepared.error().Instance + ": " + Prepared.error().Path);
            co_return Outcome;
        }
        auto Frozen = Prepared->Freeze();
        if (!Frozen)
        {
            SetFailure(Outcome, Frozen.error().Instance + ": " + Frozen.error().Path);
            co_return Outcome;
        }
        auto Bound = Frozen->Bind({});
        if (!Bound)
        {
            SetFailure(Outcome, Bound.error().Instance + ": " + Bound.error().Path);
            co_return Outcome;
        }

        try
        {
            Outcome = InspectFallbackCandidate(Setup->Generation, Setup->Accounts, *Bound);
        }
        catch (...)
        {
            Outcome.Exception = std::current_exception();
        }

        Bound->Close();
        try
        {
            const auto Drained = co_await Bound->Drain();
            Outcome.Drained = static_cast<bool>(Drained);
            if (!Drained)
            {
                SetFailure(Outcome, "BoundCatalog drain failed: " +
                    Prism::Fault::ToNative(Drained.error()).message());
            }
        }
        catch (...)
        {
            if (!Outcome.Exception) Outcome.Exception = std::current_exception();
        }

        try
        {
            Outcome.Retired = Bound->PhysicalRetirement().Complete();
        }
        catch (...)
        {
            if (!Outcome.Exception) Outcome.Exception = std::current_exception();
        }
        if (!Outcome.Retired)
        {
            SetFailure(Outcome, "BoundCatalog did not physically retire");
        }
        co_return Outcome;
    }

    /**
     * @brief 驱动 fallback 场景并收集协程结果。
     * @return 完成结果；协程异常或未交付结果时返回相应失败状态。
     */
    auto RunFallbackScenario()
        -> FallbackOutcome
    {
        Net::io_context Io;
        std::optional<FallbackOutcome> Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunExplicitWebsocketFallback(),
            [&Outcome, &Exception](std::exception_ptr Error, FallbackOutcome Result)
            {
                Exception = std::move(Error);
                if (!Exception) Outcome.emplace(std::move(Result));
            });
        Io.run();
        if (Exception)
        {
            FallbackOutcome Failed;
            Failed.Exception = std::move(Exception);
            return Failed;
        }
        if (!Outcome)
        {
            FallbackOutcome Failed;
            Failed.Failure = "fallback scenario did not complete";
            return Failed;
        }
        return std::move(*Outcome);
    }
}

TEST(ConfiguredMuxCarrierFallback, ExplicitWebsocketCarrierFallbackReachesCompiledTlsPolicy)
{
    const auto Outcome = RunFallbackScenario();
    ASSERT_TRUE(Outcome.Failure.empty()) << Outcome.Failure;
    ASSERT_FALSE(Outcome.Exception) << ExceptionMessage(Outcome.Exception);
    EXPECT_TRUE(Outcome.CandidateCount);
    EXPECT_TRUE(Outcome.Fallback);
    EXPECT_TRUE(Outcome.CandidateValid);
    EXPECT_TRUE(Outcome.HasCommit);
    EXPECT_TRUE(Outcome.Structural);
    EXPECT_TRUE(Outcome.Drained);
    EXPECT_TRUE(Outcome.Retired);
}
