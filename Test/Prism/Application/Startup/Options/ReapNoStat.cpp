/** @file ReapNoStat.cpp @brief 无统计时维护周期的连续代次退休。 */
#include <Prism/Application/Composition/Provider/Catalog.hpp>
#include <Prism/Application/Configuration/Model/GenerationBuilder.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <boost/asio/co_spawn.hpp>

#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <utility>

#include "../Shutdown/StartHelp.hpp"

namespace
{
    using Runtime = Prism::Application::App::AppState;
    using Snapshot = Prism::Application::SharedRuntimeGenerationSnapshot;

    [[nodiscard]] auto MakeRetiredSnapshot(
        Prism::Application::Configuration::SharedConfigurationGeneration Generation,
        std::shared_ptr<Prism::Foundation::GenerationUseState> Use)
        -> Snapshot
    {
        Prism::Application::RuntimeGenerationServices Services;
        Services.Providers = std::make_shared<Prism::Composition::Provider::BoundCatalog>();
        Services.UseState = std::move(Use);
        return std::make_shared<Prism::Application::RunGenSnap>(std::move(Generation),
            Prism::Application::AccountCatalog{}, std::move(Services));
    }

    /** @brief 持有代次退休测试的运行时、快照、租约与观察结果。 */
    struct ReaperProbe final
    {
        std::shared_ptr<Runtime> State;
        Snapshot First;
        Snapshot Second;
        std::optional<Prism::Foundation::GenerationUseLease> Lease;
        bool WaitFailed{false};
        bool PreservedWhilePinned{false};
        bool FirstRetired{false};
        bool SecondRetired{false};
    };

    [[nodiscard]] auto TickReaper(std::shared_ptr<Runtime> State)
        -> Net::awaitable<bool>
    {
        Prism::Application::Shutdown::OnMemoryMaintenance(State, {});
        const auto Result = co_await Prism::Application::Shutdown::GenerationRetirement::WaitForReaper(State,
            std::chrono::steady_clock::now() + std::chrono::seconds{2});
        co_return Result.has_value();
    }

    auto ExerciseReaper(std::shared_ptr<ReaperProbe> Probe)
        -> Net::awaitable<void>
    {
        Probe->State->RetiredGenerationSnapshots.push_back(Probe->First);
        if (!co_await TickReaper(Probe->State))
            Probe->WaitFailed = true;
        Probe->PreservedWhilePinned = Probe->State->RetiredGenerationSnapshots.size() == 1U &&
            !Probe->First->PhysicalRetirementComplete();
        Probe->Lease.reset();
        if (!co_await TickReaper(Probe->State))
            Probe->WaitFailed = true;
        Probe->FirstRetired =
            Probe->State->RetiredGenerationSnapshots.empty() && Probe->First->PhysicalRetirementComplete();
        Probe->State->RetiredGenerationSnapshots.push_back(Probe->Second);
        if (!co_await TickReaper(Probe->State))
            Probe->WaitFailed = true;
        Probe->SecondRetired =
            Probe->State->RetiredGenerationSnapshots.empty() && Probe->Second->PhysicalRetirementComplete();
        (void)Probe->State->MemoryMaintenanceTimer.cancel();
    }
} // namespace

TEST(PrismApplicationShutdown, MaintenanceRetiresConsecutiveGenerationsWithoutStatistics)
{
    TemporaryConfiguration Config(FindFreePort(), ConfigurationShape{.StatisticsEnabled = false});
    const auto Phase = Prism::Application::Startup::GenerationPhase::Build({Config.Path(), {}});
    ASSERT_TRUE(Phase);
    EXPECT_FALSE(Phase->Generation->Configuration().Statistics.Enabled);
    Prism::Application::Configuration::GenerationBuildOptions NextOptions;
    NextOptions.Configuration = Phase->Generation->Configuration();
    NextOptions.Builtins = Phase->Generation->Builtins();
    NextOptions.AvailableCapabilities = Phase->Generation->Capabilities();
    NextOptions.Generation = Prism::GenerationId{2};
    const auto Next = Prism::Application::Configuration::GenBuilder::Build(std::move(NextOptions));
    ASSERT_TRUE(Next);
    auto State = std::make_shared<Runtime>(
        Runtime::Options{1, Phase->Generation->Id(), Prism::Network::Dns::Config{}});
    State->Process.reset();
    State->Phase.store(Prism::Application::RuntimePhase::Ready, std::memory_order_release);
    auto FirstUse = std::make_shared<Prism::Foundation::GenerationUseState>();
    auto Lease = FirstUse->Acquire();
    ASSERT_TRUE(Lease);
    auto SecondUse = std::make_shared<Prism::Foundation::GenerationUseState>();
    auto Probe = std::make_shared<ReaperProbe>();
    Probe->State = State;
    Probe->First = MakeRetiredSnapshot(Phase->Generation, FirstUse);
    Probe->Second = MakeRetiredSnapshot(*Next, SecondUse);
    Probe->Lease.emplace(std::move(*Lease));
    std::exception_ptr Failure;
    Net::co_spawn(State->Io, ExerciseReaper(Probe),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    State->Io.run();

    EXPECT_FALSE(Failure);
    EXPECT_FALSE(Probe->WaitFailed);
    EXPECT_FALSE(State->Traffic);
    EXPECT_EQ(Probe->First->Id(), Prism::GenerationId{1});
    EXPECT_EQ(Probe->Second->Id(), Prism::GenerationId{2});
    EXPECT_TRUE(Probe->PreservedWhilePinned);
    EXPECT_TRUE(Probe->FirstRetired);
    EXPECT_TRUE(Probe->SecondRetired);
    EXPECT_FALSE(FirstUse->AdmissionOpen());
    EXPECT_FALSE(SecondUse->AdmissionOpen());
    EXPECT_FALSE(State->GenerationReaperRunning.load(std::memory_order_acquire));
    EXPECT_EQ(State->ObservationFailures.load(std::memory_order_relaxed), 0U);
}

TEST(PrismApplicationShutdown, WorkerFatalSchedulesShutdownWithoutStatistics)
{
    auto State =
        std::make_shared<Runtime>(Runtime::Options{1, Prism::GenerationId{1}, Prism::Network::Dns::Config{}});
    State->Process.reset();
    State->Phase.store(Prism::Application::RuntimePhase::Ready, std::memory_order_release);
    State->WorkerFatal.store(true, std::memory_order_release);
    EXPECT_FALSE(State->Traffic);
    Prism::Application::Shutdown::OnMemoryMaintenance(State, {});
    State->Io.run();
    const auto Outcome = Prism::Application::Shutdown::ReadPublishedShutdownOutcome(State);
    EXPECT_FALSE(Outcome);
    if (!Outcome)
        EXPECT_EQ(Outcome.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_TRUE(State->StopCompleted.load(std::memory_order_acquire));
    EXPECT_EQ(State->ExitCode, 1);
    Prism::Application::Shutdown::FinalizeRuntimeResources(State);
    EXPECT_TRUE(State->ResourcesFinalized.load(std::memory_order_acquire));
}
