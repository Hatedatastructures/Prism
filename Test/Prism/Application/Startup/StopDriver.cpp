/** @file StopDriver.cpp @brief 真实启动后的正式停机重试与首因回归。 */
#include "StartHelp.hpp"
#include <Prism/Application/Account/Detail/PubPolicy.hpp>
#include <Prism/Application/Shutdown/Detail/CloseFault.hpp>
#include <Prism/Application/Shutdown/Detail/Shutdown.hpp>
#include <Prism/Application/Startup/Detail/Runtime.hpp>
#include <Prism/Application/Storage/Detail/Lifecycle.hpp>
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Contract/Ingress/CarrCatOwn.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <system_error>
#include <thread>
#include <utility>

namespace
{
    using Runtime = Prism::Application::App::AppState;
    using OwnerResult = std::expected<void, Prism::Fault::Failure>;

    /** @brief 在停机排空重试时观察并重启 worker 的测试 owner。 */
    class RestartWorkerOnRetry final : public Prism::Contract::CarrCatOwn
    {
    public:
        /**
         * @brief 创建持有运行时弱引用的测试 owner。
         * @param Value 后续排空尝试使用的运行时弱引用。
         */
        explicit RestartWorkerOnRetry(std::weak_ptr<Runtime> Value) : Runtime_(std::move(Value))
        {
        }

        /** @brief 标记此测试 owner 已接收关闭。 */
        auto Close() noexcept
            -> void override
        {
            Closed_ = true;
        }

        /** @brief 查询替身是否已退休。 @return 已退休时返回 true，否则返回 false。 */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        /**
         * @brief 检查停机状态，并在条件满足时重启 worker。
         * @return 第一次调用且已关闭时返回取消；条件不满足时返回 Blocked，成功表示线程已启动且替身已退休。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<OwnerResult> override
        {
            ++Calls;
            if (!Closed_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (Calls == 1U)
                co_return std::unexpected(Prism::Fault::Failure{
                    Prism::Fault::Code::Canceled, std::make_error_code(std::errc::operation_canceled)});
            const auto State = Runtime_.lock();
            if (!State || !State->Process || State->WorkerThreads.empty())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            auto& Workers = State->Process->Workers();
            auto* Worker = Workers.Find(Prism::WorkerId{1});
            if (!Worker || State->WorkerThreads.front().joinable())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            SawFirstWorkerFailure = Workers.IsStopping() &&
                !State->WorkerShutdownSucceeded.load(std::memory_order_acquire) &&
                Worker->Resources().Execution->Io.stopped();
            if (!SawFirstWorkerFailure)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Worker->Resources().Execution->Io.restart();
            auto* StateValue = State.get();
            State->WorkerThreads.front() =
                std::thread([StateValue, Worker] { StateValue->RunWorkerEntry(*Worker); });
            Retired_ = true;
            co_return OwnerResult{};
        }

        std::size_t Calls{0};
        bool SawFirstWorkerFailure{false};

    private:
        std::weak_ptr<Runtime> Runtime_;
        bool Closed_{false};
        bool Retired_{false};
    };
} // namespace

TEST(PrismApplicationShutdown, FullDriverRetriesWorkerAndProviderAndPreservesFirstCause)
{
    ConfigurationShape Shape;
    Shape.OperationsPort = FindFreePort();
    TemporaryConfiguration Config(FindFreePort(), Shape);
    const auto Phase = Prism::Application::Startup::GenerationPhase::Build({Config.Path(), {}});
    ASSERT_TRUE(Phase);
    ASSERT_TRUE(Phase->Accounts.Identities);
    const auto& Configuration = Phase->Generation->Configuration();
    auto State = std::make_shared<Runtime>(
        Runtime::Options{.WorkerCount = Configuration.Runtime.WorkerCount,
                         .Generation = Phase->Generation->Id(),
                         .Dns = Prism::Application::Assembly::MakeDnsConfig(Configuration.Dns)});
    ASSERT_TRUE(
        Phase->Accounts.Identities->RuntimeRegistry()->AttachAdmissionAuthority(State->GenerationPublisher));
    ASSERT_TRUE(Phase->Accounts.Identities->RuntimeRegistry()->AttachPolicySource(
        std::make_shared<Prism::Application::PubPolicy>(State->GenerationPublisher)));
    Prism::Application::ObserveClosingFailures(State);
    Prism::Application::Startup::StartTxn Transaction(State);
    State->Generation = Phase->Generation;
    State->Accounts = Phase->Accounts;
    ASSERT_TRUE(Prism::Application::StorageLifecycle::Open(State, Config.Path()));
    ASSERT_TRUE(Prism::Application::Startup::RunStartup(State, *Phase, Config.Path()));
    ASSERT_TRUE(State->WorkersStarted);
    ASSERT_FALSE(State->WorkerThreads.empty());
    auto* Worker = State->Process->Workers().Find(Prism::WorkerId{1});
    ASSERT_NE(Worker, nullptr);
    auto Counter = State->Traffic;
    ASSERT_TRUE(Counter);
    auto Injected = std::make_shared<Prism::Composition::Provider::BoundCat>();
    auto Owner = std::make_shared<RestartWorkerOnRetry>(State);
    ASSERT_TRUE(Injected->AdoptCarrierOwner("shutdown-retry", Owner));
    State->ProviderBindings = Injected;
    auto Registry = std::make_shared<Prism::Boundary::QuicReg>(
        Prism::Boundary::QuicReg::Options{
            .AdmissionBudget = std::make_shared<Prism::Boundary::QuicBudget>(),
            .Executor = State->Io.get_executor()});
    State->QuicConnectionRegistry = Registry;
    State->Phase.store(Prism::Application::RuntimePhase::Ready, std::memory_order_release);
    Worker->Resources().Execution->Io.stop();
    State->WorkerThreads.front().join();
    State = Transaction.Commit();

    Prism::Application::Shutdown::ScheduleShutdown(State);
    Prism::Application::Shutdown::ScheduleShutdown(State);
    State->Io.run();
    const auto Outcome = Prism::Application::Shutdown::ReadPublishedShutdownOutcome(State);
    EXPECT_FALSE(Outcome);
    if (!Outcome)
    {
        EXPECT_EQ(Outcome.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcome.error().Native, std::make_error_code(std::errc::operation_canceled));
    }
    EXPECT_TRUE(Owner->SawFirstWorkerFailure);
    EXPECT_EQ(Owner->Calls, 2U);
    EXPECT_TRUE(Owner->IsRetired());
    EXPECT_TRUE(State->WorkerShutdownSucceeded.load(std::memory_order_acquire));
    EXPECT_EQ(State->DataPlaneShutdown.load(), Prism::Application::ShutdownStage::Completed);
    EXPECT_EQ(State->OperationsShutdown.load(), Prism::Application::ShutdownStage::Completed);
    EXPECT_TRUE(State->StorageShutdownSucceeded.load(std::memory_order_acquire));
    EXPECT_TRUE(Registry->IsRetired());
    EXPECT_FALSE(State->QuicConnectionRegistry);
    EXPECT_FALSE(State->ActiveGenerationSnapshot());
    EXPECT_TRUE(Counter->IsSealed());
    EXPECT_TRUE(State->StopCompleted.load(std::memory_order_acquire));
    EXPECT_EQ(State->ExitCode, 1);
    Prism::Application::Shutdown::FinalizeRuntimeResources(State);
    EXPECT_TRUE(State->ResourcesFinalized.load(std::memory_order_acquire));
    EXPECT_FALSE(State->StorageOwner);
    EXPECT_FALSE(State->Traffic);
    EXPECT_FALSE(State->Process);
}
