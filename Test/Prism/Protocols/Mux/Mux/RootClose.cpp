/** @file RootClose.cpp @brief 验证活动 Mux root 的正常关闭、取消与物理退休。 */
#include <gtest/gtest.h>

#include <boost/asio.hpp>

#include <array>
#include <cstddef>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Mux/Root/Child.hpp>
#include <Prism/Protocols/Mux/Root/Retirement.hpp>
#include <Prism/Protocols/Mux/Root/RootSess.hpp>
#include <Prism/Protocols/Mux/RootBind.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include "RootAccess.hpp"

namespace
{
    namespace Net = boost::asio;

    /** @brief 保存根会话运行完成的通知和结果。 */
    struct RootRunCompletion final
    {
        explicit RootRunCompletion(Net::any_io_executor Executor)
            : Changed(std::move(Executor)) {}

        Net::steady_timer Changed;
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        std::exception_ptr Exception;
    };

    /** @brief 记录根会话关闭、子流和排空结果。 */
    struct RootRunCloseOutcome final
    {
        bool TimedOut{false};
        bool RunSucceeded{false};
        bool ActivityDrainSucceeded{false};
        bool ChildStarted{false};
        bool ChildActiveBeforeClose{false};
        bool ChildActiveAfterClose{false};
        bool ChildRetirementReleased{false};
        bool RootRetired{false};
        std::size_t OutstandingGenerationUses{0U};
        Prism::Fault::Failure RunFailure{};
        Prism::Fault::Failure DrainFailure{};
        Prism::Fault::Failure TerminalFailure{};
        std::exception_ptr Exception;
    };

    /** @brief 配置多路复用任务排空的失败和活动状态。 */
    struct MuxTaskDrainScenario final
    {
        Prism::Fault::Failure DrainFailure;
        Prism::Fault::Failure CloseFailure;
        std::size_t ActiveTasks{0U};
        bool DrainBlocked{false};
        bool ExplicitCancel{false};
        bool RetiredBeforeCloseFailure{false};
    };

    /** @brief 记录任务排空后的退休和失败结果。 */
    struct MuxTaskDrainOutcome final
    {
        bool Retired{false};
        Prism::Fault::Failure ReceiptFailure;
        Prism::Fault::Failure TerminalFailure;
    };

    /** @brief 保存根关闭重试测试的资源和载体。 */
    struct MuxCloseRetryScenario final
    {
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context;
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        std::shared_ptr<Prism::MemStream> Raw, Peer;
        std::shared_ptr<Prism::Mux::Session<Prism::Mux::Smux::Detail::Codec>> Owner;
        std::shared_ptr<Prism::Mux::StreamHdl<>> Stream;
        std::exception_ptr StartError, FinishError;
        Prism::Fault::Failure CloseFailure;
        bool Retired{false}, RawRetired{false}, PeerRetired{false};
        std::size_t Streams{0U};
    };

    auto OpenMuxStream(std::shared_ptr<MuxCloseRetryScenario> Scenario)
        -> Net::awaitable<void>
    {
        Scenario->Stream = co_await Scenario->Owner->OpenStream();
    }

    auto FinishMuxCloseRetry(std::shared_ptr<MuxCloseRetryScenario> Scenario)
        -> Net::awaitable<void>
    {
        const auto Closed = co_await Scenario->Owner->Close();
        if (!Closed)
            Scenario->CloseFailure = Closed.error();
        Scenario->Retired = Scenario->Owner->IsRetired();
        Scenario->Streams = Scenario->Owner->StreamCount();
        const auto RawActivity = Scenario->Raw->Activity();
        const auto RawDrain = co_await RawActivity->Drain();
        Scenario->RawRetired = RawDrain.has_value() && RawActivity->IsRetired();
        (void)Scenario->Peer->Close();
        const auto PeerActivity = Scenario->Peer->Activity();
        const auto PeerDrain = co_await PeerActivity->Drain();
        Scenario->PeerRetired = PeerDrain.has_value() && PeerActivity->IsRetired();
    }

    /** @brief 保存暂挂关闭测试的同步通道和结果。 */
    struct MuxHeldCloseScenario final
    {
        explicit MuxHeldCloseScenario(Net::any_io_executor Executor)
            : Ready(Executor, 1), Release(Executor, 1), Done(Executor, 1)
        {
        }
        Net::experimental::channel<void(boost::system::error_code)> Ready, Release, Done;
        Net::cancellation_signal Cancellation;
        std::shared_ptr<Prism::Mux::Session<Prism::Mux::Smux::Detail::Codec>> Owner;
        std::shared_ptr<Prism::MemStream> Raw, Peer;
        std::shared_ptr<Prism::Mux::StreamHdl<>> Stream;
        std::optional<std::expected<void, Prism::Fault::Failure>> First;
        std::exception_ptr FirstException;
        Prism::Fault::Failure RetryFailure;
        std::size_t ActiveDuringFailure{0U};
        bool Started{false}, PinnedDuringFailure{false}, Retired{false};
        bool RawRetired{false}, PeerRetired{false};
    };

    /**
     * @brief 禁用取消后通知就绪，并等待测试释放任务。
     * @param Scenario 按值持有的测试场景。
     * @return 收到释放信号后完成；接收错误时抛出异常。
     */
    auto HoldMuxTask(std::shared_ptr<MuxHeldCloseScenario> Scenario)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        (void)Scenario->Ready.try_send(boost::system::error_code{});
        co_await Scenario->Release.async_receive(Net::use_awaitable);
    }

    auto CancelMuxDrainWhileTaskPinned(std::shared_ptr<MuxHeldCloseScenario> Scenario)
        -> Net::awaitable<void>
    {
        Scenario->Stream = co_await Scenario->Owner->OpenStream();
        Prism::Lifecycle::TaskRequest Request;
        Request.StartOnSubmit = true;
        const auto Started =
            Scenario->Owner->Tasks()->SpawnTracked(std::move(Request), HoldMuxTask(Scenario));
        Scenario->Started = Started.has_value();
        if (Started)
        {
            co_await Scenario->Ready.async_receive(Net::use_awaitable);
            Net::co_spawn(Scenario->Owner->Executor(), Scenario->Owner->Close(),
                Net::bind_cancellation_slot(Scenario->Cancellation.slot(),
                    [Scenario](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                    {
                        Scenario->FirstException = std::move(Error);
                        Scenario->First = std::move(Result);
                        (void)Scenario->Done.try_send(boost::system::error_code{});
                    }));
            Net::post(Scenario->Owner->Executor(),
                [Scenario] { Scenario->Cancellation.emit(Net::cancellation_type::all); });
            co_await Scenario->Done.async_receive(Net::use_awaitable);
            Scenario->ActiveDuringFailure = Scenario->Owner->Tasks()->Stats().Active;
            Scenario->PinnedDuringFailure = !Scenario->Owner->IsRetired() && Scenario->Stream &&
                static_cast<bool>(Scenario->Stream->Tasks());
            (void)Scenario->Release.try_send(boost::system::error_code{});
        }
        const auto Retried = co_await Scenario->Owner->Close();
        if (!Retried)
            Scenario->RetryFailure = Retried.error();
        Scenario->Retired = Scenario->Owner->IsRetired();
        const auto RawActivity = Scenario->Raw->Activity();
        const auto RawDrain = co_await RawActivity->Drain();
        Scenario->RawRetired = RawDrain.has_value() && RawActivity->IsRetired();
        (void)Scenario->Peer->Close();
        const auto PeerActivity = Scenario->Peer->Activity();
        const auto PeerDrain = co_await PeerActivity->Drain();
        Scenario->PeerRetired = PeerDrain.has_value() && PeerActivity->IsRetired();
    }

    /** @brief 提供预设排空结果和统计的测试任务作用域。 */
    struct FakeMuxTaskScope final
    {
        std::expected<void, Prism::Fault::Failure> Result;
        Prism::Lifecycle::TaskStats Statistics;

        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        { co_return Result; }

        [[nodiscard]] auto Stats() const noexcept
            -> Prism::Lifecycle::TaskStats
        { return Statistics; }
    };

    /** @brief 提供受控关闭与退休状态的测试引擎会话。 */
    struct FakeMuxEngineSession final
    {
        std::shared_ptr<FakeMuxTaskScope> TaskScope;
        Prism::Fault::Failure CloseFailure;
        bool Retired{false};
        bool RetiredBeforeCloseFailure{false};

        auto Close()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (CloseFailure.Failed())
            {
                Retired = RetiredBeforeCloseFailure;
                throw std::system_error(Prism::Fault::ToNative(CloseFailure));
            }
            const auto Drained = co_await TaskScope->Drain();
            if (!Drained)
                co_return std::unexpected(Drained.error());
            Retired = TaskScope->Statistics.Active == 0U && !TaskScope->Statistics.DrainBlocked;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Retired;
        }
    };

    /** @brief 为测试暴露受控引擎会话。 */
    struct FakeMuxEngineServer final
    {
        std::shared_ptr<FakeMuxEngineSession> EngineSession;

        [[nodiscard]] auto Session() const noexcept
            -> std::shared_ptr<FakeMuxEngineSession>
        { return EngineSession; }
    };

    auto RunMuxTaskDrainScenario(
        Net::any_io_executor Executor, MuxTaskDrainScenario Scenario)
        -> Net::awaitable<MuxTaskDrainOutcome>
    {
        auto [PeerRaw, InboundRaw] = Prism::MakeMemoryPair(Executor);
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundRaw));
        auto State = std::make_shared<Prism::Mux::Detail::RootState>(
            Inbound, Prism::Mux::RootOpts{});
        State->Stopping.store(true, std::memory_order_release);
        if (Scenario.ExplicitCancel)
        {
            State->Phase.store(Prism::Mux::Detail::RootState::RunPhase::CancellationRequested,
                std::memory_order_release);
        }
        auto Scope = std::make_shared<FakeMuxTaskScope>();
        if (Scenario.DrainFailure.Failed())
            Scope->Result = std::unexpected(Scenario.DrainFailure);
        Scope->Statistics.Active = Scenario.ActiveTasks;
        Scope->Statistics.DrainBlocked = Scenario.DrainBlocked;
        auto Session = std::make_shared<FakeMuxEngineSession>();
        Session->TaskScope = std::move(Scope);
        Session->CloseFailure = Scenario.CloseFailure;
        Session->RetiredBeforeCloseFailure = Scenario.RetiredBeforeCloseFailure;
        auto Server = std::make_shared<FakeMuxEngineServer>();
        Server->EngineSession = std::move(Session);
        const auto Receipt = co_await Prism::Mux::Detail::DrainMuxServerTasks(State, Server);
        if (Receipt.Failure.Failed()) State->RecordTerminalFailure(Receipt.Failure);
        MuxTaskDrainOutcome Outcome{
            Receipt.Retired, Receipt.Failure, State->TerminalFailure.Load()};
        (void)Peer->Close();
        co_return Outcome;
    }

    auto RunMuxTaskDrainMatrix(Net::any_io_executor Executor)
        -> Net::awaitable<std::vector<MuxTaskDrainOutcome>>
    {
        const std::array Scenarios{
            MuxTaskDrainScenario{Prism::Fault::Failure{Prism::Fault::Code::Canceled}, {}, 0U, false, false},
            MuxTaskDrainScenario{Prism::Fault::Failure{Prism::Fault::Code::Canceled}, {}, 0U, false, true},
            MuxTaskDrainScenario{Prism::Fault::Failure{Prism::Fault::Code::Canceled}, {}, 1U, false, false},
            MuxTaskDrainScenario{Prism::Fault::Failure{Prism::Fault::Code::IoError}, {}, 0U, false, false},
            MuxTaskDrainScenario{Prism::Fault::Failure{Prism::Fault::Code::IoError},
                Prism::Fault::Failure{Prism::Fault::Code::Canceled}, 0U, false, false},
            MuxTaskDrainScenario{{}, {}, 0U, false, false},
            MuxTaskDrainScenario{{}, Prism::Fault::Failure{Prism::Fault::Code::IoError}, 0U, false, false,
                true},
            MuxTaskDrainScenario{{}, Prism::Fault::Failure{Prism::Fault::Code::Canceled}, 0U, false, false,
                true}};
        std::vector<MuxTaskDrainOutcome> Outcomes;
        Outcomes.reserve(Scenarios.size());
        for (const auto& Scenario : Scenarios)
            Outcomes.push_back(co_await RunMuxTaskDrainScenario(Executor, Scenario));
        co_return Outcomes;
    }

    auto RunRootCloseDuringActiveRun(Net::any_io_executor Executor, const bool ExplicitCancel)
        -> Net::awaitable<RootRunCloseOutcome>
    {
        RootRunCloseOutcome Outcome;
        auto [PeerRaw, InboundRaw] = Prism::MakeMemoryPair(Executor);
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundRaw));
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Options = Prism::Mux::RootOpts{};
        Options.GenerationUseState = UseState;
        auto State = std::make_shared<Prism::Mux::Detail::RootState>(
            Inbound, std::move(Options));
        auto Generation = UseState->Acquire();
        if (!Generation)
        {
            Outcome.RunFailure = Generation.error();
            co_return Outcome;
        }
        State->GenerationLease = std::move(*Generation);
        auto Root = Prism::Mux::Testing::RootAccess::CreateSession(State);
        auto Request = Prism::Contract::MuxRootRequest{};
        Request.GenerationUseState = UseState;
        auto Completion = std::make_shared<RootRunCompletion>(Executor);
        Completion->Changed.expires_after(std::chrono::seconds(5));
        Net::co_spawn(Executor, Root->Run(std::move(Request)), [Completion]
            (std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                Completion->Exception = std::move(Error);
                Completion->Result = std::move(Result);
                (void)Completion->Changed.cancel();
            });

        co_await Net::post(Executor, Net::use_awaitable);
        if (ExplicitCancel) Root->Cancel();
        else Root->Close();
        if (!Completion->Result)
        {
            boost::system::error_code WaitError;
            co_await Completion->Changed.async_wait(
                Net::redirect_error(Net::use_awaitable, WaitError));
            Outcome.TimedOut = WaitError != Net::error::operation_aborted;
        }
        Outcome.Exception = Completion->Exception;
        if (Completion->Result)
        {
            Outcome.RunSucceeded = Completion->Result->has_value();
            if (!*Completion->Result) Outcome.RunFailure = Completion->Result->error();
        }
        if (!Outcome.TimedOut && Completion->Result)
        {
            const auto Activity = Root->Activity();
            const auto Drained = co_await Activity->Drain();
            Outcome.ActivityDrainSucceeded = Drained.has_value();
            if (!Drained) Outcome.DrainFailure = Drained.error();
        }
        Outcome.RootRetired = Root->IsRetired();
        Outcome.OutstandingGenerationUses = UseState->Outstanding();
        Outcome.TerminalFailure = State->TerminalFailure.Load();
        (void)Peer->Close();
        co_return Outcome;
    }

    /**
     * @brief 轮询 root 的子任务，等待活动任务出现。
     * @param State 借用的状态指针，须在协程完成前保持有效。
     * @param Executor 轮询定时器使用的执行器。
     * @return 五秒内观察到活动子任务时为 true，否则为 false。
     */
    auto WaitForActiveRootChild(
        const std::shared_ptr<Prism::Mux::Detail::RootState> &State,
        Net::any_io_executor Executor)
        -> Net::awaitable<bool>
    {
        Net::steady_timer Poll(Executor);
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (State->Children->Stats().Active != 0U) co_return true;
            Poll.expires_after(std::chrono::milliseconds(1));
            co_await Poll.async_wait(Net::use_awaitable);
        }
        co_return false;
    }

    auto RunRootCloseDuringActiveChild(
        Net::any_io_executor Executor, const bool ExplicitCancel)
        -> Net::awaitable<RootRunCloseOutcome>
    {
        RootRunCloseOutcome Outcome;
        auto [PeerRaw, InboundRaw] = Prism::MakeMemoryPair(Executor);
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundRaw));
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Options = Prism::Mux::RootOpts{};
        Options.Wire = Prism::Mux::Mode::H2Mux;
        Options.GenerationUseState = UseState;
        auto State = std::make_shared<Prism::Mux::Detail::RootState>(
            Inbound, std::move(Options));
        auto Generation = UseState->Acquire();
        if (!Generation)
        {
            Outcome.RunFailure = Generation.error();
            co_return Outcome;
        }
        State->GenerationLease = std::move(*Generation);
        auto Root = Prism::Mux::Testing::RootAccess::CreateSession(State);
        auto Request = Prism::Contract::MuxRootRequest{};
        Request.Metadata.TaskIdentity.SessionId = Prism::SessionId{501};
        Request.Metadata.TaskIdentity.WorkerId = Prism::WorkerId{31};
        Request.Metadata.TaskIdentity.Generation = Prism::GenerationId{9};
        Request.GenerationUseState = UseState;
        auto Completion = std::make_shared<RootRunCompletion>(Executor);
        Completion->Changed.expires_after(std::chrono::seconds(5));
        Net::co_spawn(Executor, Root->Run(std::move(Request)), [Completion]
            (std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                Completion->Exception = std::move(Error);
                Completion->Result = std::move(Result);
                (void)Completion->Changed.cancel();
            });

        auto Client = std::make_shared<Prism::Http2::Session>(Peer->Executor(), false);
        Client->SendSettings();
        const auto Opened = Client->OpenStream(
            Prism::Http2::HeaderList{
                {":method", "CONNECT"}, {":authority", "root-close.test:443"}},
            false);
        if (Opened)
        {
            std::vector<std::byte> Wire;
            Outcome.ChildStarted = Client->Collect(Wire);
            if (Outcome.ChildStarted)
            {
                const std::array<std::byte, 2> Envelope{std::byte{0}, std::byte{2}};
                const auto EnvelopeWritten = co_await Peer->WriteSome(Envelope);
                Outcome.ChildStarted = !EnvelopeWritten.Failure.Failed() &&
                    EnvelopeWritten.Bytes == Envelope.size();
                if (Outcome.ChildStarted)
                {
                    const auto Written = co_await Peer->WriteSome(
                        std::span<const std::byte>(Wire));
                    Outcome.ChildStarted = !Written.Failure.Failed() &&
                        Written.Bytes == Wire.size();
                }
            }
        }
        if (Outcome.ChildStarted)
        {
            Outcome.ChildStarted = co_await WaitForActiveRootChild(State, Executor);
        }
        Outcome.ChildActiveBeforeClose = Outcome.ChildStarted &&
            State->Children->Stats().Active == 1U && State->HasOutstandingChildRetirement();
        co_await Net::post(State->Executor, Net::use_awaitable);
        if (ExplicitCancel) Root->Cancel();
        else Root->Close();
        if (!Completion->Result)
        {
            Completion->Changed.expires_after(std::chrono::seconds(5));
            boost::system::error_code WaitError;
            co_await Completion->Changed.async_wait(
                Net::redirect_error(Net::use_awaitable, WaitError));
            Outcome.TimedOut = WaitError != Net::error::operation_aborted;
        }
        Outcome.Exception = Completion->Exception;
        if (Completion->Result)
        {
            Outcome.RunSucceeded = Completion->Result->has_value();
            if (!*Completion->Result) Outcome.RunFailure = Completion->Result->error();
        }
        if (!Outcome.TimedOut && Completion->Result)
        {
            const auto Activity = Root->Activity();
            const auto Drained = co_await Activity->Drain();
            Outcome.ActivityDrainSucceeded = Drained.has_value();
            if (!Drained) Outcome.DrainFailure = Drained.error();
        }
        const auto Children = State->Children->Stats();
        Outcome.ChildActiveAfterClose = Children.Active != 0U || Children.DrainBlocked;
        Outcome.ChildRetirementReleased = !State->HasOutstandingChildRetirement();
        Outcome.RootRetired = Root->IsRetired();
        Outcome.OutstandingGenerationUses = UseState->Outstanding();
        Outcome.TerminalFailure = State->TerminalFailure.Load();
        (void)Peer->Close();
        co_return Outcome;
    }

    TEST(MuxRootClose, ActiveRunCloseStopsWithoutPublishingCancellation)
    {
        Net::io_context Io;
        RootRunCloseOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunRootCloseDuringActiveRun(Io.get_executor(), false),
            [&Outcome, &Exception](std::exception_ptr Error, RootRunCloseOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_FALSE(Outcome.TimedOut);
        EXPECT_FALSE(Outcome.Exception);
        EXPECT_TRUE(Outcome.RunSucceeded);
        EXPECT_EQ(Outcome.RunFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.ActivityDrainSucceeded);
        EXPECT_TRUE(Outcome.RootRetired);
        EXPECT_FALSE(Outcome.TerminalFailure.Failed());
        EXPECT_EQ(Outcome.OutstandingGenerationUses, 0U);
    }

    TEST(MuxRootClose, MuxTaskDrainCancellationRequiresNormalCloseAndPhysicalRetirement)
    {
        Net::io_context Io;
        std::vector<MuxTaskDrainOutcome> Outcomes;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunMuxTaskDrainMatrix(Io.get_executor()),
            [&Outcomes, &Exception](std::exception_ptr Error,
                std::vector<MuxTaskDrainOutcome> Result)
            {
                Exception = std::move(Error);
                Outcomes = std::move(Result);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_EQ(Outcomes.size(), 8U);
        EXPECT_FALSE(Outcomes[0].Retired);
        EXPECT_EQ(Outcomes[0].ReceiptFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcomes[0].TerminalFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Outcomes[1].Retired);
        EXPECT_EQ(Outcomes[1].ReceiptFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcomes[1].TerminalFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Outcomes[2].Retired);
        EXPECT_EQ(Outcomes[2].ReceiptFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcomes[2].TerminalFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Outcomes[3].Retired);
        EXPECT_EQ(Outcomes[3].ReceiptFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Outcomes[3].TerminalFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Outcomes[4].Retired);
        EXPECT_EQ(Outcomes[4].ReceiptFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcomes[4].TerminalFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Outcomes[5].Retired);
        EXPECT_FALSE(Outcomes[5].ReceiptFailure.Failed());
        EXPECT_FALSE(Outcomes[5].TerminalFailure.Failed());
        EXPECT_TRUE(Outcomes[6].Retired);
        EXPECT_EQ(Outcomes[6].ReceiptFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Outcomes[6].TerminalFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Outcomes[7].Retired);
        EXPECT_FALSE(Outcomes[7].ReceiptFailure.Failed());
        EXPECT_FALSE(Outcomes[7].TerminalFailure.Failed());
    }

    TEST(MuxRootClose, ChildDrainKeepsDurableFailureOverCancellation)
    {
        auto Failure = Prism::Fault::Failure{Prism::Fault::Code::Canceled};
        Prism::Mux::Detail::PreserveChildDrainFailure(Failure,
            Prism::Fault::Failure{Prism::Fault::Code::IoError});

        EXPECT_EQ(Failure.Code, Prism::Fault::Code::IoError);
    }

    TEST(MuxRootClose, EngineDrainKeepsDurableFailureOverCancellation)
    {
        auto Failure = Prism::Fault::Failure{Prism::Fault::Code::Canceled};
        Prism::Mux::Detail::PreserveRootDrainFailure(Failure,
            Prism::Fault::Failure{Prism::Fault::Code::IoError});
        Prism::Mux::Detail::PreserveRootDrainFailure(Failure,
            Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        EXPECT_EQ(Failure.Code, Prism::Fault::Code::IoError);
    }

    TEST(MuxRootClose, StoppedExecutorKeepsStreamUntilCloseRetryRetires)
    {
        auto Scenario = std::make_shared<MuxCloseRetryScenario>();
        Scenario->Storage = std::make_shared<Prism::Executor::CloseStore>();
        Scenario->Context = Prism::Executor::IoCtxOwner::Create(Scenario->Storage);
        auto& Io = Scenario->Context->Io;
        auto [Raw, Peer] = Prism::MakeMemoryPair(Io.get_executor());
        Scenario->Raw = std::make_shared<Prism::MemStream>(std::move(Raw));
        Scenario->Peer = std::make_shared<Prism::MemStream>(std::move(Peer));
        Scenario->Owner = Prism::Mux::Session<Prism::Mux::Smux::Detail::Codec>::Create(Scenario->Raw, {});
        const auto Weak = std::weak_ptr{Scenario->Owner};
        Net::co_spawn(Io, OpenMuxStream(Scenario),
            [Scenario](std::exception_ptr Error)
            {
                Scenario->StartError = std::move(Error);
                Scenario->Context->Io.stop();
            });
        Io.run();

        EXPECT_TRUE(Scenario->Stream);
        const auto Requested = Scenario->Owner->RequestClose();
        EXPECT_FALSE(Requested);
        if (!Requested)
            EXPECT_EQ(Requested.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_FALSE(Scenario->Owner->IsRetired());
        if (Scenario->Stream)
        {
            EXPECT_EQ(Scenario->Owner->StreamCount(), 1U);
            EXPECT_TRUE(Scenario->Stream->Tasks());
        }
        EXPECT_GT(Scenario->Storage->Pending(), 0U);

        Io.restart();
        Scenario->Storage->Retry();
        Net::co_spawn(Io, FinishMuxCloseRetry(Scenario),
            [Scenario](std::exception_ptr Error) { Scenario->FinishError = std::move(Error); });
        Io.run();

        EXPECT_FALSE(Scenario->StartError);
        EXPECT_FALSE(Scenario->FinishError);
        EXPECT_EQ(Scenario->CloseFailure.Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Scenario->Retired);
        EXPECT_EQ(Scenario->Streams, 0U);
        if (Scenario->Stream)
            EXPECT_FALSE(Scenario->Stream->Tasks());
        EXPECT_TRUE(Scenario->RawRetired);
        EXPECT_TRUE(Scenario->PeerRetired);
        EXPECT_EQ(Scenario->Storage->Pending(), 0U);
        Scenario->Owner.reset();
        EXPECT_TRUE(Weak.expired());
    }

    TEST(MuxRootClose, CanceledDrainKeepsPinnedStreamUntilTaskExits)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
        auto& Io = Context->Io;
        auto Scenario = std::make_shared<MuxHeldCloseScenario>(Io.get_executor());
        auto [Raw, Peer] = Prism::MakeMemoryPair(Io.get_executor());
        Scenario->Raw = std::make_shared<Prism::MemStream>(std::move(Raw));
        Scenario->Peer = std::make_shared<Prism::MemStream>(std::move(Peer));
        Scenario->Owner = Prism::Mux::Session<Prism::Mux::Smux::Detail::Codec>::Create(Scenario->Raw, {});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CancelMuxDrainWhileTaskPinned(Scenario),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Scenario->Started);
        ASSERT_TRUE(Scenario->First);
        EXPECT_FALSE(Scenario->FirstException);
        EXPECT_FALSE(*Scenario->First);
        if (!*Scenario->First)
            EXPECT_EQ(Scenario->First->error().Code, Prism::Fault::Code::Canceled);
        EXPECT_GT(Scenario->ActiveDuringFailure, 0U);
        EXPECT_TRUE(Scenario->PinnedDuringFailure);
        EXPECT_EQ(Scenario->RetryFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Scenario->Retired);
        if (Scenario->Stream)
            EXPECT_FALSE(Scenario->Stream->Tasks());
        EXPECT_TRUE(Scenario->RawRetired);
        EXPECT_TRUE(Scenario->PeerRetired);
        EXPECT_EQ(Storage->Pending(), 0U);
    }

    TEST(MuxRootClose, NormalCloseH2RunCancellationDoesNotRecordTerminalFailure)
    {
        Net::io_context Io;
        auto [PeerRaw, InboundRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundRaw));
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Options = Prism::Mux::RootOpts{};
        Options.GenerationUseState = UseState;
        auto State = std::make_shared<Prism::Mux::Detail::RootState>(Inbound, std::move(Options));
        State->Stopping.store(true, std::memory_order_release);

        Prism::Mux::Testing::RootAccess::RecordHttp2RunFailure(
            State, Prism::Fault::Failure{Prism::Fault::Code::Canceled});

        EXPECT_FALSE(State->TerminalFailure.Load().Failed());
        (void)Peer->Close();
    }

    TEST(MuxRootClose, ExpectedRetirementCancellationRequiresNormalCloseAndRetirement)
    {
        Net::io_context Io;
        auto [PeerRaw, InboundRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundRaw));
        auto State = std::make_shared<Prism::Mux::Detail::RootState>(
            Inbound, Prism::Mux::RootOpts{});
        State->Stopping.store(true, std::memory_order_release);
        const auto Canceled = Prism::Fault::Failure{Prism::Fault::Code::Canceled};

        EXPECT_TRUE(State->IsExpectedRetirementCancellation(Canceled, true));
        EXPECT_FALSE(State->IsExpectedRetirementCancellation(Canceled, false));
        State->Phase.store(Prism::Mux::Detail::RootState::RunPhase::CancellationRequested,
            std::memory_order_release);
        EXPECT_FALSE(State->IsExpectedRetirementCancellation(Canceled, true));
        EXPECT_FALSE(State->IsExpectedRetirementCancellation(
            Prism::Fault::Failure{Prism::Fault::Code::IoError}, true));
        (void)Peer->Close();
    }

    TEST(MuxRootClose, ExplicitCancelKeepsH2RunCancellation)
    {
        Net::io_context Io;
        auto [PeerRaw, InboundRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundRaw));
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Options = Prism::Mux::RootOpts{};
        Options.GenerationUseState = UseState;
        auto State = std::make_shared<Prism::Mux::Detail::RootState>(Inbound, std::move(Options));
        State->Stopping.store(true, std::memory_order_release);
        State->Phase.store(Prism::Mux::Detail::RootState::RunPhase::CancellationRequested,
            std::memory_order_release);

        Prism::Mux::Testing::RootAccess::RecordHttp2RunFailure(
            State, Prism::Fault::Failure{Prism::Fault::Code::Canceled});

        EXPECT_EQ(State->TerminalFailure.Load().Code, Prism::Fault::Code::Canceled);
        (void)Peer->Close();
    }

    TEST(MuxRootClose, ActiveRunCancelKeepsCancellationButPhysicallyRetires)
    {
        Net::io_context Io;
        RootRunCloseOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunRootCloseDuringActiveRun(Io.get_executor(), true),
            [&Outcome, &Exception](std::exception_ptr Error, RootRunCloseOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_FALSE(Outcome.TimedOut);
        EXPECT_FALSE(Outcome.Exception);
        EXPECT_FALSE(Outcome.RunSucceeded);
        EXPECT_EQ(Outcome.RunFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Outcome.ActivityDrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.RootRetired);
        EXPECT_EQ(Outcome.TerminalFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcome.OutstandingGenerationUses, 0U);
    }

    TEST(MuxRootClose, ActiveChildCloseRetiresWithoutPublishingCancellation)
    {
        Net::io_context Io;
        RootRunCloseOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunRootCloseDuringActiveChild(Io.get_executor(), false),
            [&Outcome, &Exception](std::exception_ptr Error, RootRunCloseOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_FALSE(Outcome.TimedOut);
        EXPECT_FALSE(Outcome.Exception);
        EXPECT_TRUE(Outcome.ChildStarted);
        EXPECT_TRUE(Outcome.ChildActiveBeforeClose);
        EXPECT_FALSE(Outcome.ChildActiveAfterClose);
        EXPECT_TRUE(Outcome.ChildRetirementReleased);
        EXPECT_TRUE(Outcome.RunSucceeded);
        EXPECT_EQ(Outcome.RunFailure.Code, Prism::Fault::Code::Success);
        EXPECT_TRUE(Outcome.ActivityDrainSucceeded);
        EXPECT_TRUE(Outcome.RootRetired);
        EXPECT_FALSE(Outcome.TerminalFailure.Failed());
        EXPECT_EQ(Outcome.OutstandingGenerationUses, 0U);
    }

    TEST(MuxRootClose, ActiveChildCancelKeepsCancellationAndPhysicallyRetires)
    {
        Net::io_context Io;
        RootRunCloseOutcome Outcome;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunRootCloseDuringActiveChild(Io.get_executor(), true),
            [&Outcome, &Exception](std::exception_ptr Error, RootRunCloseOutcome Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
            });
        Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_FALSE(Outcome.TimedOut);
        EXPECT_FALSE(Outcome.Exception);
        EXPECT_TRUE(Outcome.ChildStarted);
        EXPECT_TRUE(Outcome.ChildActiveBeforeClose);
        EXPECT_FALSE(Outcome.ChildActiveAfterClose);
        EXPECT_TRUE(Outcome.ChildRetirementReleased);
        EXPECT_FALSE(Outcome.RunSucceeded);
        EXPECT_EQ(Outcome.RunFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Outcome.ActivityDrainSucceeded);
        EXPECT_TRUE(Outcome.RootRetired);
        EXPECT_EQ(Outcome.TerminalFailure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Outcome.OutstandingGenerationUses, 0U);
    }
}
