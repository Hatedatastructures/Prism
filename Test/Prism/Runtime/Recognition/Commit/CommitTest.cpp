/**
 * @file CommitTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>

#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>

#include <atomic>
#include <stdexcept>
#include <thread>

#include "../Mixed/ModeHelp.hpp"

namespace
{

    /** @brief 记录慢速准备与取消测试的计时器、通知和调用状态。 */
    struct SlowPrepareState final
    {
        using Signal = boost::asio::experimental::channel<void(boost::system::error_code)>;

        explicit SlowPrepareState(Net::any_io_executor Executor)
            : Timer(std::make_shared<Net::steady_timer>(Executor)),
              ControlGate(std::make_shared<Signal>(std::move(Executor), 1))
        {
        }

        std::shared_ptr<Net::steady_timer> Timer;
        std::shared_ptr<Signal> ControlGate;
        bool CancelRequested{false};
        bool Completed{false};
        bool PrepareStarted{false};
        std::size_t WaitFactories{0};
        std::size_t PrepareWaits{0};
        std::size_t Commits{0};
    };

    auto RunSlowPrepare(std::shared_ptr<SlowPrepareState> State, rec::PrepareContext Context)
        -> Net::awaitable<rec::PrepareResult>
    {
        State->PrepareStarted = true;
        (void)State->ControlGate->try_send(boost::system::error_code{});
        State->Timer->expires_after(std::chrono::milliseconds(150));
        co_await State->Timer->async_wait(Net::use_awaitable);
        State->Completed = true;
        auto Result = AcceptedPrepare(Context.Candidate);
        Result.Status = rec::RecognitionStatus::IoError;
        Result.Error = std::make_error_code(std::errc::operation_canceled);
        co_return Result;
    }

} // namespace

TEST(ConfiguredModeTest, InFlightReadCancellationClosesAndReturnsCancelled)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->SetPending();
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7), 1});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    auto WaitCalls = std::make_shared<std::size_t>(0);
    rec::RecognitionControl Control;
    Control.Wait = [WaitCalls]
    {
        return WaitForEvent(std::chrono::milliseconds(1), rec::RecognitionControlEvent::Cancelled, WaitCalls);
    };
    Control.WaitCancellationSafe = true;
    Control.CancelTransport = [Transport]
    {
        (void)Transport->Cancel();
        (void)Transport->Close();
    };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_TRUE(Result.Cancelled);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_EQ(*WaitCalls, 1U);
    EXPECT_TRUE(Transport->ReadCompleted());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, ChannelCancellationCountsAsControlCancellation)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->SetPending();
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7), 1});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    auto Signal = std::make_shared<SlowPrepareState::Signal>(Io.get_executor(), 1);
    rec::RecognitionControl Control;
    Control.Wait = [Signal]() -> Net::awaitable<rec::RecognitionControlEvent>
    {
        Net::post(co_await Net::this_coro::executor, [Signal] { Signal->cancel(); });
        co_await Signal->async_receive(Net::use_awaitable);
        co_return rec::RecognitionControlEvent::Cancelled;
    };
    Control.WaitCancellationSafe = true;
    Control.CancelTransport = [Transport]
    {
        (void)Transport->Cancel();
        (void)Transport->Close();
    };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_TRUE(Result.Cancelled);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_TRUE(Transport->ReadCompleted());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, InFlightReadTimeoutClosesAndReturnsTimedOut)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->SetPending();
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7), 1});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    auto WaitCalls = std::make_shared<std::size_t>(0);
    rec::RecognitionControl Control;
    Control.Wait = [WaitCalls]
    { return WaitForEvent(std::chrono::milliseconds(1), rec::RecognitionControlEvent::TimedOut, WaitCalls); };
    Control.WaitCancellationSafe = true;
    Control.CancelTransport = [Transport]
    {
        Transport->Cancel();
        Transport->Close();
    };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::TimedOut);
    EXPECT_FALSE(Result.Cancelled);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::timed_out));
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_EQ(*WaitCalls, 1U);
    EXPECT_TRUE(Transport->ReadCompleted());
}

TEST(ConfiguredModeTest, DeadlineOnlyRaceClosesPendingRead)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->SetPending();
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7), 1});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognitionControl Control;
    Control.Deadline = rec::RecognitionControl::Clock::now() + std::chrono::milliseconds(1);
    Control.CancelTransport = [Transport]
    {
        Transport->Cancel();
        Transport->Close();
    };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::TimedOut);
    EXPECT_FALSE(Result.Cancelled);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::timed_out));
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_TRUE(Transport->ReadCompleted());
}

TEST(ConfiguredModeTest, ProfileDeadlineWinsOverLongWaitForPendingRead)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->SetPending();
    auto WaitCalls = std::make_shared<std::size_t>(0);
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile(
        {CallsState, AcceptedPrepare(7), AcceptedCommit(7), 1, std::chrono::milliseconds(1)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognitionControl Control;
    Control.Wait = [WaitCalls]
    { return WaitForEvent(std::chrono::hours(1), rec::RecognitionControlEvent::Cancelled, WaitCalls); };
    Control.WaitCancellationSafe = true;
    Control.CancelTransport = [Transport]
    {
        Transport->Cancel();
        Transport->Close();
    };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::TimedOut);
    EXPECT_FALSE(Result.Cancelled);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::timed_out));
    EXPECT_EQ(*WaitCalls, 1U);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_TRUE(Transport->ReadCompleted());
}

TEST(ConfiguredModeTest, ControlledPrepareWaitsForLateCompletionBeforeReturning)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    auto Slow = std::make_shared<SlowPrepareState>(Io.get_executor());

    rec::ProfileSpec Spec;
    Spec.Mode = rec::RecognitionMode::Configured;
    Spec.ConfiguredCandidate = 7;
    Spec.Budget.MaxProbeBytes = 32;
    Spec.Budget.Timeout = std::chrono::seconds(1);
    rec::CandidateSpec Candidate;
    Candidate.Id = 7;
    Candidate.Name = "slow-cancel";
    Candidate.Protocol = Prism::Contract::ProtocolType::Vless;
    Candidate.Kind = rec::CandidateKind::Opaque;
    Candidate.RequiresAuthentication = true;
    Candidate.FirstBytes = {0xA1};
    Candidate.MinimumBytes = 1;
    Candidate.Inspect = [](const rec::ProbeSnapshot&) { return rec::MatchState::Structural; };
    Candidate.Prepare = [Slow](rec::PrepareContext Context)
    { return RunSlowPrepare(Slow, std::move(Context)); };
    Candidate.Commit = [Slow](rec::CommitContext Context) -> Net::awaitable<rec::CommitResult>
    {
        ++Slow->Commits;
        auto Result = AcceptedCommit(Context.Candidate);
        Result.Transport = std::move(Context.Inbound);
        co_return Result;
    };
    Spec.Candidates.push_back(std::move(Candidate));
    const auto Compiled = rec::Profile::Compile(std::move(Spec));
    ASSERT_TRUE(Compiled.has_value());

    rec::ProbeBuf Buffer(32, MakeConfiguredProbeBytePool());
    const auto Prefix = Bytes({0xA1});
    ASSERT_TRUE(Buffer.Seed(Prefix));
    rec::ConfigMode Mode(Compiled.value());
    rec::RecognitionControl Control;
    Control.Wait = [Slow]() -> Net::awaitable<rec::RecognitionControlEvent>
    {
        ++Slow->WaitFactories;
        co_await Slow->ControlGate->async_receive(Net::use_awaitable);
        if (Slow->PrepareStarted)
            ++Slow->PrepareWaits;
        co_return rec::RecognitionControlEvent::Cancelled;
    };
    Control.WaitCancellationSafe = true;
    Control.CancelTransport = [Slow] { Slow->CancelRequested = true; };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    const bool CompletedWhenReturned = Slow->Completed;
    if (!CompletedWhenReturned)
    {
        Io.restart();
        Io.run();
    }
    EXPECT_TRUE(CompletedWhenReturned);
    EXPECT_TRUE(Slow->CancelRequested);
    EXPECT_EQ(Slow->PrepareWaits, 1U);
    EXPECT_GE(Slow->WaitFactories, 1U);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_TRUE(Result.Cancelled);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_EQ(Result.Candidate, 7U);
    EXPECT_EQ(Slow->Commits, 0U);
}

TEST(ConfiguredModeTest, ThrowingControlCancellationJoinsSlowPrepareBeforeRethrow)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    auto Slow = std::make_shared<SlowPrepareState>(Io.get_executor());

    rec::ProfileSpec Spec;
    Spec.Mode = rec::RecognitionMode::Configured;
    Spec.ConfiguredCandidate = 7;
    Spec.Budget.MaxProbeBytes = 32;
    Spec.Budget.Timeout = std::chrono::seconds(1);
    rec::CandidateSpec Candidate;
    Candidate.Id = 7;
    Candidate.Name = "throwing-cancel";
    Candidate.Protocol = Prism::Contract::ProtocolType::Vless;
    Candidate.Kind = rec::CandidateKind::Opaque;
    Candidate.RequiresAuthentication = true;
    Candidate.FirstBytes = {0xA1};
    Candidate.MinimumBytes = 1;
    Candidate.Inspect = [](const rec::ProbeSnapshot&) { return rec::MatchState::Structural; };
    Candidate.Prepare = [Slow](rec::PrepareContext Context)
    { return RunSlowPrepare(Slow, std::move(Context)); };
    Candidate.Commit = [Slow](rec::CommitContext Context) -> Net::awaitable<rec::CommitResult>
    {
        ++Slow->Commits;
        auto Result = AcceptedCommit(Context.Candidate);
        Result.Transport = std::move(Context.Inbound);
        co_return Result;
    };
    Spec.Candidates.push_back(std::move(Candidate));
    const auto Compiled = rec::Profile::Compile(std::move(Spec));
    ASSERT_TRUE(Compiled.has_value());

    rec::ProbeBuf Buffer(32, MakeConfiguredProbeBytePool());
    const auto Prefix = Bytes({0xA1});
    ASSERT_TRUE(Buffer.Seed(Prefix));
    rec::ConfigMode Mode(Compiled.value());
    auto ExpectedFailure = std::make_shared<std::exception_ptr>();
    rec::RecognitionControl Control;
    Control.Wait = [Slow]() -> Net::awaitable<rec::RecognitionControlEvent>
    {
        ++Slow->WaitFactories;
        co_await Slow->ControlGate->async_receive(Net::use_awaitable);
        if (Slow->PrepareStarted)
            ++Slow->PrepareWaits;
        co_return rec::RecognitionControlEvent::Cancelled;
    };
    Control.WaitCancellationSafe = true;
    Control.CancelTransport = [Slow, ExpectedFailure]
    {
        Slow->CancelRequested = true;
        *ExpectedFailure = std::make_exception_ptr(std::runtime_error("control cancellation failure"));
        std::rethrow_exception(*ExpectedFailure);
    };
    std::exception_ptr Failure;
    try
    {
        RunCoro(Io,
            [&]() -> Net::awaitable<void> { (void)co_await Mode.Recognize(Transport, Buffer, Control); });
    }
    catch (...)
    {
        Failure = std::current_exception();
    }

    ASSERT_NE(Failure, nullptr);
    ASSERT_NE(*ExpectedFailure, nullptr);
    EXPECT_EQ(Failure, *ExpectedFailure);
    EXPECT_THROW(std::rethrow_exception(Failure), std::runtime_error);
    try
    {
        std::rethrow_exception(Failure);
    }
    catch (const std::runtime_error& Error)
    {
        EXPECT_STREQ(Error.what(), "control cancellation failure");
    }
    EXPECT_TRUE(Slow->CancelRequested);
    EXPECT_TRUE(Slow->Completed);
    EXPECT_EQ(Slow->PrepareWaits, 1U);
    EXPECT_GE(Slow->WaitFactories, 1U);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_EQ(Slow->Commits, 0U);
}

TEST(ConfiguredModeTest, CleanupAttemptsCloseAfterCancelFailureAndCleansSibling)
{
    Net::io_context Io;
    auto Returned = std::make_shared<ScriptedTransport>(Io.get_executor());
    auto Inbound = std::make_shared<ScriptedTransport>(Io.get_executor());
    Returned->FailOnCancel();
    Returned->FailOnClose();

    std::exception_ptr Failure;
    std::exception_ptr Exception;
    Net::co_spawn(
        Io, [&]() -> Net::awaitable<void>
        { Failure = co_await rec::detail::CleanupTransports({Returned, Inbound}); },
        [&Io, &Exception](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            Io.stop();
        });
    Io.run();

    ASSERT_EQ(Exception, nullptr);
    ASSERT_NE(Failure, nullptr);
    try
    {
        std::rethrow_exception(Failure);
    }
    catch (const std::system_error& Error)
    {
        EXPECT_EQ(Prism::Fault::ToCode(Error.code()), Prism::Fault::Code::Blocked);
    }
    EXPECT_EQ(Returned->Cancels(), 1U);
    EXPECT_EQ(Returned->Closes(), 1U);
    EXPECT_EQ(Inbound->Cancels(), 1U);
    EXPECT_EQ(Inbound->Closes(), 1U);
}

TEST(ConfiguredModeTest, WaitWithoutCancellationHookReturnsExplicitUnsupported)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    auto WaitCalls = std::make_shared<std::size_t>(0);
    rec::RecognitionControl Control;
    Control.Wait = [WaitCalls]
    {
        return WaitForEvent(std::chrono::milliseconds(0), rec::RecognitionControlEvent::Cancelled, WaitCalls);
    };
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::operation_not_supported));
    EXPECT_EQ(*WaitCalls, 0U);
    EXPECT_TRUE(Transport->ReadRequests().empty());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, WaitCancellationSafetyFlagIsRequired)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    auto WaitCalls = std::make_shared<std::size_t>(0);
    rec::RecognitionControl Control;
    Control.Wait = [WaitCalls]
    { return WaitForEvent(std::chrono::hours(1), rec::RecognitionControlEvent::Cancelled, WaitCalls); };
    Control.CancelTransport = [] {};
    rec::RecognizeResult Result;

    RunCoro(Io,
        [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::operation_not_supported));
    EXPECT_EQ(*WaitCalls, 0U);
    EXPECT_TRUE(Transport->ReadRequests().empty());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

namespace
{
    /** @brief 记录识别竞速测试的等待退出和取消调用。 */
    struct RaceLifetimeProbe final
    {
        explicit RaceLifetimeProbe(Net::any_io_executor Executor)
            : Started(Executor, 1), Timer(std::move(Executor))
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Started;
        Net::steady_timer Timer;
        bool WaitRetired{false};
        bool ReturnOnAbort{false};
        std::size_t CancelCalls{0};
    };

    auto ObserveLosingWait(std::shared_ptr<RaceLifetimeProbe> Probe)
        -> Net::awaitable<rec::RecognitionControlEvent>
    {
        Probe->Timer.expires_at((Net::steady_timer::time_point::max)());
        (void)Probe->Started.try_send(boost::system::error_code{});
        boost::system::error_code Error;
        co_await Probe->Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        Probe->WaitRetired = true;
        if (Error && !Probe->ReturnOnAbort)
        {
            throw boost::system::system_error(Error);
        }
        co_return rec::RecognitionControlEvent::Cancelled;
    }

    auto FinishAfterWaitStarts(std::shared_ptr<RaceLifetimeProbe> Probe)
        -> Net::awaitable<int>
    {
        co_await Probe->Started.async_receive(Net::use_awaitable);
        co_return 71;
    }

    auto VerifySuccessfulRaceJoinsControl(std::shared_ptr<RaceLifetimeProbe> Probe)
        -> Net::awaitable<void>
    {
        rec::RecognitionControl Control;
        Control.Wait = [Probe] { return ObserveLosingWait(Probe); };
        Control.CancelTransport = [Probe] { ++Probe->CancelCalls; };
        const auto Deadline = rec::RecognitionControl::Clock::now() + std::chrono::hours(1);
        const auto Result = co_await rec::detail::AwaitWithControl(FinishAfterWaitStarts(Probe),
            rec::ControlRaceRequest{std::move(Control), Deadline});
        EXPECT_FALSE(Result.Controlled);
        EXPECT_EQ(Result.Value, 71);
        EXPECT_TRUE(Probe->WaitRetired);
        EXPECT_EQ(Probe->CancelCalls, 0U);
    }
} // namespace

TEST(ConfiguredModeTest, SuccessfulRaceWaitsForLosingControlToRetire)
{
    Net::io_context Io;
    for (const bool ReturnOnAbort : {false, true})
    {
        SCOPED_TRACE(ReturnOnAbort);
        const auto Probe = std::make_shared<RaceLifetimeProbe>(Io.get_executor());
        Probe->ReturnOnAbort = ReturnOnAbort;
        RunCoro(Io, [Probe] { return VerifySuccessfulRaceJoinsControl(Probe); });
        Io.restart();
    }
}

namespace
{
    /** @brief 协调同时到达的识别控制事件并记录退休状态。 */
    struct SimultaneousControlProbe final
    {
        explicit SimultaneousControlProbe(Net::any_io_executor Executor) : Gate(std::move(Executor), 1)
        {
        }

        Net::experimental::concurrent_channel<void(boost::system::error_code)> Gate;
        std::atomic_uint CancelCalls{0};
        std::atomic_bool OperationRetired{false};
    };

    auto WaitForCancellationRelease(std::shared_ptr<SimultaneousControlProbe> Probe)
        -> Net::awaitable<int>
    {
        co_await Probe->Gate.async_receive(Net::use_awaitable);
        Probe->OperationRetired.store(true);
        co_return 19;
    }

    auto ImmediateControlEvent()
        -> Net::awaitable<rec::RecognitionControlEvent>
    {
        co_return rec::RecognitionControlEvent::Cancelled;
    }

    auto VerifySimultaneousControl(std::shared_ptr<SimultaneousControlProbe> Probe)
        -> Net::awaitable<void>
    {
        rec::RecognitionControl Control;
        Control.Wait = [] { return ImmediateControlEvent(); };
        Control.CancelTransport = [Probe]
        {
            ++Probe->CancelCalls;
            (void)Probe->Gate.try_send(boost::system::error_code{});
        };
        const auto Deadline = rec::RecognitionControl::Clock::now();
        const auto Result = co_await rec::detail::AwaitWithControl(WaitForCancellationRelease(Probe),
            rec::ControlRaceRequest{std::move(Control), Deadline});
        EXPECT_TRUE(Result.Controlled);
        EXPECT_TRUE(Probe->OperationRetired.load());
        EXPECT_EQ(Probe->CancelCalls.load(), 1U);
    }
} // namespace

TEST(ConfiguredModeTest, CallerFailureJoinsPendingOperationAndPreservesFirstException)
{
    Net::io_context Io;
    const auto Probe = std::make_shared<SimultaneousControlProbe>(Io.get_executor());
    auto Failure = std::make_exception_ptr(std::runtime_error("control wait failed"));
    rec::RecognitionControl Control;
    Control.Wait = [Failure]() -> Net::awaitable<rec::RecognitionControlEvent>
    {
        co_await Net::post(Net::use_awaitable);
        std::rethrow_exception(Failure);
    };
    Control.CancelTransport = [Probe]
    {
        ++Probe->CancelCalls;
        (void)Probe->Gate.try_send(boost::system::error_code{});
        throw std::runtime_error("secondary cleanup failure");
    };
    const auto Limit = rec::RecognitionControl::Clock::now() + std::chrono::seconds(1);
    const auto Run = [&]() -> Net::awaitable<void>
    {
        (void)co_await rec::detail::AwaitWithControl(WaitForCancellationRelease(Probe),
            rec::ControlRaceRequest{std::move(Control), Limit});
    };
    std::exception_ptr Observed;
    Net::co_spawn(Io, Run(), [&](std::exception_ptr Error) { Observed = std::move(Error); });
    Io.run();
    EXPECT_EQ(Observed, Failure);
    EXPECT_EQ(Probe->CancelCalls.load(), 1U);
    EXPECT_TRUE(Probe->OperationRetired.load());
}

TEST(ConfiguredModeTest, SimultaneousControlSourcesCancelOnlyOnceAndJoinOperation)
{
    Net::io_context Io;
    const auto Probe = std::make_shared<SimultaneousControlProbe>(Io.get_executor());
    std::exception_ptr Failure;
    Net::co_spawn(Io, VerifySimultaneousControl(Probe),
        [&Failure](std::exception_ptr Value) { Failure = std::move(Value); });
    std::thread Worker([&Io] { Io.run(); });
    Io.run();
    Worker.join();
    EXPECT_EQ(Failure, nullptr);
}

namespace
{
    /** @brief 模拟复制时可抛出异常的识别控制等待操作。 */
    struct ThrowingWaitCopy final
    {
        explicit ThrowingWaitCopy(std::shared_ptr<std::atomic<bool>> Value) : Throw(std::move(Value))
        {
        }

        ThrowingWaitCopy(const ThrowingWaitCopy& Other) : Throw(Other.Throw)
        {
            if (Throw->load(std::memory_order_acquire))
                throw std::runtime_error("wait copy failed");
        }

        ThrowingWaitCopy(ThrowingWaitCopy&&) noexcept = default;

        auto operator()() const
            -> Net::awaitable<rec::RecognitionControlEvent>
        {
            co_return rec::RecognitionControlEvent::Cancelled;
        }

        std::shared_ptr<std::atomic<bool>> Throw;
    };

    /** @brief 记录识别控制等待初始化异常测试的状态。 */
    struct SetupFailureProbe final
    {
        std::shared_ptr<std::atomic<bool>> Throw{std::make_shared<std::atomic<bool>>(false)};
        bool Started{false};
        bool Caught{false};
    };

    auto ObserveSetupOperation(std::shared_ptr<SetupFailureProbe> Probe)
        -> Net::awaitable<rec::PrepareResult>
    {
        Probe->Started = true;
        co_return rec::PrepareResult{};
    }

    auto VerifySetupFailure(std::shared_ptr<SetupFailureProbe> Probe)
        -> Net::awaitable<void>
    {
        rec::RecognitionControl Control;
        Control.Wait = ThrowingWaitCopy{Probe->Throw};
        Probe->Throw->store(true, std::memory_order_release);
        try
        {
            (void)co_await rec::detail::AwaitWithControl(ObserveSetupOperation(Probe),
                rec::ControlRaceRequest{std::move(Control),
                    rec::RecognitionControl::Clock::time_point::max()});
        }
        catch (const std::runtime_error&)
        {
            Probe->Caught = true;
        }
    }
} // namespace

TEST(ConfiguredModeTest, FailingControlPreparationDoesNotStartBorrowingOperation)
{
    Net::io_context Io;
    auto Probe = std::make_shared<SetupFailureProbe>();
    std::exception_ptr Failure;
    Net::co_spawn(Io, VerifySetupFailure(Probe),
        [&Failure](std::exception_ptr Value) { Failure = std::move(Value); });
    Io.run();
    EXPECT_FALSE(Failure);
    EXPECT_TRUE(Probe->Caught);
    EXPECT_FALSE(Probe->Started);
}

TEST(ConfiguredModeTest, ReplayFailureRetainsOwnerAndEarlierFailure)
{
    for (const bool PriorFailure : {false, true})
    {
        SCOPED_TRACE(PriorFailure);
        Net::io_context Io;
        auto Pool =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 1U});
        {
            auto Held = Pool->TryAcquire(1U);
            ASSERT_TRUE(Held);
            auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
            Transport->Push(Bytes({0xA1, 0x02, 0x03}));
            auto CallsState = std::make_shared<Calls>();
            auto Prepare = AcceptedPrepare(7);
            const auto Reset = std::make_error_code(std::errc::connection_reset);
            auto Expected = Prism::Fault::Code::ResourceUnavailable;
            Prepare.Status = rec::RecognitionStatus::NoMatch;
            if (PriorFailure)
            {
                Prepare.Status = rec::RecognitionStatus::IoError;
                Prepare.Error = Reset;
                Expected = Prism::Fault::Code::ConnectionReset;
            }
            auto Profile = MakeConfiguredProfile({CallsState, Prepare, AcceptedCommit(7)});
            rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, Pool);
            rec::ConfigMode Mode(Profile);
            rec::RecognizeResult Result;
            RunCoro(Io,
                [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

            EXPECT_FALSE(Result.success);
            EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
            EXPECT_EQ(Result.FaultCode, Expected);
            EXPECT_EQ(Prism::Fault::ToCode(Result.Error), Expected);
            if (PriorFailure)
            {
                EXPECT_EQ(static_cast<std::error_code>(Result.NativeError), Reset);
            }
            EXPECT_EQ(Result.transport, Transport);
            EXPECT_EQ(CallsState->Commit, 0U);
            Io.restart();
            RunCoro(Io,
                [&]() -> Net::awaitable<void>
                {
                    const auto Cancelled = Transport->Cancel();
                    const auto Closed = Transport->Close();
                    const auto Drained = co_await Transport->Activity()->Drain();
                    EXPECT_TRUE(Cancelled);
                    EXPECT_TRUE(Closed);
                    EXPECT_TRUE(Drained);
                });
            EXPECT_EQ(Transport->Cancels(), 1U);
            EXPECT_EQ(Transport->Closes(), 1U);
        }
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }
}
