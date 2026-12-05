/**
 * @file AdmitTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "ModeHelp.hpp"

#include <boost/asio/post.hpp>

namespace
{

    /**
     * @brief 读取一个前缀字节并返回提交结果。
     * @param CallsState 按引用借用的调用计数，须保持至协程结束。
     * @param Context 按值接收的候选及入站载体。
     * @return 读取完成后返回接受状态及移交的入站载体，不检查读取结果。
     */
    auto CommitReadsPrefix(const std::shared_ptr<Calls>& CallsState, rec::CommitContext Context)
        -> Net::awaitable<rec::CommitResult>
    {
        ++CallsState->Commit;
        std::array<std::byte, 1> Prefix{};
        (void)co_await Context.Inbound->ReadSome(Prefix);
        rec::CommitResult Result;
        Result.Candidate = Context.Candidate;
        Result.Status = rec::RecognitionStatus::Accepted;
        Result.Transport = std::move(Context.Inbound);
        co_return Result;
    }

    /** @brief 保存前缀识别、回放和载体关闭结果。 */
    struct TerminalPrefixOutcome final
    {
        /** @brief 配置模式识别结果。 */
        rec::RecognizeResult Recognition;
        /** @brief 回放读取的字节数与终态。 */
        Prism::IoResult ReplayRead{};
        /** @brief 回放读取的目标缓冲。 */
        std::vector<std::byte> ReplayBytes;
        /** @brief 识别是否返回载体。 */
        bool HasTransport{false};
        /** @brief 回放读取是否返回。 */
        bool ReplayCompleted{false};
        /** @brief 关闭请求是否受理。 */
        bool CloseSubmitted{false};
        /** @brief 关闭分派等待是否成功。 */
        bool CloseDispatched{false};
        /** @brief 活动排空是否成功。 */
        bool Drained{false};
        /** @brief 检查回调次数。 */
        std::size_t Inspect{0};
        /** @brief 准备回调次数。 */
        std::size_t Prepare{0};
        /** @brief 提交回调次数。 */
        std::size_t Commit{0};
    };

    /**
     * @brief 前缀识别协程借用的测试对象。
     * @details 所有引用须保持至协程结束。
     */
    struct TerminalPrefixRun final
    {
        /** @brief 执行识别的配置模式。 */
        rec::ConfigMode& Mode;
        /** @brief 提供脚本化输入的载体句柄。 */
        std::shared_ptr<ScriptedTransport>& Transport;
        /** @brief 识别过程中使用的探测缓冲。 */
        rec::ProbeBuf& Buffer;
        /** @brief 接收识别与关闭结果的对象。 */
        TerminalPrefixOutcome& Outcome;
    };

    /**
     * @brief 识别前缀，并在返回载体时回放数据、关闭和排空。
     * @param Request 按值接收的借用对象集合。
     * @return 识别完成且返回载体的关闭处理结束后返回。
     */
    [[nodiscard]] auto RunTerminalPrefix(TerminalPrefixRun Request)
        -> Net::awaitable<void>
    {
        auto& Outcome = Request.Outcome;
        Outcome.Recognition = co_await Request.Mode.Recognize(Request.Transport, Request.Buffer);
        if (Outcome.Recognition.transport)
        {
            Outcome.HasTransport = true;
            Outcome.ReplayRead = co_await Outcome.Recognition.transport->ReadSome(Outcome.ReplayBytes);
            Outcome.ReplayCompleted = true;
            const auto Closed = Outcome.Recognition.transport->Close();
            Outcome.CloseSubmitted = static_cast<bool>(Closed);
            if (Closed)
            {
                const auto Dispatched = co_await Outcome.Recognition.transport->AwaitCloseDispatch();
                Outcome.CloseDispatched = static_cast<bool>(Dispatched);
            }
            Outcome.Drained = static_cast<bool>(co_await Outcome.Recognition.transport->Activity()->Drain());
            Outcome.Recognition.transport.reset();
        }
    }

    /**
     * @brief 在窗口读取路径中脚本化一次前缀及读取终态。
     * @param Prefix 推入脚本化载体的前缀。
     * @param MinimumBytes 候选要求的最小字节数。
     * @param Terminal 随前缀交付的终态。
     * @return 识别、回放、关闭和回调次数的观察结果。
     */
    [[nodiscard]] auto RunTerminalPrefixScenario(std::vector<std::byte> Prefix,
                                                 const std::size_t MinimumBytes,
                                                 const std::error_code Terminal)
        -> TerminalPrefixOutcome
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        const auto Expected = Prefix;
        Transport->Push(std::move(Prefix), Terminal);
        auto CallsState = std::make_shared<Calls>();
        ConfiguredProfileRequest Request;
        Request.State = CallsState;
        Request.Prepare = AcceptedPrepare(7);
        Request.Commit = AcceptedCommit(7);
        Request.MinimumBytes = MinimumBytes;
        Request.UseAvailableWindow = true;
        const auto Profile = MakeConfiguredProfile(std::move(Request));
        rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
        rec::ConfigMode Mode(Profile);
        TerminalPrefixOutcome Outcome;
        Outcome.ReplayBytes.resize(Expected.size());

        RunCoro(Io, [&] { return RunTerminalPrefix({Mode, Transport, Buffer, Outcome}); });

        Outcome.Inspect = CallsState->Inspect;
        Outcome.Prepare = CallsState->Prepare;
        Outcome.Commit = CallsState->Commit;
        return Outcome;
    }
} // namespace

TEST(ConfiguredModeTest, ProcessesCompletePrefixBeforeEofButRejectsIncompletePrefixAndReset)
{
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    const auto Complete = RunTerminalPrefixScenario(Bytes({0xA1, 0x02, 0x03}), 3U, Eof);
    EXPECT_TRUE(Complete.Recognition.success);
    EXPECT_EQ(Complete.Recognition.Status, rec::RecognitionStatus::Accepted);
    EXPECT_EQ(Complete.Inspect, 1U);
    EXPECT_EQ(Complete.Prepare, 1U);
    EXPECT_EQ(Complete.Commit, 1U);
    EXPECT_TRUE(Complete.HasTransport);
    EXPECT_TRUE(Complete.ReplayCompleted);
    EXPECT_TRUE(Complete.CloseSubmitted);
    EXPECT_TRUE(Complete.CloseDispatched);
    EXPECT_TRUE(Complete.Drained);
    EXPECT_EQ(Complete.ReplayBytes,
              (std::vector<std::byte>{std::byte{0xA1}, std::byte{0x02}, std::byte{0x03}}));
    EXPECT_EQ(Complete.ReplayRead.Bytes, Complete.ReplayBytes.size());
    EXPECT_EQ(Complete.ReplayRead.Failure.Code, Prism::Fault::Code::Eof);

    const auto Incomplete = RunTerminalPrefixScenario(Bytes({0xA1, 0x02}), 3U, Eof);
    EXPECT_FALSE(Incomplete.Recognition.success);
    EXPECT_EQ(Incomplete.Recognition.Status, rec::RecognitionStatus::EndOfStream);
    EXPECT_EQ(Incomplete.Inspect, 1U);
    EXPECT_EQ(Incomplete.Prepare, 0U);
    EXPECT_EQ(Incomplete.Commit, 0U);

    const auto Reset = RunTerminalPrefixScenario(Bytes({0xA1, 0x02, 0x03}), 3U,
                                                 std::make_error_code(std::errc::connection_reset));
    EXPECT_FALSE(Reset.Recognition.success);
    EXPECT_EQ(Reset.Recognition.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Reset.Commit, 0U);
}

TEST(ConfiguredModeTest, InspectsPreparesAndCommitsOnlyConfiguredCandidate)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03, 0x04}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_TRUE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::Accepted);
    EXPECT_EQ(Result.Candidate, 7);
    EXPECT_EQ(Result.detected, Prism::Contract::ProtocolType::Vless);
    EXPECT_EQ(CallsState->Prepare, 1U);
    EXPECT_EQ(CallsState->Commit, 1U);
    ASSERT_EQ(Transport->ReadRequests().size(), 1U);
    EXPECT_EQ(Transport->ReadRequests().front(), 3U);
    ASSERT_NE(Result.transport, nullptr);
    std::array<std::byte, 3> Replay{};
    Io.restart();
    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                const auto Read = co_await Result.transport->ReadSome(Replay);
                EXPECT_FALSE(Read.Failure.Failed());
                EXPECT_EQ(Read.Bytes, Replay.size());
            });
    EXPECT_EQ(Replay, (std::array<std::byte, 3>{std::byte{0xA1}, std::byte{0x02}, std::byte{0x03}}));
    std::array<std::byte, 1> Tail{};
    Io.restart();
    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                const auto Read = co_await Result.transport->ReadSome(Tail);
                EXPECT_EQ(Read.Bytes, Tail.size());
            });
    EXPECT_EQ(Tail.front(), std::byte{0x04});
}

TEST(ConfiguredModeTest, UsesCandidateBoundaryWithoutConsumingPayload)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03, 0x04, 0x05}));
    auto CallsState = std::make_shared<Calls>();
    rec::ProfileSpec Spec;
    Spec.Mode = rec::RecognitionMode::Configured;
    Spec.ConfiguredCandidate = 7;
    Spec.Budget.MaxProbeBytes = 32;
    rec::CandidateSpec Candidate;
    Candidate.Id = 7;
    Candidate.Name = "bounded-next-read";
    Candidate.Protocol = Prism::Contract::ProtocolType::Vless;
    Candidate.Kind = rec::CandidateKind::Cleartext;
    Candidate.RequiresAuthentication = true;
    Candidate.FirstBytes = {0xA1};
    Candidate.MinimumBytes = 1;
    Candidate.Inspect = [](const rec::ProbeSnapshot& Snapshot)
    {
        if (Snapshot.Size() < 4U)
        {
            return rec::MatchState::NeedMore;
        }
        return rec::MatchState::Structural;
    };
    Candidate.NextBoundary = [](const rec::ProbeSnapshot&) { return 4U; };
    Candidate.Prepare = [](rec::PrepareContext Context) -> Net::awaitable<rec::PrepareResult>
    { co_return AcceptedPrepare(Context.Candidate); };
    Candidate.Commit = ConfiguredCommitOperation{CallsState, AcceptedCommit(7)};
    Spec.Candidates.push_back(std::move(Candidate));
    const auto Compiled = rec::Profile::Compile(std::move(Spec));
    ASSERT_TRUE(Compiled.has_value());
    rec::ProbeBuf Buffer(32, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Compiled.value());
    rec::RecognizeResult Result;
    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });
    ASSERT_TRUE(Result.success);
    EXPECT_EQ(Transport->ReadRequests(), (std::vector<std::size_t>{1U, 3U}));
    ASSERT_NE(Result.transport, nullptr);
    std::array<std::byte, 4> Prefix{};
    Io.restart();
    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                const auto Read = co_await Result.transport->ReadSome(Prefix);
                EXPECT_FALSE(Read.Failure.Failed());
                EXPECT_EQ(Read.Bytes, Prefix.size());
            });
    EXPECT_EQ(Prefix,
              (std::array<std::byte, 4>{std::byte{0xA1}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}}));
    std::array<std::byte, 1> Tail{};
    Io.restart();
    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                const auto Read = co_await Result.transport->ReadSome(Tail);
                EXPECT_FALSE(Read.Failure.Failed());
                EXPECT_EQ(Read.Bytes, Tail.size());
            });
    EXPECT_EQ(Tail[0], std::byte{0x05});
}

TEST(ConfiguredModeTest, RejectsProfileWithDifferentMode)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    ConfiguredProfileRequest Request{CallsState, AcceptedPrepare(7), AcceptedCommit(7)};
    Request.Mode = rec::RecognitionMode::Deterministic;
    auto Profile = MakeConfiguredProfile(std::move(Request));
    ASSERT_NE(Profile, nullptr);
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Mode, rec::RecognitionMode::Deterministic);
    EXPECT_EQ(CallsState->Inspect, 0U);
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
    EXPECT_TRUE(Transport->ReadRequests().empty());
}

TEST(ConfiguredModeTest, MixedTrialRejectsConfiguredProfile)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    ASSERT_NE(Profile, nullptr);
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::TrialMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Mode, rec::RecognitionMode::Configured);
    EXPECT_EQ(CallsState->Inspect, 0U);
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
    EXPECT_TRUE(Transport->ReadRequests().empty());
}

TEST(ConfiguredModeTest, CredentialFailureDoesNotCommitOrRetry)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Prepare = AcceptedPrepare(7);
    Prepare.Status = rec::RecognitionStatus::NoMatch;
    auto Profile = MakeConfiguredProfile({CallsState, Prepare, AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::NoMatch);
    EXPECT_EQ(CallsState->Prepare, 1U);
    EXPECT_EQ(CallsState->Commit, 0U);
    EXPECT_EQ(Transport->Writes(), 0U);
    EXPECT_EQ(Transport->Closes(), 0U);
}

TEST(ConfiguredModeTest, CommitFailureIsTerminalAndNotRetried)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Commit = AcceptedCommit(7);
    Commit.Status = rec::RecognitionStatus::IoError;
    Commit.Error = std::make_error_code(std::errc::connection_reset);
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), Commit});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::connection_reset));
    EXPECT_EQ(CallsState->Commit, 1U);
    EXPECT_EQ(Transport->Writes(), 0U);
}

TEST(ConfiguredModeTest, ReturnsBudgetExceededBeforeReadingWhenBufferCannotMeetBoundary)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(2, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::BudgetExceeded);
    EXPECT_TRUE(Transport->ReadRequests().empty());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, PreservesEofAndPollutedPrepareAsTerminalStates)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1}));
    Transport->Push({});
    auto CallsState = std::make_shared<Calls>();
    auto Prepare = AcceptedPrepare(7);
    Prepare.Status = rec::RecognitionStatus::Polluted;
    Prepare.Polluted = true;
    auto Profile = MakeConfiguredProfile({CallsState, Prepare, AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::EndOfStream);
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, PollutedPrepareStopsBeforeCommit)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Prepare = AcceptedPrepare(7);
    Prepare.Status = rec::RecognitionStatus::NoMatch;
    Prepare.Polluted = true;
    auto Profile = MakeConfiguredProfile({CallsState, Prepare, AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::Polluted);
    EXPECT_TRUE(Result.Polluted);
    EXPECT_EQ(CallsState->Prepare, 1U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, CancellationIsReportedWithoutTouchingTransport)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;
    rec::RecognitionControl Control;
    Control.Cancelled = [] { return true; };

    RunCoro(Io,
            [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::operation_canceled));
    EXPECT_TRUE(Transport->ReadRequests().empty());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, EnforcesCallerDeadlineBeforeReading)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognitionControl Control;
    Control.Deadline = rec::RecognitionControl::Clock::now() - std::chrono::milliseconds(1);
    rec::RecognizeResult Result;

    RunCoro(Io,
            [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer, Control); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::TimedOut);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::timed_out));
    EXPECT_TRUE(Transport->ReadRequests().empty());
    EXPECT_EQ(CallsState->Prepare, 0U);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, PipelineProfilePathUsesConfiguredCoordinator)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    auto BytePool = MakeConfiguredProbeBytePool();
    rec::Pipeline Pipeline(Profile, BytePool);
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, BytePool);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Pipeline.Recognize(Transport, Buffer); });

    EXPECT_TRUE(Result.success);
    EXPECT_EQ(Result.Mode, rec::RecognitionMode::Configured);
    EXPECT_EQ(Result.Candidate, 7);
    EXPECT_EQ(CallsState->Prepare, 1U);
    EXPECT_EQ(CallsState->Commit, 1U);
}

TEST(ConfiguredModeTest, PreparedCandidateCommitIsOneShot)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    const auto Handle = Profile->FindCandidate(7);
    rec::PrepCand Prepared(Handle, AcceptedPrepare(7));
    rec::CommitContext Context;
    Context.Inbound = Transport;
    rec::CommitResult First;
    rec::CommitResult Second;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                First = co_await Prepared.Commit(Context);
                Second = co_await Prepared.Commit(Context);
            });

    EXPECT_EQ(First.Status, rec::RecognitionStatus::Accepted);
    EXPECT_EQ(Second.Status, rec::RecognitionStatus::Polluted);
    EXPECT_TRUE(Second.Polluted);
    EXPECT_EQ(CallsState->Commit, 1U);
}

TEST(ConfiguredModeTest, PollutedCommitAttemptCannotBeRetried)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::PrepCand Prepared(Profile->FindCandidate(7), AcceptedPrepare(7));
    rec::CommitContext Polluted;
    Polluted.Inbound = Transport;
    Polluted.Polluted = true;
    rec::CommitContext Clean;
    Clean.Inbound = Transport;
    rec::CommitResult First;
    rec::CommitResult Second;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                First = co_await Prepared.Commit(Polluted);
                Second = co_await Prepared.Commit(Clean);
            });

    EXPECT_EQ(First.Status, rec::RecognitionStatus::Polluted);
    EXPECT_EQ(Second.Status, rec::RecognitionStatus::Polluted);
    EXPECT_EQ(CallsState->Commit, 0U);
}

TEST(ConfiguredModeTest, FailedCommitClosesConsumedCallbackTransportAndReturnsNoSuccessor)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Commit = AcceptedCommit(7);
    Commit.Status = rec::RecognitionStatus::IoError;
    CallsState->ConsumeCommitReplay = true;
    auto Decoy = std::make_shared<ScriptedTransport>(Io.get_executor());
    CallsState->ReturnedTransport = Decoy;
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), Commit});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Result.transport, nullptr);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_EQ(Decoy->Cancels(), 1U);
    EXPECT_EQ(Decoy->Closes(), 1U);
    EXPECT_TRUE(CallsState->CommitCompleted);
}

TEST(ConfiguredModeTest, SuccessfulEmptyCommitTransportDoesNotReplayAgain)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
    rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Profile);
    rec::RecognizeResult Result;
    CallsState->ReturnEmptyOnCommit = true;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_FALSE(Result.success);
    EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
    EXPECT_EQ(Result.Error, std::make_error_code(std::errc::operation_not_supported));
    EXPECT_EQ(Result.transport, nullptr);
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Transport->Closes(), 1U);
}

TEST(ConfiguredModeTest, CommitReadsPrefixAndReturnsOnlyUnconsumedSuccessor)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(Bytes({0xA1, 0x02, 0x03}));
    auto CallsState = std::make_shared<Calls>();
    rec::ProfileSpec Spec;
    Spec.Mode = rec::RecognitionMode::Configured;
    Spec.ConfiguredCandidate = 7;
    Spec.Budget.MaxProbeBytes = 32;
    rec::CandidateSpec Candidate;
    Candidate.Id = 7;
    Candidate.Name = "configured-successor";
    Candidate.Protocol = Prism::Contract::ProtocolType::Vless;
    Candidate.Kind = rec::CandidateKind::Opaque;
    Candidate.RequiresAuthentication = true;
    Candidate.FirstBytes = {0xA1};
    Candidate.MinimumBytes = 3;
    Candidate.Inspect = [](const rec::ProbeSnapshot& Snapshot)
    {
        if (Snapshot.Size() < 3)
        {
            return rec::MatchState::NeedMore;
        }
        return rec::MatchState::Structural;
    };
    Candidate.Prepare = [CallsState](rec::PrepareContext Context) -> Net::awaitable<rec::PrepareResult>
    {
        ++CallsState->Prepare;
        co_return AcceptedPrepare(Context.Candidate);
    };
    Candidate.Commit = [CallsState](rec::CommitContext Context)
    { return CommitReadsPrefix(CallsState, std::move(Context)); };
    Spec.Candidates.push_back(std::move(Candidate));
    const auto Compiled = rec::Profile::Compile(std::move(Spec));
    ASSERT_TRUE(Compiled.has_value());
    rec::ProbeBuf Buffer(32, MakeConfiguredProbeBytePool());
    rec::ConfigMode Mode(Compiled.value());
    rec::RecognizeResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

    EXPECT_TRUE(Result.success);
    ASSERT_NE(Result.transport, nullptr);
    std::array<std::byte, 2> Tail{};
    Io.restart();
    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                const auto Read = co_await Result.transport->ReadSome(Tail);
                EXPECT_FALSE(Read.Failure.Failed());
                EXPECT_EQ(Read.Bytes, Tail.size());
            });
    EXPECT_EQ(Tail, (std::array<std::byte, 2>{std::byte{0x02}, std::byte{0x03}}));
}

TEST(ConfiguredModeTest, ReplayPoolExhaustionPreventsCommit)
{
    Net::io_context Io;
    auto Pool = std::make_shared<Prism::Memory::BytePool>(
        Prism::Memory::BytePoolOptions{64U * 1024U, 1U});
    {
        auto Held = Pool->TryAcquire(1U);
        ASSERT_TRUE(Held);
        ASSERT_EQ(Pool->UsedBytes(), Pool->BlockSize());
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->FailOnCancel();
        Transport->Push(Bytes({0xA1, 0x02, 0x03}));
        auto CallsState = std::make_shared<Calls>();
        auto Profile = MakeConfiguredProfile({CallsState, AcceptedPrepare(7), AcceptedCommit(7)});
        rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, Pool);
        rec::ConfigMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                { Result = co_await Mode.Recognize(Transport, Buffer); });

        EXPECT_EQ(CallsState->Prepare, 1U);
        EXPECT_EQ(CallsState->Commit, 0U);
        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
        EXPECT_EQ(Result.FaultCode, Prism::Fault::Code::ResourceUnavailable);
        ASSERT_EQ(Result.transport, Transport);
        EXPECT_EQ(Transport->Cancels(), 0U);
        EXPECT_EQ(Transport->Closes(), 0U);
        EXPECT_EQ(Pool->UsedBytes(), Pool->BlockSize());
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    EXPECT_TRUE(Result.transport->Cancel());
                    co_await Net::post(Io.get_executor(), Net::use_awaitable);
                    EXPECT_EQ(Transport->Cancels(), 1U);
                    EXPECT_TRUE(Result.transport->Close());
                    const auto Drained = co_await Result.transport->Activity()->Drain();
                    EXPECT_TRUE(Drained);
                });
        EXPECT_EQ(Transport->Closes(), 1U);
        EXPECT_EQ(Result.FaultCode, Prism::Fault::Code::ResourceUnavailable);
    }
    EXPECT_EQ(Pool->UsedBytes(), 0U);
}

TEST(MixedTrialModeTest, ReplayPoolExhaustionPreventsCommit)
{
    Net::io_context Io;
    auto Pool = std::make_shared<Prism::Memory::BytePool>(
        Prism::Memory::BytePoolOptions{64U * 1024U, 1U});
    {
        auto Held = Pool->TryAcquire(1U);
        ASSERT_TRUE(Held);
        ASSERT_EQ(Pool->UsedBytes(), Pool->BlockSize());
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xA1, 0x02, 0x03}));
        auto CallsState = std::make_shared<Calls>();
        ConfiguredProfileRequest Request;
        Request.State = CallsState;
        Request.Prepare = AcceptedPrepare(7);
        Request.Commit = AcceptedCommit(7);
        Request.Mode = rec::RecognitionMode::MixedTrial;
        auto Profile = MakeConfiguredProfile(std::move(Request));
        ASSERT_NE(Profile, nullptr);
        rec::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, Pool);
        rec::TrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                { Result = co_await Mode.Recognize(Transport, Buffer); });

        EXPECT_EQ(CallsState->Prepare, 1U);
        EXPECT_EQ(CallsState->Commit, 0U);
        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
        EXPECT_EQ(Result.FaultCode, Prism::Fault::Code::ResourceUnavailable);
        ASSERT_EQ(Result.transport, Transport);
        EXPECT_EQ(Transport->Cancels(), 0U);
        EXPECT_EQ(Transport->Closes(), 0U);
        EXPECT_EQ(Pool->UsedBytes(), Pool->BlockSize());
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    const auto Cancelled = Result.transport->Cancel();
                    const auto Closed = Result.transport->Close();
                    const auto Drained = co_await Result.transport->Activity()->Drain();
                    EXPECT_TRUE(Cancelled);
                    EXPECT_TRUE(Closed);
                    EXPECT_TRUE(Drained);
                });
        EXPECT_EQ(Transport->Cancels(), 1U);
        EXPECT_EQ(Transport->Closes(), 1U);
    }
    EXPECT_EQ(Pool->UsedBytes(), 0U);
}
