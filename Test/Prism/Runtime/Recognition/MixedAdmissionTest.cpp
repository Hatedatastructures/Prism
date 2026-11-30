/**
 * @file MixedAdmissionTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "MixedSupport.hpp"

#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/write.hpp>

TEST(MixedTrialModeTest, ChoosesAuthenticatedWinnerInPriorityOrder)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto First = MakeState(1);
        auto Winner = MakeState(2, true);
        auto Last = MakeState(3);
        auto Profile = MakeMixedProfile({First, Winner, Last});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Accepted);
        EXPECT_EQ(Result.Candidate, Winner->Id);
        EXPECT_EQ(First->Prepare, 1U);
        EXPECT_EQ(Winner->Prepare, 1U);
        EXPECT_EQ(Last->Prepare, 1U);
        EXPECT_EQ(First->Commit, 0U);
        EXPECT_EQ(Winner->Commit, 1U);
        EXPECT_EQ(Last->Commit, 0U);
        EXPECT_EQ(Transport->Writes(), 0U);
        EXPECT_EQ(Transport->Closes(), 0U);
        ASSERT_NE(Result.transport, nullptr);
        std::array<std::byte, 2> Replay{};
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    const auto Read = co_await Result.transport->ReadSome(Replay);
                    EXPECT_FALSE(Read.Failure.Failed());
                    EXPECT_EQ(Read.Bytes, Replay.size());
                });
        EXPECT_EQ(Replay, (std::array<std::byte, 2>{std::byte{0xB2}, std::byte{0x01}}));
    }

TEST(MixedTrialModeTest, AcceptsFirstPriorityWinner)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto Winner = MakeState(1, true);
        auto Loser = MakeState(2);
        auto Profile = MakeMixedProfile({Winner, Loser});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        EXPECT_EQ(Result.Candidate, Winner->Id);
        EXPECT_EQ(Winner->Commit, 1U);
        EXPECT_EQ(Loser->Commit, 0U);
    }

TEST(MixedTrialModeTest, AcceptsLastPriorityWinner)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto Loser = MakeState(1);
        auto Winner = MakeState(2, true);
        auto Profile = MakeMixedProfile({Loser, Winner});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        EXPECT_EQ(Result.Candidate, Winner->Id);
        EXPECT_EQ(Loser->Prepare, 1U);
        EXPECT_EQ(Winner->Prepare, 1U);
        EXPECT_EQ(Loser->Commit, 0U);
        EXPECT_EQ(Winner->Commit, 1U);
    }

TEST(MixedTrialModeTest, ReturnsNoMatchAfterAllCandidatesReject)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto First = MakeState(1);
        auto Second = MakeState(2);
        auto Profile = MakeMixedProfile({First, Second});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::NoMatch);
        EXPECT_EQ(First->Prepare, 1U);
        EXPECT_EQ(Second->Prepare, 1U);
        EXPECT_EQ(First->Commit, 0U);
        EXPECT_EQ(Second->Commit, 0U);
    }

TEST(MixedTrialModeTest, RejectsMultipleAuthenticatedCandidatesAsAmbiguous)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto First = MakeState(1, true);
        auto Second = MakeState(2, true);
        First->Priority = 10;
        Second->Priority = 10;
        auto Profile = MakeMixedProfile({First, Second});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Ambiguous);
        EXPECT_EQ(First->Prepare, 1U);
        EXPECT_EQ(Second->Prepare, 1U);
        EXPECT_EQ(First->Commit, 0U);
        EXPECT_EQ(Second->Commit, 0U);
        EXPECT_EQ(Transport->Writes(), 0U);
        EXPECT_EQ(Transport->Closes(), 0U);
    }

TEST(MixedTrialModeTest, PreparedCleartextAndAuthenticatedOpaqueRemainAmbiguous)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto Cleartext = MakeState(1, true);
        auto Opaque = MakeState(2, true);
        Cleartext->Kind = rec::CandidateKind::Cleartext;
        Cleartext->Priority = 10;
        Opaque->Priority = 10;
        auto Profile = MakeMixedProfile({Cleartext, Opaque});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Ambiguous);
        EXPECT_EQ(Cleartext->Prepare, 1U);
        EXPECT_EQ(Opaque->Prepare, 1U);
        EXPECT_EQ(Cleartext->Commit, 0U);
        EXPECT_EQ(Opaque->Commit, 0U);
    }

TEST(MixedTrialModeTest, SelectsUniqueHighestPriorityPreparedCandidate)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto LowerPriority = MakeState(1, true);
        auto HigherPriority = MakeState(2, true);
        LowerPriority->Priority = 10;
        HigherPriority->Priority = 20;
        HigherPriority->Protocol = Prism::Contract::ProtocolType::Socks5;
        auto Profile = MakeMixedProfile({LowerPriority, HigherPriority});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Accepted);
        EXPECT_EQ(Result.Candidate, HigherPriority->Id);
        EXPECT_EQ(Result.detected, Prism::Contract::ProtocolType::Socks5);
        EXPECT_EQ(LowerPriority->Prepare, 1U);
        EXPECT_EQ(HigherPriority->Prepare, 1U);
        EXPECT_EQ(LowerPriority->Commit, 0U);
        EXPECT_EQ(HigherPriority->Commit, 1U);
    }

TEST(MixedTrialModeTest, DeterministicRouteRejectsAmbiguityAtProfileCompile)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto First = MakeState(1, true);
        auto Second = MakeState(2, true);
        auto Profile = MakeMixedProfile(MixedProfileOptions{
            std::vector<std::shared_ptr<CandidateState>>{First, Second}, 8, 2, {}, 32,
            rec::InvalidCandidate, rec::RecognitionMode::Deterministic, false});
        EXPECT_EQ(Profile, nullptr);
        EXPECT_EQ(First->Prepare, 0U);
        EXPECT_EQ(Second->Prepare, 0U);
    }

TEST(MixedTrialModeTest, DeterministicRouteAuthenticatesOnlyTheIndexedCandidate)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xA1, 0x01}));
        auto Winner = MakeState(1, true);
        Winner->FirstByte = 0xA1;
        auto Other = MakeState(2, true);
        Other->FirstByte = 0xA2;
        auto Profile = MakeMixedProfile(MixedProfileOptions{
            std::vector<std::shared_ptr<CandidateState>>{Winner, Other}, 8, 2, {}, 32,
            rec::InvalidCandidate, rec::RecognitionMode::Deterministic});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Accepted);
        EXPECT_EQ(Result.Candidate, Winner->Id);
        EXPECT_EQ(Winner->Prepare, 1U);
        EXPECT_EQ(Winner->Commit, 1U);
        EXPECT_EQ(Other->Prepare, 0U);
        EXPECT_EQ(Other->Commit, 0U);
    }

TEST(MixedTrialModeTest, RequestsOnlyTheSmallestInitialBoundary)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01, 0x02, 0x03, 0x04}));
        auto Short = MakeState(1, true);
        auto Long = MakeState(2);
        auto Profile = MakeMixedProfile(MixedProfileOptions{
            std::vector<std::shared_ptr<CandidateState>>{Short, Long}, 8, 2});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        ASSERT_FALSE(Transport->ReadRequests().empty());
        EXPECT_EQ(Transport->ReadRequests().front(), 2U);
        EXPECT_TRUE(Result.success);
    }

TEST(MixedTrialModeTest, StopsAtCryptoTrialBudgetBeforeTryingAnotherCandidate)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto First = MakeState(1);
        auto Second = MakeState(2, true);
        auto Profile = MakeMixedProfile(MixedProfileOptions{
            std::vector<std::shared_ptr<CandidateState>>{First, Second}, 1});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_EQ(Result.Status, rec::RecognitionStatus::BudgetExceeded);
        EXPECT_EQ(Result.CryptoTrials, 1U);
        EXPECT_EQ(First->Prepare, 1U);
        EXPECT_EQ(Second->Prepare, 0U);
        EXPECT_EQ(First->Commit, 0U);
    }

TEST(MixedTrialModeTest, PollutedCandidateTerminatesWithoutCommitOrLoserTrial)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto Polluted = MakeState(1);
        Polluted->Polluted = true;
        Polluted->PrepareStatus = rec::RecognitionStatus::NoMatch;
        auto Loser = MakeState(2);
        auto Profile = MakeMixedProfile({Polluted, Loser});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Polluted);
        EXPECT_TRUE(Result.Polluted);
        EXPECT_EQ(Polluted->Prepare, 1U);
        EXPECT_EQ(Loser->Prepare, 0U);
        EXPECT_EQ(Polluted->Commit, 0U);
        EXPECT_EQ(Transport->Writes(), 0U);
        EXPECT_EQ(Transport->Closes(), 0U);
    }

TEST(MixedTrialModeTest, CommitFailureDoesNotRetryAnotherAuthenticatedCandidate)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto Winner = MakeState(1, true);
        auto Loser = MakeState(2);
        Winner->CommitStatus = rec::RecognitionStatus::IoError;
        Winner->CommitError = std::make_error_code(std::errc::connection_reset);
        auto Profile = MakeMixedProfile({Winner, Loser});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
        EXPECT_EQ(Result.Error, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Winner->Commit, 1U);
        EXPECT_EQ(Loser->Commit, 0U);
    }

TEST(MixedTrialModeTest, NeedMoreReadsTheNextSmallestBoundary)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2}));
        Transport->Push(Bytes({0x01}));
        auto State = MakeState(1, true);
        State->InspectMinimum = 2;
        auto Profile = MakeMixedProfile(MixedProfileOptions{
            std::vector<std::shared_ptr<CandidateState>>{State}, 8, 1});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        ASSERT_EQ(Transport->ReadRequests().size(), 2U);
        EXPECT_EQ(Transport->ReadRequests()[0], 1U);
        EXPECT_EQ(Transport->ReadRequests()[1], 1U);
        EXPECT_EQ(State->Inspect, 2U);
        EXPECT_EQ(State->Prepare, 1U);
    }

TEST(MixedTrialModeTest, WrongFirstByteRejectsIndexedCandidates)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xC2, 0x01}));
        auto State = MakeState(1, true);
        auto Profile = MakeMixedProfile({State});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::NoMatch);
        EXPECT_EQ(State->Inspect, 0U);
        EXPECT_EQ(State->Prepare, 0U);
    }

TEST(MixedTrialModeTest, FallbackCandidateCanMatchAnUnindexedFirstByte)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xC2, 0x01}));
        auto State = MakeState(1, true);
        State->Fallback = true;
        auto Profile = MakeMixedProfile({State});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_TRUE(Result.success);
        EXPECT_EQ(Result.Candidate, State->Id);
        EXPECT_EQ(State->Inspect, 1U);
        EXPECT_EQ(State->Prepare, 1U);
    }

TEST(MixedTrialModeTest, FailedCommitClosesCallbackTransportAndReturnsNoSuccessor)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto State = MakeState(1, true);
        State->CommitStatus = rec::RecognitionStatus::IoError;
        State->ReturnedTransport = std::make_shared<ScriptedTransport>(Io.get_executor());
        State->CloseReturnedTransportBeforeReturn = true;
        auto Profile = MakeMixedProfile({State});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
        EXPECT_EQ(Result.transport, nullptr);
        const auto Decoy = std::dynamic_pointer_cast<ScriptedTransport>(State->ReturnedTransport);
        ASSERT_NE(Decoy, nullptr);
        EXPECT_EQ(Decoy->Cancels(), 1U);
        EXPECT_EQ(Decoy->Closes(), 1U);
        EXPECT_EQ(Transport->Cancels(), 1U);
        EXPECT_EQ(Transport->Closes(), 1U);
    }

TEST(MixedTrialModeTest, PollutedCommitReturnsSafeReplay)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto State = MakeState(1, true);
        State->CommitStatus = rec::RecognitionStatus::Polluted;
        State->ReturnedTransport = std::make_shared<ScriptedTransport>(Io.get_executor());
        auto Profile = MakeMixedProfile({State});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::Polluted);
        EXPECT_TRUE(Result.Polluted);
        EXPECT_EQ(Result.transport, nullptr);
        const auto Decoy = std::dynamic_pointer_cast<ScriptedTransport>(State->ReturnedTransport);
        ASSERT_NE(Decoy, nullptr);
        EXPECT_EQ(Decoy->Cancels(), 1U);
        EXPECT_EQ(Decoy->Closes(), 1U);
        EXPECT_EQ(Transport->Cancels(), 1U);
        EXPECT_EQ(Transport->Closes(), 1U);
    }

TEST(MixedTrialModeTest, SuccessfulEmptyCommitDoesNotReplayConsumedInput)
    {
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Bytes({0xB2, 0x01}));
        auto State = MakeState(1, true);
        State->ReturnEmptyOnCommit = true;
        auto Profile = MakeMixedProfile({State});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, MakeMixedTrialProbeBytePool());
        rec::MixedTrialMode Mode(Profile);
        rec::RecognizeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await Mode.Recognize(Transport, Buffer);
                });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, rec::RecognitionStatus::IoError);
        EXPECT_EQ(Result.Error, std::make_error_code(std::errc::operation_not_supported));
        EXPECT_EQ(Result.transport, nullptr);
        EXPECT_EQ(Result.preread.size(), 2U);
        EXPECT_EQ(Transport->Cancels(), 1U);
        EXPECT_EQ(Transport->Closes(), 1U);
    }

namespace
{
    enum class TerminalAdmissionCase
    {
        CompleteEof,
        IncompleteEof,
        InjectedReset,
    };

    struct EofAdmissionFixture final
    {
        explicit EofAdmissionFixture(Net::any_io_executor Executor)
            : Acceptor(Executor, {Net::ip::address_v4::loopback(), 0}), Peer(Executor),
              Bytes(MakeMixedTrialProbeBytePool())
        {
        }

        Net::ip::tcp::acceptor Acceptor;
        Net::ip::tcp::socket Peer;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::Reliable> Socket;
    };

    /** @brief 等待预读链和真实 socket 均完成最终关闭。 */
    auto CloseEofAdmission(EofAdmissionFixture& State, Prism::SharedTransmission Root)
        -> Net::awaitable<void>
    {
        const auto Closed = Root->Close();
        EXPECT_TRUE(Closed);
        if (Closed)
        {
            EXPECT_TRUE(co_await Root->Activity()->Drain());
            EXPECT_TRUE(co_await State.Socket->Activity()->Drain());
            EXPECT_TRUE(Root->Activity()->IsRetired());
            EXPECT_TRUE(State.Socket->Activity()->IsRetired());
        }
        boost::system::error_code Error;
        State.Peer.close(Error);
    }

    /** @brief 真实 socket 的字节经生产预读链与终态同次交付识别器。 */
    auto RunBufferedEofAdmission(EofAdmissionFixture& State, const TerminalAdmissionCase Case)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        State.Socket = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        const std::array Wire{std::byte{0xB2}, std::byte{0x01}, std::byte{0x02}};
        co_await Net::async_write(State.Peer, Net::buffer(Wire), Net::use_awaitable);
        boost::system::error_code ShutdownError;
        State.Peer.shutdown(Net::ip::tcp::socket::shutdown_send, ShutdownError);
        EXPECT_FALSE(ShutdownError);

        std::array<std::byte, 4> Input{};
        const auto Terminal = co_await State.Socket->ReadExact(Input);
        EXPECT_EQ(Terminal.Bytes, Wire.size());
        EXPECT_EQ(Terminal.Failure.Code, Prism::Fault::Code::Eof);
        if (Terminal.Bytes != Wire.size() || Terminal.Failure.Code != Prism::Fault::Code::Eof)
        {
            co_await CloseEofAdmission(State, State.Socket);
            co_return;
        }
        // Reset 为故障注入，socket 本身的读取终态仍是真实 EOF。
        const auto Delivered = Case == TerminalAdmissionCase::InjectedReset
            ? Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset))
            : Terminal.Failure;
        auto Prefix = Prism::Transport::PreviewTransport::Create(
            State.Socket, {std::span(Input).first(Terminal.Bytes), State.Bytes, Delivered});
        EXPECT_TRUE(Prefix);
        if (!Prefix)
        {
            co_await CloseEofAdmission(State, State.Socket);
            co_return;
        }

        auto Candidate = MakeState(1, true);
        const auto Minimum = Wire.size() + (Case == TerminalAdmissionCase::IncompleteEof ? 1U : 0U);
        Candidate->CandidateMinimum = Minimum;
        Candidate->InspectMinimum = Minimum;
        auto Profile = MakeMixedProfile({Candidate});
        rec::ProbeBuffer Buffer(Profile->Budget().MaxProbeBytes, State.Bytes);
        rec::MixedTrialMode Mode(Profile);
        auto Result = co_await Mode.Recognize(*Prefix, Buffer);
        const auto Complete = Case == TerminalAdmissionCase::CompleteEof;
        const auto Reset = Case == TerminalAdmissionCase::InjectedReset;
        EXPECT_EQ(Result.success, Complete);
        const auto ExpectedStatus = Complete ? rec::RecognitionStatus::Accepted
            : Reset ? rec::RecognitionStatus::IoError : rec::RecognitionStatus::EndOfStream;
        EXPECT_EQ(Result.Status, ExpectedStatus);
        EXPECT_EQ(Result.Candidate, Complete ? Candidate->Id : rec::InvalidCandidate);
        EXPECT_EQ(Candidate->Inspect, Reset ? 0U : 1U);
        EXPECT_EQ(Candidate->Prepare, Complete ? 1U : 0U);
        EXPECT_EQ(Candidate->Commit, Complete ? 1U : 0U);
        EXPECT_EQ(Result.preread, (std::vector<std::byte>(Wire.begin(), Wire.end())));
        EXPECT_TRUE(Result.transport);
        auto Root = Result.transport ? Result.transport : *Prefix;
        std::array<std::byte, 3> Replay{};
        const auto Read = co_await Root->ReadSome(Replay);
        EXPECT_EQ(Read.Bytes, Wire.size());
        EXPECT_EQ(Replay, Wire);
        EXPECT_EQ(Read.Failure.Code, Delivered.Code);
        const auto Sticky = co_await Root->ReadSome(Replay);
        EXPECT_EQ(Sticky.Bytes, 0U);
        EXPECT_EQ(Sticky.Failure.Code, Delivered.Code);
        const std::array Reply{std::byte{0x42}};
        const auto Written = co_await Root->WriteExact(Reply);
        EXPECT_EQ(Written.Bytes, Reply.size());
        EXPECT_TRUE(Written.Failure.Succeeded());
        if (Written.Failure.Succeeded() && Written.Bytes == Reply.size())
        {
            std::array<std::byte, 1> Received{};
            co_await Net::async_read(State.Peer, Net::buffer(Received), Net::use_awaitable);
            EXPECT_EQ(Received, Reply);
        }
        co_await CloseEofAdmission(State, std::move(Root));
    }

    /** @brief 驱动完整的真实 socket 测试生命周期。 */
    auto RunTerminalAdmission(const TerminalAdmissionCase Case) -> void
    {
        Net::io_context Io;
        auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        EofAdmissionFixture State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunBufferedEofAdmission(State, Case),
            [&](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                Completed = true;
            });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure) std::rethrow_exception(Failure);
    }
} // namespace

TEST(MixedTrialModeTest, AcceptsCompletePrefixWithEofAndReplaysBoth)
{
    RunTerminalAdmission(TerminalAdmissionCase::CompleteEof);
}

TEST(MixedTrialModeTest, RejectsIncompletePrefixAfterEofAndReplaysBoth)
{
    RunTerminalAdmission(TerminalAdmissionCase::IncompleteEof);
}

TEST(MixedTrialModeTest, RejectsInjectedResetWithPrefixAndReplaysBoth)
{
    RunTerminalAdmission(TerminalAdmissionCase::InjectedReset);
}
