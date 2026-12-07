/** @file WriteProg.cpp @brief 验证 sing-mux 子流写入保留字节与终态。 */
#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Transport/Mux/SingMux/ServerStream.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 保存测试写入步骤的字节数和失败。 */
    struct WriteStep final
    {
        std::size_t Bytes{0};
        Prism::Fault::Failure Failure{};
    };

    /** @brief 按预设步骤完成写入的测试载体。 */
    class ScriptedWriteTransmission final : public Prism::IoTransport
    {
    public:
        ScriptedWriteTransmission(Net::any_io_executor Executor, std::vector<WriteStep> Steps)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), Steps_(std::move(Steps))
        {
        }

        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            WriteRequests_.emplace_back(Buffer.begin(), Buffer.end());
            Prism::IoResult Result;
            if (StepIndex_ < Steps_.size())
            {
                const auto& Step = Steps_[StepIndex_++];
                Result = {Step.Bytes, Step.Failure};
            }
            else if (StickyFailure_)
            {
                Result = {0, *StickyFailure_};
            }
            else
            {
                Result = {Buffer.size(), {}};
            }

            const auto Written = (std::min)(Result.Bytes, Buffer.size());
            Written_.insert(Written_.end(), Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Written));
            if (Result.Failure.Failed())
                StickyFailure_ = Result.Failure;
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Result);
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{});
        }

        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteRequests_.size();
        }

        [[nodiscard]] auto WriteRequests() const noexcept
            -> const std::vector<std::vector<std::byte>>&
        {
            return WriteRequests_;
        }

        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte>&
        {
            return Written_;
        }

    private:
        Net::any_io_executor Executor_;
        std::vector<WriteStep> Steps_;
        std::size_t StepIndex_{0};
        std::vector<std::vector<std::byte>> WriteRequests_;
        std::vector<std::byte> Written_;
        std::optional<Prism::Fault::Failure> StickyFailure_;
    };

    /** @brief 记录写入结果、失败和提交缓冲。 */
    struct WriteOutcome final
    {
        Prism::IoResult First{};
        Prism::IoResult Second{};
        Prism::Fault::Failure ExpectedFailure{};
        std::vector<std::vector<std::byte>> WriteRequests;
        std::vector<std::byte> Written;
        std::size_t WriteCalls{0};
        std::size_t FirstWriteCalls{0};
        bool CloseAccepted{false};
        bool Drained{false};
    };

    /** @brief 保存写入场景的结果或异常。 */
    struct RunCapture final
    {
        std::optional<WriteOutcome> Outcome;
        std::exception_ptr Failure;
    };

    /** @brief 记录快速中继测试的写入和操作次数。 */
    struct FastRelayState final
    {
        std::vector<std::vector<std::byte>> Writes;
        std::size_t ReadCalls{0};
        std::size_t ShutdownCalls{0};
    };

    /** @brief 为快速中继测试提供可观察字节流。 */
    class FastRelayStream final : public Prism::Transport::ByteStream
    {
    public:
        FastRelayStream(Net::any_io_executor Executor, std::shared_ptr<FastRelayState> State)
            : Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        auto ReadSome(const std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            if (Buffer.empty())
                co_return Prism::IoResult{};
            ++State_->ReadCalls;
            Buffer[0] = std::byte{0x52};
            co_return Prism::IoResult{1, {}};
        }

        auto WriteSome(const std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            State_->Writes.emplace_back(Buffer.begin(), Buffer.end());
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            ++State_->ShutdownCalls;
            co_return ControlResult{};
        }

        auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<FastRelayState> State_;
    };

    /** @brief 为快速中继测试提供可观察载体。 */
    class FastRelayTransmission final : public Prism::IoTransport
    {
    public:
        FastRelayTransmission(Net::any_io_executor Executor, std::shared_ptr<FastRelayState> State)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            return std::make_unique<FastRelayStream>(Executor_, State_);
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::IoError}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{});
        }

        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<FastRelayState> State_;
    };

    /** @brief 记录快速中继的读取、写入和关闭结果。 */
    struct FastRelayOutcome final
    {
        Prism::IoResult TerminalRead;
        Prism::IoResult PayloadRead;
        Prism::IoResult FirstWrite;
        Prism::IoResult SecondWrite;
        Prism::IoTransport::ControlResult Shutdown;
        std::vector<std::vector<std::byte>> Writes;
        std::size_t InnerReadCalls{0};
        std::size_t ShutdownCalls{0};
        Prism::IoResult BorrowedRead;
        bool Acquired{false};
        bool SecondBorrowRejected{false};
        bool Reacquired{false};
        bool Drained{false};
    };

    auto RunFastRelay(Net::any_io_executor Executor)
        -> Net::awaitable<FastRelayOutcome>
    {
        auto State = std::make_shared<FastRelayState>();
        auto Raw = std::make_shared<FastRelayTransmission>(Executor, State);
        const auto Terminal = Prism::Fault::Failure{Prism::Fault::Code::ProtocolError};
        auto Stream =
            std::make_shared<Prism::Mux::SingMux::SrvStream>(Raw, Prism::Network::Target{}, Terminal);
        auto Fast = Stream->AcquireRelayStream();
        if (!Fast)
        {
            const auto Closed = Stream->Close();
            const auto Drained = co_await Stream->Activity()->Drain();
            co_return FastRelayOutcome{{}, {}, {}, {}, {}, {}, 0, 0, {}, false, false, false,
                static_cast<bool>(Closed) && static_cast<bool>(Drained)};
        }

        auto SecondBorrow = Stream->AcquireRelayStream();
        std::array<std::byte, 1> BorrowedBuffer{};
        const auto BorrowedRead = co_await Stream->ReadSome(BorrowedBuffer);
        std::array<std::byte, 2> ReadBuffer{};
        const auto TerminalRead = co_await Fast->ReadSome(ReadBuffer);
        const auto PayloadRead = co_await Fast->ReadSome(ReadBuffer);
        const std::array<std::byte, 2> FirstPayload{std::byte{0x41}, std::byte{0x42}};
        const std::array<std::byte, 2> SecondPayload{std::byte{0x43}, std::byte{0x44}};
        const auto FirstWrite = co_await Fast->WriteSome(FirstPayload);
        const auto SecondWrite = co_await Fast->WriteSome(SecondPayload);
        const auto Shutdown = co_await Fast->ShutdownWrite();
        Fast.reset();
        co_await Net::post(Executor, Net::use_awaitable);
        auto Reacquired = Stream->AcquireRelayStream();
        const auto ReacquiredBorrow = static_cast<bool>(Reacquired);
        Reacquired.reset();
        const auto Closed = Stream->Close();
        const auto Drained = co_await Stream->Activity()->Drain();
        co_return FastRelayOutcome{TerminalRead, PayloadRead, FirstWrite, SecondWrite, Shutdown,
            State->Writes, State->ReadCalls, State->ShutdownCalls, BorrowedRead, true, !SecondBorrow,
            ReacquiredBorrow, static_cast<bool>(Closed) && static_cast<bool>(Drained)};
    }

    auto CollectFastRelay(Net::io_context& Io)
        -> std::optional<FastRelayOutcome>
    {
        std::optional<FastRelayOutcome> Outcome;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunFastRelay(Io.get_executor()),
            [&](std::exception_ptr Error, FastRelayOutcome Value)
            {
                Failure = Error;
                if (!Error)
                    Outcome = std::move(Value);
            });
        Io.run();
        if (Failure)
            std::rethrow_exception(Failure);
        return Outcome;
    }

    auto ProtocolFailureWithNativeReset()
        -> Prism::Fault::Failure
    {
        return {Prism::Fault::Code::ProtocolError, std::make_error_code(std::errc::connection_reset)};
    }

    auto RunPayloadProgress(Net::any_io_executor Executor)
        -> Net::awaitable<WriteOutcome>
    {
        const auto Failure = ProtocolFailureWithNativeReset();
        auto Raw = std::make_shared<ScriptedWriteTransmission>(Executor,
            std::vector<WriteStep>{{1, {}}, {2, Failure}});
        auto Stream =
            std::make_shared<Prism::Mux::SingMux::SrvStream>(Raw, Prism::Network::Target{}, std::nullopt);
        const std::array<std::byte, 4> Payload{std::byte{0x31}, std::byte{0x32}, std::byte{0x33},
            std::byte{0x34}};
        const auto First = co_await Stream->WriteSome(Payload);
        const auto FirstWriteCalls = Raw->WriteCalls();
        const auto Closed = Stream->Close();
        const auto Drained = co_await Stream->Activity()->Drain();
        co_return WriteOutcome{First, {}, Failure, Raw->WriteRequests(), Raw->Written(), Raw->WriteCalls(),
            FirstWriteCalls, static_cast<bool>(Closed), static_cast<bool>(Drained)};
    }

    auto RunStatusProgress(Net::any_io_executor Executor)
        -> Net::awaitable<WriteOutcome>
    {
        const auto Failure = ProtocolFailureWithNativeReset();
        auto Raw =
            std::make_shared<ScriptedWriteTransmission>(Executor, std::vector<WriteStep>{{1, Failure}});
        auto Stream =
            std::make_shared<Prism::Mux::SingMux::SrvStream>(Raw, Prism::Network::Target{}, std::nullopt);
        const std::array<std::byte, 2> Payload{std::byte{0x41}, std::byte{0x42}};
        const auto First = co_await Stream->WriteSome(Payload);
        const auto FirstWriteCalls = Raw->WriteCalls();
        const auto Second = co_await Stream->WriteSome(Payload);
        const auto Closed = Stream->Close();
        const auto Drained = co_await Stream->Activity()->Drain();
        co_return WriteOutcome{First, Second, Failure, Raw->WriteRequests(), Raw->Written(),
            Raw->WriteCalls(), FirstWriteCalls, static_cast<bool>(Closed), static_cast<bool>(Drained)};
    }

    auto RunZeroProgressStatusRetry(Net::any_io_executor Executor)
        -> Net::awaitable<WriteOutcome>
    {
        const auto Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe));
        auto Raw = std::make_shared<ScriptedWriteTransmission>(Executor, std::vector<WriteStep>{{0, {}}});
        auto Stream =
            std::make_shared<Prism::Mux::SingMux::SrvStream>(Raw, Prism::Network::Target{}, std::nullopt);
        const std::array<std::byte, 2> Payload{std::byte{0x51}, std::byte{0x52}};
        const auto First = co_await Stream->WriteSome(Payload);
        const auto FirstWriteCalls = Raw->WriteCalls();
        const auto Second = co_await Stream->WriteSome(Payload);
        const auto Closed = Stream->Close();
        const auto Drained = co_await Stream->Activity()->Drain();
        co_return WriteOutcome{First, Second, Failure, Raw->WriteRequests(), Raw->Written(),
            Raw->WriteCalls(), FirstWriteCalls, static_cast<bool>(Closed), static_cast<bool>(Drained)};
    }

    auto RunOverreportedPayloadWithTerminal(Net::any_io_executor Executor)
        -> Net::awaitable<WriteOutcome>
    {
        const auto Failure = ProtocolFailureWithNativeReset();
        const std::array<std::byte, 3> Payload{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}};
        auto Raw = std::make_shared<ScriptedWriteTransmission>(Executor,
            std::vector<WriteStep>{{1, {}}, {Payload.size() + 1U, Failure}});
        auto Stream =
            std::make_shared<Prism::Mux::SingMux::SrvStream>(Raw, Prism::Network::Target{}, std::nullopt);
        const auto First = co_await Stream->WriteSome(Payload);
        const auto FirstWriteCalls = Raw->WriteCalls();
        const auto Second = co_await Stream->WriteSome(Payload);
        const auto Closed = Stream->Close();
        const auto Drained = co_await Stream->Activity()->Drain();
        co_return WriteOutcome{First, Second, Failure, Raw->WriteRequests(), Raw->Written(),
            Raw->WriteCalls(), FirstWriteCalls, static_cast<bool>(Closed), static_cast<bool>(Drained)};
    }

    auto CollectOutcome(Net::io_context& Io, Net::awaitable<WriteOutcome> Operation)
        -> RunCapture
    {
        RunCapture Capture;
        Net::co_spawn(Io, std::move(Operation),
            [&](std::exception_ptr Error, WriteOutcome Value)
            {
                Capture.Failure = Error;
                if (!Error)
                    Capture.Outcome = std::move(Value);
            });
        Io.run();
        return Capture;
    }
} // namespace

TEST(SingMuxStreamWriteProgress, PayloadBytesSurviveSameCompletionFailure)
{
    Net::io_context Io;
    auto Capture = CollectOutcome(Io, RunPayloadProgress(Io.get_executor()));

    ASSERT_FALSE(Capture.Failure);
    ASSERT_TRUE(Capture.Outcome);
    const auto& Outcome = *Capture.Outcome;
    EXPECT_EQ(Outcome.First.Bytes, 2U);
    EXPECT_EQ(Outcome.First.Failure.Code, Outcome.ExpectedFailure.Code);
    EXPECT_EQ(Outcome.First.Failure.Native, Outcome.ExpectedFailure.Native);
    ASSERT_EQ(Outcome.WriteRequests.size(), 2U);
    EXPECT_EQ(Outcome.WriteRequests[0], std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome.WriteRequests[1],
        (std::vector<std::byte>{std::byte{0x31}, std::byte{0x32}, std::byte{0x33}, std::byte{0x34}}));
    EXPECT_EQ(Outcome.Written, (std::vector<std::byte>{std::byte{0x00}, std::byte{0x31}, std::byte{0x32}}));
    EXPECT_EQ(Outcome.WriteCalls, 2U);
    EXPECT_TRUE(Outcome.CloseAccepted);
    EXPECT_TRUE(Outcome.Drained);
}

TEST(SingMuxStreamWriteProgress, ZeroProgressStatusReturnsBrokenPipeAndCanRetry)
{
    Net::io_context Io;
    auto Capture = CollectOutcome(Io, RunZeroProgressStatusRetry(Io.get_executor()));

    ASSERT_FALSE(Capture.Failure);
    ASSERT_TRUE(Capture.Outcome);
    const auto& Outcome = *Capture.Outcome;
    EXPECT_EQ(Outcome.First.Bytes, 0U);
    EXPECT_EQ(Outcome.First.Failure.Code, Outcome.ExpectedFailure.Code);
    EXPECT_EQ(Outcome.First.Failure.Native, Outcome.ExpectedFailure.Native);
    EXPECT_EQ(Outcome.FirstWriteCalls, 1U);
    EXPECT_EQ(Outcome.Second.Bytes, 2U);
    EXPECT_FALSE(Outcome.Second.Failure.Failed());
    ASSERT_EQ(Outcome.WriteRequests.size(), 3U);
    EXPECT_EQ(Outcome.WriteRequests[0], std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome.WriteRequests[1], std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome.WriteRequests[2], (std::vector<std::byte>{std::byte{0x51}, std::byte{0x52}}));
    EXPECT_EQ(Outcome.Written, (std::vector<std::byte>{std::byte{0x00}, std::byte{0x51}, std::byte{0x52}}));
    EXPECT_EQ(Outcome.WriteCalls, 3U);
    EXPECT_TRUE(Outcome.CloseAccepted);
    EXPECT_TRUE(Outcome.Drained);
}

TEST(SingMuxStreamWriteProgress, OverreportedPayloadDoesNotCountBytesOrRetryStatus)
{
    Net::io_context Io;
    auto Capture = CollectOutcome(Io, RunOverreportedPayloadWithTerminal(Io.get_executor()));

    ASSERT_FALSE(Capture.Failure);
    ASSERT_TRUE(Capture.Outcome);
    const auto& Outcome = *Capture.Outcome;
    EXPECT_EQ(Outcome.First.Bytes, 0U);
    EXPECT_EQ(Outcome.First.Failure.Code, Outcome.ExpectedFailure.Code);
    EXPECT_EQ(Outcome.First.Failure.Native, Outcome.ExpectedFailure.Native);
    EXPECT_EQ(Outcome.FirstWriteCalls, 2U);
    EXPECT_EQ(Outcome.Second.Bytes, 0U);
    EXPECT_EQ(Outcome.Second.Failure.Code, Outcome.ExpectedFailure.Code);
    EXPECT_EQ(Outcome.Second.Failure.Native, Outcome.ExpectedFailure.Native);
    ASSERT_EQ(Outcome.WriteRequests.size(), 3U);
    EXPECT_EQ(Outcome.WriteRequests[0], std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome.WriteRequests[1],
        (std::vector<std::byte>{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}}));
    EXPECT_EQ(Outcome.WriteRequests[2],
        (std::vector<std::byte>{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}}));
    EXPECT_EQ(Outcome.WriteCalls, 3U);
    EXPECT_TRUE(Outcome.CloseAccepted);
    EXPECT_TRUE(Outcome.Drained);
}

TEST(SingMuxStreamWriteProgress, SentStatusIsNotRetriedAfterSameCompletionFailure)
{
    Net::io_context Io;
    auto Capture = CollectOutcome(Io, RunStatusProgress(Io.get_executor()));

    ASSERT_FALSE(Capture.Failure);
    ASSERT_TRUE(Capture.Outcome);
    const auto& Outcome = *Capture.Outcome;
    EXPECT_EQ(Outcome.First.Bytes, 0U);
    EXPECT_EQ(Outcome.First.Failure.Code, Outcome.ExpectedFailure.Code);
    EXPECT_EQ(Outcome.First.Failure.Native, Outcome.ExpectedFailure.Native);
    EXPECT_EQ(Outcome.Second.Bytes, 0U);
    EXPECT_EQ(Outcome.Second.Failure.Code, Outcome.ExpectedFailure.Code);
    EXPECT_EQ(Outcome.Second.Failure.Native, Outcome.ExpectedFailure.Native);
    ASSERT_EQ(Outcome.WriteRequests.size(), 2U);
    EXPECT_EQ(Outcome.WriteRequests[0], std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome.WriteRequests[1], (std::vector<std::byte>{std::byte{0x41}, std::byte{0x42}}));
    EXPECT_EQ(Outcome.Written, std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome.WriteCalls, 2U);
    EXPECT_TRUE(Outcome.CloseAccepted);
    EXPECT_TRUE(Outcome.Drained);
}

TEST(SingMuxStreamWriteProgress, FastRelayExclusivelyBorrowsAndPreservesTerminalAndResponsePrefix)
{
    Net::io_context Io;
    const auto Outcome = CollectFastRelay(Io);

    ASSERT_TRUE(Outcome);
    EXPECT_TRUE(Outcome->Acquired);
    EXPECT_TRUE(Outcome->SecondBorrowRejected);
    EXPECT_EQ(Outcome->BorrowedRead.Failure.Code, Prism::Fault::Code::WouldBlock);
    EXPECT_TRUE(Outcome->Reacquired);
    EXPECT_EQ(Outcome->TerminalRead.Bytes, 0U);
    EXPECT_EQ(Outcome->TerminalRead.Failure.Code, Prism::Fault::Code::ProtocolError);
    EXPECT_EQ(Outcome->PayloadRead.Bytes, 1U);
    EXPECT_FALSE(Outcome->PayloadRead.Failure.Failed());
    EXPECT_EQ(Outcome->InnerReadCalls, 1U);
    EXPECT_EQ(Outcome->FirstWrite.Bytes, 2U);
    EXPECT_EQ(Outcome->SecondWrite.Bytes, 2U);
    EXPECT_TRUE(Outcome->Shutdown.has_value());
    EXPECT_EQ(Outcome->ShutdownCalls, 1U);
    ASSERT_EQ(Outcome->Writes.size(), 3U);
    EXPECT_EQ(Outcome->Writes[0], std::vector<std::byte>{std::byte{0x00}});
    EXPECT_EQ(Outcome->Writes[1], (std::vector<std::byte>{std::byte{0x41}, std::byte{0x42}}));
    EXPECT_EQ(Outcome->Writes[2], (std::vector<std::byte>{std::byte{0x43}, std::byte{0x44}}));
    EXPECT_TRUE(Outcome->Drained);
}
