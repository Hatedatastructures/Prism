/** @file ReadProg.cpp @brief 写入受阻时 H2Mux 读取仍能推进。 */
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Server.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace Prism::Mux::H2Mux
{
    /** @brief 为测试访问 HTTP/2 服务端状态。 */
    struct Http2ServerTestAccess final
    {
        [[nodiscard]] static auto State(const Http2Server& Server)
            -> std::shared_ptr<H2State>
        {
            return Server.State_;
        }
    };
} // namespace Prism::Mux::H2Mux

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 按门控暂挂写入的测试载体。 */
    class HeldWriteTransport final : public Prism::IoTransport
    {
    public:
        explicit HeldWriteTransport(Prism::SharedIoTransport Inner)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Reads_(Executor(), 1),
              Held_(Executor(), 1), Terminal_(Executor(), 1)
        {
        }

        auto Arm() noexcept
            -> void
        {
            Armed_ = true;
        }

        [[nodiscard]] auto ReadCount() const noexcept
            -> std::size_t
        {
            return ReadCount_;
        }

        auto Wake()
            -> void
        {
            (void)Reads_.try_send(boost::system::error_code{});
            (void)Held_.try_send(boost::system::error_code{});
            (void)Terminal_.try_send(boost::system::error_code{});
        }

        auto WaitReads(const std::size_t Count)
            -> Net::awaitable<void>
        {
            while (CanWaitForRead(Count))
                co_await Reads_.async_receive(Net::use_awaitable);
        }

        auto WaitHeld()
            -> Net::awaitable<void>
        {
            if (CanWaitForWrite())
                co_await Held_.async_receive(Net::use_awaitable);
        }

        auto WaitTerminal()
            -> Net::awaitable<void>
        {
            if (!TerminalObserved_ && !Stopped_)
                co_await Terminal_.async_receive(Net::use_awaitable);
        }

        auto FailNextEof() noexcept
            -> void
        {
            FailEof_ = true;
        }

        [[nodiscard]] auto TerminalObserved() const noexcept
            -> bool
        {
            return TerminalObserved_;
        }

        auto ReleaseHeld()
            -> void
        {
            if (!Pending_)
                return;
            auto Handler = std::move(*Pending_);
            Pending_.reset();
            Inner_->WriteSome(PendingBuffer_, std::move(Handler));
        }

        auto StopWaiting()
            -> void
        {
            Stopped_ = true;
            Wake();
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCount_;
            (void)Reads_.try_send(boost::system::error_code{});
            auto Self = std::static_pointer_cast<HeldWriteTransport>(shared_from_this());
            Inner_->ReadSome(Buffer, ReadCompletion(std::move(Self), std::move(Handler)));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!std::exchange(Armed_, false))
            {
                Inner_->WriteSome(Buffer, std::move(Handler));
                return;
            }
            PendingBuffer_ = Buffer;
            Pending_.emplace(std::move(Handler));
            (void)Held_.try_send(boost::system::error_code{});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            StopWaiting();
            ReleaseHeld();
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            StopWaiting();
            ReleaseHeld();
            return Inner_->Cancel();
        }

    private:
        /** @brief 交付读取结果并保活测试载体。 */
        class ReadCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            ReadCompletion(std::shared_ptr<HeldWriteTransport> Owner, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Owner_(std::move(Owner))
            {
            }

            auto operator()(Prism::IoResult Result)
                -> void
            {
                const auto Owner = Owner_;
                const bool Terminal = Result.Failure.Failed() || Result.Bytes == 0U;
                if (Terminal && Owner->FailEof_ && Result.Failure.Code == Prism::Fault::Code::Eof)
                    Result.Failure = {Prism::Fault::Code::IoError};
                Handler_(Result);
                if (Terminal)
                {
                    Owner->TerminalObserved_ = true;
                    (void)Owner->Terminal_.try_send(boost::system::error_code{});
                }
            }

        private:
            std::shared_ptr<HeldWriteTransport> Owner_;
        };

        [[nodiscard]] auto CanWaitForRead(const std::size_t Count) const noexcept
            -> bool
        {
            return ReadCount_ < Count && !Stopped_;
        }

        [[nodiscard]] auto CanWaitForWrite() const noexcept
            -> bool
        {
            return !Pending_ && !Stopped_;
        }

        Prism::SharedIoTransport Inner_;
        Signal Reads_;
        Signal Held_;
        Signal Terminal_;
        std::optional<Completion> Pending_;
        std::span<const std::byte> PendingBuffer_;
        std::size_t ReadCount_{0U};
        bool Armed_{false};
        bool Stopped_{false};
        bool TerminalObserved_{false};
        bool FailEof_{false};
    };

    /** @brief 模拟写入失败的测试载体。 */
    class FailingWriteTransport final : public Prism::IoTransport
    {
    public:
        explicit FailingWriteTransport(Net::any_io_executor Executor)
            : Prism::IoTransport(std::move(Executor))
        {
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::IoError}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        bool Closed_{false};
    };

    /** @brief 持有读取进度测试的载体、通知和结果。 */
    struct Scenario final
    {
        explicit Scenario(Net::any_io_executor Executor)
            : WriteDone(Executor, 1), RunDone(Executor, 1), AuxiliaryDone(Executor, 1)
        {
        }

        std::shared_ptr<HeldWriteTransport> Raw;
        Prism::SharedIoTransport Inner;
        Prism::SharedIoTransport Client;
        std::shared_ptr<Prism::Mux::H2Mux::Http2Server> Server;
        std::shared_ptr<Prism::Mux::H2Mux::Http2Stream> Stream;
        Signal WriteDone;
        Signal RunDone;
        Signal AuxiliaryDone;
        Prism::IoResult Written;
        std::exception_ptr Failure;
        bool TimedOut{false};
        bool ProgressBeforeRelease{false};
        bool RunFinished{false};
        bool WriteStarted{false};
        bool WriteFinished{false};
        bool RunSucceeded{false};
        bool SendPing{false};
        bool QueueData{false};
        bool FairFlush{false};
        bool EndWhileHeld{false};
        bool FailEnd{false};
        bool AuxiliaryStarted{false};
        bool AuxiliaryFinished{false};
        bool AuxiliarySucceeded{false};
        Prism::Fault::Failure RunError{};

        [[nodiscard]] auto HasPendingWrite() const noexcept
            -> bool
        {
            return WriteStarted && !WriteFinished;
        }

        auto Timeout()
            -> void
        {
            TimedOut = true;
            Raw->StopWaiting();
            Raw->ReleaseHeld();
            if (Stream)
                (void)Stream->Close();
            Server->Close();
            (void)Client->Close();
        }
    };

    auto VerifyPingAck(std::shared_ptr<Scenario> State, const std::array<std::byte, 8> Opaque)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < 8U; ++Index)
        {
            std::array<std::byte, 9> Header{};
            const auto ReadHeader = co_await State->Client->ReadExact(Header);
            if (ReadHeader.Failure.Failed() || ReadHeader.Bytes != Header.size())
            {
                ADD_FAILURE() << "failed to read server frame header";
                co_return;
            }
            const auto Length = (std::to_integer<std::size_t>(Header[0]) << 16U) |
                (std::to_integer<std::size_t>(Header[1]) << 8U) | std::to_integer<std::size_t>(Header[2]);
            if (Length > 16384U)
            {
                ADD_FAILURE() << "unexpected frame length";
                co_return;
            }
            std::vector<std::byte> Payload(Length);
            const auto ReadPayload = co_await State->Client->ReadExact(Payload);
            if (ReadPayload.Failure.Failed() || ReadPayload.Bytes != Payload.size())
            {
                ADD_FAILURE() << "failed to read server frame payload";
                co_return;
            }
            if (Header[3] != std::byte{0x06} || Header[4] != std::byte{0x01})
                continue;
            EXPECT_EQ(Payload, std::vector<std::byte>(Opaque.begin(), Opaque.end()));
            co_return;
        }
        ADD_FAILURE() << "PING acknowledgement missing";
    }

    auto Cleanup(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        State->Raw->ReleaseHeld();
        if (State->Stream)
            (void)State->Stream->Close();
        State->Server->Close();
        (void)State->Client->Close();
        if (State->HasPendingWrite())
            co_await State->WriteDone.async_receive(Net::use_awaitable);
        if (State->AuxiliaryStarted && !State->AuxiliaryFinished)
            co_await State->AuxiliaryDone.async_receive(Net::use_awaitable);
        if (!State->RunFinished)
            co_await State->RunDone.async_receive(Net::use_awaitable);
        EXPECT_TRUE(co_await State->Raw->Activity()->Drain());
        EXPECT_TRUE(co_await State->Inner->Activity()->Drain());
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
    }

    auto ExerciseFlushFairness(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        const auto Owner = Prism::Mux::H2Mux::Http2ServerTestAccess::State(*State->Server);
        const std::array Ping{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
            std::byte{6}, std::byte{7}, std::byte{8}};
        Owner->Session->SendPing(Ping);
        State->AuxiliaryStarted = true;
        Net::co_spawn(Owner->Strand, Owner->Flush(),
            [State](std::exception_ptr Error, Prism::Mux::H2Mux::H2State::FlushResult Result)
            {
                if (Error)
                    State->Failure = std::move(Error);
                State->AuxiliarySucceeded = static_cast<bool>(Result);
                State->AuxiliaryFinished = true;
                (void)State->AuxiliaryDone.try_send(boost::system::error_code{});
            });
        State->Raw->Arm();
        State->Raw->ReleaseHeld();
        co_await State->Raw->WaitHeld();
        if (!State->WriteFinished)
            co_await State->WriteDone.async_receive(Net::use_awaitable);
        State->ProgressBeforeRelease =
            State->WriteFinished && !State->TimedOut && !State->Written.Failure.Failed();
        State->Raw->ReleaseHeld();
        if (!State->AuxiliaryFinished)
            co_await State->AuxiliaryDone.async_receive(Net::use_awaitable);
        if (!State->TimedOut)
            EXPECT_TRUE(State->AuxiliarySucceeded);
        co_await Cleanup(State);
    }

    auto Exercise(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        Prism::Http2::Session Client(State->Client->Executor(), false);
        Client.SendSettings();
        const auto Id =
            Client.OpenStream({{":method", "CONNECT"}, {":authority", "example.test:443"}}, false);
        std::vector<std::byte> Wire;
        EXPECT_TRUE(Id);
        if (!Id)
        {
            co_await Cleanup(State);
            co_return;
        }
        if (!Client.Collect(Wire))
        {
            ADD_FAILURE() << "CONNECT output missing";
            co_await Cleanup(State);
            co_return;
        }
        const auto Open = co_await State->Client->WriteExact(Wire);
        EXPECT_FALSE(Open.Failure.Failed());
        State->Stream = co_await State->Server->AcceptStream();
        EXPECT_TRUE(State->Stream);
        if (!State->Stream)
        {
            co_await Cleanup(State);
            co_return;
        }
        co_await State->Raw->WaitReads(2U);
        if (State->TimedOut)
        {
            co_await Cleanup(State);
            co_return;
        }

        // 读循环可提前发起下一次读取，先排空握手输出，再截获本测试的流写入。
        const auto Owner = Prism::Mux::H2Mux::Http2ServerTestAccess::State(*State->Server);
        const auto InitialFlush = co_await Owner->Flush();
        EXPECT_TRUE(InitialFlush);
        if (!InitialFlush)
        {
            co_await Cleanup(State);
            co_return;
        }

        State->Raw->Arm();
        const std::array Response{std::byte{0x31}, std::byte{0x32}};
        State->WriteStarted = true;
        Net::co_spawn(State->Client->Executor(), State->Stream->WriteSome(Response),
            [State](std::exception_ptr Error, Prism::IoResult Result)
            {
                if (Error)
                    State->Failure = std::move(Error);
                State->Written = Result;
                State->WriteFinished = true;
                (void)State->WriteDone.try_send(boost::system::error_code{});
            });
        co_await State->Raw->WaitHeld();
        if (State->TimedOut)
        {
            co_await Cleanup(State);
            co_return;
        }
        if (State->FairFlush)
        {
            co_await ExerciseFlushFairness(State);
            co_return;
        }

        if (State->QueueData)
        {
            const std::vector<std::byte> Queued(16384U, std::byte{0x54});
            EXPECT_EQ(Owner->Session->SubmitData(*Id, Queued, false),
                Prism::Http2::SubmitDataStatus::Accepted);
            EXPECT_GT(Owner->Session->PendingOutputBytes(), 16384U);
        }
        const std::array Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}};
        const auto Submitted = Client.SubmitData(*Id, Payload, false);
        EXPECT_EQ(Submitted, Prism::Http2::SubmitDataStatus::Accepted);
        const std::array Ping{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
            std::byte{6}, std::byte{7}, std::byte{8}};
        if (State->SendPing)
            Client.SendPing(Ping);
        Wire.clear();
        EXPECT_TRUE(Client.Collect(Wire));
        const auto Input = co_await State->Client->WriteExact(Wire);
        EXPECT_FALSE(Input.Failure.Failed());
        co_await State->Raw->WaitReads(3U);
        State->ProgressBeforeRelease = State->Raw->ReadCount() >= 3U && !State->TimedOut;
        State->Raw->ReleaseHeld();
        co_await State->WriteDone.async_receive(Net::use_awaitable);
        if (!State->TimedOut)
        {
            std::array<std::byte, Payload.size()> Output{};
            const auto Read = co_await State->Stream->ReadSome(Output);
            EXPECT_EQ(Read.Bytes, Payload.size());
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Output, Payload);
            EXPECT_EQ(State->Written.Bytes, Response.size());
            EXPECT_FALSE(State->Written.Failure.Failed());
            if (State->SendPing)
                co_await VerifyPingAck(State, Ping);
        }
        co_await Cleanup(State);
    }

    auto ExerciseTerminalRead(std::shared_ptr<Scenario> State, const std::array<std::byte, 8> Ping)
        -> Net::awaitable<void>
    {
        if (State->FailEnd)
            State->Raw->FailNextEof();
        const auto Shutdown = co_await State->Client->WriteShutdown();
        EXPECT_TRUE(Shutdown);
        co_await State->Raw->WaitTerminal();
        if (State->FailEnd)
        {
            if (State->Stream)
                (void)State->Stream->Close();
            if (!State->RunFinished)
                co_await State->RunDone.async_receive(Net::use_awaitable);
            State->ProgressBeforeRelease = !State->TimedOut && State->Raw->TerminalObserved() &&
                State->RunFinished && !State->RunSucceeded &&
                State->RunError.Code == Prism::Fault::Code::IoError;
        }
        else
        {
            State->ProgressBeforeRelease =
                !State->TimedOut && State->Raw->TerminalObserved() && !State->RunFinished;
            State->Raw->ReleaseHeld();
            if (!State->TimedOut)
                co_await VerifyPingAck(State, Ping);
        }
        co_await Cleanup(State);
    }

    auto ExerciseReadGeneratedWrite(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        auto Client = std::make_shared<Prism::Http2::Session>(State->Client->Executor(), false);
        Client->SendSettings();
        const auto Id =
            Client->OpenStream({{":method", "CONNECT"}, {":authority", "example.test:443"}}, false);
        EXPECT_TRUE(Id);
        if (!Id)
        {
            co_await Cleanup(State);
            co_return;
        }
        std::vector<std::byte> Wire;
        EXPECT_TRUE(Client->Collect(Wire));
        const auto Open = co_await State->Client->WriteExact(Wire);
        EXPECT_FALSE(Open.Failure.Failed());
        State->Stream = co_await State->Server->AcceptStream();
        EXPECT_TRUE(State->Stream);
        if (!State->Stream)
        {
            co_await Cleanup(State);
            co_return;
        }
        co_await State->Raw->WaitReads(2U);
        if (State->TimedOut)
        {
            co_await Cleanup(State);
            co_return;
        }
        const auto Owner = Prism::Mux::H2Mux::Http2ServerTestAccess::State(*State->Server);
        const auto InitialFlush = co_await Owner->Flush();
        EXPECT_TRUE(InitialFlush);
        if (!InitialFlush)
        {
            co_await Cleanup(State);
            co_return;
        }

        State->Raw->Arm();
        const std::array Ping{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
            std::byte{6}, std::byte{7}, std::byte{8}};
        Client->SendPing(Ping);
        Wire.clear();
        EXPECT_TRUE(Client->Collect(Wire));
        const auto PingWrite = co_await State->Client->WriteExact(Wire);
        EXPECT_FALSE(PingWrite.Failure.Failed());
        co_await State->Raw->WaitHeld();
        if (State->TimedOut)
        {
            co_await Cleanup(State);
            co_return;
        }
        if (State->EndWhileHeld)
        {
            co_await ExerciseTerminalRead(State, Ping);
            co_return;
        }

        const std::array Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}};
        EXPECT_EQ(Client->SubmitData(*Id, Payload, false), Prism::Http2::SubmitDataStatus::Accepted);
        Wire.clear();
        EXPECT_TRUE(Client->Collect(Wire));
        const auto Input = co_await State->Client->WriteExact(Wire);
        EXPECT_FALSE(Input.Failure.Failed());
        std::array<std::byte, Payload.size()> Output{};
        const auto Read = co_await State->Stream->ReadSome(Output);
        State->ProgressBeforeRelease =
            !State->TimedOut && !Read.Failure.Failed() && Read.Bytes == Payload.size() && Output == Payload;
        State->Raw->ReleaseHeld();
        if (!State->TimedOut)
            co_await VerifyPingAck(State, Ping);
        co_await Cleanup(State);
    }

    /** @brief 配置读取进度测试的数据和控制帧场景。 */
    struct ScenarioOptions final
    {
        bool SendPing{false};
        bool QueueData{false};
        bool FairFlush{false};
        bool ReadGeneratedWrite{false};
        bool EndWhileHeld{false};
        bool FailEnd{false};
    };

    [[nodiscard]] auto MakeReadScenarioOperation(const bool ReadGeneratedWrite,
        const std::shared_ptr<Scenario>& State)
        -> Net::awaitable<void>
    {
        if (ReadGeneratedWrite)
        {
            return ExerciseReadGeneratedWrite(State);
        }
        return Exercise(State);
    }

    auto RunScenario(const ScenarioOptions Options)
        -> void
    {
        Net::io_context Io;
        auto [ServerRaw, ClientRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->SendPing = Options.SendPing;
        State->QueueData = Options.QueueData;
        State->FairFlush = Options.FairFlush;
        State->EndWhileHeld = Options.EndWhileHeld;
        State->FailEnd = Options.FailEnd;
        State->Inner = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        State->Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
        State->Raw = std::make_shared<HeldWriteTransport>(State->Inner);
        State->Server = std::make_shared<Prism::Mux::H2Mux::Http2Server>(State->Raw, 1U);
        Net::steady_timer Watchdog(Io);
        Watchdog.expires_after(std::chrono::seconds(3));
        Watchdog.async_wait(
            [State](const boost::system::error_code& Error)
            {
                if (!Error)
                    State->Timeout();
            });
        Net::co_spawn(Io, State->Server->Run(),
            [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                if (Error)
                    State->Failure = std::move(Error);
                State->RunSucceeded = Result.has_value();
                if (!Result)
                    State->RunError = Result.error();
                State->RunFinished = true;
                (void)State->RunDone.try_send(boost::system::error_code{});
            });
        auto Operation = MakeReadScenarioOperation(Options.ReadGeneratedWrite, State);
        Net::co_spawn(Io, std::move(Operation),
            [&Watchdog, State](std::exception_ptr Error)
            {
                if (Error)
                    State->Failure = std::move(Error);
                (void)Watchdog.cancel();
            });
        Io.run();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->RunFinished);
        EXPECT_EQ(State->RunSucceeded, !Options.FailEnd);
        EXPECT_TRUE(State->ProgressBeforeRelease);
    }

    TEST(H2MuxReadProgress, IncomingDataDoesNotWaitForUnrelatedHeldWrite)
    {
        RunScenario({});
    }

    TEST(H2MuxReadProgress, PendingPingAckDoesNotBlockIncomingData)
    {
        RunScenario({.SendPing = true});
    }

    TEST(H2MuxReadProgress, QueuedDataDoesNotBlockIncomingDataWhileWriterIsHeld)
    {
        RunScenario({.SendPing = true, .QueueData = true});
    }

    TEST(H2MuxReadProgress, CompletedWriteDoesNotWaitForLaterQueuedFrames)
    {
        RunScenario({.FairFlush = true});
    }

    TEST(H2MuxReadProgress, ReadGeneratedPingAckDoesNotBlockSubsequentData)
    {
        RunScenario({.ReadGeneratedWrite = true});
    }

    TEST(H2MuxReadProgress, GracefulEofWaitsForHeldReadGeneratedAck)
    {
        RunScenario({.ReadGeneratedWrite = true, .EndWhileHeld = true});
    }

    TEST(H2MuxReadProgress, ReadFailureCancelsHeldReadGeneratedAck)
    {
        RunScenario({.ReadGeneratedWrite = true, .EndWhileHeld = true, .FailEnd = true});
    }

    TEST(H2MuxReadProgress, UnboundRunRetiresAfterInitialWriteFailure)
    {
        Net::io_context Io;
        auto Raw = std::make_shared<FailingWriteTransport>(Io.get_executor());
        auto Server = std::make_shared<Prism::Mux::H2Mux::Http2Server>(Raw, 1U);
        std::optional<std::expected<void, Prism::Fault::Failure>> Outcome;
        std::exception_ptr Exception;
        bool TimedOut = false;
        Net::steady_timer Watchdog(Io, std::chrono::seconds(5));
        Watchdog.async_wait(
            [&](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                Server->Close();
            });
        Net::co_spawn(Io.get_executor(), Server->Run(),
            [&](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                Exception = std::move(Error);
                Outcome = std::move(Result);
                (void)Watchdog.cancel();
            });
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Exception);
        ASSERT_TRUE(Outcome.has_value());
        ASSERT_FALSE(*Outcome);
        EXPECT_EQ(Outcome->error().Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Raw->IsOpen());
        EXPECT_TRUE(Raw->Activity()->IsRetired());
        EXPECT_TRUE(Server->IsRetired());
    }
} // namespace
