/** @file ReadProgressTest.cpp @brief 写入受阻时 H2Mux 读取仍能推进。 */
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Mux/H2Mux/Server.hpp>
#include <Prism/Protocols/Mux/H2Mux/Stream.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <Prism/Transport/Transmission.hpp>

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
#include <utility>
#include <vector>

namespace Prism::Mux::H2Mux
{
    struct Http2ServerTestAccess final
    {
        [[nodiscard]] static auto State(const Http2Server &Server) -> std::shared_ptr<Http2State>
        {
            return Server.State_;
        }
    };
}

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    class HeldWriteTransport final : public Prism::Transmission
    {
    public:
        explicit HeldWriteTransport(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              Reads_(Executor(), 1), Held_(Executor(), 1)
        {
        }

        auto Arm() noexcept -> void { Armed_ = true; }
        [[nodiscard]] auto ReadCount() const noexcept -> std::size_t { return ReadCount_; }
        auto Wake() -> void
        {
            (void)Reads_.try_send(boost::system::error_code{});
            (void)Held_.try_send(boost::system::error_code{});
        }
        auto WaitReads(const std::size_t Count) -> Net::awaitable<void>
        {
            while (CanWaitForRead(Count))
                co_await Reads_.async_receive(Net::use_awaitable);
        }
        auto WaitHeld() -> Net::awaitable<void>
        {
            if (CanWaitForWrite()) co_await Held_.async_receive(Net::use_awaitable);
        }
        auto ReleaseHeld() -> void
        {
            if (!Pending_) return;
            auto Handler = std::move(*Pending_);
            Pending_.reset();
            Inner_->WriteSome(PendingBuffer_, std::move(Handler));
        }
        auto StopWaiting() -> void
        {
            Stopped_ = true;
            Wake();
        }
        [[nodiscard]] auto IsOpen() const -> bool override { return Inner_->IsOpen(); }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            ++ReadCount_;
            (void)Reads_.try_send(boost::system::error_code{});
            Inner_->ReadSome(Buffer, std::move(Handler));
        }
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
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
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            StopWaiting();
            ReleaseHeld();
            return Inner_->Close();
        }
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            StopWaiting();
            ReleaseHeld();
            return Inner_->Cancel();
        }

    private:
        [[nodiscard]] auto CanWaitForRead(const std::size_t Count) const noexcept -> bool
        {
            return ReadCount_ < Count && !Stopped_;
        }
        [[nodiscard]] auto CanWaitForWrite() const noexcept -> bool
        {
            return !Pending_ && !Stopped_;
        }
        Prism::SharedTransmission Inner_;
        Signal Reads_;
        Signal Held_;
        std::optional<Completion> Pending_;
        std::span<const std::byte> PendingBuffer_;
        std::size_t ReadCount_{0U};
        bool Armed_{false};
        bool Stopped_{false};
    };

    struct Scenario final
    {
        explicit Scenario(Net::any_io_executor Executor)
            : WriteDone(Executor, 1), RunDone(Executor, 1), AuxiliaryDone(Executor, 1)
        {
        }
        std::shared_ptr<HeldWriteTransport> Raw;
        Prism::SharedTransmission Inner;
        Prism::SharedTransmission Client;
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
        bool AuxiliaryStarted{false};
        bool AuxiliaryFinished{false};
        bool AuxiliarySucceeded{false};

        [[nodiscard]] auto HasPendingWrite() const noexcept -> bool
        {
            return WriteStarted && !WriteFinished;
        }

        auto Timeout() -> void
        {
            TimedOut = true;
            Raw->StopWaiting();
            Raw->ReleaseHeld();
            Server->Close();
            (void)Client->Close();
        }
    };

    auto VerifyPingAck(std::shared_ptr<Scenario> State,
                       const std::array<std::byte, 8> Opaque) -> Net::awaitable<void>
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
                (std::to_integer<std::size_t>(Header[1]) << 8U) |
                std::to_integer<std::size_t>(Header[2]);
            if (Length > 16384U) { ADD_FAILURE() << "unexpected frame length"; co_return; }
            std::vector<std::byte> Payload(Length);
            const auto ReadPayload = co_await State->Client->ReadExact(Payload);
            if (ReadPayload.Failure.Failed() || ReadPayload.Bytes != Payload.size())
            {
                ADD_FAILURE() << "failed to read server frame payload";
                co_return;
            }
            if (Header[3] != std::byte{0x06} || Header[4] != std::byte{0x01}) continue;
            EXPECT_EQ(Payload, std::vector<std::byte>(Opaque.begin(), Opaque.end()));
            co_return;
        }
        ADD_FAILURE() << "PING acknowledgement missing";
    }

    auto Cleanup(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        State->Raw->ReleaseHeld();
        if (State->Stream) (void)State->Stream->Close();
        State->Server->Close();
        (void)State->Client->Close();
        if (State->HasPendingWrite())
            co_await State->WriteDone.async_receive(Net::use_awaitable);
        if (State->AuxiliaryStarted && !State->AuxiliaryFinished)
            co_await State->AuxiliaryDone.async_receive(Net::use_awaitable);
        if (!State->RunFinished) co_await State->RunDone.async_receive(Net::use_awaitable);
        EXPECT_TRUE(co_await State->Raw->Activity()->Drain());
        EXPECT_TRUE(co_await State->Inner->Activity()->Drain());
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
    }

    auto ExerciseFlushFairness(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        const auto Owner = Prism::Mux::H2Mux::Http2ServerTestAccess::State(*State->Server);
        const std::array Ping{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
                              std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        Owner->Session->SendPing(Ping);
        State->AuxiliaryStarted = true;
        Net::co_spawn(Owner->Strand, Owner->Flush(),
            [State](std::exception_ptr Error, Prism::Mux::H2Mux::Http2State::FlushResult Result)
            {
                if (Error) State->Failure = std::move(Error);
                State->AuxiliarySucceeded = static_cast<bool>(Result);
                State->AuxiliaryFinished = true;
                (void)State->AuxiliaryDone.try_send(boost::system::error_code{});
            });
        State->Raw->Arm();
        State->Raw->ReleaseHeld();
        co_await State->Raw->WaitHeld();
        if (!State->WriteFinished) co_await State->WriteDone.async_receive(Net::use_awaitable);
        State->ProgressBeforeRelease = State->WriteFinished && !State->TimedOut &&
            !State->Written.Failure.Failed();
        State->Raw->ReleaseHeld();
        if (!State->AuxiliaryFinished) co_await State->AuxiliaryDone.async_receive(Net::use_awaitable);
        if (!State->TimedOut) EXPECT_TRUE(State->AuxiliarySucceeded);
        co_await Cleanup(State);
    }

    auto Exercise(std::shared_ptr<Scenario> State) -> Net::awaitable<void>
    {
        Prism::Http2::Session Client(State->Client->Executor(), false);
        Client.SendSettings();
        const auto Id = Client.OpenStream(
            {{":method", "CONNECT"}, {":authority", "example.test:443"}}, false);
        std::vector<std::byte> Wire;
        EXPECT_TRUE(Id);
        if (!Id) { co_await Cleanup(State); co_return; }
        if (!Client.Collect(Wire)) { ADD_FAILURE() << "CONNECT output missing"; co_await Cleanup(State); co_return; }
        const auto Open = co_await State->Client->WriteExact(Wire);
        EXPECT_FALSE(Open.Failure.Failed());
        State->Stream = co_await State->Server->AcceptStream();
        EXPECT_TRUE(State->Stream);
        if (!State->Stream) { co_await Cleanup(State); co_return; }
        co_await State->Raw->WaitReads(2U);
        if (State->TimedOut) { co_await Cleanup(State); co_return; }

        State->Raw->Arm();
        const std::array Response{std::byte{0x31}, std::byte{0x32}};
        State->WriteStarted = true;
        Net::co_spawn(State->Client->Executor(), State->Stream->WriteSome(Response),
            [State](std::exception_ptr Error, Prism::IoResult Result)
            {
                if (Error) State->Failure = std::move(Error);
                State->Written = Result;
                State->WriteFinished = true;
                (void)State->WriteDone.try_send(boost::system::error_code{});
            });
        co_await State->Raw->WaitHeld();
        if (State->TimedOut) { co_await Cleanup(State); co_return; }
        if (State->FairFlush) { co_await ExerciseFlushFairness(State); co_return; }

        if (State->QueueData)
        {
            const auto Owner = Prism::Mux::H2Mux::Http2ServerTestAccess::State(*State->Server);
            const std::vector<std::byte> Queued(16384U, std::byte{0x54});
            EXPECT_EQ(Owner->Session->SubmitData(*Id, Queued, false),
                Prism::Http2::SubmitDataStatus::Accepted);
            EXPECT_GT(Owner->Session->PendingOutputBytes(), 16384U);
        }
        const std::array Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}};
        const auto Submitted = Client.SubmitData(*Id, Payload, false);
        EXPECT_EQ(Submitted, Prism::Http2::SubmitDataStatus::Accepted);
        const std::array Ping{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
                              std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        if (State->SendPing) Client.SendPing(Ping);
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
            if (State->SendPing) co_await VerifyPingAck(State, Ping);
        }
        co_await Cleanup(State);
    }

    auto RunScenario(const bool SendPing, const bool QueueData = false, const bool FairFlush = false) -> void
    {
        Net::io_context Io;
        auto [ServerRaw, ClientRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->SendPing = SendPing;
        State->QueueData = QueueData;
        State->FairFlush = FairFlush;
        State->Inner = std::make_shared<Prism::MemoryStream>(std::move(ServerRaw));
        State->Client = std::make_shared<Prism::MemoryStream>(std::move(ClientRaw));
        State->Raw = std::make_shared<HeldWriteTransport>(State->Inner);
        State->Server = std::make_shared<Prism::Mux::H2Mux::Http2Server>(State->Raw, 1U);
        Net::steady_timer Watchdog(Io);
        Watchdog.expires_after(std::chrono::seconds(3));
        Watchdog.async_wait([State](const boost::system::error_code &Error)
        { if (!Error) State->Timeout(); });
        Net::co_spawn(Io, State->Server->Run(),
            [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                if (Error) State->Failure = std::move(Error);
                State->RunSucceeded = Result.has_value();
                State->RunFinished = true;
                (void)State->RunDone.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Io, Exercise(State),
            [&Watchdog, State](std::exception_ptr Error)
            {
                if (Error) State->Failure = std::move(Error);
                (void)Watchdog.cancel();
            });
        Io.run();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->RunFinished);
        EXPECT_TRUE(State->RunSucceeded);
        EXPECT_TRUE(State->ProgressBeforeRelease);
    }

    TEST(H2MuxReadProgress, IncomingDataDoesNotWaitForUnrelatedHeldWrite)
    {
        RunScenario(false);
    }

    TEST(H2MuxReadProgress, PendingPingAckDoesNotBlockIncomingData)
    {
        RunScenario(true);
    }

    TEST(H2MuxReadProgress, QueuedDataDoesNotBlockIncomingDataWhileWriterIsHeld)
    {
        RunScenario(true, true);
    }

    TEST(H2MuxReadProgress, CompletedWriteDoesNotWaitForLaterQueuedFrames)
    {
        RunScenario(false, false, true);
    }
}
