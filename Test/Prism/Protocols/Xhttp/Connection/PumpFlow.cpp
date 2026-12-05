/**
 * @file PumpFlow.cpp
 * @brief H2 写泵流控、写入预算、取消和退休回归。
 */
#include <Prism/Protocols/Http2/Detail/Frame.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Transport/IoAdapter.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "PumpKit.hpp"

namespace
{
    auto SubmitBlockedData(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Data{std::byte{1}};
        State->Write = co_await State->Wire->WriteData(State->StreamId, Data);
    }

    auto MakeFlow(Net::io_context &Io)
        -> std::shared_ptr<FlowState>
    {
        auto State = std::make_shared<FlowState>();
        State->Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = State->Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        EXPECT_TRUE(Stream);
        if (!Stream) return State;
        State->StreamId = *Stream;
        const std::array<std::byte, 6> Setting{std::byte{0}, std::byte{4}, std::byte{0},
            std::byte{0}, std::byte{0}, std::byte{0}};
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::Settings, 0, 0, Setting});
        std::error_code Error;
        EXPECT_TRUE(State->Session->Feed(Frame, Error));
        EXPECT_FALSE(Error);
        std::vector<std::byte> Discard;
        (void)State->Session->Collect(Discard);
        State->Carrier = std::make_shared<RecordingCarrier>(Io.get_executor());
        State->Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(State->Carrier), State->Session,
            H2::Detail::WirePump::FailureCallback{});
        State->Done = std::make_shared<Signal>(Io.get_executor(), 1);
        return State;
    }

    auto StartBlocked(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        Net::co_spawn(State->Session->Executor(), SubmitBlockedData(State),
            [State](std::exception_ptr Error)
            {
                State->Exception = std::move(Error);
                (void)State->Done->try_send(boost::system::error_code{});
            });
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        EXPECT_EQ(State->Session->WritableBytes(State->StreamId), 0U);
    }

    auto WaitForSignal(Signal &Channel)
        -> Net::awaitable<bool>
    {
        Net::steady_timer Deadline(co_await Net::this_coro::executor);
        Deadline.expires_after(std::chrono::seconds(1));
        boost::system::error_code Error;
        auto Wait = Channel.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        auto Timeout = Deadline.async_wait(Net::use_awaitable);
        const auto Completed = co_await (std::move(Wait) || std::move(Timeout));
        co_return Completed.index() == 0 && !Error;
    }

    auto Retire(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        State->Session->CloseWrites();
        State->Wire->Close();
        co_await State->Done->async_receive(Net::use_awaitable);
        const auto Drained = co_await State->Wire->Drain();
        EXPECT_TRUE(State->Wire->IsRetired());
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(Drained || Drained.error().Code == Prism::Fault::Code::ConnectionAborted);
        EXPECT_TRUE(State->Carrier->Close());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }

    auto ControlDuringZeroWindow(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        co_await StartBlocked(State);
        const std::array<std::byte, 8> Opaque{};
        State->Session->SendPing(Opaque);
        EXPECT_TRUE(co_await State->Wire->FlushControl());
        EXPECT_TRUE(co_await WaitForSignal(State->Carrier->Written));
        co_await Retire(State);
    }

    TEST(H2WirePumpFlow, ControlFrameProgressesWhileDataWindowIsZero)
    {
        Net::io_context Io;
        const auto State = MakeFlow(Io);
        std::exception_ptr Exception;
        Net::co_spawn(Io, ControlDuringZeroWindow(State),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    /** @brief 暂存写入回调，供测试显式交付连接重置的传输。 */
    class BlockingCarrier final : public Prism::IoCarrier
    {
    public:
        explicit BlockingCarrier(Net::any_io_executor Executor)
            : Prism::IoCarrier(Executor), Started(Executor, 1), Executor_(std::move(Executor)) {}

        [[nodiscard]] auto Executor() const
            -> ExecutorType override { return Executor_; }

        auto ReleaseWrite()
            -> void
        {
            PostResult(Executor_, std::move(Pending_), {0, {Prism::Fault::Code::ConnectionReset}});
        }
        Signal Started;
    private:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Pending_ = std::move(Handler);
            (void)Started.try_send(boost::system::error_code{});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override { return {}; }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override { return {}; }
        Net::any_io_executor Executor_;
        Completion Pending_;
    };

    /** @brief 保存排空操作的完成信号和取消状态。 */
    struct DrainState final
    {
        explicit DrainState(Net::any_io_executor Executor) : Done(Executor, 1) {}
        Signal Done;
        Net::cancellation_signal Cancel;
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        std::exception_ptr Exception;
    };

    /** @brief 将排空完成结果写入共享测试状态。 */
    struct CompleteDrain final
    {
        std::shared_ptr<DrainState> State;

        auto operator()(std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result) const
            -> void
        {
            State->Exception = std::move(Error);
            State->Result.emplace(std::move(Result));
            (void)State->Done.try_send(boost::system::error_code{});
        }
    };

    auto ExpectDrainFailure(const DrainState& State)
        -> void
    {
        EXPECT_FALSE(State.Exception);
        ASSERT_TRUE(State.Result.has_value());
        ASSERT_FALSE(State.Result->has_value());
        EXPECT_EQ(State.Result->error().Code, Prism::Fault::Code::ConnectionReset);
    }

    auto CheckCanceledDrain(std::shared_ptr<H2::Detail::WirePump> Wire,
        std::shared_ptr<BlockingCarrier> Carrier, std::int32_t StreamId)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Data{std::byte{1}};
        EXPECT_EQ((co_await Wire->WriteData(StreamId, Data)).Bytes, 1U);
        co_await Carrier->Started.async_receive(Net::use_awaitable);
        auto State = std::make_shared<DrainState>(Carrier->Executor());
        auto Sibling = std::make_shared<DrainState>(Carrier->Executor());
        Net::co_spawn(Carrier->Executor(), Wire->Drain(),
            Net::bind_cancellation_slot(State->Cancel.slot(), CompleteDrain{State}));
        Net::co_spawn(Carrier->Executor(), Wire->Drain(), CompleteDrain{Sibling});
        co_await Net::post(Carrier->Executor(), Net::use_awaitable);
        State->Cancel.emit(Net::cancellation_type::all);
        co_await Net::post(Carrier->Executor(), Net::use_awaitable);
        EXPECT_FALSE(State->Done.ready());
        EXPECT_FALSE(Sibling->Done.ready());
        Carrier->ReleaseWrite();
        co_await State->Done.async_receive(Net::use_awaitable);
        co_await Sibling->Done.async_receive(Net::use_awaitable);
        ExpectDrainFailure(*State);
        ExpectDrainFailure(*Sibling);
        EXPECT_TRUE(Wire->IsRetired());
        EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, CanceledDrainWaitsForRetirementAndReturnsWireFailure)
    {
        Net::io_context Io;
        auto Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Stream);
        auto Carrier = std::make_shared<BlockingCarrier>(Io.get_executor());
        auto Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(Carrier), Session,
            H2::Detail::WirePump::FailureCallback{});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CheckCanceledDrain(Wire, Carrier, *Stream),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto CheckBudgetIncludesInflight(std::shared_ptr<H2::Detail::WirePump> Wire,
        std::shared_ptr<BlockingCarrier> Carrier, std::int32_t StreamId)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> First{std::byte{1}};
        EXPECT_EQ((co_await Wire->WriteData(StreamId, First)).Bytes, 1U);
        co_await Carrier->Started.async_receive(Net::use_awaitable);
        constexpr auto Candidate = H2::Detail::WirePump::WireBudget - H2::Detail::WirePump::ControlReserve -
            H2::Detail::WirePump::FrameReserve - 24U;
        const std::vector<std::byte> Pending(Candidate, std::byte{2});
        const auto Rejected = co_await Wire->WriteData(StreamId, Pending);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_FALSE(Wire->IsRetired());
        Carrier->ReleaseWrite();
        const auto Drained = co_await Wire->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained) EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_TRUE(Wire->IsRetired());
        EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, BudgetCountsInflightAndPreservesFirstFailureUntilRetired)
    {
        Net::io_context Io;
        auto Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Stream);
        std::vector<std::byte> Initial;
        (void)Session->Collect(Initial);
        auto Carrier = std::make_shared<BlockingCarrier>(Io.get_executor());
        auto Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(Carrier), Session,
            H2::Detail::WirePump::FailureCallback{});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CheckBudgetIncludesInflight(Wire, Carrier, *Stream),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto CheckBudgetIncludesPendingControl(FlowState State)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 8> Opaque{};
        State.Session->SendPing(Opaque);
        EXPECT_GT(State.Session->PendingOutputBytes(), 0U);
        constexpr auto Candidate = H2::Detail::WirePump::WireBudget - H2::Detail::WirePump::ControlReserve -
            H2::Detail::WirePump::FrameReserve - 24U;
        const std::vector<std::byte> Pending(Candidate, std::byte{2});
        const auto Rejected = co_await State.Wire->WriteData(State.StreamId, Pending);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        const auto Drained = co_await State.Wire->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained) EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_TRUE(State.Wire->IsRetired());
        EXPECT_TRUE(State.Carrier->Close());
        EXPECT_TRUE(co_await State.Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, BudgetCountsControlBeforeItsTransferToPump)
    {
        Net::io_context Io;
        auto Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Stream);
        std::vector<std::byte> Initial;
        (void)Session->Collect(Initial);
        auto Carrier = std::make_shared<RecordingCarrier>(Io.get_executor());
        auto Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(Carrier), Session,
            H2::Detail::WirePump::FailureCallback{});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CheckBudgetIncludesPendingControl(FlowState{
                .Session = Session, .Carrier = Carrier, .Wire = Wire, .StreamId = *Stream}),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto InputEofWakesBlockedWriter(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        co_await StartBlocked(State);
        State->Wire->NotifyInputClosed({Prism::Fault::Code::Eof});
        co_await State->Done->async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_EQ(State->Write.Bytes, 0U);
        EXPECT_EQ(State->Write.Failure.Code, Prism::Fault::Code::Eof);
        const auto Drained = co_await State->Wire->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained) EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::Eof);
        EXPECT_TRUE(State->Wire->IsRetired());
        EXPECT_TRUE(State->Carrier->Close());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, TransportEofWakesWriterBlockedOnZeroCredit)
    {
        Net::io_context Io;
        auto State = MakeFlow(Io);
        std::exception_ptr Exception;
        Net::co_spawn(Io, InputEofWakesBlockedWriter(State),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto InputEofUsesRemainingCredit(std::shared_ptr<H2::Detail::WirePump> Wire,
        std::shared_ptr<RecordingCarrier> Carrier, std::int32_t StreamId)
        -> Net::awaitable<void>
    {
        Wire->NotifyInputClosed({Prism::Fault::Code::Eof});
        const std::array<std::byte, 3> Data{std::byte{1}, std::byte{2}, std::byte{3}};
        const auto Written = co_await Wire->WriteData(StreamId, Data);
        EXPECT_EQ(Written.Bytes, 2U);
        EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Carrier->Bytes.size(), 11U);
        if (Carrier->Bytes.size() == 11U)
        {
            EXPECT_EQ(Carrier->Bytes[9], Data[0]);
            EXPECT_EQ(Carrier->Bytes[10], Data[1]);
        }
        const auto Drained = co_await Wire->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained) EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::Eof);
        EXPECT_TRUE(Wire->IsRetired());
        EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, TransportEofAllowsCreditThenReturnsPartialFailure)
    {
        Net::io_context Io;
        auto Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Stream);
        const std::array<H2::SettingsEntry, 1> Entries{{{H2::SettingsInitialWindowSize, 2U}}};
        const auto Payload = H2::Detail::EncodeSettings(Entries);
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::Settings, 0, 0, Payload});
        std::error_code Error;
        ASSERT_TRUE(Session->Feed(Frame, Error));
        ASSERT_FALSE(Error);
        std::vector<std::byte> Initial;
        (void)Session->Collect(Initial);
        auto Carrier = std::make_shared<RecordingCarrier>(Io.get_executor());
        auto Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(Carrier), Session,
            H2::Detail::WirePump::FailureCallback{});
        std::exception_ptr Exception;
        Net::co_spawn(Io, InputEofUsesRemainingCredit(Wire, Carrier, *Stream),
            [&Exception](std::exception_ptr Failure) { Exception = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto CancelBorrowedWrite(const std::shared_ptr<FlowState>& State)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Prefix{std::byte{0x12}};
        const std::array<std::byte, 2> Data{std::byte{0x34}, std::byte{0x56}};
        Net::cancellation_signal Cancel;
        Net::co_spawn(State->Session->Executor(), State->Wire->WriteDataParts(State->StreamId, Prefix, Data),
            Net::bind_cancellation_slot(Cancel.slot(), [State](std::exception_ptr Error, Prism::IoResult Result)
            {
                State->Exception = std::move(Error);
                State->Write = Result;
                (void)State->Done->try_send(boost::system::error_code{});
            }));
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        Cancel.emit(Net::cancellation_type::all);
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        EXPECT_FALSE(State->Done->ready());
        const auto Credit = H2::Detail::EncodeWindowUpdate(64U);
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::WindowUpdate, 0,
            static_cast<std::uint32_t>(State->StreamId), Credit});
        std::error_code Error;
        EXPECT_TRUE(State->Session->Feed(Frame, Error));
        EXPECT_FALSE(Error);
        co_await State->Done->async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_EQ(State->Write.Bytes, Prefix.size() + Data.size());
        EXPECT_FALSE(State->Write.Failure.Failed());
        EXPECT_TRUE(co_await State->Wire->Drain());
        EXPECT_TRUE(State->Wire->IsRetired());
        EXPECT_TRUE(State->Carrier->Close());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, BorrowedDataStaysLiveUntilCompletionAfterCancellation)
    {
        Net::io_context Io;
        auto State = MakeFlow(Io);
        std::exception_ptr Exception;
        Net::co_spawn(Io, CancelBorrowedWrite(State),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto AbortBlockedBorrowedWrites(const std::shared_ptr<FlowState>& State)
        -> Net::awaitable<void>
    {
        const auto Credit = H2::Detail::EncodeWindowUpdate(2U);
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::WindowUpdate, 0,
            static_cast<std::uint32_t>(State->StreamId), Credit});
        std::error_code Error;
        EXPECT_TRUE(State->Session->Feed(Frame, Error));
        EXPECT_FALSE(Error);
        using Completion = Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)>;
        auto First = std::make_shared<Completion>(State->Session->Executor(), 1);
        auto Second = std::make_shared<Completion>(State->Session->Executor(), 1);
        const std::array<std::byte, 1> Prefix{std::byte{0x12}};
        const std::array<std::byte, 3> Data{std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
        Net::co_spawn(State->Session->Executor(), State->Wire->WriteDataParts(State->StreamId, Prefix, Data),
            [First](std::exception_ptr Exception, Prism::IoResult Result)
            { if (Exception) Result.Failure = {Prism::Fault::Code::IoError};
              (void)First->try_send(boost::system::error_code{}, Result); });
        Net::co_spawn(State->Session->Executor(), State->Wire->WriteDataParts(State->StreamId, Prefix, Data),
            [Second](std::exception_ptr Exception, Prism::IoResult Result)
            { if (Exception) Result.Failure = {Prism::Fault::Code::IoError};
              (void)Second->try_send(boost::system::error_code{}, Result); });
        EXPECT_TRUE(co_await WaitForSignal(State->Carrier->Written));
        EXPECT_FALSE(First->ready());
        EXPECT_FALSE(Second->ready());
        EXPECT_TRUE(State->Wire->CancelPending());
        const auto FirstResult = co_await First->async_receive(Net::use_awaitable);
        const auto SecondResult = co_await Second->async_receive(Net::use_awaitable);
        EXPECT_EQ(FirstResult.Bytes, 2U);
        EXPECT_EQ(FirstResult.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(SecondResult.Bytes, 0U);
        EXPECT_EQ(SecondResult.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(State->Wire->CancelPending());
        const auto Drained = co_await State->Wire->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained) EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(State->Wire->IsRetired());
        EXPECT_TRUE(State->Carrier->Close());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, CancelPendingRetiresBorrowedAndQueuedWritesWithoutCredit)
    {
        Net::io_context Io;
        auto State = MakeFlow(Io);
        std::exception_ptr Exception;
        Net::co_spawn(Io, AbortBlockedBorrowedWrites(State),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    /** @brief 控制成功写入何时完成的测试载体。 */
    class HeldSuccessCarrier final : public Prism::IoCarrier
    {
    public:
        explicit HeldSuccessCarrier(Net::any_io_executor Executor) : IoCarrier(Executor), Started(Executor, 1) {}

        auto ReleaseWrite()
            -> void
        {
            Holding_ = false;
            Bytes.insert(Bytes.end(), PendingBytes_.begin(), PendingBytes_.end());
            const auto Count = PendingBytes_.size();
            PendingBytes_.clear();
            PostResult(Executor(), std::move(Pending_), {Count, {}});
        }
        Signal Started;
        std::vector<std::byte> Bytes;
    private:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        { PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}}); }

        auto StartWrite(std::span<const std::byte> Data, Completion Handler)
            -> void override
        {
            if (Holding_)
            {
                PendingBytes_.assign(Data.begin(), Data.end());
                Pending_ = std::move(Handler);
                (void)Started.try_send(boost::system::error_code{});
                return;
            }
            Bytes.insert(Bytes.end(), Data.begin(), Data.end());
            PostResult(Executor(), std::move(Handler), {Data.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        { PostResult(Executor(), std::move(Handler), {}); }

        [[nodiscard]] auto OnClose()
            -> ControlResult override { return {}; }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override { return {}; }
        bool Holding_{true};
        Completion Pending_;
        std::vector<std::byte> PendingBytes_;
    };

    /** @brief 保存缓冲收缩测试的完成信号及会话状态。 */
    struct ShrinkState final
    {
        explicit ShrinkState(Net::any_io_executor Executor) : Done(Executor, 1) {}
        Signal Done;
        std::shared_ptr<H2::Session> Session;
        std::shared_ptr<H2::Detail::WirePump> Wire;
        std::shared_ptr<HeldSuccessCarrier> Carrier;
        std::int32_t StreamId{0};
        Prism::IoResult Written;
        std::exception_ptr Exception;
    };

    auto FeedSetting(const std::shared_ptr<H2::Session>& Session, std::uint32_t Window)
        -> void
    {
        const std::array<H2::SettingsEntry, 1> Entries{{{H2::SettingsInitialWindowSize, Window}}};
        const auto Payload = H2::Detail::EncodeSettings(Entries);
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::Settings, 0, 0, Payload});
        std::error_code Error;
        EXPECT_TRUE(Session->Feed(Frame, Error));
        EXPECT_FALSE(Error);
    }

    auto FeedCredit(const std::shared_ptr<H2::Session>& Session, std::uint32_t Stream, std::uint32_t Count)
        -> void
    {
        const auto Payload = H2::Detail::EncodeWindowUpdate(Count);
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::WindowUpdate, 0, Stream, Payload});
        std::error_code Error;
        EXPECT_TRUE(Session->Feed(Frame, Error));
        EXPECT_FALSE(Error);
    }

    auto CheckWrittenData(const std::vector<std::byte>& Wire, std::size_t Expected)
        -> void
    {
        std::size_t Total = 0;
        for (std::size_t Offset = 0; Offset + 9U <= Wire.size();)
        {
            const auto Length = (std::to_integer<std::size_t>(Wire[Offset]) << 16U) |
                (std::to_integer<std::size_t>(Wire[Offset + 1U]) << 8U) |
                std::to_integer<std::size_t>(Wire[Offset + 2U]);
            if (Length > Wire.size() - Offset - 9U) { ADD_FAILURE() << "truncated frame"; break; }
            if (Wire[Offset + 3U] == std::byte{0})
            {
                const auto First = Wire.begin() + Offset + 9U;
                EXPECT_TRUE(std::all_of(First, First + Length, [](std::byte Value) { return Value == std::byte{0x7d}; }));
                Total += Length;
            }
            Offset += 9U + Length;
        }
        EXPECT_EQ(Total, Expected);
    }

    auto ShrinkWhileFlushing(const std::shared_ptr<ShrinkState>& Value)
        -> Net::awaitable<void>
    {
        constexpr std::size_t Window = 8U * 1024U * 1024U;
        constexpr auto Candidate = H2::Detail::WirePump::WireBudget - H2::Detail::WirePump::ControlReserve -
            H2::Detail::WirePump::FrameReserve - 24U;
        const std::vector<std::byte> Data(Candidate, std::byte{0x7d});
        Net::co_spawn(Value->Session->Executor(), Value->Wire->WriteData(Value->StreamId, Data),
            [Value](std::exception_ptr Error, Prism::IoResult Result)
            {
                Value->Exception = std::move(Error);
                Value->Written = Result;
                (void)Value->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Value->Session->Executor(), Net::use_awaitable);
        const auto Consumed = Window - Value->Session->WritableBytes(Value->StreamId);
        EXPECT_LT(Consumed, H2::Detail::WirePump::FlushThreshold);
        const auto FrameBytes = Consumed + ((Consumed + 16383U) / 16384U) * 9U;
        const auto Used = Candidate + FrameBytes + 24U;
        std::size_t Available = 0U;
        if (Used + 1024U < H2::Detail::WirePump::WireBudget)
        {
            Available = H2::Detail::WirePump::WireBudget - Used - 1024U;
        }
        const std::array<std::byte, 8> Opaque{};
        for (std::size_t Index = 0; Index < Available / 17U; ++Index) Value->Session->SendPing(Opaque);
        EXPECT_TRUE(Value->Wire->PostControl());
        co_await Value->Carrier->Started.async_receive(Net::use_awaitable);
        EXPECT_GT(Value->Session->WritableBytes(Value->StreamId), 0U);
        FeedSetting(Value->Session, 0U);
        EXPECT_TRUE(Value->Wire->PostControl());
        Value->Carrier->ReleaseWrite();
        co_await Net::post(Value->Session->Executor(), Net::use_awaitable);
        co_await Net::post(Value->Session->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Value->Done.ready());
        EXPECT_FALSE(Value->Wire->CloseFailure().Failed());
        FeedCredit(Value->Session, static_cast<std::uint32_t>(Value->StreamId),
            static_cast<std::uint32_t>(Candidate + Consumed));
        co_await Value->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Value->Exception);
        EXPECT_EQ(Value->Written.Bytes, Data.size());
        EXPECT_FALSE(Value->Written.Failure.Failed());
        EXPECT_TRUE(co_await Value->Wire->Drain());
        CheckWrittenData(Value->Carrier->Bytes, Data.size());
        EXPECT_TRUE(Value->Carrier->Close());
        EXPECT_TRUE(co_await Value->Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, SettingsShrinkDuringBudgetFlushWaitsForNewCredit)
    {
        Net::io_context Io;
        auto Value = std::make_shared<ShrinkState>(Io.get_executor());
        Value->Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = Value->Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Stream);
        Value->StreamId = *Stream;
        FeedSetting(Value->Session, 8U * 1024U * 1024U);
        FeedCredit(Value->Session, 0U, 8U * 1024U * 1024U - 65535U);
        std::vector<std::byte> Initial;
        (void)Value->Session->Collect(Initial);
        Value->Carrier = std::make_shared<HeldSuccessCarrier>(Io.get_executor());
        Value->Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(Value->Carrier), Value->Session,
            H2::Detail::WirePump::FailureCallback{});
        std::exception_ptr Exception;
        Net::co_spawn(Io, ShrinkWhileFlushing(Value),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto OrderedBorrowedMessages(const std::shared_ptr<FlowState>& State)
        -> Net::awaitable<void>
    {
        using WriteSignal = Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)>;
        using EndSignal = Net::experimental::channel<void(boost::system::error_code, H2::Detail::WirePump::WriteResult)>;
        auto First = std::make_shared<WriteSignal>(State->Session->Executor(), 1);
        auto Second = std::make_shared<WriteSignal>(State->Session->Executor(), 1);
        auto End = std::make_shared<EndSignal>(State->Session->Executor(), 1);
        const std::array<std::byte, 1> PrefixA{std::byte{'A'}};
        const std::array<std::byte, 2> DataA{std::byte{'1'}, std::byte{'a'}};
        const std::array<std::byte, 1> PrefixB{std::byte{'B'}};
        const std::array<std::byte, 2> DataB{std::byte{'2'}, std::byte{'b'}};
        Net::co_spawn(State->Session->Executor(), State->Wire->WriteDataParts(State->StreamId, PrefixA, DataA),
            [First](std::exception_ptr Error, Prism::IoResult Result)
            {
                if (Error) Result.Failure = {Prism::Fault::Code::IoError};
                (void)First->try_send(boost::system::error_code{}, Result);
            });
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        Net::co_spawn(State->Session->Executor(), State->Wire->WriteDataParts(State->StreamId, PrefixB, DataB),
            [Second](std::exception_ptr Error, Prism::IoResult Result)
            {
                if (Error) Result.Failure = {Prism::Fault::Code::IoError};
                (void)Second->try_send(boost::system::error_code{}, Result);
            });
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        Net::co_spawn(State->Session->Executor(), State->Wire->Finish(State->StreamId),
            [End](std::exception_ptr Error, H2::Detail::WirePump::WriteResult Result)
            {
                if (Error) Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                (void)End->try_send(boost::system::error_code{}, std::move(Result));
            });
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        EXPECT_FALSE(First->ready());
        EXPECT_FALSE(Second->ready());
        EXPECT_FALSE(End->ready());
        FeedCredit(State->Session, static_cast<std::uint32_t>(State->StreamId), 64U);
        const auto FirstResult = co_await First->async_receive(Net::use_awaitable);
        const auto SecondResult = co_await Second->async_receive(Net::use_awaitable);
        const auto EndResult = co_await End->async_receive(Net::use_awaitable);
        EXPECT_EQ(FirstResult.Bytes, 3U);
        EXPECT_FALSE(FirstResult.Failure.Failed());
        EXPECT_EQ(SecondResult.Bytes, 3U);
        EXPECT_FALSE(SecondResult.Failure.Failed());
        EXPECT_TRUE(EndResult);
        EXPECT_TRUE(co_await State->Wire->Drain());
        std::vector<std::byte> Payload;
        bool Ended = false;
        const auto& Wire = State->Carrier->Bytes;
        for (std::size_t Offset = 0; Offset + 9U <= Wire.size();)
        {
            const auto Length = (std::to_integer<std::size_t>(Wire[Offset]) << 16U) |
                (std::to_integer<std::size_t>(Wire[Offset + 1U]) << 8U) |
                std::to_integer<std::size_t>(Wire[Offset + 2U]);
            if (Length > Wire.size() - Offset - 9U) { ADD_FAILURE() << "truncated frame"; break; }
            if (Wire[Offset + 3U] == std::byte{0})
            {
                EXPECT_FALSE(Ended);
                Payload.insert(Payload.end(), Wire.begin() + Offset + 9U, Wire.begin() + Offset + 9U + Length);
                Ended = (std::to_integer<unsigned>(Wire[Offset + 4U]) & 1U) != 0U;
            }
            Offset += 9U + Length;
        }
        EXPECT_TRUE(Ended);
        const std::vector<std::byte> Expected{std::byte{'A'}, std::byte{'1'}, std::byte{'a'},
            std::byte{'B'}, std::byte{'2'}, std::byte{'b'}};
        EXPECT_EQ(Payload, Expected);
        EXPECT_TRUE(State->Carrier->Close());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }

    TEST(H2WirePumpFlow, BorrowedMessagesAndEndStreamRemainOrdered)
    {
        Net::io_context Io;
        auto State = MakeFlow(Io);
        std::exception_ptr Exception;
        Net::co_spawn(Io, OrderedBorrowedMessages(State),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }
} // namespace
