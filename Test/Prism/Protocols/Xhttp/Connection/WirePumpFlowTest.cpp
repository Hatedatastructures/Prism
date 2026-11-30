/** @file WirePumpFlowTest.cpp @brief H2 写泵零窗口时的控制帧与退休回归。 */
#include <Prism/Protocols/Http2/Detail/Frame.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Transport/CarrierStream.hpp>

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

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    using Net::experimental::awaitable_operators::operator||;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    class RecordingCarrier final : public Prism::Transmission
    {
    public:
        explicit RecordingCarrier(Net::any_io_executor Executor)
            : Prism::Transmission(Executor), Written(Executor, 1), Executor_(std::move(Executor))
        {
        }
        [[nodiscard]] auto Executor() const -> ExecutorType override { return Executor_; }
        Signal Written;
        std::vector<std::byte> Bytes;

    private:
        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }
        auto StartWrite(std::span<const std::byte> Data, Completion Handler) -> void override
        {
            Bytes.insert(Bytes.end(), Data.begin(), Data.end());
            (void)Written.try_send(boost::system::error_code{});
            PostResult(Executor_, std::move(Handler), {Data.size(), {}});
        }
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            PostResult(Executor_, std::move(Handler), {});
        }
        [[nodiscard]] auto OnClose() -> ControlResult override { return {}; }
        [[nodiscard]] auto OnCancel() -> ControlResult override { return {}; }
        Net::any_io_executor Executor_;
    };

    struct FlowState final
    {
        std::shared_ptr<H2::Session> Session;
        std::shared_ptr<RecordingCarrier> Carrier;
        std::shared_ptr<H2::Detail::WirePump> Wire;
        std::shared_ptr<Signal> Done;
        std::exception_ptr Exception;
        Prism::IoResult Write;
        std::int32_t StreamId{0};
    };

    auto SubmitBlockedData(std::shared_ptr<FlowState> State) -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Data{std::byte{1}};
        State->Write = co_await State->Wire->WriteData(State->StreamId, Data);
    }

    auto MakeFlow(Net::io_context &Io) -> std::shared_ptr<FlowState>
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
            std::make_shared<Prism::Transport::CarrierStream>(State->Carrier), State->Session,
            H2::Detail::WirePump::FailureCallback{});
        State->Done = std::make_shared<Signal>(Io.get_executor(), 1);
        return State;
    }

    auto StartBlocked(std::shared_ptr<FlowState> State) -> Net::awaitable<void>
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

    auto WaitForSignal(Signal &Channel) -> Net::awaitable<bool>
    {
        Net::steady_timer Deadline(co_await Net::this_coro::executor);
        Deadline.expires_after(std::chrono::seconds(1));
        boost::system::error_code Error;
        auto Wait = Channel.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        auto Timeout = Deadline.async_wait(Net::use_awaitable);
        const auto Completed = co_await (std::move(Wait) || std::move(Timeout));
        co_return Completed.index() == 0 && !Error;
    }

    auto Retire(std::shared_ptr<FlowState> State) -> Net::awaitable<void>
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

    auto ControlDuringZeroWindow(std::shared_ptr<FlowState> State) -> Net::awaitable<void>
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

    class BlockingCarrier final : public Prism::Transmission
    {
    public:
        explicit BlockingCarrier(Net::any_io_executor Executor)
            : Prism::Transmission(Executor), Started(Executor, 1), Executor_(std::move(Executor)) {}
        [[nodiscard]] auto Executor() const -> ExecutorType override { return Executor_; }
        auto ReleaseWrite() -> void
        {
            PostResult(Executor_, std::move(Pending_), {0, {Prism::Fault::Code::ConnectionReset}});
        }
        Signal Started;
    private:
        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }
        auto StartWrite(std::span<const std::byte>, Completion Handler) -> void override
        {
            Pending_ = std::move(Handler);
            (void)Started.try_send(boost::system::error_code{});
        }
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            PostResult(Executor_, std::move(Handler), {});
        }
        [[nodiscard]] auto OnClose() -> ControlResult override { return {}; }
        [[nodiscard]] auto OnCancel() -> ControlResult override { return {}; }
        Net::any_io_executor Executor_;
        Completion Pending_;
    };

    struct DrainState final
    {
        explicit DrainState(Net::any_io_executor Executor) : Done(Executor, 1) {}
        Signal Done;
        Net::cancellation_signal Cancel;
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        std::exception_ptr Exception;
    };

    auto CheckCanceledDrain(std::shared_ptr<H2::Detail::WirePump> Wire,
        std::shared_ptr<BlockingCarrier> Carrier, std::int32_t StreamId) -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Data{std::byte{1}};
        EXPECT_EQ((co_await Wire->WriteData(StreamId, Data)).Bytes, 1U);
        co_await Carrier->Started.async_receive(Net::use_awaitable);
        auto State = std::make_shared<DrainState>(Carrier->Executor());
        Net::co_spawn(Carrier->Executor(), Wire->Drain(), Net::bind_cancellation_slot(State->Cancel.slot(),
            [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                State->Exception = std::move(Error);
                State->Result.emplace(std::move(Result));
                (void)State->Done.try_send(boost::system::error_code{});
            }));
        co_await Net::post(Carrier->Executor(), Net::use_awaitable);
        State->Cancel.emit(Net::cancellation_type::all);
        co_await Net::post(Carrier->Executor(), Net::use_awaitable);
        EXPECT_FALSE(State->Done.ready());
        Carrier->ReleaseWrite();
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(State->Result.has_value());
        if (State->Result)
        {
            EXPECT_FALSE(State->Result->has_value());
            if (!State->Result->has_value())
                EXPECT_EQ(State->Result->error().Code, Prism::Fault::Code::ConnectionReset);
        }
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
            std::make_shared<Prism::Transport::CarrierStream>(Carrier), Session,
            H2::Detail::WirePump::FailureCallback{});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CheckCanceledDrain(Wire, Carrier, *Stream),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }
} // namespace
