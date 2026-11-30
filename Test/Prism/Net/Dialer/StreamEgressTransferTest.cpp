/**
 * @file StreamEgressTransferTest.cpp
 * @brief 验证拨号 socket 可跨 io_context 移交给调用者 executor。
 */

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <thread>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    struct TransferResult final
    {
        bool Connected{false};
        bool TransportExecutorMatches{false};
        bool NativeExecutorMatches{false};
        bool Written{false};
        bool Accepted{false};
        bool Echoed{false};
        bool Closed{false};
        bool Drained{false};
        Prism::Fault::Failure Failure{};
    };

    struct TransferRequest final
    {
        Tcp::acceptor& Acceptor;
        std::uint16_t Port{0};
        Net::any_io_executor Control;
        Net::any_io_executor Data;
    };

    auto AcceptExpectedByte(Tcp::acceptor& Acceptor, const std::byte Expected) -> Net::awaitable<bool>
    {
        auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
        std::array<std::byte, 1> Received{};
        boost::system::error_code Error;
        (void)co_await Net::async_read(Socket, Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Received.front() != Expected)
            co_return false;
        (void)co_await Net::async_write(Socket, Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        co_return !Error;
    }

    auto RunTransfer(TransferRequest Request) -> Net::awaitable<TransferResult>
    {
        auto& Acceptor = Request.Acceptor;
        TransferResult Result;
        Prism::Network::StreamEgress Egress({Request.Control, {}, std::chrono::seconds(1)});
        auto Dialed = co_await Egress.Connect({*Prism::Network::ParseHost("127.0.0.1"), Request.Port});
        if (!Dialed)
        {
            Result.Failure = Dialed.error();
            co_return Result;
        }

        auto Transport = std::move(*Dialed);
        Result.Connected = true;
        Result.TransportExecutorMatches = Transport->Executor() == Request.Data;
        if (const auto Reliable = std::dynamic_pointer_cast<Prism::Transport::Reliable>(Transport))
            Result.NativeExecutorMatches = Reliable->NativeSocket().get_executor() == Request.Data;

        constexpr std::array<std::byte, 1> Payload{std::byte{0x5A}};
        auto Accepted = std::make_shared<Net::experimental::concurrent_channel<
            void(boost::system::error_code, bool)>>(Request.Data, 1);
        Net::co_spawn(Request.Control, AcceptExpectedByte(Acceptor, Payload.front()),
            [Accepted](std::exception_ptr Error, bool Success)
            { (void)Accepted->try_send(boost::system::error_code{}, !Error && Success); });
        const auto Written = co_await Transport->WriteExact(std::span<const std::byte>(Payload));
        Result.Written = !Written.Failure.Failed() && Written.Bytes == Payload.size();
        std::array<std::byte, 1> Echo{};
        const auto Read = co_await Transport->ReadExact(std::span<std::byte>(Echo));
        Result.Echoed = Read.Failure.Succeeded() && Read.Bytes == Echo.size() && Echo == Payload;
        Result.Closed = static_cast<bool>(Transport->Close());
        if (const auto Activity = Transport->Activity())
            Result.Drained = (co_await Activity->Drain()).has_value();
        Result.Accepted = co_await Accepted->async_receive(Net::use_awaitable);
        co_return Result;
    }

    struct CancellationProbe final
    {
        Net::strand<Net::io_context::executor_type> Control;
        Net::any_io_executor Caller;
        Net::cancellation_signal External;
        bool CancelExternally{false};
        bool SucceedAfterCancel{false};
        std::atomic<bool> Started{false};
        std::atomic<bool> CanceledOnControl{false};
        std::atomic<bool> Canceled{false};
        std::atomic<bool> AttemptRetired{false};
        std::atomic<bool> PeerClosed{false};
        std::atomic<bool> ServerRetired{false};
        std::atomic<bool> ReturnedSocket{false};
        std::atomic<Prism::Fault::Code> ResultCode{Prism::Fault::Code::Success};
    };

    struct AttemptLifetime final
    {
        std::shared_ptr<CancellationProbe> State;
        ~AttemptLifetime() { State->AttemptRetired.store(true); }
    };

    auto HoldConnectedSocket(Prism::Network::Dialer::DialOptions::ConnectRequest Request,
        Net::cancellation_slot Slot, std::shared_ptr<CancellationProbe> State)
        -> Net::awaitable<boost::system::error_code>
    {
        AttemptLifetime Lifetime{State};
        boost::system::error_code Error;
        co_await Request.Socket.async_connect(Request.Endpoint, Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return Error;
        auto Timer = std::make_shared<Net::steady_timer>(co_await Net::this_coro::executor);
        Timer->expires_after(std::chrono::hours(1));
        Slot.assign([State, Timer](Net::cancellation_type_t)
            {
                State->CanceledOnControl.store(State->Control.running_in_this_thread());
                State->Canceled.store(true);
                Net::post(Timer->get_executor(), [Timer] { (void)Timer->cancel(); });
            });
        State->Started.store(true);
        if (State->CancelExternally)
        {
            Net::post(State->Control, [State]
                { Net::post(State->Caller, [State] { State->External.emit(Net::cancellation_type::all); }); });
        }
        co_await Timer->async_wait(Net::redirect_error(Net::use_awaitable, Error));
        Slot.clear();
        if (State->SucceedAfterCancel)
            co_return boost::system::error_code{};
        co_return Error;
    }

    auto ObservePeerClose(Tcp::acceptor& Acceptor, std::shared_ptr<CancellationProbe> State)
        -> Net::awaitable<void>
    {
        auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
        std::array<std::byte, 1> Data{};
        boost::system::error_code Error;
        (void)co_await Socket.async_read_some(Net::buffer(Data), Net::redirect_error(Net::use_awaitable, Error));
        State->PeerClosed.store(Error == Net::error::eof || Error == Net::error::connection_reset);
    }

    auto RunCancellationProbe(std::shared_ptr<CancellationProbe> State, const std::uint16_t Port)
        -> Net::awaitable<void>
    {
        Prism::Network::Dialer::DialOptions Options;
        Options.Timeout = State->CancelExternally ? std::chrono::seconds(1) : std::chrono::milliseconds(20);
        Options.Connect = [State](Prism::Network::Dialer::DialOptions::ConnectRequest Request,
                              Net::cancellation_slot Slot) { return HoldConnectedSocket(Request, Slot, State); };
        Prism::Network::Dialer::Dialer Dialer(State->Control, std::move(Options));
        auto Result = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Port});
        State->ReturnedSocket.store(Result.has_value());
        if (!Result)
            State->ResultCode.store(Result.error().Code);
        EXPECT_TRUE(State->AttemptRetired.load());
    }

    auto VerifyCancellation(const bool CancelExternally, const bool SucceedAfterCancel = false) -> void
    {
        Net::io_context ControlContext;
        Net::io_context CallerContext;
        const auto Control = Net::make_strand(ControlContext);
        const auto Caller = Net::make_strand(CallerContext);
        Tcp::acceptor Acceptor(ControlContext, Tcp::endpoint(Tcp::v4(), 0));
        auto State = std::make_shared<CancellationProbe>(Control, Caller);
        State->CancelExternally = CancelExternally;
        State->SucceedAfterCancel = SucceedAfterCancel;
        auto ControlWork = Net::make_work_guard(ControlContext);
        std::exception_ptr ServerException;
        std::exception_ptr ClientException;
        Net::co_spawn(Control, ObservePeerClose(Acceptor, State),
            [&ServerException, State](std::exception_ptr Error)
            {
                ServerException = Error;
                State->ServerRetired.store(true);
            });
        Net::co_spawn(Caller, RunCancellationProbe(State, Acceptor.local_endpoint().port()),
            Net::bind_cancellation_slot(State->External.slot(),
                [&ClientException](std::exception_ptr Error) { ClientException = Error; }));
        std::thread ControlThread([&ControlContext] { ControlContext.run(); });
        CallerContext.run();
        ControlWork.reset();
        ControlThread.join();
        EXPECT_FALSE(ServerException);
        EXPECT_FALSE(ClientException);
        EXPECT_TRUE(State->Started.load());
        EXPECT_TRUE(State->Canceled.load());
        EXPECT_TRUE(State->CanceledOnControl.load());
        EXPECT_TRUE(State->AttemptRetired.load());
        EXPECT_TRUE(State->PeerClosed.load());
        EXPECT_TRUE(State->ServerRetired.load());
        EXPECT_FALSE(State->ReturnedSocket.load());
        EXPECT_EQ(State->ResultCode.load(), CancelExternally ? Prism::Fault::Code::Canceled
                                                            : Prism::Fault::Code::Timeout);
    }
} // namespace

TEST(StreamEgressTransfer, MovesSocketAcrossIoContextsAndKeepsIoAlive)
{
    Net::io_context ControlContext;
    Net::io_context DataContext;
    Tcp::acceptor Acceptor(ControlContext, Tcp::endpoint(Tcp::v4(), 0));
    const auto Port = Acceptor.local_endpoint().port();
    const auto Control = ControlContext.get_executor();
    const auto Data = Net::make_strand(DataContext);
    auto ControlWork = Net::make_work_guard(ControlContext);

    std::optional<TransferResult> Result;
    std::exception_ptr Exception;
    Net::co_spawn(Data, RunTransfer(TransferRequest{Acceptor, Port, Control, Data}),
        [&](const std::exception_ptr Failure, TransferResult Value)
        {
            Exception = Failure;
            Result.emplace(std::move(Value));
        });

    std::thread ControlThread([&ControlContext] { ControlContext.run(); });
    DataContext.run();
    ControlWork.reset();
    ControlContext.stop();
    ControlThread.join();

    if (Exception)
        std::rethrow_exception(Exception);
    ASSERT_TRUE(Result.has_value());
    EXPECT_TRUE(Result->Failure.Succeeded());
    EXPECT_TRUE(Result->Connected);
    EXPECT_TRUE(Result->TransportExecutorMatches);
    EXPECT_TRUE(Result->NativeExecutorMatches);
    EXPECT_TRUE(Result->Written);
    EXPECT_TRUE(Result->Accepted);
    EXPECT_TRUE(Result->Echoed);
    EXPECT_TRUE(Result->Closed);
    EXPECT_TRUE(Result->Drained);
}

TEST(StreamEgressTransfer, ExternalCancellationRetiresConnectedAttemptOnControlExecutor)
{
    VerifyCancellation(true);
}

TEST(StreamEgressTransfer, DeadlineRetiresConnectedAttemptOnControlExecutor)
{
    VerifyCancellation(false);
}

TEST(StreamEgressTransfer, DeadlineDoesNotPublishLateSuccessfulAttempt)
{
    VerifyCancellation(false, true);
}
