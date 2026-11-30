/** @file DirectSessionTest.cpp @brief 原生 socket 中继预约及预读边界。 */
#include <gtest/gtest.h>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Protocols/Common/BindingLifetime.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    struct DirectFixture final
    {
        explicit DirectFixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Client(Executor)
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket Client;
        std::shared_ptr<Prism::Transport::Reliable> Server;
    };

    [[nodiscard]] auto Connect(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Fixture.Client.async_connect(Fixture.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Accepted = co_await Fixture.Acceptor.async_accept(Net::use_awaitable);
        Fixture.Server = std::make_shared<Prism::Transport::Reliable>(std::move(Accepted));
    }

    [[nodiscard]] auto ReadDirect(Prism::Transport::RelaySession& Session, std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled()) co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        co_return co_await Session.Read(Buffer);
    }

    [[nodiscard]] auto WriteDirect(Prism::Transport::RelaySession& Session, std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        boost::system::error_code Error;
        const auto Count = co_await Session.Write(Buffer, Error);
        co_return Prism::IoResult{Count, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    [[nodiscard]] auto VerifyDirectSession(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto OtherStrand = Net::make_strand(Fixture.Server->Executor());
        auto Other = co_await Prism::Transport::RelaySession::Open(Fixture.Server, OtherStrand);
        EXPECT_EQ(Other, nullptr);
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }

        const auto Idle = co_await Session->WaitReadable(std::chrono::milliseconds{10});
        EXPECT_TRUE(Idle.Idle);
        EXPECT_FALSE(Idle.Failure.Failed());
        const std::array<std::byte, 4> Input{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        std::array<std::byte, 4> Output{};
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        const auto Ready = co_await Session->WaitReadable(std::chrono::seconds{1});
        EXPECT_FALSE(Ready.Idle);
        EXPECT_FALSE(Ready.Failure.Failed());
        EXPECT_TRUE(Session->HasBufferedInput());
        const auto Read = co_await ReadDirect(*Session, Output);
        EXPECT_EQ(Read.Bytes, Input.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Output, Input);
        const auto Written = co_await WriteDirect(*Session, Input);
        EXPECT_EQ(Written.Bytes, Input.size());
        EXPECT_FALSE(Written.Failure.Failed());
        Output.fill(std::byte{});
        co_await Net::async_read(Fixture.Client, Net::buffer(Output), Net::use_awaitable);
        EXPECT_EQ(Output, Input);

        EXPECT_TRUE(Fixture.Server->Close());
        EXPECT_TRUE(co_await Fixture.Server->AwaitCloseDispatch());
        EXPECT_FALSE(Fixture.Server->Activity()->IsRetired());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        EXPECT_TRUE(Fixture.Server->Activity()->IsRetired());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

#ifdef _WIN32
    enum class OriginalSocketMode
    {
        Blocking,
        UserNonBlocking,
        NativeNonBlocking
    };

    [[nodiscard]] auto VerifyRestoredSocketMode(DirectFixture& Fixture, OriginalSocketMode Mode)
        -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto& Socket = Fixture.Server->NativeSocket();
        boost::system::error_code Error;
        if (Mode == OriginalSocketMode::UserNonBlocking) Socket.non_blocking(true, Error);
        if (Mode == OriginalSocketMode::NativeNonBlocking) Socket.native_non_blocking(true, Error);
        EXPECT_FALSE(Error);
        const auto UserMode = Socket.non_blocking();
        const auto NativeMode = Socket.native_non_blocking();
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (Session)
        {
            EXPECT_TRUE(Socket.non_blocking());
            EXPECT_TRUE(Session->Finish());
            EXPECT_EQ(Socket.non_blocking(), UserMode);
            EXPECT_EQ(Socket.native_non_blocking(), NativeMode);
            const std::array<std::byte, 2> Input{std::byte{5}, std::byte{9}};
            std::array<std::byte, 2> Output{};
            co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
            const auto Read = co_await Fixture.Server->ReadSome(Output);
            EXPECT_EQ(Read.Bytes, Input.size());
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_EQ(Output, Input);
        }
        EXPECT_TRUE(Fixture.Server->Close());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        Fixture.Client.close(Error);
    }

    [[nodiscard]] auto VerifyRestoredBlocking(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await VerifyRestoredSocketMode(Fixture, OriginalSocketMode::Blocking);
    }

    [[nodiscard]] auto VerifyRestoredUserNonBlocking(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await VerifyRestoredSocketMode(Fixture, OriginalSocketMode::UserNonBlocking);
    }

    [[nodiscard]] auto VerifyRestoredNativeNonBlocking(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await VerifyRestoredSocketMode(Fixture, OriginalSocketMode::NativeNonBlocking);
    }

    [[nodiscard]] auto VerifyImmediateIo(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }
        const std::array<std::byte, 1> Input{std::byte{1}};
        std::array<std::byte, 1> Output{};
        EXPECT_FALSE(Session->TryRead(Output));
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        const auto Ready = co_await Session->WaitReadable(std::chrono::seconds{1});
        EXPECT_FALSE(Ready.Failure.Failed());
        EXPECT_FALSE(Ready.Idle);
        const auto Read = Session->TryRead(Output);
        EXPECT_TRUE(Read);
        if (Read)
        {
            EXPECT_EQ(Read->Bytes, Input.size());
            EXPECT_FALSE(Read->Failure.Failed());
            EXPECT_EQ(Output, Input);
        }
        const auto Written = Session->TryWrite(Input);
        EXPECT_TRUE(Written);
        if (Written)
        {
            EXPECT_EQ(Written->Bytes, Input.size());
            EXPECT_FALSE(Written->Failure.Failed());
            co_await Net::async_read(Fixture.Client, Net::buffer(Output), Net::use_awaitable);
            EXPECT_EQ(Output, Input);
        }
        boost::system::error_code Error;
        Fixture.Client.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        const auto EndReady = co_await Session->WaitReadable(std::chrono::seconds{1});
        EXPECT_FALSE(EndReady.Failure.Failed());
        const auto End = Session->TryRead(Output);
        EXPECT_TRUE(End);
        if (End) EXPECT_EQ(End->Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_TRUE(Session->ShutdownSend());
        co_await Fixture.Client.async_read_some(Net::buffer(Output),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        EXPECT_TRUE(Fixture.Server->Close());
        EXPECT_TRUE(co_await Fixture.Server->AwaitCloseDispatch());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        EXPECT_TRUE(Fixture.Server->Activity()->IsRetired());
        Fixture.Client.close(Error);
    }
#endif

    [[nodiscard]] auto VerifyUnreadPrefix(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        const std::array<std::byte, 3> OuterBytes{std::byte{7}, std::byte{8}, std::byte{9}};
        const std::array<std::byte, 2> InnerBytes{std::byte{10}, std::byte{11}};
        const std::array<std::byte, 2> SocketBytes{std::byte{12}, std::byte{13}};
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Inner = Prism::Transport::PreviewTransport::Create(Fixture.Server, {InnerBytes, Pool, {}});
        EXPECT_TRUE(Inner);
        if (!Inner) co_return;
        auto Preview = Prism::Transport::PreviewTransport::Create(*Inner, {OuterBytes, Pool, {}});
        EXPECT_TRUE(Preview);
        if (!Preview)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }
        auto Session = co_await Prism::Transport::RelaySession::Open(*Preview, Fixture.Server->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            (void)(*Preview)->Close();
            (void)co_await (*Preview)->Activity()->Drain();
            co_return;
        }
        co_await Net::async_write(Fixture.Client, Net::buffer(SocketBytes), Net::use_awaitable);
        const auto Ready = co_await Session->WaitReadable(std::chrono::milliseconds{0});
        EXPECT_FALSE(Ready.Failure.Failed());
        EXPECT_FALSE(Ready.Idle);
        EXPECT_TRUE(Session->HasBufferedInput());
        std::array<std::byte, 2> Received{};
        auto Read = co_await ReadDirect(*Session, Received);
        EXPECT_EQ(Read.Bytes, 2U);
        EXPECT_EQ(Received[0], OuterBytes[0]);
        EXPECT_EQ(Received[1], OuterBytes[1]);
        Read = co_await ReadDirect(*Session, Received);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_EQ(Received[0], OuterBytes[2]);
        Read = co_await ReadDirect(*Session, Received);
        EXPECT_EQ(Read.Bytes, InnerBytes.size());
        EXPECT_EQ(Received, InnerBytes);
        std::size_t SocketRead = 0;
        while (SocketRead < Received.size())
        {
            Read = co_await ReadDirect(*Session, std::span(Received).subspan(SocketRead));
            if (Read.Failure.Failed() || Read.Bytes == 0) break;
            SocketRead += Read.Bytes;
        }
        EXPECT_EQ(SocketRead, SocketBytes.size());
        EXPECT_EQ(Received, SocketBytes);
        EXPECT_TRUE((*Preview)->Close());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await (*Preview)->Activity()->Drain());
        EXPECT_EQ(Pool->UsedBytes(), 0U);
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    [[nodiscard]] auto VerifyTerminalPrefix(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        const std::array<std::byte, 2> Prefix{std::byte{1}, std::byte{2}};
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Preview = Prism::Transport::PreviewTransport::Create(
            Fixture.Server, {Prefix, Pool, {Prism::Fault::Code::Eof}});
        EXPECT_TRUE(Preview);
        if (!Preview) co_return;
        auto OtherStrand = Net::make_strand(Fixture.Server->Executor());
        auto Session = co_await Prism::Transport::RelaySession::Open(*Preview, OtherStrand);
        EXPECT_EQ(Session, nullptr);
        Session = co_await Prism::Transport::RelaySession::Open(*Preview, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)(*Preview)->Close();
            (void)co_await (*Preview)->Activity()->Drain();
            co_return;
        }
        std::array<std::byte, 2> Received{};
        const auto Read = co_await ReadDirect(*Session, Received);
        EXPECT_EQ(Read.Bytes, Prefix.size());
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Received, Prefix);
        EXPECT_TRUE((*Preview)->Close());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await (*Preview)->Activity()->Drain());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    struct PendingRead final
    {
        explicit PendingRead(Net::any_io_executor Executor) : Done(Executor, 1) {}
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::array<std::byte, 8> Buffer{};
        Prism::IoResult Result{};
        std::exception_ptr Exception;
    };

    [[nodiscard]] auto CancelThenRead(Prism::Transport::RelaySession& Session,
        Net::cancellation_signal& Cancellation, std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Cancellation.emit(Net::cancellation_type::terminal);
        co_return co_await ReadDirect(Session, Buffer);
    }

    [[nodiscard]] auto VerifyPreCanceledRead(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }

        const std::array<std::byte, 3> Input{std::byte{3}, std::byte{4}, std::byte{5}};
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        auto Cancellation = std::make_shared<Net::cancellation_signal>();
        auto Pending = std::make_shared<PendingRead>(Fixture.Server->Executor());
        Net::co_spawn(Fixture.Server->Executor(), CancelThenRead(*Session, *Cancellation, Pending->Buffer),
            Net::bind_cancellation_slot(Cancellation->slot(), [Pending](std::exception_ptr Error,
                Prism::IoResult Result)
            {
                Pending->Exception = std::move(Error);
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            }));
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_EQ(Pending->Result.Bytes, 0U);
        EXPECT_EQ(Pending->Result.Failure.Code, Prism::Fault::Code::Canceled);

        std::array<std::byte, 3> Output{};
        const auto Read = co_await ReadDirect(*Session, Output);
        EXPECT_EQ(Read.Bytes, Input.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Output, Input);

        EXPECT_TRUE(Fixture.Server->Close());
        EXPECT_TRUE(co_await Fixture.Server->AwaitCloseDispatch());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    [[nodiscard]] auto VerifyClosePendingRead(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }
        auto Pending = std::make_shared<PendingRead>(Fixture.Server->Executor());
        Net::co_spawn(Fixture.Server->Executor(), ReadDirect(*Session, Pending->Buffer),
            [Pending](std::exception_ptr Error, Prism::IoResult Result)
            {
                Pending->Exception = Error;
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Fixture.Server->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Fixture.Server->Close());
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_TRUE(Pending->Result.Failure.Failed());
        EXPECT_FALSE(Fixture.Server->Activity()->IsRetired());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        EXPECT_TRUE(Fixture.Server->Activity()->IsRetired());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    [[nodiscard]] auto VerifyBoundRetirement(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto Lifetime = std::make_shared<Prism::Protocols::BindingLifetime>(
            Fixture.Server->Executor(), Prism::Testing::ProviderPin());
        auto Activity = Lifetime->Enter(Fixture.Server);
        EXPECT_TRUE(Activity);
        if (!Activity) co_return;
        auto Bound = std::make_shared<Prism::Protocols::BoundTransmission>(Activity);
        auto Session = co_await Prism::Transport::RelaySession::Open(Bound, Bound->Executor());
        EXPECT_TRUE(Session);
        if (!Session)
        {
            (void)Bound->Close();
            (void)co_await Bound->Activity()->Drain();
            Bound.reset();
            Activity.reset();
            Lifetime->Close();
            (void)co_await Lifetime->Drain();
            boost::system::error_code Error;
            Fixture.Client.close(Error);
            co_return;
        }
        auto Pending = std::make_shared<PendingRead>(Fixture.Server->Executor());
        Net::co_spawn(Fixture.Server->Executor(), ReadDirect(*Session, Pending->Buffer),
            [Pending](std::exception_ptr Error, Prism::IoResult Result)
            {
                Pending->Exception = std::move(Error);
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Fixture.Server->Executor(), Net::use_awaitable);
        Lifetime->Close();
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_TRUE(Pending->Result.Failure.Failed());
        EXPECT_FALSE(Lifetime->IsRetired());
        const auto WrapperActivity = Bound->Activity();
        EXPECT_TRUE(Bound->Close());
        EXPECT_TRUE(Session->Finish());
        Bound.reset();
        Activity.reset();
        EXPECT_TRUE(co_await WrapperActivity->Drain());
        EXPECT_TRUE(co_await Lifetime->Drain());
        EXPECT_TRUE(Lifetime->IsRetired());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    struct PendingWait final
    {
        explicit PendingWait(Net::any_io_executor Executor) : Done(Executor, 1) {}
        Net::experimental::channel<void(boost::system::error_code)> Done;
        Prism::Transport::RelayWaitResult Result{};
        std::exception_ptr Exception;
    };

    [[nodiscard]] auto CancelThenWait(Prism::Transport::RelaySession& Session,
        Net::cancellation_signal& Cancellation) -> Net::awaitable<Prism::Transport::RelayWaitResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Cancellation.emit(Net::cancellation_type::terminal);
        co_return co_await Session.WaitReadable(std::chrono::milliseconds{0});
    }

    [[nodiscard]] auto VerifyPreCanceledWait(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }

        const std::array<std::byte, 2> Input{std::byte{6}, std::byte{7}};
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        auto Cancellation = std::make_shared<Net::cancellation_signal>();
        auto Pending = std::make_shared<PendingWait>(Fixture.Server->Executor());
        Net::co_spawn(Fixture.Server->Executor(), CancelThenWait(*Session, *Cancellation),
            Net::bind_cancellation_slot(Cancellation->slot(), [Pending](std::exception_ptr Error,
                Prism::Transport::RelayWaitResult Result)
            {
                Pending->Exception = std::move(Error);
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            }));
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_EQ(Pending->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Pending->Result.Idle);

        std::array<std::byte, 2> Output{};
        const auto Read = co_await ReadDirect(*Session, Output);
        EXPECT_EQ(Read.Bytes, Input.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Output, Input);

        EXPECT_TRUE(Fixture.Server->Close());
        EXPECT_TRUE(co_await Fixture.Server->AwaitCloseDispatch());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    [[nodiscard]] auto VerifyClosePendingWait(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        auto Session = co_await Prism::Transport::RelaySession::Open(Fixture.Server, Fixture.Server->Executor());
        EXPECT_NE(Session, nullptr);
        if (!Session)
        {
            (void)Fixture.Server->Close();
            (void)co_await Fixture.Server->Activity()->Drain();
            co_return;
        }
        auto Pending = std::make_shared<PendingWait>(Fixture.Server->Executor());
        Net::co_spawn(Fixture.Server->Executor(), Session->WaitReadable(std::chrono::seconds{10}),
            [Pending](std::exception_ptr Error, Prism::Transport::RelayWaitResult Result)
            {
                Pending->Exception = Error;
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Fixture.Server->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Fixture.Server->Close());
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_TRUE(Pending->Result.Failure.Failed());
        EXPECT_FALSE(Pending->Result.Idle);
        EXPECT_FALSE(Fixture.Server->Activity()->IsRetired());
        EXPECT_TRUE(Session->Finish());
        EXPECT_TRUE(co_await Fixture.Server->Activity()->Drain());
        EXPECT_TRUE(Fixture.Server->Activity()->IsRetired());
        boost::system::error_code Error;
        Fixture.Client.close(Error);
    }

    struct PendingRelay final
    {
        explicit PendingRelay(Net::any_io_executor Executor) : Done(Executor, 1) {}
        Net::experimental::channel<void(boost::system::error_code)> Done;
        Prism::Network::Relay::Result Result{};
        std::exception_ptr Exception;
    };

    [[nodiscard]] auto VerifyRelayHalfClose(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        DirectFixture Target{Fixture.Client.get_executor()};
        co_await Connect(Target);
        auto Pending = std::make_shared<PendingRelay>(Fixture.Server->Executor());
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        Prism::Network::Relay::Request Request{
            Fixture.Server, Target.Server, 4096, {}, {}, Pool};
        Net::co_spawn(Fixture.Server->Executor(), Prism::Network::Relay::Run(std::move(Request)),
            [Pending](std::exception_ptr Error, Prism::Network::Relay::Result Result)
            {
                Pending->Exception = Error;
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            });

        std::array<std::byte, 8192> Input{};
        Input.fill(std::byte{0x42});
        std::array<std::byte, 8192> Output{};
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        boost::system::error_code Error;
        Fixture.Client.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        co_await Net::async_read(Target.Client, Net::buffer(Output), Net::use_awaitable);
        EXPECT_EQ(Output, Input);
        co_await Target.Client.async_read_some(Net::buffer(Output),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);

        Input.fill(std::byte{0x24});
        co_await Net::async_write(Target.Client, Net::buffer(Input), Net::use_awaitable);
        Target.Client.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        co_await Net::async_read(Fixture.Client, Net::buffer(Output), Net::use_awaitable);
        EXPECT_EQ(Output, Input);
        co_await Fixture.Client.async_read_some(Net::buffer(Output),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_FALSE(Pending->Result.Failure.Failed());
        EXPECT_EQ(Pending->Result.Total[0], Input.size());
        EXPECT_EQ(Pending->Result.Total[1], Input.size());
        EXPECT_TRUE(Fixture.Server->Activity()->IsRetired());
        EXPECT_TRUE(Target.Server->Activity()->IsRetired());
        Fixture.Client.close(Error);
        Target.Client.close(Error);
    }

    [[nodiscard]] auto VerifyRelayCancellation(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        DirectFixture Target{Fixture.Client.get_executor()};
        co_await Connect(Target);
        auto Pending = std::make_shared<PendingRelay>(Fixture.Server->Executor());
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Cancellation = std::make_shared<Net::cancellation_signal>();
        Prism::Network::Relay::Request Request{Fixture.Server, Target.Server, 4096, {}, {}, Pool};
        Net::co_spawn(Fixture.Server->Executor(), Prism::Network::Relay::Run(std::move(Request)),
            Net::bind_cancellation_slot(Cancellation->slot(),
                [Pending](std::exception_ptr Error, Prism::Network::Relay::Result Result)
                {
                    Pending->Exception = std::move(Error);
                    Pending->Result = std::move(Result);
                    (void)Pending->Done.try_send(boost::system::error_code{});
                }));

        const std::array<std::byte, 1> Input{std::byte{0x42}};
        std::array<std::byte, 1> Output{};
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        co_await Net::async_read(Target.Client, Net::buffer(Output), Net::use_awaitable);
        EXPECT_EQ(Output, Input);
        co_await Net::async_write(Target.Client, Net::buffer(Input), Net::use_awaitable);
        co_await Net::async_read(Fixture.Client, Net::buffer(Output), Net::use_awaitable);
        EXPECT_EQ(Output, Input);
        Cancellation->emit(Net::cancellation_type::terminal);
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_EQ(Pending->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Pending->Result.Total[0], Input.size());
        EXPECT_EQ(Pending->Result.Total[1], Input.size());
        EXPECT_TRUE(Fixture.Server->Activity()->IsRetired());
        EXPECT_TRUE(Target.Server->Activity()->IsRetired());
        EXPECT_EQ(Pool->UsedBytes(), 0U);
        boost::system::error_code Error;
        Fixture.Client.close(Error);
        Target.Client.close(Error);
    }

    [[nodiscard]] auto VerifyIdleBufferRelease(DirectFixture& Fixture) -> Net::awaitable<void>
    {
        co_await Connect(Fixture);
        DirectFixture Target{Fixture.Client.get_executor()};
        co_await Connect(Target);
        auto Pending = std::make_shared<PendingRelay>(Fixture.Server->Executor());
        auto Pool = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{4096, 4});
        Prism::Network::Relay::Request Request{
            Fixture.Server, Target.Server, 4096, {}, {}, Pool};
        Net::co_spawn(Fixture.Server->Executor(), Prism::Network::Relay::Run(std::move(Request)),
            [Pending](std::exception_ptr Error, Prism::Network::Relay::Result Result)
            {
                Pending->Exception = Error;
                Pending->Result = Result;
                (void)Pending->Done.try_send(boost::system::error_code{});
            });

        const std::array<std::byte, 1> Input{std::byte{0x42}};
        std::array<std::byte, 1> Output{};
        co_await Net::async_write(Fixture.Client, Net::buffer(Input), Net::use_awaitable);
        co_await Net::async_read(Target.Client, Net::buffer(Output), Net::use_awaitable);
        EXPECT_EQ(Output, Input);
        EXPECT_EQ(Pool->UsedBytes(), 4096U);
        Net::steady_timer Timer(Fixture.Server->Executor());
        Timer.expires_after(std::chrono::milliseconds{2500});
        co_await Timer.async_wait(Net::use_awaitable);
        EXPECT_EQ(Pool->UsedBytes(), 0U);

        boost::system::error_code Error;
        Fixture.Client.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        Target.Client.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Pending->Exception, nullptr);
        EXPECT_FALSE(Pending->Result.Failure.Failed());
        Fixture.Client.close(Error);
        Target.Client.close(Error);
    }

    using Scenario = Net::awaitable<void> (*)(DirectFixture&);

    auto RunScenario(Scenario Work) -> void
    {
        Net::io_context Io;
        auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        DirectFixture Fixture{Strand};
        std::exception_ptr Exception;
        Net::co_spawn(Strand, Work(Fixture), [&Exception](std::exception_ptr Error)
        {
            Exception = Error;
        });
        Io.run();
        if (Exception) std::rethrow_exception(Exception);
    }
}

TEST(RelaySocketSession, TransfersAndRetainsUntilFinish)
{
    RunScenario(VerifyDirectSession);
}

#ifdef _WIN32
TEST(RelaySocketSession, NonblockingIoReportsWouldBlockDataAndEof)
{
    RunScenario(VerifyImmediateIo);
}

TEST(RelaySocketSession, FinishRestoresBlockingSocketForReuse)
{
    RunScenario(VerifyRestoredBlocking);
}

TEST(RelaySocketSession, FinishPreservesUserNonblockingSocketForReuse)
{
    RunScenario(VerifyRestoredUserNonBlocking);
}

TEST(RelaySocketSession, FinishRestoresNativeNonblockingSocketForReuse)
{
    RunScenario(VerifyRestoredNativeNonBlocking);
}
#endif

TEST(RelaySocketSession, PreservesUnreadPreview)
{
    RunScenario(VerifyUnreadPrefix);
}

TEST(RelaySocketSession, TerminalPreviewDirectReadPreservesEof)
{
    RunScenario(VerifyTerminalPrefix);
}

TEST(RelaySocketSession, CloseWaitsForPendingSocketRead)
{
    RunScenario(VerifyClosePendingRead);
}

TEST(RelaySocketSession, BoundForwardingKeepsProviderUntilPendingReadRetires)
{
    RunScenario(VerifyBoundRetirement);
}

TEST(RelaySocketSession, PreCanceledReadDoesNotConsumeBufferedInput)
{
    RunScenario(VerifyPreCanceledRead);
}

TEST(RelaySocketSession, PreCanceledWaitReportsCanceledWithBufferedInput)
{
    RunScenario(VerifyPreCanceledWait);
}

TEST(RelaySocketSession, CloseCancelsReadableWaitAndTimer)
{
    RunScenario(VerifyClosePendingWait);
}

TEST(RelaySocketSession, RelayPreservesHalfClose)
{
    RunScenario(VerifyRelayHalfClose);
}

TEST(RelaySocketSession, CancellationDrainsBothDirectSocketDirections)
{
    RunScenario(VerifyRelayCancellation);
}

TEST(RelaySocketSession, ReleasesBufferAfterIdle)
{
    RunScenario(VerifyIdleBufferRelease);
}
