/** @file BackpressureTest.cpp @brief AnyTLS 满接收队列的背压与取消回归。 */
#include <Prism/Protocols/Anytls/Detail/Session/Session.hpp>
#include <Prism/Protocols/Anytls/Detail/Stream/Stream.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Anytls = Prism::Anytls;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    enum class Action : std::uint8_t { Consume, CloseStream, StopRoot, CancelChannel };

    struct BackpressureFixture final
    {
        explicit BackpressureFixture(Net::any_io_executor Executor)
            : Started(Executor, 1), Done(Executor, 1)
        {
            auto [First, Second] = Prism::MakeMemoryPair(Executor);
            Client = std::make_shared<Prism::MemoryStream>(std::move(First));
            auto Server = std::make_shared<Prism::MemoryStream>(std::move(Second));
            auto Connection = std::make_shared<Anytls::Conn<>>(Server, "test");
            Prism::Contract::StreamServices Services;
            Services.Bytes = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{});
            Root = std::make_shared<Anytls::Detail::State>(std::move(Connection), std::move(Services), nullptr);
            auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Root->Executor);
            Stream = std::make_shared<Anytls::Detail::StreamState>(Root->Executor, std::move(Tasks));
            Stream->Id = 1;
            Root->Streams.emplace(1, Stream);
        }

        Signal Started;
        Signal Done;
        Prism::SharedTransmission Client;
        std::shared_ptr<Anytls::Detail::State> Root;
        std::shared_ptr<Anytls::Detail::StreamState> Stream;
        std::exception_ptr ProducerFailure;
        std::exception_ptr TestFailure;
        bool Canceled{false};
    };

    auto DispatchOverflowFrame(std::shared_ptr<BackpressureFixture> Fixture) -> Net::awaitable<void>
    {
        (void)Fixture->Started.try_send(boost::system::error_code{});
        co_await Anytls::Detail::Dispatch(Fixture->Root,
            Anytls::Frame{Anytls::Command::Push, 1, std::vector<std::byte>{std::byte{0x7F}}});
    }

    auto RunBackpressure(std::shared_ptr<BackpressureFixture> Fixture, const Action Request)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < 32U; ++Index)
        {
            const bool Sent = Fixture->Stream->Data->try_send(boost::system::error_code{},
                std::vector<std::byte>{static_cast<std::byte>(Index)});
            EXPECT_TRUE(Sent);
            if (!Sent)
                co_return;
        }
        Net::co_spawn(Fixture->Root->Executor, DispatchOverflowFrame(Fixture),
            [Fixture](std::exception_ptr Failure)
            {
                Fixture->ProducerFailure = Failure;
                (void)Fixture->Done.try_send(boost::system::error_code{});
            });
        (void)co_await Fixture->Started.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Fixture->Stream->IsInputTerminated());
        EXPECT_FALSE(Fixture->Done.ready());
        if (Fixture->Stream->IsInputTerminated())
            co_return;
        if (Request == Action::CloseStream)
        {
            Fixture->Stream->Cancel();
        }
        else if (Request == Action::CancelChannel)
        {
            Fixture->Stream->Data->cancel();
        }
        else if (Request == Action::StopRoot)
        {
            Fixture->Root->Stop();
        }
        else
        {
            boost::system::error_code Error;
            const auto First = co_await Fixture->Stream->Data->async_receive(
                Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
            EXPECT_EQ(First, std::vector<std::byte>{std::byte{0}});
        }
        Net::steady_timer Watchdog(Fixture->Root->Executor);
        Watchdog.expires_after(std::chrono::seconds(2));
        boost::system::error_code DoneError;
        boost::system::error_code TimerError;
        const auto Result = co_await Net::experimental::awaitable_operators::operator||(
            Fixture->Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError)),
            Watchdog.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
        EXPECT_EQ(Result.index(), 0U);
        EXPECT_FALSE(DoneError);
        if (Result.index() != 0U)
        {
            Fixture->Stream->Data->cancel();
            co_return;
        }
        EXPECT_FALSE(Fixture->ProducerFailure);
        if (Request != Action::Consume)
        {
            if (Request != Action::CloseStream)
                EXPECT_TRUE(Fixture->Root->Stopping.load());
            co_return;
        }
        for (std::size_t Index = 1; Index <= 32U; ++Index)
        {
            boost::system::error_code Error;
            const auto Data = co_await Fixture->Stream->Data->async_receive(
                Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
            const auto Expected = Index == 32U ? std::byte{0x7F} : static_cast<std::byte>(Index);
            EXPECT_EQ(Data, std::vector<std::byte>{Expected});
        }
        Fixture->Stream->Cancel();
    }

    auto CheckBackpressure(const Action Request) -> void
    {
        Net::io_context Io;
        auto Fixture = std::make_shared<BackpressureFixture>(Io.get_executor());
        Net::co_spawn(Io, RunBackpressure(Fixture, Request),
            [Fixture](std::exception_ptr Failure) { Fixture->TestFailure = Failure; });
        Io.run();
        EXPECT_FALSE(Fixture->TestFailure);
    }

    auto RunPeerFin(std::shared_ptr<BackpressureFixture> Fixture) -> Net::awaitable<void>
    {
        Fixture->Stream->Cancellation.slot().assign([Fixture](Net::cancellation_type)
        {
            Fixture->Canceled = true;
        });
        EXPECT_TRUE(Fixture->Stream->Data->try_send(boost::system::error_code{},
            std::vector<std::byte>{std::byte{0x51}}));
        co_await Anytls::Detail::Dispatch(Fixture->Root, Anytls::Frame{Anytls::Command::Fin, 1});
        EXPECT_FALSE(Fixture->Canceled);
        boost::system::error_code Error;
        const auto Data = co_await Fixture->Stream->Data->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Data, std::vector<std::byte>{std::byte{0x51}});
        (void)co_await Fixture->Stream->Data->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_TRUE(Error);
        Fixture->Stream->Cancellation.slot().clear();
    }

    auto RunPeerFinTransport(std::shared_ptr<BackpressureFixture> Fixture) -> Net::awaitable<void>
    {
        Fixture->Stream->Cancellation.slot().assign([Fixture](Net::cancellation_type)
        {
            Fixture->Canceled = true;
        });
        auto Transport = std::make_shared<Anytls::Detail::StreamTransport>(
            Anytls::Detail::StreamTransport::Input{Fixture->Root, Fixture->Stream, {}});
        auto Reader = Transport->AcquireRelayStream();
        EXPECT_TRUE(Fixture->Stream->Data->try_send(boost::system::error_code{},
            std::vector<std::byte>{std::byte{0x51}}));
        co_await Anytls::Detail::Dispatch(Fixture->Root, Anytls::Frame{Anytls::Command::Fin, 1});
        std::array<std::byte, 1> Buffer{};
        const auto First = co_await Reader->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{0x51});
        EXPECT_FALSE(Fixture->Canceled);
        const auto End = co_await Reader->ReadSome(Buffer);
        EXPECT_EQ(End.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_TRUE(Fixture->Canceled);
        Fixture->Stream->Cancellation.slot().clear();
    }
}

TEST(AnytlsSessionBackpressure, FullQueueWaitsAndPreservesOrder)
{
    CheckBackpressure(Action::Consume);
}

TEST(AnytlsSessionBackpressure, CancelReleasesBlockedProducer)
{
    CheckBackpressure(Action::CloseStream);
}

TEST(AnytlsSessionBackpressure, UnexpectedChannelCancellationStopsRoot)
{
    CheckBackpressure(Action::CancelChannel);
}

TEST(AnytlsSessionBackpressure, RootStopReleasesBlockedProducer)
{
    CheckBackpressure(Action::StopRoot);
}

TEST(AnytlsSessionBackpressure, FullChannelDoesNotConsumeRejectedPayload)
{
    Net::io_context Io;
    auto Fixture = std::make_shared<BackpressureFixture>(Io.get_executor());
    for (std::size_t Index = 0; Index < 32U; ++Index)
        ASSERT_TRUE(Fixture->Stream->Data->try_send(boost::system::error_code{}, std::vector<std::byte>{}));
    std::vector<std::byte> Payload{std::byte{0x7F}};
    EXPECT_FALSE(Fixture->Stream->Data->try_send(boost::system::error_code{}, std::move(Payload)));
    EXPECT_EQ(Payload, std::vector<std::byte>{std::byte{0x7F}});
    Fixture->Stream->Cancel();
}

TEST(AnytlsSessionBackpressure, PeerFinDrainsQueuedDataWithoutCancelingRelay)
{
    Net::io_context Io;
    auto Fixture = std::make_shared<BackpressureFixture>(Io.get_executor());
    Net::co_spawn(Io, RunPeerFin(Fixture),
        [Fixture](std::exception_ptr Failure) { Fixture->TestFailure = Failure; });
    Io.run();
    EXPECT_FALSE(Fixture->TestFailure);
}

TEST(AnytlsSessionBackpressure, PeerFinCancelsRelayAfterQueuedDataIsConsumed)
{
    Net::io_context Io;
    auto Fixture = std::make_shared<BackpressureFixture>(Io.get_executor());
    Net::co_spawn(Io, RunPeerFinTransport(Fixture),
        [Fixture](std::exception_ptr Failure) { Fixture->TestFailure = Failure; });
    Io.run();
    EXPECT_FALSE(Fixture->TestFailure);
}

