/**
 * @file DirectRecv.cpp
 * @brief XHTTP Stream-one 待读缓冲直接接收与队列顺序测试。
 */

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/StreamIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/Client.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Xhttp = Prism::Xhttp;

    using Byte = std::byte;
    using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;
    using Transport = Xhttp::Detail::StreamIo;

    /** @brief 保存读取缓冲、字节数和错误。 */
    struct ReadResult final
    {
        std::array<Byte, 2> Buffer{};
        std::size_t Count{0};
        std::error_code ErrorCode;
        bool Completed{false};
    };

    /** @brief 保存传输和多次待读取的共享状态。 */
    struct PendingReadScenario final
    {
        std::shared_ptr<Transport> Stream;
        std::shared_ptr<ReadResult> First;
        std::shared_ptr<ReadResult> Second;
        std::shared_ptr<ReadResult> Third;
    };

    auto DiscardWrite(std::int32_t, std::span<const Byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return Prism::IoResult{Data.size(), {}};
    }

    auto RecordCredit(std::shared_ptr<std::size_t> Total, std::size_t Count)
        -> Net::awaitable<Transport::WriteResult>
    {
        *Total += Count;
        co_return Transport::WriteResult{};
    }

    auto RunCoroutine(Net::io_context& IoContext, Net::awaitable<void> Operation)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Operation),
                      [&Failure](std::exception_ptr Value) { Failure = std::move(Value); });
        IoContext.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto ReadOnce(const std::shared_ptr<Transport>& Stream, const std::shared_ptr<ReadResult>& Result)
        -> Net::awaitable<void>
    {
        const auto Read = co_await Stream->ReadSome(Result->Buffer);
        Result->Count = Read.Bytes;
        Result->ErrorCode = Prism::Fault::ToNative(Read.Failure);
        Result->Completed = true;
        co_return;
    }

    auto RunPendingReadOrder(PendingReadScenario Scenario)
        -> Net::awaitable<void>
    {
        auto Done = std::make_shared<CompletionSignal>(Scenario.Stream->Executor(), 1);
        Net::co_spawn(Scenario.Stream->Executor(), ReadOnce(Scenario.Stream, Scenario.First),
                      [Done](std::exception_ptr) { (void)Done->try_send(boost::system::error_code{}); });
        co_await Net::post(Scenario.Stream->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Scenario.First->Completed);

        const std::array<Byte, 4> DirectAndRemainder{Byte{'a'}, Byte{'b'}, Byte{'c'}, Byte{'d'}};
        const std::array<Byte, 2> QueuedAfterDirect{Byte{'e'}, Byte{'f'}};
        Scenario.Stream->Push(DirectAndRemainder);
        Scenario.Stream->Push(QueuedAfterDirect);
        co_await Done->async_receive(Net::use_awaitable);

        EXPECT_FALSE(Scenario.First->ErrorCode);
        EXPECT_EQ(Scenario.First->Buffer, (std::array<Byte, 2>{Byte{'a'}, Byte{'b'}}));
        co_await ReadOnce(Scenario.Stream, Scenario.Second);
        EXPECT_FALSE(Scenario.Second->ErrorCode);
        EXPECT_EQ(Scenario.Second->Buffer, (std::array<Byte, 2>{Byte{'c'}, Byte{'d'}}));
        co_await ReadOnce(Scenario.Stream, Scenario.Third);
        EXPECT_FALSE(Scenario.Third->ErrorCode);
        EXPECT_EQ(Scenario.Third->Buffer, (std::array<Byte, 2>{Byte{'e'}, Byte{'f'}}));
    }

    auto CloseAndDrain(const std::shared_ptr<Transport>& Stream)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(Stream->Close());
        const auto Activity = Stream->Activity();
        if (!Activity)
            co_return;
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
        co_return;
    }

    auto ReadBurst(std::shared_ptr<Transport> Stream, std::vector<Byte> Expected)
        -> Net::awaitable<void>
    {
        std::vector<Byte> Received(Expected.size());
        std::size_t Offset = 0;
        while (Offset < Received.size())
        {
            const auto Result = co_await Stream->ReadSome(std::span<Byte>(Received).subspan(Offset));
            EXPECT_FALSE(Result.Failure.Failed());
            if (Result.Failure.Failed() || Result.Bytes == 0)
                co_return;
            Offset += Result.Bytes;
        }
        EXPECT_EQ(Received, Expected);
        std::array<Byte, 1> Extra{};
        const auto Eof = co_await Stream->ReadSome(Extra);
        EXPECT_EQ(Eof.Bytes, 0U);
        EXPECT_EQ(Eof.Failure.Code, Prism::Fault::Code::Eof);
    }

    auto ReadResetBurst(std::shared_ptr<Transport> Stream, std::vector<Byte> Expected)
        -> Net::awaitable<void>
    {
        std::vector<Byte> Received(Expected.size());
        std::size_t Offset = 0;
        while (Offset < Received.size())
        {
            const auto Read = co_await Stream->ReadSome(std::span<Byte>(Received).subspan(Offset));
            EXPECT_FALSE(Read.Failure.Failed());
            if (Read.Failure.Failed() || Read.Bytes == 0)
                break;
            Offset += Read.Bytes;
        }
        EXPECT_EQ(Offset, Expected.size());
        EXPECT_EQ(Received, Expected);
        std::array<Byte, 1> Buffer{};
        const auto Terminal = co_await Stream->ReadSome(Buffer);
        EXPECT_EQ(Terminal.Bytes, 0U);
        EXPECT_EQ(Terminal.Failure.Code, Prism::Fault::Code::ConnectionReset);
        const auto Write = co_await Stream->WriteSome(Buffer);
        EXPECT_EQ(Write.Bytes, 0U);
        EXPECT_TRUE(Write.Failure.Failed());
    }

    auto ReadBufferedFragments(std::shared_ptr<Transport> Stream, std::vector<Byte> Expected)
        -> Net::awaitable<void>
    {
        std::vector<Byte> Received(Expected.size());
        const auto Result = co_await Stream->ReadSome(Received);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Result.Bytes, Expected.size());
        if (Result.Bytes == Expected.size())
            EXPECT_EQ(Received, Expected);
    }

    auto VerifyRelayHalfClose(std::shared_ptr<Transport> Stream, bool EofWithData)
        -> Net::awaitable<void>
    {
        const std::array<Byte, 3> Payload{Byte{'a'}, Byte{'b'}, Byte{'c'}};
        const std::array<Byte, 2> Reply{Byte{'o'}, Byte{'k'}};
        auto Relay = Stream->AcquireRelayStream();
        if (!Relay)
        {
            ADD_FAILURE() << "relay stream unavailable";
            co_return;
        }
        Stream->BindStream(1);
        Stream->Push(Payload);
        if (EofWithData)
            Stream->NotifyEof();
        std::array<Byte, 8> Buffer{};
        const auto First = co_await Relay->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, Payload.size());
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_TRUE(std::equal(Payload.begin(), Payload.end(), Buffer.begin()));
        if (!EofWithData)
            Stream->NotifyEof();
        const auto End = co_await Relay->ReadSome(Buffer);
        EXPECT_EQ(End.Bytes, 0U);
        EXPECT_EQ(End.Failure.Code, Prism::Fault::Code::Eof);
        const auto Repeated = co_await Relay->ReadSome(Buffer);
        EXPECT_EQ(Repeated.Bytes, 0U);
        EXPECT_EQ(Repeated.Failure.Code, Prism::Fault::Code::Eof);
        const auto Written = co_await Relay->WriteSome(Reply);
        EXPECT_EQ(Written.Bytes, Reply.size());
        EXPECT_FALSE(Written.Failure.Failed());
        Relay.reset();
        co_await CloseAndDrain(Stream);
    }
}

TEST(XhttpDirectReceive, RelayDeliversDataBeforeCoalescedEofAndKeepsWriteOpen)
{
    Net::io_context IoContext;
    const auto Stream = std::make_shared<Transport>(
        Transport::Options{.Executor = IoContext.get_executor(), .Write = Transport::WriteCb(DiscardWrite)});
    RunCoroutine(IoContext, VerifyRelayHalfClose(Stream, true));
}

TEST(XhttpDirectReceive, RelayDeliversDataBeforeLaterEofAndKeepsWriteOpen)
{
    Net::io_context IoContext;
    const auto Stream = std::make_shared<Transport>(
        Transport::Options{.Executor = IoContext.get_executor(), .Write = Transport::WriteCb(DiscardWrite)});
    RunCoroutine(IoContext, VerifyRelayHalfClose(Stream, false));
}

TEST(XhttpDirectReceive, PendingReadUsesDirectDeliveryAndPreservesOrder)
{
    Net::io_context IoContext;
    const auto Stream =
        std::make_shared<Xhttp::Detail::StreamIo>(Xhttp::Detail::StreamIo::Options{
            .Executor = IoContext.get_executor(),
            .Write = Xhttp::Detail::StreamIo::WriteCb(DiscardWrite)});
    RunCoroutine(IoContext,
                 RunPendingReadOrder(PendingReadScenario{Stream, std::make_shared<ReadResult>(),
                                                         std::make_shared<ReadResult>(),
                                                         std::make_shared<ReadResult>()}));
    RunCoroutine(IoContext, CloseAndDrain(Stream));
}

TEST(XhttpDirectReceive, BurstOfFramesPreservesDataAndEof)
{
    Net::io_context IoContext;
    auto Credit = std::make_shared<std::size_t>(0);
    const auto Stream = std::make_shared<Transport>(
        Transport::Options{.Executor = IoContext.get_executor(),
                           .Write = Transport::WriteCb(DiscardWrite),
                           .Consume = [Credit](std::size_t Count) { return RecordCredit(Credit, Count); }});
    std::vector<Byte> Expected;
    for (std::size_t Index = 0; Index < 80; ++Index)
    {
        std::array<Byte, 1024> Block{};
        Block.fill(static_cast<Byte>(Index));
        Expected.insert(Expected.end(), Block.begin(), Block.end());
        Stream->Push(Block);
    }
    Stream->NotifyEof();
    EXPECT_EQ(*Credit, 0U);
    RunCoroutine(IoContext, ReadBurst(Stream, std::move(Expected)));
    EXPECT_EQ(*Credit, 80U * 1024U);
    RunCoroutine(IoContext, CloseAndDrain(Stream));
}

TEST(XhttpDirectReceive, BufferedFramesShareOneRead)
{
    Net::io_context IoContext;
    const auto Stream = std::make_shared<Transport>(
        Transport::Options{.Executor = IoContext.get_executor(), .Write = Transport::WriteCb(DiscardWrite)});
    std::vector<Byte> Expected;
    for (std::size_t Index = 0; Index < 3; ++Index)
    {
        std::array<Byte, 1024> Block{};
        Block.fill(static_cast<Byte>(Index));
        Expected.insert(Expected.end(), Block.begin(), Block.end());
        Stream->Push(Block);
    }
    RunCoroutine(IoContext, ReadBufferedFragments(Stream, std::move(Expected)));
    RunCoroutine(IoContext, CloseAndDrain(Stream));
}

TEST(XhttpDirectReceive, ClientDeliversBufferedFramesBeforeCancelReset)
{
    Net::io_context IoContext;
    const auto Stream = std::make_shared<Transport>(
        Transport::Options{.Executor = IoContext.get_executor(), .Write = Transport::WriteCb(DiscardWrite)});
    Stream->BindStream(1);
    std::vector<Byte> Expected;
    for (std::size_t Index = 0; Index < 80; ++Index)
    {
        std::array<Byte, 512> Block{};
        Block.fill(static_cast<Byte>(Index));
        Expected.insert(Expected.end(), Block.begin(), Block.end());
        Stream->Push(Block);
    }
    auto State = std::make_shared<Xhttp::Detail::CliState>();
    State->Transport = Stream;
    Xhttp::Detail::HandleClientClose(
        State, {1, Prism::Http2::StreamReceiveClosureKind::Reset, Prism::Http2::ErrorCancel});
    RunCoroutine(IoContext, ReadResetBurst(Stream, std::move(Expected)));
    RunCoroutine(IoContext, CloseAndDrain(Stream));
}
