/**
 * @file DirectRecv.cpp
 * @brief TrustTunnel HTTP/2 待读缓冲直接接收与终态顺序测试。
 */

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/ClientDrv.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <system_error>

namespace
{
    namespace Net = boost::asio;
    namespace Trusttunnel = Prism::Trusttunnel::Detail;

    using Byte = std::byte;
    using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;
    using Transport = Trusttunnel::H2Carrier;

    auto DiscardWrite(std::int32_t, std::span<const Byte>)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
    /** @brief 保存一次直接读取的缓冲、字节数、错误与完成状态。 */
    struct ReadResult final
    {
        std::array<Byte, 2> Buffer{};
        std::size_t Count{0};
        std::error_code ErrorCode;
        bool Completed{false};
    };

    auto RunCoro(Net::io_context& IoContext, Net::awaitable<void> Operation)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Operation),
                      [&Failure](std::exception_ptr Value) { Failure = std::move(Value); });
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    auto ReadOnce(const std::shared_ptr<Transport>& Stream, const std::shared_ptr<ReadResult>& Result)
        -> Net::awaitable<void>
    {
        const auto Read = co_await Stream->ReadSome(Result->Buffer);
        Result->Count = Read.Bytes;
        Result->ErrorCode = Prism::Fault::ToNative(Read.Failure);
        Result->Completed = true;
    }

    auto WaitForPendingRead(const std::shared_ptr<Transport>& Stream,
                            const std::shared_ptr<CompletionSignal>& Done,
                            const std::shared_ptr<ReadResult>& Result)
        -> Net::awaitable<void>
    {
        Net::co_spawn(Stream->Executor(), ReadOnce(Stream, Result),
                      [Done](std::exception_ptr) { (void)Done->try_send(boost::system::error_code{}); });
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Result->Completed);
    }

    auto CloseAndDrain(const std::shared_ptr<Transport>& Stream)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(Stream->Close());
        const auto Activity = Stream->Activity();
        if (!Activity)
        {
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
    }

    [[nodiscard]] auto MakeTransport(Net::io_context& IoContext)
        -> std::shared_ptr<Transport>
    {
        return std::make_shared<Transport>(Transport::Options{IoContext.get_executor(),
                                                              Transport::WriteCb{DiscardWrite},
                                                              Transport::FinishCb{}, Transport::CloseCb{}});
    }
} // namespace

TEST(TrusttunnelDirectReceive, PendingReadUsesDirectDeliveryAndPreservesOrder)
{
    Net::io_context IoContext;
    const auto Stream = MakeTransport(IoContext);
    const auto First = std::make_shared<ReadResult>();
    const auto Done = std::make_shared<CompletionSignal>(Stream->Executor(), 1);

    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await WaitForPendingRead(Stream, Done, First);
                const std::array<Byte, 4> DirectAndRemainder{Byte{'a'}, Byte{'b'}, Byte{'c'}, Byte{'d'}};
                const std::array<Byte, 2> QueuedAfterDirect{Byte{'e'}, Byte{'f'}};
                Stream->Push(DirectAndRemainder);
                Stream->Push(QueuedAfterDirect);
                co_await Done->async_receive(Net::use_awaitable);
            }());

    EXPECT_FALSE(First->ErrorCode);
    EXPECT_EQ(First->Buffer, (std::array<Byte, 2>{Byte{'a'}, Byte{'b'}}));

    const auto Second = std::make_shared<ReadResult>();
    const auto Third = std::make_shared<ReadResult>();
    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await ReadOnce(Stream, Second);
                co_await ReadOnce(Stream, Third);
            }());
    EXPECT_FALSE(Second->ErrorCode);
    EXPECT_EQ(Second->Buffer, (std::array<Byte, 2>{Byte{'c'}, Byte{'d'}}));
    EXPECT_FALSE(Third->ErrorCode);
    EXPECT_EQ(Third->Buffer, (std::array<Byte, 2>{Byte{'e'}, Byte{'f'}}));

    RunCoro(IoContext, CloseAndDrain(Stream));
}

TEST(TrusttunnelDirectReceive, DirectBytesPrecedeStickyReadTerminal)
{
    Net::io_context IoContext;
    const auto Stream = MakeTransport(IoContext);
    const auto First = std::make_shared<ReadResult>();
    const auto Done = std::make_shared<CompletionSignal>(Stream->Executor(), 1);
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const auto Failure = Prism::Fault::FromNative(Native);

    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await WaitForPendingRead(Stream, Done, First);
                const std::array<Byte, 3> Payload{Byte{'a'}, Byte{'b'}, Byte{'c'}};
                Stream->Push(Payload);
                Stream->NotifyReadTerminal(Failure);
                co_await Done->async_receive(Net::use_awaitable);
            }());

    EXPECT_FALSE(First->ErrorCode);
    EXPECT_EQ(First->Buffer, (std::array<Byte, 2>{Byte{'a'}, Byte{'b'}}));

    const auto Remainder = std::make_shared<ReadResult>();
    const auto Terminal = std::make_shared<ReadResult>();
    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await ReadOnce(Stream, Remainder);
                co_await ReadOnce(Stream, Terminal);
            }());
    EXPECT_FALSE(Remainder->ErrorCode);
    EXPECT_EQ(Remainder->Count, 1U);
    EXPECT_EQ(Remainder->Buffer[0], Byte{'c'});
    EXPECT_EQ(Terminal->Count, 0U);
    EXPECT_EQ(Terminal->ErrorCode, Native);

    RunCoro(IoContext, CloseAndDrain(Stream));
}

TEST(TrusttunnelDirectReceive, DirectBytesPrecedeEof)
{
    Net::io_context IoContext;
    const auto Stream = MakeTransport(IoContext);
    const auto First = std::make_shared<ReadResult>();
    const auto Done = std::make_shared<CompletionSignal>(Stream->Executor(), 1);

    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await WaitForPendingRead(Stream, Done, First);
                const std::array<Byte, 3> Payload{Byte{'a'}, Byte{'b'}, Byte{'c'}};
                Stream->Push(Payload);
                Stream->NotifyEof();
                co_await Done->async_receive(Net::use_awaitable);
            }());

    EXPECT_FALSE(First->ErrorCode);
    EXPECT_EQ(First->Buffer, (std::array<Byte, 2>{Byte{'a'}, Byte{'b'}}));

    const auto Remainder = std::make_shared<ReadResult>();
    const auto Eof = std::make_shared<ReadResult>();
    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await ReadOnce(Stream, Remainder);
                co_await ReadOnce(Stream, Eof);
            }());
    EXPECT_FALSE(Remainder->ErrorCode);
    EXPECT_EQ(Remainder->Count, 1U);
    EXPECT_EQ(Remainder->Buffer[0], Byte{'c'});
    EXPECT_EQ(Eof->Count, 0U);
    EXPECT_EQ(Prism::Fault::FromNative(Eof->ErrorCode).Code, Prism::Fault::Code::Eof);
    EXPECT_FALSE(Stream->ExchangeComplete());

    RunCoro(IoContext, CloseAndDrain(Stream));
}

TEST(TrusttunnelDirectReceive, ClientDeliversBufferedBytesBeforeCancelReset)
{
    Net::io_context IoContext;
    const auto Stream = MakeTransport(IoContext);
    Stream->BindStream(1);
    const std::array<Byte, 3> Payload{Byte{'a'}, Byte{'b'}, Byte{'c'}};
    Stream->Push(Payload);
    const auto Lifecycle = std::make_shared<Trusttunnel::CarrierLifecycle>(IoContext.get_executor());
    Trusttunnel::HandleHttp2ClientClose(
        Stream, Lifecycle, {1, Prism::Http2::StreamReceiveClosureKind::Reset, Prism::Http2::ErrorCancel});
    const auto First = std::make_shared<ReadResult>();
    const auto Second = std::make_shared<ReadResult>();
    const auto Terminal = std::make_shared<ReadResult>();
    Prism::IoResult Write;
    RunCoro(IoContext,
            [&]() -> Net::awaitable<void>
            {
                co_await ReadOnce(Stream, First);
                co_await ReadOnce(Stream, Second);
                co_await ReadOnce(Stream, Terminal);
                Write = co_await Stream->WriteSome(Payload);
            }());
    EXPECT_EQ(First->Count, 2U);
    EXPECT_FALSE(First->ErrorCode);
    EXPECT_EQ(First->Buffer, (std::array<Byte, 2>{Byte{'a'}, Byte{'b'}}));
    EXPECT_EQ(Second->Count, 1U);
    EXPECT_FALSE(Second->ErrorCode);
    EXPECT_EQ(Second->Buffer[0], Byte{'c'});
    EXPECT_EQ(Terminal->Count, 0U);
    EXPECT_EQ(Prism::Fault::FromNative(Terminal->ErrorCode).Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Write.Bytes, 0U);
    EXPECT_TRUE(Write.Failure.Failed());
    RunCoro(IoContext, CloseAndDrain(Stream));
}
