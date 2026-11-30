/** @file DataPlaneWriterTest.cpp @brief 预约预算、顺序与半关闭行为。 */
#include <Prism/Transport/DataPlaneWriter.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;

    class OrderedStream final : public Transport::IByteStream
    {
    public:
        explicit OrderedStream(Net::any_io_executor Executor) : Executor_(std::move(Executor)) {}
        auto ReadSome(std::span<std::byte>) -> Net::awaitable<Prism::IoResult> override
        { co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}}; }
        auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            Data.insert(Data.end(), Buffer.begin(), Buffer.end());
            co_return Prism::IoResult{Buffer.size(), {}};
        }
        auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        { Shutdown = true; co_return ControlResult{}; }
        auto Executor() const -> Net::any_io_executor override { return Executor_; }
        Net::any_io_executor Executor_;
        std::vector<std::byte> Data;
        bool Shutdown{false};
    };

    class BlockingStream final : public Transport::IByteStream
    {
    public:
        using Signal = Net::experimental::channel<void(boost::system::error_code)>;
        explicit BlockingStream(Net::any_io_executor Executor)
            : Executor_(Executor), Started(Executor, 1), Continue(Executor, 1) {}
        auto ReadSome(std::span<std::byte>) -> Net::awaitable<Prism::IoResult> override
        { co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}}; }
        auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            (void)Started.try_send(boost::system::error_code{});
            co_await Continue.async_receive(Net::use_awaitable);
            co_return Prism::IoResult{Buffer.size(), {}};
        }
        auto ShutdownWrite() -> Net::awaitable<ControlResult> override { co_return ControlResult{}; }
        auto Executor() const -> Net::any_io_executor override { return Executor_; }
        Net::any_io_executor Executor_;
        Signal Started, Continue;
    };

    auto CheckOrdered(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Stream = std::make_shared<OrderedStream>(Executor);
        Transport::DataPlaneWriter Writer(Stream, 70U * 1024U);
        auto First = Writer.Reserve(1);
        auto Second = Writer.Reserve(1);
        EXPECT_TRUE(First);
        EXPECT_TRUE(Second);
        if (!First || !Second) co_return;
        EXPECT_TRUE(Writer.Finish());
        EXPECT_FALSE(Writer.Reserve(1));
        const std::array<std::byte, 1> A{std::byte{1}}, B{std::byte{2}};
        using Channel = Net::experimental::channel<void(boost::system::error_code,
            Transport::DataPlaneWriter::WriteReceipt)>;
        Channel Done(Executor, 1);
        std::exception_ptr Error;
        Net::co_spawn(Executor, Writer.Commit(std::move(*Second), B),
            [&Done, &Error](std::exception_ptr Value, Transport::DataPlaneWriter::WriteReceipt Receipt) {
                Error = Value;
                EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Receipt));
            });
        const auto ReceiptA = co_await Writer.Commit(std::move(*First), A);
        const auto ReceiptB = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Error, nullptr);
        EXPECT_LT(ReceiptA.Sequence, ReceiptB.Sequence);
        EXPECT_EQ(ReceiptA.Result.Bytes, 1U);
        EXPECT_EQ(ReceiptB.Result.Bytes, 1U);
        EXPECT_EQ(Stream->Data, (std::vector<std::byte>{std::byte{1}, std::byte{2}}));
        EXPECT_TRUE((co_await Writer.AwaitFinish()).has_value());
        EXPECT_TRUE(Stream->Shutdown);
        EXPECT_EQ((co_await Stream->ReadSome({})).Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_TRUE((co_await Writer.Drain()).has_value());
    }

    auto CheckBudgetAndCancel(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Stream = std::make_shared<OrderedStream>(Executor);
        Transport::DataPlaneWriter Writer(Stream, 68U * 1024U + 512U);
        {
            auto Held = Writer.Reserve(128);
            EXPECT_TRUE(Held);
            auto Rejected = Writer.Reserve(1);
            EXPECT_FALSE(Rejected);
            if (!Rejected) EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::WouldBlock);
        }
        auto Reused = Writer.Reserve(1);
        EXPECT_TRUE(Reused);
        Writer.BeginClose({Prism::Fault::Code::ConnectionReset});
        auto Result = co_await Writer.Drain();
        EXPECT_FALSE(Result);
        if (!Result) EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ConnectionReset);
    }

    auto CheckCloseWaits(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Stream = std::make_shared<BlockingStream>(Executor);
        Transport::DataPlaneWriter Writer(Stream, 70U * 1024U);
        auto Ticket = Writer.Reserve(1);
        EXPECT_TRUE(Ticket);
        if (!Ticket) co_return;
        const std::array<std::byte, 1> Data{std::byte{9}};
        using Receipt = Transport::DataPlaneWriter::WriteReceipt;
        Net::experimental::channel<void(boost::system::error_code, Receipt)> Completed(Executor, 1);
        Net::co_spawn(Executor, Writer.Commit(std::move(*Ticket), Data),
            [&Completed](std::exception_ptr Error, Receipt Value) {
                EXPECT_EQ(Error, nullptr);
                EXPECT_TRUE(Completed.try_send(boost::system::error_code{}, Value));
            });
        co_await Stream->Started.async_receive(Net::use_awaitable);
        Writer.BeginClose({Prism::Fault::Code::ConnectionReset});
        using Control = Transport::IByteStream::ControlResult;
        Net::experimental::channel<void(boost::system::error_code, Control)> Drained(Executor, 1);
        bool DrainReturned = false;
        Net::co_spawn(Executor, Writer.Drain(), [&Drained, &DrainReturned](std::exception_ptr Error, Control Result) {
            EXPECT_EQ(Error, nullptr);
            DrainReturned = true;
            EXPECT_TRUE(Drained.try_send(boost::system::error_code{}, std::move(Result)));
        });
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_FALSE(DrainReturned);
        EXPECT_TRUE(Stream->Continue.try_send(boost::system::error_code{}));
        const auto Written = co_await Completed.async_receive(Net::use_awaitable);
        EXPECT_EQ(Written.Result.Bytes, 1U);
        EXPECT_EQ(Written.Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        const auto Result = co_await Drained.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Result);
        if (!Result) EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ConnectionReset);
    }

    auto CheckQueuedCancellation(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Stream = std::make_shared<OrderedStream>(Executor);
        Transport::DataPlaneWriter Writer(Stream, 68U * 1024U + 514U);
        auto First = Writer.Reserve(1);
        auto Second = Writer.Reserve(1);
        EXPECT_TRUE(First);
        EXPECT_TRUE(Second);
        if (!First || !Second) co_return;
        const std::array<std::byte, 1> Data{std::byte{7}};
        using Receipt = Transport::DataPlaneWriter::WriteReceipt;
        Net::experimental::channel<void(boost::system::error_code, Receipt)> Done(Executor, 1);
        Net::cancellation_signal Cancel;
        Net::co_spawn(Executor, Writer.Commit(std::move(*Second), Data), Net::bind_cancellation_slot(
            Cancel.slot(), [&Done](std::exception_ptr Error, Receipt Value) {
                EXPECT_EQ(Error, nullptr);
                EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value));
            }));
        co_await Net::post(Executor, Net::use_awaitable);
        Cancel.emit(Net::cancellation_type::all);
        const auto Canceled = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Canceled.Result.Failure.Code, Prism::Fault::Code::Canceled);
        auto Reused = Writer.Reserve(1);
        EXPECT_TRUE(Reused);
        Writer.BeginClose({Prism::Fault::Code::Canceled});
        auto Result = co_await Writer.Drain();
        EXPECT_FALSE(Result);
        if (!Result) EXPECT_EQ(Result.error().Code, Prism::Fault::Code::Canceled);
    }

    auto CheckDrainFinishes(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Stream = std::make_shared<OrderedStream>(Executor);
        Transport::DataPlaneWriter Writer(Stream, 70U * 1024U);
        EXPECT_TRUE(Writer.Finish());
        EXPECT_FALSE(Stream->Shutdown);
        EXPECT_TRUE((co_await Writer.Drain()).has_value());
        EXPECT_TRUE(Stream->Shutdown);
    }

    auto RunCase(Net::awaitable<void> Work, Net::io_context& Context, Net::any_io_executor Executor) -> void
    {
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, std::move(Work), [&Error, &Done](std::exception_ptr Value) {
            Error = Value;
            Done = true;
        });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error) std::rethrow_exception(Error);
    }
}

TEST(DataPlaneWriter, ReservationOrderAndHalfClose)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckOrdered(Executor), Context, Executor);
}

TEST(DataPlaneWriter, BudgetIsReturnedAndClosePreservesFirstCause)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckBudgetAndCancel(Executor), Context, Executor);
}

TEST(DataPlaneWriter, CloseWaitsForInFlightWrite)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckCloseWaits(Executor), Context, Executor);
}

TEST(DataPlaneWriter, QueuedCancellationReturnsBudget)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckQueuedCancellation(Executor), Context, Executor);
}

TEST(DataPlaneWriter, DrainWaitsForWriteShutdown)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckDrainFinishes(Executor), Context, Executor);
}
