/** @file WriterTest.cpp @brief 验证 writer 满槽、归还复用及独立半关闭。 */
#include <Prism/Network/Transport/Activity/WritePort.hpp>
#include <Prism/Network/Transport/Relay/Writer.hpp>

#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

#include "WriteProbe.hpp"

namespace
{
    /** @brief 收集多次写入的完成结果并通知等待者。 */
    struct CompletionGroup final
    {
        explicit CompletionGroup(Net::any_io_executor Executor) : Changed(std::move(Executor), 1)
        {
        }

        auto Record(std::size_t Index, Prism::IoResult Result)
            -> void
        {
            Results[Index] = std::move(Result);
            ++Count;
            (void)Changed.try_send(boost::system::error_code{});
        }

        std::array<Prism::IoResult, 67> Results{};
        std::size_t Count{0};
        Net::experimental::channel<void(boost::system::error_code)> Changed;
    };

    /** @brief 观察大块写入的用户回调及源缓冲生命周期。 */
    struct ActiveLargeWriteCompletion final
    {
        std::shared_ptr<CompletionGroup> Group;
        std::weak_ptr<DelayedWriteDriver> Driver;
        std::weak_ptr<std::vector<std::byte>> Source;
        bool UserCompleted{false};

        auto Deliver(std::shared_ptr<std::vector<std::byte>>& RetainedSource, Prism::IoResult Result)
            -> void
        {
            const auto Owner = Driver.lock();
            EXPECT_TRUE(Owner);
            if (Owner)
                EXPECT_TRUE(Owner->NativeHandlerReturned());
            EXPECT_FALSE(Source.expired());
            UserCompleted = true;
            RetainedSource.reset();
            EXPECT_TRUE(Source.expired());
            Group->Record(0, std::move(Result));
        }
    };

    auto AwaitCompletions(std::shared_ptr<CompletionGroup> Group, std::size_t Required)
        -> Net::awaitable<void>
    {
        while (Group->Count < Required)
            co_await Group->Changed.async_receive(Net::use_awaitable);
    }

    auto RunCloseWithOptionalPending(bool Pending)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(Pair.first));
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> Payload{std::byte{7}};
        if (Pending)
            Writer.WriteBorrowed(Payload,
                Net::bind_executor(Executor,
                    [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        EXPECT_TRUE(Writer.Close());
        if (Pending)
        {
            co_await AwaitCompletions(Group, 1);
            EXPECT_EQ(Group->Results[0].Failure.Code, Prism::Fault::Code::Canceled);
            EXPECT_TRUE(Driver->WriteObservations().empty());
        }
        EXPECT_EQ(Driver->WritesAfterClose(), 0U);
        EXPECT_TRUE(co_await Writer.Drain());
    }

    auto RunFullSlotsAndShutdown()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 64> Payload{}, Received{};
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>(Index + 1U);
            Writer.WriteBorrowed(std::span(Payload).subspan(Index, 1),
                Net::bind_executor(Executor,
                    [Group, Index](Prism::IoResult Result) { Group->Record(Index, std::move(Result)); }));
        }
        Writer.WriteBorrowed(std::span(Payload).first(1),
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(64, std::move(Result)); }));
        Writer.WriteShutdown(Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(65, std::move(Result)); }));
        const auto Read = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Received, Payload);
        const auto Eof = co_await Peer->ReadSome(std::span(Received).first(1));
        EXPECT_EQ(Eof.Failure.Code, Prism::Fault::Code::Eof);
        co_await AwaitCompletions(Group, 66);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            EXPECT_EQ(Group->Results[Index].Bytes, 1U);
            EXPECT_TRUE(Group->Results[Index].Failure.Succeeded());
        }
        EXPECT_EQ(Group->Results[64].Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_TRUE(Group->Results[65].Failure.Succeeded());
        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunReusedSlot()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> Payload{std::byte{42}}, Received{};
        Writer.WriteBorrowed(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        const auto First = co_await Peer->ReadExact(Received);
        EXPECT_EQ(First.Bytes, 1U);
        co_await AwaitCompletions(Group, 1);
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        Writer.WriteBorrowed(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(1, std::move(Result)); }));
        Writer.WriteShutdown(Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(2, std::move(Result)); }));
        const auto Reused = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Reused.Bytes, 1U);
        EXPECT_EQ(Received[0], Payload[0]);
        const auto Eof = co_await Peer->ReadSome(std::span(Received).first(1));
        EXPECT_EQ(Eof.Failure.Code, Prism::Fault::Code::Eof);
        co_await AwaitCompletions(Group, 3);
        EXPECT_TRUE(Group->Results[0].Failure.Succeeded());
        EXPECT_TRUE(Group->Results[1].Failure.Succeeded());
        EXPECT_TRUE(Group->Results[2].Failure.Succeeded());
        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunMultiChunkWrite()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> Prefix{std::byte{9}};
        std::vector<std::byte> Payload(70U * 1024U), Received(Payload.size() + Prefix.size());
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        Writer.WriteBorrowed(Prefix,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        Writer.WriteBorrowed(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(1, std::move(Result)); }));
        Writer.WriteShutdown(Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(2, std::move(Result)); }));
        const auto Read = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Read.Bytes, Received.size());
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Received.front(), Prefix.front());
        EXPECT_TRUE(std::equal(Payload.begin(), Payload.end(), Received.begin() + 1));
        co_await AwaitCompletions(Group, 3);
        EXPECT_EQ(Group->Results[0].Bytes, Prefix.size());
        EXPECT_TRUE(Group->Results[0].Failure.Succeeded());
        EXPECT_EQ(Group->Results[1].Bytes, Payload.size());
        EXPECT_TRUE(Group->Results[1].Failure.Succeeded());
        EXPECT_TRUE(Group->Results[2].Failure.Succeeded());
        const auto& Writes = Driver->WriteObservations();
        EXPECT_GE(Writes.size(), 2U);
        if (Writes.size() > 1U)
        {
            EXPECT_EQ(Writes[1].Data, Payload.data());
            EXPECT_EQ(Writes[1].Size, 64U * 1024U);
            for (std::size_t Index = 1; Index < Writes.size(); ++Index)
            {
                const auto IsPayloadByte = std::any_of(Payload.begin(), Payload.end(),
                    [&Writes, Index](const auto& Byte) { return &Byte == Writes[Index].Data; });
                EXPECT_TRUE(IsPayloadByte);
                EXPECT_LE(Writes[Index].Size, 64U * 1024U);
            }
        }
        std::vector<std::byte>().swap(Payload);
        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunQueuedLargeCancellation()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local, true);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> ActivePayload{std::byte{7}}, Received{};
        std::vector<std::byte> QueuedPayload(70U * 1024U, std::byte{42});
        Net::cancellation_signal Cancellation;
        Writer.WriteBorrowed(ActivePayload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        Writer.WriteBorrowed(QueuedPayload,
            Net::bind_cancellation_slot(Cancellation.slot(),
                Net::bind_executor(Executor,
                    [Group](Prism::IoResult Result) { Group->Record(1, std::move(Result)); })));
        Cancellation.emit(Net::cancellation_type::all);
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_EQ(Driver->WriteObservations().size(), 1U);
        co_await Net::post(Driver->Executor(), Net::use_awaitable);
        Driver->ReleaseFirst();
        const auto Read = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Read.Bytes, ActivePayload.size());
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Received, ActivePayload);
        co_await AwaitCompletions(Group, 2);
        EXPECT_EQ(Group->Results[0].Bytes, ActivePayload.size());
        EXPECT_TRUE(Group->Results[0].Failure.Succeeded());
        EXPECT_EQ(Group->Results[1].Bytes, 0U);
        EXPECT_EQ(Group->Results[1].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Driver->WriteObservations().size(), 1U);
        std::vector<std::byte>().swap(QueuedPayload);
        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunActiveLargeCancellation()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<DelayedWriteDriver>(Local);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        auto Source = std::make_shared<std::vector<std::byte>>(70U * 1024U, std::byte{42});
        const auto* SourceData = Source->data();
        const std::weak_ptr<std::vector<std::byte>> SourceLifetime = Source;
        auto Delivery = std::make_shared<ActiveLargeWriteCompletion>();
        Delivery->Group = Group;
        Delivery->Driver = Driver;
        Delivery->Source = SourceLifetime;
        auto RetainedSource = Source;
        Net::cancellation_signal Cancellation;
        Writer.WriteBorrowed(*Source,
            Net::bind_cancellation_slot(Cancellation.slot(),
                Net::bind_executor(Executor,
                    [Delivery, RetainedSource = std::move(RetainedSource)](Prism::IoResult Result) mutable
                    { Delivery->Deliver(RetainedSource, std::move(Result)); })));
        Source.reset();
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        EXPECT_EQ(Driver->PendingData(), SourceData);
        EXPECT_FALSE(Delivery->UserCompleted);
        EXPECT_FALSE(SourceLifetime.expired());
        Cancellation.emit(Net::cancellation_type::all);
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->CancellationObserved());
        EXPECT_FALSE(Driver->NativeHandlerReturned());
        EXPECT_FALSE(Delivery->UserCompleted);
        EXPECT_FALSE(SourceLifetime.expired());
        Driver->CompleteNativeCancellation();
        co_await Driver->WaitForNativeReturn();
        EXPECT_TRUE(Driver->NativeHandlerReturned());
        co_await AwaitCompletions(Group, 1);
        EXPECT_TRUE(Delivery->UserCompleted);
        EXPECT_TRUE(SourceLifetime.expired());
        EXPECT_EQ(Group->Results[0].Bytes, 0U);
        EXPECT_EQ(Group->Results[0].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunBorrowedSmallWriteUsesCallerBuffer()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local, true);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        const std::array<std::byte, 4> Payload{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        std::array<std::byte, 4> Received{};
        Writer.WriteBorrowed(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        EXPECT_EQ(Driver->WriteObservations().size(), 1U);
        if (!Driver->WriteObservations().empty())
        {
            EXPECT_EQ(Driver->WriteObservations().front().Data, Payload.data());
            EXPECT_EQ(Driver->WriteObservations().front().Size, Payload.size());
        }
        Driver->ReleaseFirst();
        const auto Read = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Received, Payload);
        co_await AwaitCompletions(Group, 1);
        EXPECT_EQ(Group->Results[0].Bytes, Payload.size());
        EXPECT_TRUE(Group->Results[0].Failure.Succeeded());

        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunBorrowedFullQueue()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local, true);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 64> Payload{}, Received{};
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>(Index + 1U);
            Writer.WriteBorrowed(std::span(Payload).subspan(Index, 1),
                Net::bind_executor(Executor,
                    [Group, Index](Prism::IoResult Result) { Group->Record(Index, std::move(Result)); }));
        }
        Writer.WriteBorrowed(std::span(Payload).first(1),
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(64, std::move(Result)); }));
        Writer.WriteShutdown(Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(65, std::move(Result)); }));
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        Driver->ReleaseFirst();
        const auto Read = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Received, Payload);
        const auto Eof = co_await Peer->ReadSome(std::span(Received).first(1));
        EXPECT_EQ(Eof.Failure.Code, Prism::Fault::Code::Eof);
        co_await AwaitCompletions(Group, 66);
        const auto& Writes = Driver->WriteObservations();
        EXPECT_EQ(Writes.size(), Payload.size());
        for (std::size_t Index = 0; Index < (std::min)(Writes.size(), Payload.size()); ++Index)
        {
            EXPECT_EQ(Writes[Index].Data, &Payload[Index]);
            EXPECT_EQ(Writes[Index].Size, 1U);
            EXPECT_EQ(Group->Results[Index].Bytes, 1U);
            EXPECT_TRUE(Group->Results[Index].Failure.Succeeded());
        }
        EXPECT_EQ(Group->Results[64].Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_TRUE(Group->Results[65].Failure.Succeeded());

        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunActiveBorrowedCancellation()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        auto Driver = std::make_shared<DelayedWriteDriver>(Local);
        Prism::Transport::Writer Writer(Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        const std::array<std::byte, 4> Payload{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        Net::cancellation_signal Cancellation;

        Writer.WriteBorrowed(Payload,
            Net::bind_cancellation_slot(Cancellation.slot(),
                Net::bind_executor(Executor,
                    [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); })));
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        EXPECT_EQ(Driver->PendingData(), Payload.data());

        Cancellation.emit(Net::cancellation_type::all);
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->CancellationObserved());
        EXPECT_FALSE(Driver->NativeHandlerReturned());
        EXPECT_EQ(Group->Count, 0U);

        Driver->CompleteNativeCancellation();
        co_await Driver->WaitForNativeReturn();
        EXPECT_TRUE(Driver->NativeHandlerReturned());
        co_await AwaitCompletions(Group, 1);
        EXPECT_EQ(Group->Results[0].Bytes, 0U);
        EXPECT_EQ(Group->Results[0].Failure.Code, Prism::Fault::Code::Canceled);

        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }
} // namespace

TEST(TransportWriter, FullQueueKeepsOrderAndAcceptsShutdown)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunFullSlotsAndShutdown(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, CompletedSlotCanBeReusedBeforeShutdown)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunReusedSlot(), [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, LargeWriteRetainsEveryChunk)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunMultiChunkWrite(), [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, QueuedLargeWriteCancellationDoesNotReachDriver)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunQueuedLargeCancellation(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, ActiveLargeWriteCancellationWaitsForNativeHandler)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunActiveLargeCancellation(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, BorrowedSmallWriteUsesCallerBuffer)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunBorrowedSmallWriteUsesCallerBuffer(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, BorrowedFullQueueKeepsOrderAndShutdown)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunBorrowedFullQueue(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, BorrowedCancellationWaitsForNativeHandler)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunActiveBorrowedCancellation(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error)
        std::rethrow_exception(Error);
}

TEST(TransportWriter, CloseDrainsPendingWithoutWritingAfterDriverClose)
{
    Net::io_context Io;
    for (const bool Pending : {false, true})
    {
        Io.restart();
        std::exception_ptr Error;
        Net::co_spawn(Io, RunCloseWithOptionalPending(Pending),
            [&Error](std::exception_ptr Value) { Error = std::move(Value); });
        Io.run();
        if (Error)
            std::rethrow_exception(Error);
    }
}
