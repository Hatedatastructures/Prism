/** @file WriterTest.cpp @brief 验证 writer 满槽、归还复用及独立半关闭。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <Prism/Transport/WriteDriver.hpp>
#include <Prism/Transport/Writer.hpp>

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
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    struct WriteObservation final
    {
        const std::byte* Data{nullptr};
        std::size_t Size{0};
    };

    class MemoryDriver final : public Prism::Transport::WriteDriver
    {
    public:
        explicit MemoryDriver(std::shared_ptr<Prism::MemoryStream> Value, bool HoldFirst = false)
            : Stream_(std::move(Value)), HoldFirst_(HoldFirst)
        {
        }
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Stream_->Executor();
        }
        [[nodiscard]] auto Activity() const -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Stream_->Activity();
        }
        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            if (Closed_)
                ++WritesAfterClose_;
            Writes_.push_back({Buffer.data(), Buffer.size()});
            if (HoldFirst_)
            {
                HoldFirst_ = false;
                Pending_.emplace(PendingWrite{Buffer, std::move(Handler)});
                return;
            }
            Stream_->WriteSome(Buffer, std::move(Handler));
        }
        auto WriteShutdown(Completion Handler) -> void override
        {
            Stream_->WriteShutdown(std::move(Handler));
        }
        [[nodiscard]] auto Cancel() -> ControlResult override
        {
            return Stream_->Cancel();
        }
        [[nodiscard]] auto Close() -> ControlResult override
        {
            Closed_ = true;
            return Stream_->Close();
        }
        [[nodiscard]] auto WriteObservations() const noexcept -> const std::vector<WriteObservation>&
        {
            return Writes_;
        }
        [[nodiscard]] auto HasPendingWrite() const noexcept -> bool
        {
            return Pending_.has_value();
        }
        auto ReleaseFirst() -> void
        {
            if (!Pending_)
                return;
            auto Pending = std::move(*Pending_);
            Pending_.reset();
            Stream_->WriteSome(Pending.Buffer, std::move(Pending.Handler));
        }
        [[nodiscard]] auto WritesAfterClose() const noexcept -> std::size_t
        {
            return WritesAfterClose_;
        }

    private:
        struct PendingWrite final
        {
            std::span<const std::byte> Buffer;
            Completion Handler;
        };
        std::shared_ptr<Prism::MemoryStream> Stream_;
        std::vector<WriteObservation> Writes_;
        std::optional<PendingWrite> Pending_;
        bool HoldFirst_{false}, Closed_{false};
        std::size_t WritesAfterClose_{0};
    };

    class DelayedWriteDriver final : public Prism::Transport::WriteDriver
    {
    public:
        explicit DelayedWriteDriver(std::shared_ptr<Prism::MemoryStream> Value)
            : Stream_(std::move(Value)), NativeReturned_(Stream_->Executor(), 1)
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Stream_->Executor();
        }
        [[nodiscard]] auto Activity() const -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Stream_->Activity();
        }
        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            PendingBuffer_ = Buffer;
            Pending_.emplace(PendingWrite{Buffer, std::move(Handler)});
            auto Cancellation = Net::get_associated_cancellation_slot(Pending_->Handler);
            if (Cancellation.is_connected())
            {
                Cancellation.assign(
                    [this](Net::cancellation_type Type)
                    {
                        if (Type != Net::cancellation_type::none)
                            CancellationObserved_ = true;
                    });
            }
        }
        auto WriteShutdown(Completion Handler) -> void override
        {
            Stream_->WriteShutdown(std::move(Handler));
        }
        [[nodiscard]] auto Cancel() -> ControlResult override
        {
            return Stream_->Cancel();
        }
        [[nodiscard]] auto Close() -> ControlResult override
        {
            return Stream_->Close();
        }
        [[nodiscard]] auto HasPendingWrite() const noexcept -> bool
        {
            return Pending_.has_value();
        }
        [[nodiscard]] auto PendingData() const noexcept -> const std::byte*
        {
            return PendingBuffer_.data();
        }
        [[nodiscard]] auto CancellationObserved() const noexcept -> bool
        {
            return CancellationObserved_;
        }
        [[nodiscard]] auto NativeHandlerReturned() const noexcept -> bool
        {
            return NativeHandlerReturned_;
        }
        auto CompleteNativeCancellation() -> void
        {
            if (!Pending_)
                return;
            auto Pending = std::move(*Pending_);
            Pending_.reset();
            Net::post(Stream_->Executor(),
                [this, Pending = std::move(Pending)]() mutable
                {
                    auto Cancellation = Net::get_associated_cancellation_slot(Pending.Handler);
                    if (Cancellation.is_connected())
                        Cancellation.clear();
                    Pending.Handler({0, {Prism::Fault::Code::Canceled}});
                    NativeHandlerReturned_ = true;
                    PendingBuffer_ = {};
                    (void)NativeReturned_.try_send(boost::system::error_code{});
                });
        }
        [[nodiscard]] auto WaitForNativeReturn() -> Net::awaitable<void>
        {
            co_await NativeReturned_.async_receive(Net::use_awaitable);
        }

    private:
        struct PendingWrite final
        {
            std::span<const std::byte> Buffer;
            Completion Handler;
        };
        std::shared_ptr<Prism::MemoryStream> Stream_;
        Net::experimental::channel<void(boost::system::error_code)> NativeReturned_;
        std::optional<PendingWrite> Pending_;
        std::span<const std::byte> PendingBuffer_;
        bool CancellationObserved_{false}, NativeHandlerReturned_{false};
    };

    struct CompletionGroup final
    {
        explicit CompletionGroup(Net::any_io_executor Executor) : Changed(std::move(Executor), 1)
        {
        }
        auto Record(std::size_t Index, Prism::IoResult Result) -> void
        {
            Results[Index] = std::move(Result);
            ++Count;
            (void)Changed.try_send(boost::system::error_code{});
        }
        std::array<Prism::IoResult, 67> Results{};
        std::size_t Count{0};
        Net::experimental::channel<void(boost::system::error_code)> Changed;
    };

    struct ActiveLargeWriteCompletion final
    {
        std::shared_ptr<CompletionGroup> Group;
        std::weak_ptr<DelayedWriteDriver> Driver;
        std::weak_ptr<std::vector<std::byte>> Source;
        bool UserCompleted{false};

        auto Deliver(std::shared_ptr<std::vector<std::byte>>& RetainedSource, Prism::IoResult Result) -> void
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

    auto RunCloseWithOptionalPending(bool Pending) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(Pair.first));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 1U});
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> Payload{std::byte{7}};
        if (Pending)
            Writer.Write(Payload,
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

    auto RunFullSlotsAndShutdown() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 64U});
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 64> Payload{}, Received{};
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>(Index + 1U);
            Writer.Write(std::span(Payload).subspan(Index, 1),
                Net::bind_executor(Executor,
                    [Group, Index](Prism::IoResult Result) { Group->Record(Index, std::move(Result)); }));
        }
        EXPECT_LE(Pool->UsedBytes(), 4U * 64U * 1024U);
        Writer.Write(std::span(Payload).first(1),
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }

    auto RunReusedSlot() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 1U});
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> Payload{std::byte{42}}, Received{};
        Writer.Write(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        const auto First = co_await Peer->ReadExact(Received);
        EXPECT_EQ(First.Bytes, 1U);
        co_await AwaitCompletions(Group, 1);
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_EQ(Pool->UsedBytes(), 0U);
        Writer.Write(Payload,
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }

    auto RunMultiChunkWrite() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 2U});
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> Prefix{std::byte{9}};
        std::vector<std::byte> Payload(70U * 1024U), Received(Payload.size() + Prefix.size());
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        Writer.Write(Prefix,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        const auto PoolBytesAfterPrefix = Pool->UsedBytes();
        EXPECT_GT(PoolBytesAfterPrefix, 0U);
        Writer.Write(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(1, std::move(Result)); }));
        EXPECT_EQ(Pool->UsedBytes(), PoolBytesAfterPrefix);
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }

    auto RunQueuedLargeCancellation() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 2U});
        auto Driver = std::make_shared<MemoryDriver>(Local, true);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::array<std::byte, 1> ActivePayload{std::byte{7}}, Received{};
        std::vector<std::byte> QueuedPayload(70U * 1024U, std::byte{42});
        Net::cancellation_signal Cancellation;
        Writer.Write(ActivePayload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        Writer.Write(QueuedPayload,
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }

    auto RunLargeWriteWithoutPool() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(std::shared_ptr<Prism::Memory::BytePool>{}, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::vector<std::byte> Payload(70U * 1024U, std::byte{42});
        std::vector<std::byte> Received(Payload.size());
        Writer.Write(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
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

    auto RunActiveLargeCancellation() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 1U});
        auto Driver = std::make_shared<DelayedWriteDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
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
        Writer.Write(*Source,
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }

    auto RunBorrowedSmallWriteWithoutCopy() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 1U});
        auto Driver = std::make_shared<MemoryDriver>(Local, true);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        const std::array<std::byte, 4> Payload{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        std::array<std::byte, 4> Received{};
        Writer.WriteBorrowed(Payload,
            Net::bind_executor(Executor,
                [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Driver->HasPendingWrite());
        EXPECT_EQ(Pool->UsedBytes(), 0U);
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }

    auto RunBorrowedFullQueue() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 64U});
        auto Driver = std::make_shared<MemoryDriver>(Local, true);
        Prism::Transport::Writer Writer(Pool, Driver);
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);

        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    auto RunActiveBorrowedCancellation() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [LocalValue, PeerValue] = Prism::MakeMemoryPair(Executor);
        auto Local = std::make_shared<Prism::MemoryStream>(std::move(LocalValue));
        auto Peer = std::make_shared<Prism::MemoryStream>(std::move(PeerValue));
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 1U});
        auto Driver = std::make_shared<DelayedWriteDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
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
        EXPECT_EQ(Pool->UsedBytes(), 0U);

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
        EXPECT_EQ(Pool->UsedBytes(), 0U);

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

TEST(TransportWriter, LargeWriteDoesNotRequireSmallWritePool)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunLargeWriteWithoutPool(),
        [&Error](std::exception_ptr Value) { Error = std::move(Value); });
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

TEST(TransportWriter, BorrowedSmallWriteDoesNotCopyOrAcquirePool)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunBorrowedSmallWriteWithoutCopy(),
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
