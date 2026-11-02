/** @file WriterTest.cpp @brief 验证 writer 满槽、归还复用及独立半关闭。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <Prism/Transport/WriteDriver.hpp>
#include <Prism/Transport/Writer.hpp>

#include <boost/asio/bind_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    class MemoryDriver final : public Prism::Transport::WriteDriver
    {
    public:
        explicit MemoryDriver(std::shared_ptr<Prism::MemoryStream> Value) : Stream_(std::move(Value)) {}
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override { return Stream_->Executor(); }
        [[nodiscard]] auto Activity() const -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        { return Stream_->Activity(); }
        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler) -> void override
        { Stream_->WriteSome(Buffer, std::move(Handler)); }
        auto WriteShutdown(Completion Handler) -> void override
        { Stream_->WriteShutdown(std::move(Handler)); }
        [[nodiscard]] auto Cancel() -> ControlResult override { return Stream_->Cancel(); }
        [[nodiscard]] auto Close() -> ControlResult override { return Stream_->Close(); }
    private:
        std::shared_ptr<Prism::MemoryStream> Stream_;
    };

    struct CompletionGroup final
    {
        explicit CompletionGroup(Net::any_io_executor Executor) : Changed(std::move(Executor), 1) {}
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

    auto AwaitCompletions(std::shared_ptr<CompletionGroup> Group, std::size_t Required)
        -> Net::awaitable<void>
    {
        while (Group->Count < Required) co_await Group->Changed.async_receive(Net::use_awaitable);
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
            Writer.Write(std::span(Payload).subspan(Index, 1), Net::bind_executor(Executor,
                [Group, Index](Prism::IoResult Result) { Group->Record(Index, std::move(Result)); }));
        }
        Writer.Write(std::span(Payload).first(1), Net::bind_executor(Executor,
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
        Writer.Write(Payload, Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        const auto First = co_await Peer->ReadExact(Received);
        EXPECT_EQ(First.Bytes, 1U);
        co_await AwaitCompletions(Group, 1);
        co_await Net::post(Writer.Activity()->Executor(), Net::use_awaitable);
        EXPECT_EQ(Pool->UsedBytes(), 0U);
        Writer.Write(Payload, Net::bind_executor(Executor,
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
            Prism::Memory::BytePoolOptions{.BlockSize = 64U * 1024U, .BlockCount = 1U});
        auto Driver = std::make_shared<MemoryDriver>(Local);
        Prism::Transport::Writer Writer(Pool, Driver);
        auto Group = std::make_shared<CompletionGroup>(Executor);
        std::vector<std::byte> Payload(70U * 1024U), Received(Payload.size());
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        Writer.Write(Payload, Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(0, std::move(Result)); }));
        Writer.WriteShutdown(Net::bind_executor(Executor,
            [Group](Prism::IoResult Result) { Group->Record(1, std::move(Result)); }));
        const auto Read = co_await Peer->ReadExact(Received);
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_EQ(Received, Payload);
        co_await AwaitCompletions(Group, 2);
        EXPECT_EQ(Group->Results[0].Bytes, Payload.size());
        EXPECT_TRUE(Group->Results[0].Failure.Succeeded());
        EXPECT_TRUE(Group->Results[1].Failure.Succeeded());
        EXPECT_TRUE(Writer.Close());
        EXPECT_TRUE(co_await Writer.Drain());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }
}

TEST(TransportWriter, FullQueueKeepsOrderAndAcceptsShutdown)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunFullSlotsAndShutdown(), [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(TransportWriter, CompletedSlotCanBeReusedBeforeShutdown)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunReusedSlot(), [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}

TEST(TransportWriter, LargeWriteRetainsEveryChunk)
{
    Net::io_context Io;
    std::exception_ptr Error;
    Net::co_spawn(Io, RunMultiChunkWrite(), [&Error](std::exception_ptr Value) { Error = std::move(Value); });
    Io.run();
    if (Error) std::rethrow_exception(Error);
}
