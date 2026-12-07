/**
 * @file Preview.cpp
 * @brief 验证预读、回放和底层关闭契约。
 */

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/Stream/ReplayIo.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Stream/ByteText.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <utility>

#include "../../Adapter/Decorate.hpp"
#include "../Close/PrefixMock.hpp"

namespace
{
    auto RunPrefixBytesWithStickyEof(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        const auto Created = Prism::Transport::PreviewIo::Create(Inner,
            {SvBytes("request-tail"), Prism::Testing::MakeTransportBytes(), {Prism::Fault::Code::Eof}});
        if (!Created)
        {
            ADD_FAILURE() << "PreviewIo rejected a nonempty EOF prefix";
            co_return;
        }
        const auto Preview = *Created;
        std::array<std::byte, 32> Buffer{};
        EXPECT_FALSE(Preview->Release());
        const auto First = co_await Preview->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 12U);
        EXPECT_EQ(First.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(First.Bytes))),
            "request-tail");
        EXPECT_FALSE(Preview->Release());

        const auto Second = co_await Preview->ReadSome(Buffer);
        EXPECT_EQ(Second.Bytes, 0U);
        EXPECT_EQ(Second.Failure.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Inner->ReadCalls(), 0U);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Preview));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Inner));
    }

    auto RunTerminalOnlyFailureKeepsWriteHalf(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Bytes = Prism::Testing::MakeTransportBytes();
        const auto AvailableBlocks = Bytes->AvailableBlocks();
        const auto Native = std::make_error_code(std::errc::connection_reset);
        const auto Created =
            Prism::Transport::PreviewIo::Create(Inner, {{}, Bytes, Prism::Fault::FromNative(Native)});
        if (!Created)
        {
            ADD_FAILURE() << "PreviewIo rejected a terminal-only prefix";
            co_return;
        }
        const auto Preview = *Created;
        std::array<std::byte, 8> Buffer{};
        EXPECT_NE(dynamic_cast<Prism::Transport::PreviewIo*>(Preview.get()), nullptr);
        EXPECT_EQ(Bytes->AvailableBlocks(), AvailableBlocks);
        EXPECT_FALSE(Preview->Release());

        const auto First = co_await Preview->ReadSome(Buffer);
        const auto Second = co_await Preview->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 0U);
        EXPECT_EQ(Second.Bytes, 0U);
        EXPECT_EQ(First.Failure.Native, Native);
        EXPECT_EQ(Second.Failure.Native, Native);
        EXPECT_FALSE(Preview->Release());

        const auto Written = co_await Preview->WriteSome(SvBytes("upload"));
        EXPECT_EQ(Written.Bytes, 6U);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Inner->Written(), "upload");
        const auto Shutdown = co_await Preview->WriteShutdown();
        EXPECT_TRUE(Shutdown.has_value());
        EXPECT_EQ(Inner->WriteCalls(), 1U);
        EXPECT_EQ(Inner->WriteShutdownCalls(), 1U);

        const auto Third = co_await Preview->ReadSome(Buffer);
        EXPECT_EQ(Third.Bytes, 0U);
        EXPECT_EQ(Third.Failure.Native, Native);
        EXPECT_EQ(Inner->ReadCalls(), 0U);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Preview));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Inner));
    }

    auto RunEmptyReadPreservesTerminal(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        const auto Native = std::make_error_code(std::errc::connection_reset);
        const auto Created = Prism::Transport::PreviewIo::Create(Inner,
            {{}, Prism::Testing::MakeTransportBytes(), Prism::Fault::FromNative(Native)});
        if (!Created)
        {
            ADD_FAILURE() << "PreviewIo rejected a terminal-only prefix";
            co_return;
        }
        const auto Preview = *Created;
        std::span<std::byte> EmptyBuffer;
        const auto EmptyRead = co_await Preview->ReadSome(EmptyBuffer);
        EXPECT_EQ(EmptyRead.Bytes, 0U);
        EXPECT_TRUE(EmptyRead.Failure.Succeeded());

        std::array<std::byte, 8> Buffer{};
        const auto TerminalRead = co_await Preview->ReadSome(Buffer);
        EXPECT_EQ(TerminalRead.Bytes, 0U);
        EXPECT_EQ(TerminalRead.Failure.Native, Native);
        EXPECT_EQ(Inner->ReadCalls(), 0U);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Preview));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Inner));
    }

    auto RunPrereadReturnedFirst(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair41 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair41.FirstOwner;
        auto& Remote = *MemoryPair41.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        auto TransportOwner = Prism::Transport::PreviewIo::Create(Destination,
            {SvBytes("ABCDEF"), Prism::Testing::MakeTransportBytes(),
                {}}).value();
        auto& Transport = *TransportOwner;
        std::array<std::byte, 3> Buffer{};
        Prism::Fault::Failure ErrorCode;
        auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 3u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "ABC");
        Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 3u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "DEF");
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(TransportOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunExhaustedDelegatesToInner(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair39 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair39.FirstOwner;
        auto& Remote = *MemoryPair39.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("XYZ")));
        auto TransportOwner = Prism::Transport::PreviewIo::Create(Destination,
            {SvBytes("PRE-"), Prism::Testing::MakeTransportBytes(),
                {}}).value();
        auto& Transport = *TransportOwner;
        std::array<std::byte, 4> Buffer{};
        auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 4u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "PRE-");
        Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 3u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(3))), "XYZ");
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(TransportOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunEofAfterPreread(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair37 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair37.FirstOwner;
        auto& Remote = *MemoryPair37.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        const auto ShutdownResult = co_await Source->WriteShutdown();
        EXPECT_TRUE(ShutdownResult.has_value());
        auto TransportOwner = Prism::Transport::PreviewIo::Create(Destination,
            {SvBytes("ab"), Prism::Testing::MakeTransportBytes(),
                {}}).value();
        auto& Transport = *TransportOwner;
        std::array<std::byte, 4> Buffer{};
        Prism::Fault::Failure ErrorCode;
        auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 2u);
        EXPECT_TRUE(ErrorCode.Succeeded());
        Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 0u);
        EXPECT_EQ(ErrorCode.Code, Prism::Fault::Code::Eof);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(TransportOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunCloseDiscardsUnconsumedPreread(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair35 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair35.FirstOwner;
        auto& Remote = *MemoryPair35.SecondOwner;
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        auto TransportOwner = Prism::Transport::PreviewIo::Create(Destination,
            {SvBytes("cached"), Prism::Testing::MakeTransportBytes(),
                {}}).value();
        auto& Transport = *TransportOwner;
        const auto TransportClose = Transport.Close();
        std::array<std::byte, 8> Buffer{};
        Prism::Fault::Failure ErrorCode;
        const auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport.ReadSome(Buffer));
        EXPECT_EQ(Count, 0U);
        EXPECT_EQ(ErrorCode.Code, Prism::Fault::Code::Canceled);
        const auto LocalClose = Local.Close();
        const auto TransportDrain = co_await Transport.Activity()->Drain();
        const auto LocalDrain = co_await Local.Activity()->Drain();
        EXPECT_TRUE(TransportClose.has_value());
        EXPECT_TRUE(LocalClose.has_value());
        EXPECT_TRUE(TransportDrain.has_value());
        EXPECT_TRUE(LocalDrain.has_value());
    }

    auto RunCaptureRewindReplay(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair33 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair33.FirstOwner;
        auto& Remote = *MemoryPair33.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("0123456789")));
        auto Bytes = Prism::Testing::MakeTransportBytes();
        auto Snapshot = Prism::Transport::ReplayIo::Create(Destination,
            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Owned, Bytes})
                            .value();
        EXPECT_TRUE(Snapshot->CanRewind());
        EXPECT_EQ(Snapshot->NextLayer(), Destination.get());
        std::array<std::byte, 4> Buffer{};
        auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 4u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "0123");
        EXPECT_TRUE(Snapshot->Rewind());
        EXPECT_TRUE(Snapshot->CanRewind());
        Snapshot->Commit();
        Count = (co_await Snapshot->ReadSome(std::span<std::byte>(Buffer).first(2))).Bytes;
        EXPECT_EQ(Count, 2u);
        EXPECT_EQ(Bytes->UsedBytes(), Bytes->BlockSize());
        Count = (co_await Snapshot->ReadSome(std::span<std::byte>(Buffer).subspan(2))).Bytes;
        EXPECT_EQ(Count, 2u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "0123");
        EXPECT_EQ(Bytes->UsedBytes(), 0U);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Snapshot));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunCaptureDataWithError(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PartialErrorMock>(IoContext.get_executor());
        auto Snapshot = Prism::Transport::ReplayIo::Create(Inner,
            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Owned,
                Prism::Testing::MakeTransportBytes()})
                            .value();
        std::array<std::byte, 3> First{};
        Prism::Fault::Failure ErrorCode;
        const auto FirstRead = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadSome(First));
        EXPECT_EQ(FirstRead, 3U);
        EXPECT_EQ(ErrorCode.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_TRUE(Snapshot->Rewind());
        ErrorCode = {};
        std::array<std::byte, 3> Replay{};
        const auto ReplayRead = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadSome(Replay));
        EXPECT_EQ(ReplayRead, 3U);
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_EQ(Replay, First);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Snapshot));
    }

    auto RunRejectsCaptureBeyondConfiguredLimit(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair32 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair32.FirstOwner;
        auto& Remote = *MemoryPair32.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Inner = std::make_shared<Prism::MemStream>(std::move(Remote));
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("12345")));
        auto SnapshotOwner = Prism::Transport::ReplayIo::Create(Inner,
            Prism::Transport::ReplayOptions{4, Prism::Transport::ReplayMode::Owned,
                Prism::Testing::MakeTransportBytes()})
                                 .value();
        auto& Snapshot = *SnapshotOwner;
        std::array<std::byte, 8> Buffer{};
        const auto First = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot.ReadSome(Buffer));
        EXPECT_EQ(First, 4U);
        EXPECT_TRUE(ErrorCode.Succeeded());
        ErrorCode = {};
        const auto Second = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot.ReadSome(Buffer));
        EXPECT_EQ(Second, 0U);
        EXPECT_EQ(ErrorCode.Code, Prism::Fault::Code::OversizedMsg);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(SnapshotOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunContinueAfterRewind(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair30 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair30.FirstOwner;
        auto& Remote = *MemoryPair30.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("0123456789")));
        auto Snapshot = Prism::Transport::ReplayIo::Create(Destination,
            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Owned,
                Prism::Testing::MakeTransportBytes()})
                            .value();
        std::array<std::byte, 6> Buffer{};
        auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 6u);
        EXPECT_TRUE(Snapshot->Rewind());
        Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadExact(std::span<std::byte>(Buffer)));
        EXPECT_EQ(Count, 6u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "012345");
        std::array<std::byte, 8> Remaining{};
        Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadSome(std::span<std::byte>(Remaining)));
        EXPECT_EQ(Count, 4u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Remaining).first(4))), "6789");
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("abcd")));
        Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->ReadSome(std::span<std::byte>(Remaining)));
        EXPECT_EQ(Count, 4u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Remaining).first(4))), "abcd");
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Snapshot));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunWriteDisablesRewind(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair29 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair29.FirstOwner;
        auto& Remote = *MemoryPair29.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));
        auto Snapshot = Prism::Transport::ReplayIo::Create(Destination,
            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Owned,
                Prism::Testing::MakeTransportBytes()})
                            .value();
        Prism::Fault::Failure ErrorCode;
        const auto Written = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Snapshot->WriteSome(SvBytes("out")));
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_EQ(Written, 3u);
        EXPECT_FALSE(Snapshot->CanRewind());
        std::array<std::byte, 8> Buffer{};
        const auto ReadCount = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Source->ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReadCount, 3u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(3))), "out");
        const auto SnapshotClose = Snapshot->Close();
        const auto SnapshotCancel = Snapshot->Cancel();
        const auto SnapshotDrain = co_await Snapshot->Activity()->Drain();
        const auto DestinationDrain = co_await Destination->Activity()->Drain();
        EXPECT_TRUE(SnapshotClose.has_value());
        EXPECT_TRUE(SnapshotCancel.has_value());
        EXPECT_TRUE(SnapshotDrain.has_value());
        EXPECT_TRUE(DestinationDrain.has_value());
        EXPECT_FALSE(Destination->IsOpen());
        EXPECT_TRUE(Source->IsOpen());
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunRejectsRewindAfterWrite(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair28 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair28.FirstOwner;
        auto& Remote = *MemoryPair28.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Inner = std::make_shared<Prism::MemStream>(std::move(Remote));
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("input")));
        EXPECT_TRUE(ErrorCode.Succeeded());
        auto SnapshotOwner = Prism::Transport::ReplayIo::Create(Inner,
            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Owned,
                Prism::Testing::MakeTransportBytes()})
                                 .value();
        auto& Snapshot = *SnapshotOwner;
        std::array<std::byte, 2> Prefix{};
        EXPECT_EQ((
                      [&](Prism::IoResult Result)
                      {
                          ErrorCode = Result.Failure;
                          return Result.Bytes;
                      })(co_await Snapshot.ReadSome(Prefix)),
            2U);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(Prefix)), "in");
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Snapshot.WriteSome(SvBytes("out")));
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_FALSE(Snapshot.Rewind());
        std::array<std::byte, 3> Suffix{};
        EXPECT_EQ((
                      [&](Prism::IoResult Result)
                      {
                          ErrorCode = Result.Failure;
                          return Result.Bytes;
                      })(co_await Snapshot.ReadSome(Suffix)),
            3U);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(Suffix)), "put");
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(SnapshotOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
    }

    auto RunCandidateCloseEscalation(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Snapshot = Prism::Transport::ReplayIo::Create(Inner,
            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Candidate,
                Prism::Testing::MakeTransportBytes()})
                            .value();

        const auto CandidateClose = Snapshot->Close();
        EXPECT_TRUE(CandidateClose.has_value());
        EXPECT_EQ(Inner->CloseCalls(), 0U);

        const auto Escalated = co_await Snapshot->CloseUnderlying();
        EXPECT_TRUE(Escalated.has_value());
        const auto Drain = co_await Snapshot->Activity()->Drain();
        EXPECT_TRUE(Drain.has_value());
        EXPECT_EQ(Inner->CloseCalls(), 1U);
    }

    auto RunCloseUnderlyingAndDrain(std::shared_ptr<Prism::Transport::ReplayIo> Snapshot,
        std::shared_ptr<PrefixMock> Inner)
        -> Net::awaitable<void>
    {
        const auto Closed = co_await Snapshot->CloseUnderlying();
        EXPECT_TRUE(Closed.has_value());
        const auto Drain = co_await Snapshot->Activity()->Drain();
        EXPECT_TRUE(Drain.has_value());
        EXPECT_EQ(Inner->CloseCalls(), 1U);
    }

    auto RunCloseUnderlyingWithoutPriorClose(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Snapshot = Prism::Transport::ReplayIo::Create(Inner,
            {64U * 1024U, Prism::Transport::ReplayMode::Candidate, Prism::Testing::MakeTransportBytes()})
                            .value();
        co_await RunCloseUnderlyingAndDrain(std::move(Snapshot), std::move(Inner));
    }

    auto RunOwnedAndCommittedCloseUnderlying(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto OwnedInner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Owned = Prism::Transport::ReplayIo::Create(OwnedInner,
            {64U * 1024U, Prism::Transport::ReplayMode::Owned, Prism::Testing::MakeTransportBytes()})
                         .value();
        co_await RunCloseUnderlyingAndDrain(std::move(Owned), std::move(OwnedInner));

        auto CommittedInner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Committed = Prism::Transport::ReplayIo::Create(CommittedInner,
            {64U * 1024U, Prism::Transport::ReplayMode::Candidate, Prism::Testing::MakeTransportBytes()})
                             .value();
        Committed->Commit();
        co_await RunCloseUnderlyingAndDrain(std::move(Committed), std::move(CommittedInner));
    }

    auto RunInnerCloseRejection(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Snapshot = Prism::Transport::ReplayIo::Create(Inner,
            {64U * 1024U, Prism::Transport::ReplayMode::Candidate, Prism::Testing::MakeTransportBytes()})
                            .value();
        Inner->Activity()->Seal();
        const auto Closed = co_await Snapshot->CloseUnderlying();
        EXPECT_FALSE(Closed);
        if (Closed)
        {
            ADD_FAILURE() << "CloseUnderlying accepted a sealed inner activity";
            co_return;
        }
        EXPECT_EQ(Closed.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Inner->CloseCalls(), 0U);
        EXPECT_FALSE(Inner->Activity()->IsRetired());
        EXPECT_FALSE(Snapshot->Activity()->IsRetired());
    }

    auto RunOverlappingCloseUnderlying(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Inner = std::make_shared<PrefixMock>(IoContext.get_executor());
        auto Snapshot = Prism::Transport::ReplayIo::Create(Inner,
            {64U * 1024U, Prism::Transport::ReplayMode::Candidate, Prism::Testing::MakeTransportBytes()})
                            .value();
        Net::experimental::channel<void(boost::system::error_code)> Done(IoContext, 1);
        std::optional<Prism::IoTransport::ControlResult> First;
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, Snapshot->CloseUnderlying(),
            [&](std::exception_ptr Error, Prism::IoTransport::ControlResult Result)
            {
                Exception = std::move(Error);
                First.emplace(std::move(Result));
                (void)Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(IoContext.get_executor(), Net::use_awaitable);
        const auto Overlap = co_await Snapshot->CloseUnderlying();
        EXPECT_FALSE(Overlap);
        if (Overlap)
        {
            ADD_FAILURE() << "overlapping CloseUnderlying was accepted";
            co_return;
        }
        EXPECT_EQ(Overlap.error().Code, Prism::Fault::Code::WouldBlock);
        boost::system::error_code DoneError;
        (void)co_await Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
        EXPECT_FALSE(DoneError);
        EXPECT_EQ(Exception, nullptr);
        if (Exception || !First)
        {
            ADD_FAILURE() << "first CloseUnderlying task did not produce a result";
            co_return;
        }
        EXPECT_TRUE(*First);
        if (!*First)
        {
            ADD_FAILURE() << "first CloseUnderlying task failed";
            co_return;
        }
        EXPECT_EQ(Inner->CloseCalls(), 1U);
        const auto Drain = co_await Snapshot->Activity()->Drain();
        EXPECT_TRUE(Drain.has_value());
    }

    auto RunReplayReleaseAndRelayGuards(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        Net::ip::tcp::acceptor Acceptor(IoContext.get_executor(), {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(IoContext.get_executor());
        Peer.connect(Acceptor.local_endpoint());
        auto Carrier = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        const auto Options = Prism::Transport::ReplayOptions{64U * 1024U,
            Prism::Transport::ReplayMode::Candidate, Prism::Testing::MakeTransportBytes()};
        const auto Uncommitted = Prism::Transport::ReplayIo::Create(Carrier, Options).value();
        EXPECT_FALSE(Uncommitted->Release());
        EXPECT_FALSE(Uncommitted->AcquireRelayStream());
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Uncommitted));
        const auto Committed = Prism::Transport::ReplayIo::Create(Carrier, Options).value();
        Committed->Commit();
        const auto Released = Committed->Release();
        if (!Released)
        {
            ADD_FAILURE() << "committed idle Replay did not release its original Inner";
            co_return;
        }
        EXPECT_EQ(Released.get(), Carrier.get());
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Committed));
        const auto Borrowed = Prism::Transport::ReplayIo::Create(Carrier, Options).value();
        Borrowed->Commit();
        auto Relay = Borrowed->AcquireRelayStream();
        if (!Relay)
        {
            ADD_FAILURE() << "committed idle Replay did not acquire a relay stream";
            co_return;
        }
        const auto Write = co_await Borrowed->WriteSome(SvBytes("x"));
        EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::WouldBlock);
        Relay.reset();
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Borrowed));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Carrier));
        Peer.close();
    }
} // namespace

#define PRISM_PREVIEW_CORO_TEST(Suite, Name, Runner)                                                         \
    TEST(Suite, Name)                                                                                        \
    {                                                                                                        \
        Net::io_context Io;                                                                                  \
        RunCoro(Io, Runner(Io));                                                                             \
    }

PRISM_PREVIEW_CORO_TEST(PreviewIo, PrereadReturnedFirst, RunPrereadReturnedFirst)
PRISM_PREVIEW_CORO_TEST(PreviewIo, ExhaustedDelegatesToInner, RunExhaustedDelegatesToInner)
PRISM_PREVIEW_CORO_TEST(PreviewIo, EofAfterPreread, RunEofAfterPreread)
PRISM_PREVIEW_CORO_TEST(PreviewIo, PrefixBytesDeliverEofAndKeepItSticky, RunPrefixBytesWithStickyEof)
PRISM_PREVIEW_CORO_TEST(PreviewIo, TerminalOnlyFailureIsStickyAndPreservesWrites,
    RunTerminalOnlyFailureKeepsWriteHalf)
PRISM_PREVIEW_CORO_TEST(PreviewIo, EmptyReadDoesNotConsumeTerminalOnlyFailure, RunEmptyReadPreservesTerminal)
PRISM_PREVIEW_CORO_TEST(PreviewIo, CloseDiscardsUnconsumedPreread, RunCloseDiscardsUnconsumedPreread)

TEST(PreviewIo, WrapWithPreviewBehavior)
{
    Net::io_context Loop;
    auto MemoryPair26 = Prism::Testing::MakeOwnedTransportPair(Loop.get_executor());
    auto& LeftEnd = *MemoryPair26.FirstOwner;
    auto& RightEnd = *MemoryPair26.SecondOwner;
    auto LeftOwner = std::make_shared<Prism::MemStream>(std::move(LeftEnd));
    auto RightOwner = std::make_shared<Prism::MemStream>(std::move(RightEnd));
    // 空预读 → 不包装
    auto NotWrapped = Prism::Transport::PreviewIo::Create(LeftOwner,
        {{}, Prism::Testing::MakeTransportBytes(),
            {}}).value();
    EXPECT_EQ(NotWrapped.get(), LeftOwner.get());
    // 非空预读 → 包装为 PreviewIo
    auto Wrapped = Prism::Transport::PreviewIo::Create(RightOwner,
        {SvBytes("hello"), Prism::Testing::MakeTransportBytes(),
            {}}).value();
    auto* PrereadCarrier = dynamic_cast<Prism::Transport::PreviewIo*>(Wrapped.get());
    ASSERT_NE(PrereadCarrier, nullptr);
    EXPECT_EQ(PrereadCarrier->NextLayer(), RightOwner.get());
    EXPECT_EQ(Wrapped->TransportType(), Prism::IoTransport::Type::Tcp);
    // completion-handler 风格预读路径
    std::promise<Prism::IoResult> Done;
    auto CompletedFuture = Done.get_future();
    auto SecondPrereadOwner = Prism::Transport::PreviewIo::Create(RightOwner,
        {SvBytes("hi"), Prism::Testing::MakeTransportBytes(),
            {}}).value();
    auto& SecondPreread = *SecondPrereadOwner;
    std::array<std::byte, 8> IoBuffer{};
    SecondPreread.ReadSome(std::span<std::byte>(IoBuffer),
        [&](Prism::IoResult Result) { Done.set_value(Result); });
    Loop.run();
    const auto Result = CompletedFuture.get();
    EXPECT_TRUE(Result.Failure.Succeeded());
    EXPECT_EQ(Result.Bytes, 2u);
    EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(IoBuffer).first(2))), "hi");
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, SecondPrereadOwner));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, LeftOwner));
}

PRISM_PREVIEW_CORO_TEST(Snapshot, CaptureRewindReplay, RunCaptureRewindReplay)
PRISM_PREVIEW_CORO_TEST(Snapshot, CapturesDataReturnedWithError, RunCaptureDataWithError)
PRISM_PREVIEW_CORO_TEST(Snapshot, RejectsCaptureBeyondConfiguredLimit, RunRejectsCaptureBeyondConfiguredLimit)
PRISM_PREVIEW_CORO_TEST(Snapshot, ContinueAfterRewind, RunContinueAfterRewind)
PRISM_PREVIEW_CORO_TEST(Snapshot, WriteDisablesRewind, RunWriteDisablesRewind)
PRISM_PREVIEW_CORO_TEST(Snapshot, RejectsRewindAfterWrite, RunRejectsRewindAfterWrite)
PRISM_PREVIEW_CORO_TEST(Snapshot, CandidateCloseEscalationClosesUnderlyingOnceAndDrains,
    RunCandidateCloseEscalation)
PRISM_PREVIEW_CORO_TEST(Snapshot, CloseUnderlyingStartsWithoutPriorClose, RunCloseUnderlyingWithoutPriorClose)

TEST(Snapshot, CompletedCandidateCloseEscalatesAndDrains)
{
    Net::io_context Io;
    auto Inner = std::make_shared<PrefixMock>(Io.get_executor());
    auto Snapshot = Prism::Transport::ReplayIo::Create(Inner,
        {64U * 1024U, Prism::Transport::ReplayMode::Candidate, Prism::Testing::MakeTransportBytes()})
                        .value();
    ASSERT_TRUE(Snapshot->Close());
    ASSERT_EQ(Io.run_one(), 1U);
    EXPECT_EQ(Inner->CloseCalls(), 0U);
    RunCoro(Io, RunCloseUnderlyingAndDrain(std::move(Snapshot), std::move(Inner)));
}

PRISM_PREVIEW_CORO_TEST(Snapshot, CloseUnderlyingHonorsOwnedAndCommittedModes,
    RunOwnedAndCommittedCloseUnderlying)
PRISM_PREVIEW_CORO_TEST(Snapshot, RejectedInnerClosePreservesFailureWithoutChildDrain, RunInnerCloseRejection)
PRISM_PREVIEW_CORO_TEST(Snapshot, OverlappingCloseUnderlyingReturnsWouldBlock, RunOverlappingCloseUnderlying)
PRISM_PREVIEW_CORO_TEST(Snapshot, ReleaseAndRelayRequireCommittedIdleState, RunReplayReleaseAndRelayGuards)
