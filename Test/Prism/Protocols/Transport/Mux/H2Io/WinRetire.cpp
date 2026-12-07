/** @file WinRetire.cpp @brief 验证 H2 写窗口与连接关闭的资源生命周期。 */
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 构造增量为一的 HTTP/2 WINDOW_UPDATE 帧。
     * @param StreamId 流标识；最高位被屏蔽，零表示连接窗口。
     * @return 拥有的 13 字节帧。
     */
    [[nodiscard]] auto MakeWindowUpdate(const std::uint32_t StreamId)
        -> std::array<std::byte, 13>
    {
        return {std::byte{0}, std::byte{0}, std::byte{4}, std::byte{8}, std::byte{0},
            static_cast<std::byte>((StreamId >> 24U) & 0x7FU),
            static_cast<std::byte>((StreamId >> 16U) & 0xFFU),
            static_cast<std::byte>((StreamId >> 8U) & 0xFFU), static_cast<std::byte>(StreamId & 0xFFU),
            std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}};
    }

    TEST(H2MuxEngineRetirement, RootCloseWakesFlowControlledWriterAndRetires)
    {
        Net::io_context Io;
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Io.get_executor());
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, false);
        State->RunCompleted.store(true, std::memory_order_release);
        const auto Opened = State->Session->OpenStream({}, false);
        ASSERT_TRUE(Opened);
        const std::vector<std::byte> Window(65535, std::byte{0x41});
        ASSERT_EQ(State->Session->SubmitData(*Opened, Window, false),
            Prism::Http2::SubmitDataStatus::Accepted);

        using Result = std::expected<void, Prism::Fault::Failure>;
        std::optional<Result> Writable;
        std::exception_ptr Exception;
        Net::co_spawn(State->Strand, State->Session->AwaitWritable(*Opened, 1),
            [&](std::exception_ptr Error, Result Value)
            {
                Exception = std::move(Error);
                Writable.emplace(std::move(Value));
            });
        Net::post(State->Strand,
            [&]
            {
                EXPECT_FALSE(Writable);
                State->Close();
            });
        Io.run();
        EXPECT_FALSE(Exception);
        ASSERT_TRUE(Writable);
        ASSERT_FALSE(*Writable);
        EXPECT_EQ(Writable->error().Code, Prism::Fault::Code::ConnectionAborted);

        Io.restart();
        std::optional<Result> Drained;
        Net::co_spawn(State->Strand, State->Drain(),
            [&](std::exception_ptr Error, Result Value)
            {
                Exception = std::move(Error);
                Drained.emplace(std::move(Value));
            });
        (void)Peer->Close();
        Io.run();
        EXPECT_FALSE(Exception);
        ASSERT_TRUE(Drained);
        EXPECT_TRUE(Drained->has_value());
        EXPECT_TRUE(State->Retired.load(std::memory_order_acquire));
        EXPECT_TRUE(Raw->Activity()->IsRetired());
    }

    auto RunPartialSendWindow(Net::any_io_executor Executor)
        -> Net::awaitable<bool>
    {
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Executor);
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, false);
        State->RunCompleted.store(true, std::memory_order_release);
        const auto Opened = State->Session->OpenStream({}, false);
        if (!Opened)
            co_return false;
        const std::vector<std::byte> Used(65534, std::byte{0x41});
        if (State->Session->SubmitData(*Opened, Used, false) != Prism::Http2::SubmitDataStatus::Accepted)
            co_return false;
        std::vector<std::byte> Discard;
        while (State->Session->Collect(Discard))
            Discard.clear();

        auto Stream = std::make_shared<Prism::Mux::H2Mux::Http2Stream>(State, *Opened);
        State->Streams.emplace(*Opened, Stream);
        auto Completed =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(State->Strand, 1U);
        const std::array<std::byte, 2> Data{std::byte{0x51}, std::byte{0x52}};
        Prism::IoResult Written;
        std::exception_ptr Exception;
        bool Finished = false;
        Net::co_spawn(State->Strand, Stream->WriteSome(Data),
            [&](std::exception_ptr Error, Prism::IoResult Result)
            {
                Exception = std::move(Error);
                Written = Result;
                Finished = true;
                (void)Completed->try_send(boost::system::error_code{});
            });

        std::array<std::byte, 32> Wire{};
        const auto First = co_await Peer->ReadSome(Wire);
        const bool Partial = First.Failure.Succeeded() && First.Bytes == 10U && Wire[9] == Data[0] &&
            !Finished && State->Session->WritableBytes(*Opened) == 0U;
        const auto ConnectionUpdate = MakeWindowUpdate(0);
        const auto StreamUpdate = MakeWindowUpdate(static_cast<std::uint32_t>(*Opened));
        std::error_code Error;
        const bool Fed = State->Session->Feed(ConnectionUpdate, Error) && !Error &&
            State->Session->Feed(StreamUpdate, Error) && !Error;
        co_await Completed->async_receive(Net::use_awaitable);
        const auto Second = co_await Peer->ReadSome(Wire);
        const bool Transferred = !Exception && Written.Failure.Succeeded() && Written.Bytes == Data.size() &&
            Second.Failure.Succeeded() && Second.Bytes == 10U && Wire[9] == Data[1];
        State->Close();
        const auto Drained = co_await State->Drain();
        (void)Peer->Close();
        const auto PeerDrained = co_await Peer->Activity()->Drain();
        co_return Partial && Fed && Transferred && Drained && PeerDrained &&
            State->Retired.load(std::memory_order_acquire);
    }

    TEST(H2MuxEngineRetirement, PartialSendWindowMakesProgressBeforeUpdate)
    {
        Net::io_context Io;
        bool Passed = false;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunPartialSendWindow(Io.get_executor()),
            [&](std::exception_ptr Error, bool Result)
            {
                Exception = std::move(Error);
                Passed = Result;
            });
        Io.run();
        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Passed);
    }

    auto RunQueuedReceive(Net::any_io_executor Executor)
        -> Net::awaitable<bool>
    {
        auto [RawEndpoint, PeerEndpoint] = Prism::MakeMemoryPair(Executor);
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawEndpoint));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerEndpoint));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 2U);
        State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, false);
        State->RunCompleted.store(true, std::memory_order_release);
        const auto Opened = State->Session->OpenStream({}, false);
        if (!Opened)
            co_return false;
        auto Stream = std::make_shared<Prism::Mux::H2Mux::Http2Stream>(State, *Opened);
        State->Streams.emplace(*Opened, Stream);
        co_await Net::dispatch(State->Strand, Net::use_awaitable);
        const std::array<std::byte, 2> First{std::byte{1}, std::byte{2}};
        const std::array<std::byte, 3> Second{std::byte{3}, std::byte{4}, std::byte{5}};
        const std::array<std::byte, 2> Third{std::byte{6}, std::byte{7}};
        Stream->Push(First);
        Stream->Push(Second);
        Stream->Push(Third);
        Stream->SetRemoteClosed();
        std::array<std::byte, 4> Output{};
        const auto ReadFirst = co_await Stream->ReadSome(Output);
        const bool FirstMatches = ReadFirst.Failure.Succeeded() && ReadFirst.Bytes == 4U &&
            Output == std::array<std::byte, 4>{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const auto ReadSecond = co_await Stream->ReadSome(Output);
        const bool SecondMatches = ReadSecond.Failure.Succeeded() && ReadSecond.Bytes == 3U &&
            Output[0] == std::byte{5} && Output[1] == std::byte{6} && Output[2] == std::byte{7};
        const auto End = co_await Stream->ReadSome(Output);
        State->Close();
        const auto Drained = co_await State->Drain();
        (void)Peer->Close();
        const auto PeerDrained = co_await Peer->Activity()->Drain();
        co_return FirstMatches && SecondMatches && End.Bytes == 0U &&
            End.Failure.Code == Prism::Fault::Code::Eof && Drained && PeerDrained &&
            State->Retired.load(std::memory_order_acquire);
    }

    TEST(H2MuxEngineRetirement, QueuedReceiveCoalescesFramesAndPreservesEof)
    {
        Net::io_context Io;
        bool Passed = false;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunQueuedReceive(Io.get_executor()),
            [&](std::exception_ptr Error, bool Result)
            {
                Exception = std::move(Error);
                Passed = Result;
            });
        Io.run();
        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Passed);
    }
} // namespace
