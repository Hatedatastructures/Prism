/** @file AdmitTest.cpp @brief 验证 Yamux 超额开流不会中断已有流。 */
#include <Prism/Protocols/Transport/Mux/Yamux/Yamux.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <vector>

#include "../Session/SessKit.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Yamux = Prism::Mux::Yamux;
    namespace Wire = Prism::Mux::Yamux::Detail;

    /**
     * @brief 写入测试帧并断言写入结果。
     * @param Peer 共享持有的对端传输。
     * @param Frame 拥有的帧字节。
     * @return 等待写入尝试与断言结束。
     */
    auto WriteFrame(std::shared_ptr<Prism::MemStream> Peer, std::vector<std::uint8_t> Frame)
        -> Net::awaitable<void>
    {
        const auto Written = co_await Peer->WriteExact(std::as_bytes(std::span(Frame)));
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Frame.size());
    }

    /**
     * @brief 读取并解析测试对端的帧头。
     * @param Peer 共享持有的对端传输。
     * @return 等待读取及解析断言结束后返回帧头；失败也会返回当前帧头值。
     */
    auto ReadHeader(std::shared_ptr<Prism::MemStream> Peer)
        -> Net::awaitable<Yamux::FrameHeader>
    {
        std::array<std::uint8_t, Yamux::FrameHdrsize> Bytes{};
        const auto Read = co_await Peer->ReadExact(std::as_writable_bytes(std::span(Bytes)));
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Bytes.size());
        Yamux::FrameHeader Header{};
        EXPECT_EQ(Wire::ParseHeader(Bytes, Header), Prism::Error::None);
        co_return Header;
    }

    auto RunAdmission(std::shared_ptr<Prism::Mux::Session<Wire::Codec>> Owner,
        std::shared_ptr<Prism::MemStream> Peer)
        -> Net::awaitable<void>
    {
        Peer->SetTimeout(std::chrono::seconds(1));
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(1));
        auto First = co_await Owner->AcceptStream();
        EXPECT_NE(First, nullptr);
        if (!First)
            co_return;
        const auto Ack = co_await ReadHeader(Peer);
        EXPECT_TRUE(Yamux::HasFlag(Ack.flag, Yamux::Flags::Ack));

        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(3));
        const auto Rejected = co_await ReadHeader(Peer);
        EXPECT_EQ(Rejected.StreamId, 3u);
        EXPECT_TRUE(Yamux::HasFlag(Rejected.flag, Yamux::Flags::Rst));
        const std::vector<std::uint8_t> Payload(Wire::Codec::ReceiveCreditBatch, 0x31);
        co_await WriteFrame(Peer, Wire::Codec::BuildData(3, Payload));
        const auto RejectedFin = Wire::BuildWinupd(Yamux::Flags::Fin, 3, 0);
        co_await WriteFrame(Peer, std::vector<std::uint8_t>(RejectedFin.begin(), RejectedFin.end()));
        co_await WriteFrame(Peer, Wire::Codec::BuildData(1, Payload));
        std::vector<std::uint8_t> Received(Payload.size());
        const auto Count = co_await First->ReadSome(Received);
        EXPECT_EQ(Count, Payload.size());
        EXPECT_EQ(Received, Payload);
        EXPECT_TRUE(Owner->IsOpen());
        const auto Credit = co_await ReadHeader(Peer);
        EXPECT_EQ(Credit.StreamId, 1u);
        EXPECT_EQ(Credit.Type, Yamux::MessageType::WindowUpdate);
        EXPECT_EQ(Credit.length, Payload.size());

        constexpr std::uint32_t RejectionCount = 1025;
        for (std::uint32_t Index = 0; Index < RejectionCount; ++Index)
        {
            const auto StreamId = 5u + Index * 2u;
            co_await WriteFrame(Peer, Wire::Codec::BuildOpen(StreamId));
            const auto Rst = co_await ReadHeader(Peer);
            EXPECT_EQ(Rst.StreamId, StreamId);
            EXPECT_TRUE(Yamux::HasFlag(Rst.flag, Yamux::Flags::Rst));
            if (Rst.StreamId != StreamId)
                co_return;
            Yamux::Flags Flag;
            if (Index % 2u == 0u)
            {
                Flag = Yamux::Flags::Fin;
            }
            else
            {
                Flag = Yamux::Flags::Rst;
            }
            const auto Terminal = Wire::BuildWinupd(Flag, StreamId, 0);
            co_await WriteFrame(Peer, std::vector<std::uint8_t>(Terminal.begin(), Terminal.end()));
        }

        co_await First->Close();
        constexpr auto NextId = 5u + RejectionCount * 2u;
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(NextId));
        auto Next = co_await Owner->AcceptStream();
        EXPECT_NE(Next, nullptr);
        if (!Next)
            co_return;
        const auto NextAck = co_await ReadHeader(Peer);
        EXPECT_EQ(NextAck.StreamId, NextId);
        EXPECT_TRUE(Yamux::HasFlag(NextAck.flag, Yamux::Flags::Ack));
        EXPECT_TRUE(Owner->IsOpen());

        Next->SetTimeout(std::chrono::seconds(1));
        const auto NextFin = Wire::BuildWinupd(Yamux::Flags::Fin, NextId, 0);
        co_await WriteFrame(Peer, std::vector<std::uint8_t>(NextFin.begin(), NextFin.end()));
        EXPECT_EQ(co_await Next->ReadSome(Received), 0u);
        EXPECT_TRUE(Next->IsPeerEof());
        co_await Next->Close();

        constexpr auto ResetId = NextId + 2u;
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(ResetId));
        auto Reset = co_await Owner->AcceptStream();
        EXPECT_NE(Reset, nullptr);
        if (!Reset)
            co_return;
        const auto ResetAck = co_await ReadHeader(Peer);
        EXPECT_EQ(ResetAck.StreamId, ResetId);
        Reset->SetTimeout(std::chrono::seconds(1));
        const auto Rst = Wire::BuildWinupd(Yamux::Flags::Rst, ResetId, 0);
        co_await WriteFrame(Peer, std::vector<std::uint8_t>(Rst.begin(), Rst.end()));
        EXPECT_EQ(co_await Reset->ReadSome(Received), 0u);
        EXPECT_TRUE(Reset->IsClosed());
        EXPECT_TRUE(Owner->IsOpen());
    }

    auto RunDataFin(std::shared_ptr<Prism::Mux::Session<Wire::Codec>> Owner,
        std::shared_ptr<Prism::MemStream> Peer)
        -> Net::awaitable<void>
    {
        Peer->SetTimeout(std::chrono::seconds(1));
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(1));
        auto Stream = co_await Owner->AcceptStream();
        EXPECT_NE(Stream, nullptr);
        if (!Stream)
            co_return;
        (void)co_await ReadHeader(Peer);
        Stream->SetTimeout(std::chrono::seconds(1));
        const std::array<std::uint8_t, 3> Payload{0x31, 0x32, 0x33};
        co_await WriteFrame(Peer, Wire::BuildData(Yamux::Flags::Fin, 1, Payload));
        std::array<std::uint8_t, 3> Received{};
        EXPECT_EQ(co_await Stream->ReadSome(Received), Payload.size());
        EXPECT_EQ(Received, Payload);
        EXPECT_EQ(co_await Stream->ReadSome(Received), 0u);
        EXPECT_TRUE(Stream->IsPeerEof());
        EXPECT_TRUE(Owner->IsOpen());
    }

    TEST(YamuxAdmission, ReceivesDataBeforeFin)
    {
        Net::io_context Io;
        auto [Raw, PeerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        Prism::Mux::SessionOptions Options;
        Options.Role = Prism::Mux::Role::Server;
        Options.Trace = Prism::Diagnose::LogContext::Empty();
        auto Owner = Prism::Mux::Session<Wire::Codec>::Create(
            std::make_shared<Prism::MemStream>(std::move(Raw)), Options);
        ASSERT_TRUE(Owner);
        Prism::Testing::MuxSession::RunJoinedCoro(Io, RunDataFin(Owner, Peer),
            [Owner, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Owner, Peer); });
    }

    TEST(YamuxAdmission, RejectsOnlyExcessStreamAndReusesSlot)
    {
        Net::io_context Io;
        auto [Raw, PeerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        Prism::Mux::SessionOptions Options;
        Options.Role = Prism::Mux::Role::Server;
        Options.MaxStreams = 1;
        Options.Trace = Prism::Diagnose::LogContext::Empty();
        auto Owner = Prism::Mux::Session<Wire::Codec>::Create(
            std::make_shared<Prism::MemStream>(std::move(Raw)), Options);
        ASSERT_TRUE(Owner);
        Prism::Testing::MuxSession::RunJoinedCoro(Io, RunAdmission(Owner, Peer),
            [Owner, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Owner, Peer); });
    }
} // namespace
