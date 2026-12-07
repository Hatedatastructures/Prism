/**
 * @file YamuxFlow.cpp
 * @brief 验证 Yamux 接收额度批量更新的边界。
 */

#include <Prism/Protocols/Transport/Mux/Yamux/Yamux.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <vector>

#include "../Session/SessKit.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Yamux = Prism::Mux::Yamux;
    namespace YamuxWire = Prism::Mux::Yamux::Detail;

    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::Testing::MuxSession::ExpectIoSuccess;
    using Prism::Testing::MuxSession::RunJoinedCoro;

    /**
     * @brief 写入一个完整 Yamux wire 帧。
     * @param Peer 按值持有的对端传输。
     * @param Frame 借用的帧字节，须保持有效且不变至协程结束。
     * @return 等待写入尝试结束，返回字节数及终态。
     */
    auto WriteFrame(std::shared_ptr<MemStream> Peer, const std::vector<std::uint8_t>& Frame)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Peer->WriteExact(std::as_bytes(std::span(Frame)));
    }

    /**
     * @brief 读取并解析一个 Yamux 帧头。
     * @param Peer 按值持有的对端传输。
     * @param Exact 为 true 时精确读取帧头，否则只读取一次。
     * @return 返回帧头；读取不足时返回默认值并记录断言失败。
     */
    auto ReadHeader(std::shared_ptr<MemStream> Peer, const bool Exact)
        -> Net::awaitable<Yamux::FrameHeader>
    {
        std::array<std::uint8_t, Yamux::FrameHdrsize> Bytes{};
        const auto Buffer = std::span<std::byte>(reinterpret_cast<std::byte*>(Bytes.data()), Bytes.size());
        Prism::IoResult Result;
        if (Exact)
        {
            Result = co_await Peer->ReadExact(Buffer);
        }
        else
        {
            Result = co_await Peer->ReadSome(Buffer);
        }
        ExpectIoSuccess(Result, Bytes.size());
        Yamux::FrameHeader Header{};
        if (Result.Bytes == Bytes.size())
        {
            EXPECT_EQ(YamuxWire::ParseHeader(Bytes, Header), Prism::Error::None);
        }
        co_return Header;
    }

    /// 消费低于批处理阈值时必须延迟归还 Yamux 流级 credit。
    auto RunBelowThreshold(Net::io_context& Ioc,
        std::shared_ptr<Prism::Mux::Session<YamuxWire::Codec>> Session, std::shared_ptr<MemStream> Peer)
        -> Net::awaitable<void>
    {
        const std::string Payload = "window-credit";
        const auto Data = YamuxWire::BuildData(Yamux::Flags::None, 1,
            std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(Payload.data()),
                Payload.size()});
        const auto OpenWrite = co_await WriteFrame(Peer, YamuxWire::Codec::BuildOpen(1));
        const auto DataWrite = co_await WriteFrame(Peer, Data);
        ExpectIoSuccess(OpenWrite, Yamux::FrameHdrsize);
        ExpectIoSuccess(DataWrite, Data.size());
        co_await Net::post(Ioc.get_executor(), Net::use_awaitable);

        auto Stream = co_await Session->AcceptStream();
        EXPECT_NE(Stream, nullptr);
        if (!Stream)
        {
            co_await Session->Close();
            co_return;
        }
        std::array<std::uint8_t, 64> Buffer{};
        EXPECT_EQ(co_await Stream->ReadSome(Buffer), Payload.size());

        const auto Ack = co_await ReadHeader(Peer, false);
        EXPECT_EQ(Ack.Type, Yamux::MessageType::WindowUpdate);
        EXPECT_TRUE(Yamux::HasFlag(Ack.flag, Yamux::Flags::Ack));
        EXPECT_EQ(Ack.StreamId, 1U);

        Peer->SetTimeout(std::chrono::milliseconds(25));
        std::array<std::uint8_t, Yamux::FrameHdrsize> UnexpectedBytes{};
        const auto Unexpected = co_await Peer->ReadSome(std::span<std::byte>(
            reinterpret_cast<std::byte*>(UnexpectedBytes.data()), UnexpectedBytes.size()));
        EXPECT_EQ(Unexpected.Bytes, 0U);
        EXPECT_EQ(Unexpected.Failure.Code, Prism::Fault::Code::Timeout);
        co_await Session->Close();
    }

    /// 累计消费达到批处理阈值时只归还一个完整 Yamux credit。
    auto RunAtThreshold(Net::io_context& Ioc, std::shared_ptr<Prism::Mux::Session<YamuxWire::Codec>> Session,
        std::shared_ptr<MemStream> Peer)
        -> Net::awaitable<void>
    {
        constexpr auto CreditBatch = YamuxWire::Codec::ReceiveCreditBatch;
        constexpr auto HalfBatch = CreditBatch / 2U;
        const std::vector<std::uint8_t> Payload(HalfBatch, 0x5A);
        const auto Data = YamuxWire::BuildData(Yamux::Flags::None, 1, Payload);
        const auto OpenWrite = co_await WriteFrame(Peer, YamuxWire::Codec::BuildOpen(1));
        const auto FirstWrite = co_await WriteFrame(Peer, Data);
        const auto SecondWrite = co_await WriteFrame(Peer, Data);
        ExpectIoSuccess(OpenWrite, Yamux::FrameHdrsize);
        ExpectIoSuccess(FirstWrite, Data.size());
        ExpectIoSuccess(SecondWrite, Data.size());
        co_await Net::post(Ioc.get_executor(), Net::use_awaitable);

        auto Stream = co_await Session->AcceptStream();
        EXPECT_NE(Stream, nullptr);
        if (!Stream)
        {
            co_await Session->Close();
            co_return;
        }
        const auto Ack = co_await ReadHeader(Peer, true);
        EXPECT_EQ(Ack.Type, Yamux::MessageType::WindowUpdate);
        EXPECT_TRUE(Yamux::HasFlag(Ack.flag, Yamux::Flags::Ack));
        EXPECT_EQ(Ack.StreamId, 1U);

        std::vector<std::uint8_t> Received(HalfBatch);
        EXPECT_EQ(co_await Stream->ReadSome(Received), HalfBatch);
        EXPECT_EQ(Received, Payload);
        EXPECT_EQ(co_await Stream->ReadSome(Received), HalfBatch);
        EXPECT_EQ(Received, Payload);

        const auto Credit = co_await ReadHeader(Peer, true);
        EXPECT_EQ(Credit.Type, Yamux::MessageType::WindowUpdate);
        EXPECT_EQ(Credit.flag, Yamux::Flags::None);
        EXPECT_EQ(Credit.StreamId, 1U);
        EXPECT_EQ(Credit.length, CreditBatch);
        Peer->SetTimeout(std::chrono::milliseconds(25));
        std::array<std::uint8_t, Yamux::FrameHdrsize> ExtraBytes{};
        const auto Extra = co_await Peer->ReadSome(
            std::span<std::byte>(reinterpret_cast<std::byte*>(ExtraBytes.data()), ExtraBytes.size()));
        EXPECT_EQ(Extra.Bytes, 0U);
        EXPECT_EQ(Extra.Failure.Code, Prism::Fault::Code::Timeout);
        co_await Session->Close();
    }

    /// 创建真实内存 carrier 上的 Yamux server session。
    auto MakeSession(Net::io_context& Ioc, std::shared_ptr<MemStream>& Peer)
        -> std::shared_ptr<Prism::Mux::Session<YamuxWire::Codec>>
    {
        auto [Raw, PeerRaw] = MakeMemoryPair(Ioc.get_executor());
        Peer = std::make_shared<MemStream>(std::move(PeerRaw));
        Prism::Mux::SessionOptions Options;
        Options.Role = Prism::Mux::Role::Server;
        Options.timeout = std::chrono::milliseconds(100);
        return Prism::Mux::Session<YamuxWire::Codec>::Create(std::make_shared<MemStream>(std::move(Raw)),
            Options);
    }

    TEST(MuxSessionYamuxFlowControl, BelowThresholdDefersWindowUpdate)
    {
        Net::io_context Ioc;
        std::shared_ptr<MemStream> Peer;
        auto Session = MakeSession(Ioc, Peer);
        ASSERT_TRUE(Session);
        RunJoinedCoro(Ioc, RunBelowThreshold(Ioc, Session, Peer),
            [Session, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Session, Peer); });
    }

    TEST(MuxSessionYamuxFlowControl, AtThresholdSendsOneBatchedWindowUpdate)
    {
        Net::io_context Ioc;
        std::shared_ptr<MemStream> Peer;
        auto Session = MakeSession(Ioc, Peer);
        ASSERT_TRUE(Session);
        RunJoinedCoro(Ioc, RunAtThreshold(Ioc, Session, Peer),
            [Session, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Session, Peer); });
    }
} // namespace
