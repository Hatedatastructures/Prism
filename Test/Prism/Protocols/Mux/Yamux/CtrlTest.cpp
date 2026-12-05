/** @file CtrlTest.cpp @brief 验证 Yamux 会话控制帧的实际行为。 */
#include <Prism/Protocols/Mux/Yamux/Yamux.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "../Mux/SessKit.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Yamux = Prism::Mux::Yamux;
    namespace Wire = Prism::Mux::Yamux::Detail;
    using Session = Prism::Mux::Session<Wire::Codec>;

    /** @brief 已编码的错误控制帧和预期读取终态。 */
    struct ErrorCase
    {
        /** @brief 待发送的完整帧头。 */
        std::array<std::uint8_t, Yamux::FrameHdrsize> Frame;
        /** @brief 预期交付给已有流的错误。 */
        Prism::Fault::Code Failure;
    };

    /**
     * @brief 写入拥有型帧并核对实际交付的字节数。
     * @param Peer 共享持有的对端。
     * @param Frame 待写帧的拥有型字节。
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
     * @brief 等待读取一个完整帧头并解析。
     * @param Peer 共享持有的对端。
     * @return 等待读取结束，返回解析出的帧头。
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

    /**
     * @brief 检查实际会话回复 Ping 并保持标识。
     * @param Owner 共享持有的待测会话。
     * @param Peer 共享持有的对端。
     * @return 等待请求、回复与断言结束。
     */
    auto RunPing(std::shared_ptr<Session> Owner, std::shared_ptr<Prism::MemStream> Peer)
        -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, Yamux::FrameHdrsize> Ping{
            0U, 2U, 0U, 1U, 0U, 0U, 0U, 0U, 0x12U, 0x34U, 0x56U, 0x78U};
        const std::array<std::uint8_t, Yamux::FrameHdrsize> Expected{
            0U, 2U, 0U, 2U, 0U, 0U, 0U, 0U, 0x12U, 0x34U, 0x56U, 0x78U};
        co_await WriteFrame(Peer, std::vector<std::uint8_t>(Ping.begin(), Ping.end()));
        std::array<std::uint8_t, Yamux::FrameHdrsize> Reply{};
        const auto Read = co_await Peer->ReadExact(std::as_writable_bytes(std::span(Reply)));
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Reply.size());
        EXPECT_EQ(Reply, Expected);

        co_await WriteFrame(Peer, std::vector<std::uint8_t>(Expected.begin(), Expected.end()));
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(1U));
        const auto Stream = co_await Owner->AcceptStream();
        EXPECT_NE(Stream, nullptr);
        const auto OpenAck = co_await ReadHeader(Peer);
        EXPECT_EQ(OpenAck.Type, Yamux::MessageType::WindowUpdate);
        EXPECT_EQ(OpenAck.flag, Yamux::Flags::Ack);
        EXPECT_EQ(OpenAck.StreamId, 1U);
    }

    /**
     * @brief 以已有流的数据到达作为 GOAWAY 已处理的屏障。
     * @param Owner 共享持有的待测会话。
     * @param Peer 共享持有的对端。
     * @return 等待数据交付与新流断言结束。
     */
    auto RunGoaway(std::shared_ptr<Session> Owner, std::shared_ptr<Prism::MemStream> Peer)
        -> Net::awaitable<void>
    {
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(1U));
        auto Existing = co_await Owner->AcceptStream();
        EXPECT_NE(Existing, nullptr);
        if (!Existing)
            co_return;
        const auto Ack = co_await ReadHeader(Peer);
        EXPECT_TRUE(Yamux::HasFlag(Ack.flag, Yamux::Flags::Ack));
        EXPECT_EQ(Ack.StreamId, 1U);

        const std::array<std::uint8_t, Yamux::FrameHdrsize> Goaway{
            0U, 3U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
        co_await WriteFrame(Peer, std::vector<std::uint8_t>(Goaway.begin(), Goaway.end()));
        const std::array<std::uint8_t, 3> Payload{0x31U, 0x32U, 0x33U};
        co_await WriteFrame(Peer, Wire::Codec::BuildData(1U, Payload));
        std::array<std::uint8_t, 3> Received{};
        EXPECT_EQ(co_await Existing->ReadSome(Received), Payload.size());
        EXPECT_EQ(Received, Payload);

        const auto NewStream = co_await Owner->OpenStream();
        EXPECT_EQ(NewStream, nullptr);
        EXPECT_TRUE(Owner->IsOpen());
    }

    /**
     * @brief 检查错误控制帧关闭会话并向已有流交付首因。
     * @param Owner 共享持有的待测会话。
     * @param Peer 共享持有的对端。
     * @param Case 待发送帧及预期的错误种类。
     * @return 等待流读取结束与终态断言。
     */
    auto RunErrorControl(std::shared_ptr<Session> Owner, std::shared_ptr<Prism::MemStream> Peer,
                         const ErrorCase Case)
        -> Net::awaitable<void>
    {
        co_await WriteFrame(Peer, Wire::Codec::BuildOpen(1U));
        auto Existing = co_await Owner->AcceptStream();
        EXPECT_NE(Existing, nullptr);
        if (!Existing)
            co_return;
        (void)co_await ReadHeader(Peer);
        Existing->SetTimeout(std::chrono::seconds(2));

        co_await WriteFrame(Peer, std::vector<std::uint8_t>(Case.Frame.begin(), Case.Frame.end()));
        std::array<std::uint8_t, 1> Received{};
        EXPECT_EQ(co_await Existing->ReadSome(Received), 0U);
        const auto Failure = Existing->PeerFailure();
        EXPECT_TRUE(Failure.has_value());
        if (Failure)
        {
            EXPECT_EQ(Failure->Code, Case.Failure);
        }
        EXPECT_FALSE(Owner->IsOpen());
    }

    /**
     * @brief 构造会话并验证指定错误控制帧的收尾。
     * @param Case 待发送帧及预期的错误种类。
     */
    auto VerifyErrorControl(const ErrorCase Case)
        -> void
    {
        Net::io_context Io;
        auto [Raw, PeerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        Peer->SetTimeout(std::chrono::seconds(2));
        Prism::Mux::SessOpts Options;
        Options.Role = Prism::Mux::Role::Server;
        auto Owner = Session::Create(std::make_shared<Prism::MemStream>(std::move(Raw)), Options);
        ASSERT_TRUE(Owner);
        Prism::Testing::MuxSession::RunJoinedCoro(Io, RunErrorControl(Owner, Peer, Case),
            [Owner, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Owner, Peer); });
    }

    /**
     * @brief 检查回复超过写入预算时会话明确关闭。
     * @param Owner 共享持有的待测会话。
     * @param Peer 共享持有的对端。
     * @return 等待对端观察关闭并完成断言。
     */
    auto RunRejectedReply(std::shared_ptr<Session> Owner, std::shared_ptr<Prism::MemStream> Peer)
        -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, Yamux::FrameHdrsize> Ping{
            0U, 2U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U};
        co_await WriteFrame(Peer, std::vector<std::uint8_t>(Ping.begin(), Ping.end()));
        std::array<std::byte, 1> Received{};
        const auto Read = co_await Peer->ReadSome(Received);
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_TRUE(Read.Failure.Failed());
        EXPECT_FALSE(Owner->IsOpen());
    }

    TEST(YamuxControl, PingRequestGetsMatchingAck)
    {
        Net::io_context Io;
        auto [Raw, PeerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        Peer->SetTimeout(std::chrono::seconds(2));
        Prism::Mux::SessOpts Options;
        Options.Role = Prism::Mux::Role::Server;
        auto Owner = Session::Create(std::make_shared<Prism::MemStream>(std::move(Raw)), Options);
        ASSERT_TRUE(Owner);
        Prism::Testing::MuxSession::RunJoinedCoro(Io, RunPing(Owner, Peer),
            [Owner, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Owner, Peer); });
    }

    TEST(YamuxControl, NormalGoawayKeepsExistingStreamButStopsNewLocalStreams)
    {
        Net::io_context Io;
        auto [Raw, PeerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        Peer->SetTimeout(std::chrono::seconds(2));
        Prism::Mux::SessOpts Options;
        Options.Role = Prism::Mux::Role::Server;
        auto Owner = Session::Create(std::make_shared<Prism::MemStream>(std::move(Raw)), Options);
        ASSERT_TRUE(Owner);
        Prism::Testing::MuxSession::RunJoinedCoro(Io, RunGoaway(Owner, Peer),
            [Owner, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Owner, Peer); });
    }

    TEST(YamuxControl, ProtocolErrorGoawayReachesExistingStream)
    {
        VerifyErrorControl({{0U, 3U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U},
                            Prism::Fault::Code::ProtocolError});
    }

    TEST(YamuxControl, InternalErrorGoawayReachesExistingStream)
    {
        VerifyErrorControl({{0U, 3U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U},
                            Prism::Fault::Code::ConnectionAborted});
    }

    TEST(YamuxControl, PingOnNonzeroStreamIsProtocolError)
    {
        VerifyErrorControl({{0U, 2U, 0U, 1U, 0U, 0U, 0U, 1U, 0U, 0U, 0U, 7U},
                            Prism::Fault::Code::ProtocolError});
    }

    TEST(YamuxControl, ReplyExceedingWriteBudgetClosesSession)
    {
        Net::io_context Io;
        auto [Raw, PeerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerRaw));
        Peer->SetTimeout(std::chrono::seconds(2));
        Prism::Mux::SessOpts Options;
        Options.Role = Prism::Mux::Role::Server;
        Options.MaxPendingWriteBytes = Yamux::FrameHdrsize - 1U;
        auto Owner = Session::Create(std::make_shared<Prism::MemStream>(std::move(Raw)), Options);
        ASSERT_TRUE(Owner);
        Prism::Testing::MuxSession::RunJoinedCoro(Io, RunRejectedReply(Owner, Peer),
            [Owner, Peer] { return Prism::Testing::MuxSession::CloseSessionAndPeer(Owner, Peer); });
    }
} // namespace
