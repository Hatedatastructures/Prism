/**
 * @file ConEndTest.cpp
 * @brief TUIC Connect 与 packet frame 读终态测试。
 */
#include <gtest/gtest.h>

#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Connection/Conn.hpp>

#include <array>
#include <cstdint>
#include <deque>
#include <iterator>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "TermRead.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Tuic = Prism::Tuic;
    namespace Terminal = Prism::Test::TuicTerminalRead;
    using Terminal::CloseAndDrain;
    using Terminal::DrainActivity;
    using Terminal::ReadStep;
    using Terminal::RunCoroutine;
    using Terminal::ScriptedTransport;

    [[nodiscard]] auto MakePayload(const std::string_view Text)
        -> Tuic::DatagramPayload
    {
        const auto* Data = reinterpret_cast<const std::uint8_t*>(Text.data());
        return {Data, Data + Text.size()};
    }

    [[nodiscard]] auto PayloadText(const Tuic::DatagramPayload& Payload)
        -> std::string_view
    {
        return {reinterpret_cast<const char*>(Payload.data()), Payload.size()};
    }

    auto MakeConnPacketSteps(Prism::Fault::Failure FinalFailure)
        -> std::deque<ReadStep>
    {
        return {
            {{0x05, 0x02}, {}},
            {{0, 1, 0, 1, 1, 0, 0, 3}, {}},
            {{0x01}, {}},
            {{1, 2, 3, 4}, {}},
            {{0, 80}, {}},
            {{'a', 'b', 'c'}, FinalFailure}};
    }

    auto MakeRecoveryConnPacketSteps()
        -> std::deque<ReadStep>
    {
        return {
            {{0x05, 0x02}, {}},
            {{0, 2, 0, 2, 1, 0, 0, 3}, {}},
            {{0x01}, {}},
            {{5, 6, 7, 8}, {}},
            {{0, 81}, {}},
            {{'d', 'e', 'f'}, {}}};
    }

    auto MakeAssociatedPacketSteps()
        -> std::deque<ReadStep>
    {
        Tuic::Message Connect;
        Connect.Cmd = Tuic::CmdConnect;
        Connect.dst = {
            Tuic::AddressType::Ipv4,
            "203.0.113.7",
            443};

        Tuic::Message Packet;
        Packet.Cmd = Tuic::CmdPacket;
        Packet.AssocId = 0xCAFEU;
        Packet.PktId = 37U;
        Packet.dst = {
            Tuic::AddressType::Ipv4,
            "198.51.100.53",
            53};
        Packet.payload = MakePayload("query");

        auto First = Tuic::Build(Packet);
        Packet.AssocId = 0x1234U;
        Packet.PktId = 38U;
        Packet.payload = MakePayload("other");
        return {
            {Tuic::Build(Connect), {}},
            {std::move(First), {}},
            {Tuic::Build(Packet), {}}};
    }

    auto MakeConnFragment(std::uint16_t Association, std::uint8_t FragmentId,
        std::string Payload)
        -> std::vector<std::uint8_t>
    {
        Tuic::Message Fragment;
        Fragment.Cmd = Tuic::CmdPacket;
        Fragment.AssocId = Association;
        Fragment.PktId = 7U;
        Fragment.FragTotal = 2U;
        Fragment.FragId = FragmentId;
        auto AddressType = Tuic::AddressType::None;
        if (FragmentId == 0U)
        {
            AddressType = Tuic::AddressType::Ipv4;
        }
        Fragment.dst = {AddressType, "198.51.100.53", 53U};
        Fragment.payload = MakePayload(Payload);
        return Tuic::Build(Fragment);
    }

    auto VerifyConnInterleavedFragments(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        Tuic::Message Connect;
        Connect.Cmd = Tuic::CmdConnect;
        Connect.dst = {Tuic::AddressType::Ipv4, "203.0.113.7", 443U};
        std::deque<ReadStep> Steps{
            {Tuic::Build(Connect), {}},
            {MakeConnFragment(1U, 0U, "a"), {}},
            {MakeConnFragment(2U, 1U, "y"), {}},
            {MakeConnFragment(2U, 0U, "x"), {}},
            {MakeConnFragment(1U, 1U, "b"), {}}};
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Server = std::make_shared<Tuic::Conn<>>(
            Upstream, std::array<std::uint8_t, Tuic::UuidLen>{});
        Server->MarkAuthenticated();
        const auto [HandshakeError, Request] = co_await Server->ReadHandshake();
        EXPECT_EQ(HandshakeError, Prism::Error::None);
        EXPECT_EQ(Request.Cmd, Tuic::CmdConnect);

        Tuic::ReceivedDatagram First;
        Tuic::ReceivedDatagram Second;
        EXPECT_EQ(co_await Server->AsyncReceiveDatagram(First), Prism::Error::None);
        EXPECT_EQ(co_await Server->AsyncReceiveDatagram(Second), Prism::Error::None);
        EXPECT_EQ(First.AssocId, 2U);
        EXPECT_EQ(First.Target.Host, "198.51.100.53");
        EXPECT_EQ(PayloadText(First.Payload), "xy");
        EXPECT_EQ(Second.AssocId, 1U);
        EXPECT_EQ(Second.Target.Port, 53U);
        EXPECT_EQ(PayloadText(Second.Payload), "ab");
        EXPECT_TRUE(co_await CloseAndDrain(*Server));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyConnPacketReplyPreservesAssociationId(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor),
            Prism::IoCarrier::Type::Tcp,
            MakeAssociatedPacketSteps());
        auto Server = std::make_shared<Tuic::Conn<>>(
            Upstream, std::array<std::uint8_t, Tuic::UuidLen>{});
        Server->MarkAuthenticated();

        const auto [HandshakeError, Connect] = co_await Server->ReadHandshake();
        EXPECT_EQ(HandshakeError, Prism::Error::None);
        EXPECT_EQ(Connect.dst.Host, "203.0.113.7");

        Tuic::ReceivedDatagram Received;
        const auto ReceiveError = co_await Server->AsyncReceiveDatagram(Received);
        EXPECT_EQ(ReceiveError, Prism::Error::None);
        EXPECT_EQ(Received.AssocId, 0xCAFEU);
        EXPECT_EQ(Received.Target.Host, "198.51.100.53");
        EXPECT_EQ(PayloadText(Received.Payload), "query");

        Tuic::ReceivedDatagram Other;
        EXPECT_EQ(co_await Server->AsyncReceiveDatagram(Other), Prism::Error::None);
        EXPECT_EQ(Other.AssocId, 0x1234U);
        EXPECT_EQ(PayloadText(Other.Payload), "other");

        const Tuic::Address ReplySource{
            Tuic::AddressType::Ipv4,
            "192.0.2.53",
            5353};
        Tuic::DatagramSendRequest ReplyRequest{
            Received.AssocId, ReplySource, MakePayload("reply")};
        const auto SendError = co_await Server->AsyncSendDatagram(std::move(ReplyRequest));
        EXPECT_EQ(SendError, Prism::Error::None);
        EXPECT_FALSE(Upstream->Written.empty());

        Tuic::Message Reply;
        std::size_t Consumed = 0;
        if (!Upstream->Written.empty())
        {
            EXPECT_EQ(Tuic::Parse(Upstream->Written, Reply, Consumed), Prism::Error::None);
        }
        EXPECT_EQ(Consumed, Upstream->Written.size());
        EXPECT_EQ(Reply.Cmd, Tuic::CmdPacket);
        EXPECT_EQ(Reply.AssocId, 0xCAFEU);
        EXPECT_EQ(Reply.dst.Host, ReplySource.Host);
        EXPECT_EQ(PayloadText(Reply.payload), "reply");

        EXPECT_TRUE(co_await CloseAndDrain(*Server));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyConnFrameBeforeEof(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor),
            Prism::IoCarrier::Type::Tcp,
            MakeConnPacketSteps({Prism::Fault::Code::Eof}));
        auto Connection = std::make_shared<Tuic::Conn<>>(
            Upstream, std::array<std::uint8_t, Tuic::UuidLen>{});
        Tuic::Address Target{};
        Target.Type = Tuic::AddressType::Ipv4;
        Target.Host = "127.0.0.1";
        Target.Port = 443;
        Connection->MarkAuthenticated();
        EXPECT_EQ(
            co_await Connection->WriteHandshake(Target), Prism::Error::None);

        Tuic::ReceivedDatagram Received;
        const auto PacketError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(PacketError, Prism::Error::None);
        EXPECT_EQ(Received.Target.Port, 80);
        EXPECT_EQ(PayloadText(Received.Payload), "abc");
        const auto ReadsAfterPacket = Upstream->ReadsDone;
        EXPECT_EQ(ReadsAfterPacket, 6U);

        const auto TerminalError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(TerminalError, Prism::Error::UnexpectedEof);
        EXPECT_EQ(Upstream->ReadsDone, ReadsAfterPacket);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyConnTerminalConsumedOnce(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Steps = MakeConnPacketSteps({Prism::Fault::Code::IoError});
        auto RecoverySteps = MakeRecoveryConnPacketSteps();
        Steps.insert(
            Steps.end(),
            std::make_move_iterator(RecoverySteps.begin()),
            std::make_move_iterator(RecoverySteps.end()));
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Connection = std::make_shared<Tuic::Conn<>>(
            Upstream, std::array<std::uint8_t, Tuic::UuidLen>{});
        Tuic::Address Target{};
        Target.Type = Tuic::AddressType::Ipv4;
        Target.Host = "127.0.0.1";
        Target.Port = 443;
        Connection->MarkAuthenticated();
        EXPECT_EQ(
            co_await Connection->WriteHandshake(Target), Prism::Error::None);

        Tuic::ReceivedDatagram Received;
        const auto PacketError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(PacketError, Prism::Error::None);
        EXPECT_EQ(PayloadText(Received.Payload), "abc");
        const auto TerminalError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(TerminalError, Prism::Error::IoError);
        EXPECT_EQ(Upstream->ReadsDone, 6U);
        const auto NextPacketError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(NextPacketError, Prism::Error::IoError);
        EXPECT_EQ(Upstream->ReadsDone, 6U);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyConnFieldCancelIsSticky(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({{0x05, 0x02}, {}});
        Steps.push_back({{0, 1, 0, 1, 1, 0, 0, 1}, {}});
        Steps.push_back({{}, {Prism::Fault::Code::Canceled}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Connection = std::make_shared<Tuic::Conn<>>(
            Upstream, std::array<std::uint8_t, Tuic::UuidLen>{});
        Connection->MarkAuthenticated();
        Tuic::Address Target{};
        Target.Type = Tuic::AddressType::Ipv4;
        Target.Host = "127.0.0.1";
        Target.Port = 443;
        EXPECT_EQ(co_await Connection->WriteHandshake(Target), Prism::Error::None);

        Tuic::ReceivedDatagram Received;
        const auto FirstError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(FirstError, Prism::Error::Canceled);
        EXPECT_EQ(Upstream->ReadsDone, 3U);

        const auto RetryError = co_await Connection->AsyncReceiveDatagram(Received);
        EXPECT_EQ(RetryError, Prism::Error::Canceled);
        EXPECT_EQ(Upstream->ReadsDone, 3U);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyConnCompleteHandshakeTerminalIsSticky(
        Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto Native = std::make_error_code(std::errc::connection_reset);
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::IoError, Native};
        std::deque<ReadStep> Steps;
        Steps.push_back({{0x05, 0x01}, {}});
        Steps.push_back({{0x01}, {}});
        Steps.push_back({{1, 2, 3, 4}, {}});
        Steps.push_back({{0, 80}, Terminal});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Connection = std::make_shared<Tuic::Conn<>>(
            Upstream, std::array<std::uint8_t, Tuic::UuidLen>{});
        Connection->MarkAuthenticated();

        const auto [HandshakeError, Request] = co_await Connection->ReadHandshake();
        EXPECT_EQ(HandshakeError, Prism::Error::None);
        EXPECT_EQ(Request.Cmd, Tuic::CmdConnect);
        EXPECT_EQ(Request.dst.Port, 80U);
        EXPECT_EQ(Upstream->ReadsDone, 4U);

        std::array<std::byte, 1> Buffer{};
        const auto FirstRead = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(FirstRead.Bytes, 0U);
        EXPECT_EQ(FirstRead.Failure.Code, Terminal.Code);
        EXPECT_EQ(FirstRead.Failure.Native, Terminal.Native);
        EXPECT_EQ(Upstream->ReadsDone, 4U);

        const auto RetryRead = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(RetryRead.Bytes, 0U);
        EXPECT_EQ(RetryRead.Failure.Code, Terminal.Code);
        EXPECT_EQ(RetryRead.Failure.Native, Terminal.Native);
        EXPECT_EQ(Upstream->ReadsDone, 4U);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

} // namespace

TEST(TuicTerminalRead, ConnFrameBytesPrecedeEof)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyConnFrameBeforeEof(IoContext.get_executor()));
}

TEST(TuicTerminalRead, ConnPendingTerminalIsConsumedOnce)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyConnTerminalConsumedOnce(IoContext.get_executor()));
}

TEST(TuicTerminalRead, ConnFieldCancelIsStickyAcrossPublicRetry)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyConnFieldCancelIsSticky(IoContext.get_executor()));
}

TEST(TuicTerminalRead, ConnHandshakeTerminalIsStickyForRawReads)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyConnCompleteHandshakeTerminalIsSticky(IoContext.get_executor()));
}

TEST(TuicTerminalRead, ConnPacketReplyPreservesAssociationId)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyConnPacketReplyPreservesAssociationId(IoContext.get_executor()));
}

TEST(TuicTerminalRead, ConnReassemblesInterleavedAssociations)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyConnInterleavedFragments(IoContext.get_executor()));
}
