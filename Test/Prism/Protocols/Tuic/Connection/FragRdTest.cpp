/**
 * @file FragRdTest.cpp
 * @brief TUIC 分片数据报终态边界测试。
 */
#include <gtest/gtest.h>

#include <Prism/Protocols/Tuic/Dgram.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string_view>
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

    [[nodiscard]] auto SelectAssociationHost(const bool FirstAssociation)
        -> const char *
    {
        if (FirstAssociation)
        {
            return "1.2.3.4";
        }
        return "5.6.7.8";
    }

    [[nodiscard]] auto SelectAssociationPort(const bool FirstAssociation)
        -> std::uint16_t
    {
        if (FirstAssociation)
        {
            return 80U;
        }
        return 81U;
    }

    [[nodiscard]] auto SelectFragmentPayload(
        const bool FirstAssociation,
        const bool FirstFragment)
        -> std::string_view
    {
        if (FirstAssociation)
        {
            if (FirstFragment)
            {
                return "a";
            }
            return "b";
        }
        if (FirstFragment)
        {
            return "x";
        }
        return "y";
    }

    /** @brief 同时保留两次写入的借用，直到第二次写入到达后再读取两份 wire。 */
    class PairedWriteTransport final : public Prism::IoCarrier
    {
        /** @brief 保存等待配对写入的借用缓冲和完成回调。 */
        struct PendingWrite final
        {
            /** @brief 在回调开始前由写入方保活的字节。 */
            std::span<const std::byte> Bytes;
            /** @brief 通知写入结果的回调。 */
            Completion Handler;
        };

    public:
        explicit PairedWriteTransport(Net::any_io_executor Executor)
            : IoCarrier(Executor), Executor_(std::move(Executor))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        std::vector<std::vector<std::uint8_t>> Frames;

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::IoError}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Pending_.push_back(PendingWrite{Buffer, std::move(Handler)});
            if (Pending_.size() != 2U)
            {
                return;
            }
            auto Ready = std::exchange(Pending_, std::vector<PendingWrite>{});
            for (auto& Write : Ready)
            {
                auto& Frame = Frames.emplace_back();
                for (const auto Byte : Write.Bytes)
                {
                    Frame.push_back(std::to_integer<std::uint8_t>(Byte));
                }
                PostResult(Executor_, std::move(Write.Handler), {Write.Bytes.size(), {}});
            }
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return CancelPending();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return CancelPending();
        }

    private:
        auto CancelPending()
            -> ControlResult
        {
            auto Pending = std::exchange(Pending_, std::vector<PendingWrite>{});
            for (auto& Write : Pending)
            {
                PostResult(Executor_, std::move(Write.Handler), {0, {Prism::Fault::Code::Canceled}});
            }
            return {};
        }

        Net::any_io_executor Executor_;
        std::vector<PendingWrite> Pending_;
    };

    auto MakeFragmentWire(const std::uint8_t FragmentId, std::string_view Payload)
        -> std::vector<std::uint8_t>
    {
        const auto Size = static_cast<std::uint16_t>(Payload.size());
        std::vector<std::uint8_t> Wire{
            0x05, 0x02, 0, 1, 0, 7, 3, FragmentId,
            static_cast<std::uint8_t>(Size >> 8U),
            static_cast<std::uint8_t>(Size)};
        if (FragmentId == 0U)
        {
            Wire.insert(Wire.end(), {0x01, 1, 2, 3, 4, 0, 80});
        }
        else
        {
            Wire.push_back(0xFF);
        }
        for (const auto Character : Payload)
        {
            Wire.push_back(static_cast<std::uint8_t>(Character));
        }
        return Wire;
    }

    auto MakeAssociatedFragment(const std::uint16_t AssocId, const std::uint8_t FragmentId)
        -> std::vector<std::uint8_t>
    {
        const bool FirstAssociation = AssocId == 0x1234U;
        Tuic::Message Fragment;
        Fragment.Cmd = Tuic::CmdPacket;
        Fragment.AssocId = AssocId;
        Fragment.PktId = 0xFFFFU;
        Fragment.FragTotal = 2;
        Fragment.FragId = FragmentId;
        Fragment.dst = {
            Tuic::AddressType::Ipv4,
            SelectAssociationHost(FirstAssociation),
            SelectAssociationPort(FirstAssociation)};
        if (FragmentId != 0U)
        {
            Fragment.dst.Type = Tuic::AddressType::None;
        }
        Fragment.payload =
            MakePayload(SelectFragmentPayload(FirstAssociation, FragmentId == 0U));
        return Tuic::Build(Fragment);
    }

    auto VerifyInterleavedAssociations(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({MakeAssociatedFragment(0x1234U, 0U), {}});
        Steps.push_back({MakeAssociatedFragment(0xBEEFU, 0U), {}});
        Steps.push_back({MakeAssociatedFragment(0xBEEFU, 1U), {}});
        Steps.push_back({MakeAssociatedFragment(0x1234U, 1U), {}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Udp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram First;
        Tuic::ReceivedDatagram Second;
        const auto FirstRead = co_await Dgram->AsyncReceiveFrom(First);
        const auto SecondRead = co_await Dgram->AsyncReceiveFrom(Second);
        EXPECT_TRUE(FirstRead.Succeeded());
        EXPECT_TRUE(SecondRead.Succeeded());
        EXPECT_EQ(First.AssocId, 0xBEEFU);
        EXPECT_EQ(First.Target.Host, "5.6.7.8");
        EXPECT_EQ(First.Target.Port, 81U);
        EXPECT_EQ(PayloadText(First.Payload), "xy");
        EXPECT_EQ(Second.AssocId, 0x1234U);
        EXPECT_EQ(Second.Target.Host, "1.2.3.4");
        EXPECT_EQ(Second.Target.Port, 80U);
        EXPECT_EQ(PayloadText(Second.Payload), "ab");

        Tuic::DatagramSendRequest FirstRequest{First.AssocId, First.Target, MakePayload("B")};
        Tuic::DatagramSendRequest SecondRequest{Second.AssocId, Second.Target, MakePayload("A")};
        const auto FirstSent = co_await Dgram->AsyncSendTo(std::move(FirstRequest));
        const auto SecondSent = co_await Dgram->AsyncSendTo(std::move(SecondRequest));
        EXPECT_TRUE(FirstSent.Succeeded());
        EXPECT_TRUE(SecondSent.Succeeded());
        Tuic::Message FirstReply;
        std::size_t FirstSize = 0;
        const auto FirstParse = Tuic::Parse(Upstream->Written, FirstReply, FirstSize);
        EXPECT_EQ(FirstParse, Prism::Error::None);
        EXPECT_EQ(FirstReply.AssocId, First.AssocId);
        EXPECT_EQ(FirstReply.dst.Host, First.Target.Host);
        EXPECT_EQ(PayloadText(FirstReply.payload), "B");
        EXPECT_GT(FirstSize, 0U);
        if (FirstSize <= Upstream->Written.size())
        {
            Tuic::Message SecondReply;
            std::size_t SecondSize = 0;
            const auto SecondParse = Tuic::Parse(
                std::span<const std::uint8_t>(Upstream->Written).subspan(FirstSize), SecondReply, SecondSize);
            EXPECT_EQ(SecondParse, Prism::Error::None);
            EXPECT_EQ(SecondReply.AssocId, Second.AssocId);
            EXPECT_EQ(SecondReply.dst.Host, Second.Target.Host);
            EXPECT_EQ(PayloadText(SecondReply.payload), "A");
            EXPECT_EQ(FirstSize + SecondSize, Upstream->Written.size());
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifySuspendedSendBuffers(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Upstream = std::make_shared<PairedWriteTransport>(std::move(Executor));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        const Tuic::Address Target{Tuic::AddressType::Ipv4, "1.2.3.4", 80U};
        Tuic::DatagramSendRequest FirstRequest{0x1234U, Target, MakePayload("a")};
        Tuic::DatagramSendRequest SecondRequest{0xBEEFU, Target, MakePayload("b")};
        using Net::experimental::awaitable_operators::operator&&;
        const auto [First, Second] = co_await (
            Dgram->AsyncSendTo(std::move(FirstRequest)) && Dgram->AsyncSendTo(std::move(SecondRequest)));
        EXPECT_TRUE(First.Succeeded());
        EXPECT_TRUE(Second.Succeeded());
        EXPECT_EQ(Upstream->Frames.size(), 2U);
        bool SawFirst = false;
        bool SawSecond = false;
        for (const auto& Frame : Upstream->Frames)
        {
            Tuic::Message Parsed;
            std::size_t Consumed = 0;
            EXPECT_EQ(Tuic::Parse(Frame, Parsed, Consumed), Prism::Error::None);
            EXPECT_EQ(Consumed, Frame.size());
            if (Parsed.AssocId == 0x1234U)
            {
                SawFirst = true;
                EXPECT_EQ(PayloadText(Parsed.payload), "a");
            }
            else if (Parsed.AssocId == 0xBEEFU)
            {
                SawSecond = true;
                EXPECT_EQ(PayloadText(Parsed.payload), "b");
            }
        }
        EXPECT_TRUE(SawFirst);
        EXPECT_TRUE(SawSecond);
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyLastFragmentTerminalFollowsPacket(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({MakeFragmentWire(0, "ab"), {}});
        Steps.push_back({MakeFragmentWire(1, "cd"), {}});
        Steps.push_back({
            MakeFragmentWire(2, "ef"), {Prism::Fault::Code::IoError}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Udp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;

        const auto PacketError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(PacketError.Succeeded());
        EXPECT_EQ(Packet.AssocId, 1U);
        EXPECT_EQ(Packet.Target.Port, 80);
        EXPECT_EQ(PayloadText(Packet.Payload), "abcdef");
        EXPECT_EQ(Upstream->ReadsDone, 3U);
        const auto TerminalError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(TerminalError.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Upstream->ReadsDone, 3U);
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyMiddleFragmentTerminalStopsReceive(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({MakeFragmentWire(0, "ab"), {}});
        Steps.push_back({
            MakeFragmentWire(1, "cd"), {Prism::Fault::Code::IoError}});
        Steps.push_back({MakeFragmentWire(2, "ef"), {}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Udp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;
        Packet.Target.Port = 123;
        Packet.Payload = MakePayload("x");

        const auto TerminalError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(TerminalError.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Packet.Target.Port, 123);
        EXPECT_EQ(PayloadText(Packet.Payload), "x");
        EXPECT_EQ(Upstream->ReadsDone, 2U);
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyHeartbeatTerminalBeforeNextPacket(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        Tuic::Message Packet;
        Packet.Cmd = Tuic::CmdPacket;
        Packet.AssocId = 0x1234U;
        Packet.dst = {Tuic::AddressType::Ipv4, "1.2.3.4", 80U};
        Packet.payload = MakePayload("ok");
        std::deque<ReadStep> Steps{
            {{Tuic::ProtocolVersion, Tuic::CmdHeartbeat}, {Prism::Fault::Code::Eof}},
            {Tuic::Build(Packet), {}}};
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Udp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Received;
        Received.AssocId = 0x7777U;
        Received.Payload = MakePayload("x");
        const auto Terminal = co_await Dgram->AsyncReceiveFrom(Received);
        EXPECT_EQ(Terminal.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Received.AssocId, 0x7777U);
        EXPECT_EQ(PayloadText(Received.Payload), "x");
        EXPECT_EQ(Upstream->ReadsDone, 1U);
        const auto Next = co_await Dgram->AsyncReceiveFrom(Received);
        EXPECT_TRUE(Next.Succeeded());
        EXPECT_EQ(Received.AssocId, 0x1234U);
        EXPECT_EQ(PayloadText(Received.Payload), "ok");
        EXPECT_EQ(Upstream->ReadsDone, 2U);
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

} // namespace

TEST(TuicTerminalRead, LastFragmentBytesPrecedeTerminal)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyLastFragmentTerminalFollowsPacket(IoContext.get_executor()));
}

TEST(TuicTerminalRead, MiddleFragmentTerminalStopsReceive)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyMiddleFragmentTerminalStopsReceive(IoContext.get_executor()));
}

TEST(TuicTerminalRead, InterleavedAssociationsKeepOwnedPacketsAndReplies)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyInterleavedAssociations(IoContext.get_executor()));
}

TEST(TuicTerminalRead, SuspendedSendsOwnSeparateWireBuffers)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifySuspendedSendBuffers(IoContext.get_executor()));
}

TEST(TuicTerminalRead, HeartbeatTerminalPrecedesNextDatagram)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyHeartbeatTerminalBeforeNextPacket(IoContext.get_executor()));
}

TEST(TuicTerminalRead, MaximumFragmentCountReassemblesInWireOrder)
{
    Tuic::Detail::DatagramReassembler Reassembler;
    for (int Index = 254; Index >= 0; --Index)
    {
        Tuic::Message Fragment;
        Fragment.Cmd = Tuic::CmdPacket;
        Fragment.AssocId = 9;
        Fragment.PktId = 42;
        Fragment.FragTotal = 255;
        Fragment.FragId = static_cast<std::uint8_t>(Index);
        if (Index == 0)
        {
            Fragment.dst = Tuic::Address{Tuic::AddressType::Ipv4, "127.0.0.1", 53};
        }
        else
        {
            Fragment.dst = Tuic::Address{Tuic::AddressType::None, {}, 0};
        }
        Fragment.payload.push_back(static_cast<std::uint8_t>(Index));
        const auto Result = Reassembler.Accept(Fragment);
        ASSERT_TRUE(Result);
        if (Index == 254)
        {
            const auto Duplicate = Reassembler.Accept(std::move(Fragment));
            ASSERT_TRUE(Duplicate);
            EXPECT_FALSE(Duplicate->has_value());
        }
        if (Index != 0)
        {
            EXPECT_FALSE(Result->has_value());
            continue;
        }
        ASSERT_TRUE(Result->has_value());
        const auto& Packet = **Result;
        ASSERT_EQ(Packet.payload.size(), 255U);
        EXPECT_EQ(Packet.AssocId, 9U);
        EXPECT_EQ(Packet.dst.Host, "127.0.0.1");
        for (std::size_t Offset = 0; Offset < Packet.payload.size(); ++Offset)
            EXPECT_EQ(Packet.payload[Offset], static_cast<std::uint8_t>(Offset));
    }
}

TEST(TuicTerminalRead, FragmentConflictDiscardsPendingPacket)
{
    Tuic::Detail::DatagramReassembler Reassembler;
    Tuic::Message Fragment;
    Fragment.Cmd = Tuic::CmdPacket;
    Fragment.AssocId = 10;
    Fragment.PktId = 43;
    Fragment.FragTotal = 2;
    Fragment.FragId = 1;
    Fragment.dst.Type = Tuic::AddressType::None;
    Fragment.payload = MakePayload("old");
    ASSERT_TRUE(Reassembler.Accept(Fragment));
    Fragment.payload = MakePayload("different");
    const auto Conflict = Reassembler.Accept(Fragment);
    ASSERT_FALSE(Conflict);
    EXPECT_EQ(Conflict.error(), Prism::Error::BadMessage);

    Fragment.FragId = 0;
    Fragment.dst = {Tuic::AddressType::Ipv4, "127.0.0.1", 53};
    Fragment.payload = MakePayload("new");
    ASSERT_TRUE(Reassembler.Accept(Fragment));
    Fragment.FragId = 1;
    Fragment.dst.Type = Tuic::AddressType::None;
    Fragment.payload = MakePayload("tail");
    const auto Complete = Reassembler.Accept(std::move(Fragment));
    ASSERT_TRUE(Complete);
    ASSERT_TRUE(Complete->has_value());
    EXPECT_EQ(PayloadText((**Complete).payload), "newtail");
}

TEST(TuicTerminalRead, ReassembledPayloadHonorsWireLengthLimit)
{
    Tuic::Detail::DatagramReassembler Reassembler;
    Tuic::Message Fragment;
    Fragment.Cmd = Tuic::CmdPacket;
    Fragment.FragTotal = 2;
    Fragment.dst = {Tuic::AddressType::Ipv4, "127.0.0.1", 53};
    Fragment.payload.resize(65534U, 0x41U);
    ASSERT_TRUE(Reassembler.Accept(Fragment));
    Fragment.FragId = 1;
    Fragment.dst.Type = Tuic::AddressType::None;
    Fragment.payload.assign(1U, 0x42U);
    const auto Complete = Reassembler.Accept(Fragment);
    ASSERT_TRUE(Complete);
    ASSERT_TRUE(Complete->has_value());
    ASSERT_EQ((**Complete).payload.size(), 65535U);
    EXPECT_EQ((**Complete).payload.front(), 0x41U);
    EXPECT_EQ((**Complete).payload.back(), 0x42U);

    Fragment.PktId = 1;
    Fragment.FragId = 0;
    Fragment.dst = {Tuic::AddressType::Ipv4, "127.0.0.1", 53};
    Fragment.payload.resize(65535U, 0x43U);
    ASSERT_TRUE(Reassembler.Accept(Fragment));
    Fragment.FragId = 1;
    Fragment.dst.Type = Tuic::AddressType::None;
    Fragment.payload.assign(1U, 0x44U);
    const auto Oversized = Reassembler.Accept(std::move(Fragment));
    ASSERT_FALSE(Oversized);
    EXPECT_EQ(Oversized.error(), Prism::Error::BadLength);
}
