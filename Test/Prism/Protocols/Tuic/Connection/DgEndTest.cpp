/**
 * @file DgEndTest.cpp
 * @brief TUIC 数据报帧读终态与完整字节优先级测试。
 */
#include <gtest/gtest.h>

#include <Prism/Protocols/Tuic/Dgram.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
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

    auto MakePacketWire()
        -> std::vector<std::uint8_t>
    {
        return {0x05, 0x02, 0, 1, 0, 1, 1, 0, 0, 3,
                0x01, 1, 2, 3, 4, 0, 80, 'a', 'b', 'c'};
    }

    auto MakeStreamPacketSteps(Prism::Fault::Failure FinalFailure)
        -> std::deque<ReadStep>
    {
        return {
            {{0x05, 0x02, 0, 1, 0, 1, 1, 0, 0, 3}, {}},
            {{0x01}, {}},
            {{1, 2, 3, 4}, {}},
            {{0, 80}, {}},
            {{'a', 'b', 'c'}, FinalFailure}};
    }

    auto MakeRecoveryPacketWire()
        -> std::vector<std::uint8_t>
    {
        return {0x05, 0x02, 0, 2, 0, 2, 1, 0, 0, 3,
                0x01, 5, 6, 7, 8, 0, 81, 'd', 'e', 'f'};
    }

    auto VerifyDatagramBeforeIoError(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({MakePacketWire(), {Prism::Fault::Code::IoError}});
        Steps.push_back({MakeRecoveryPacketWire(), {}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Udp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;

        const auto PacketError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(PacketError.Succeeded());
        EXPECT_EQ(Packet.AssocId, 1U);
        EXPECT_EQ(Packet.Target.Port, 80);
        EXPECT_EQ(PayloadText(Packet.Payload), "abc");
        EXPECT_EQ(Upstream->ReadsDone, 1U);

        const auto TerminalError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(TerminalError.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Upstream->ReadsDone, 1U);

        const auto NextPacketError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(NextPacketError.Succeeded());
        EXPECT_EQ(Packet.AssocId, 2U);
        EXPECT_EQ(Packet.Target.Port, 81);
        EXPECT_EQ(PayloadText(Packet.Payload), "def");
        EXPECT_EQ(Upstream->ReadsDone, 2U);
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyDatagramBeforeNativeError(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto Native = std::make_error_code(std::errc::connection_reset);
        std::deque<ReadStep> Steps;
        Steps.push_back({MakePacketWire(), {Prism::Fault::Code::IoError, Native}});
        Steps.push_back({MakeRecoveryPacketWire(), {}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Udp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;
        const auto Read = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(Read.Succeeded());
        EXPECT_EQ(Packet.AssocId, 1U);
        EXPECT_EQ(PayloadText(Packet.Payload), "abc");
        const auto Terminal = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(Terminal.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Terminal.Native, Native);
        EXPECT_EQ(Upstream->ReadsDone, 1U);
        EXPECT_EQ(Packet.AssocId, 1U);
        const auto Recovered = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(Recovered.Succeeded());
        EXPECT_EQ(Packet.AssocId, 2U);
        EXPECT_EQ(Upstream->ReadsDone, 2U);
        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyStreamDatagramBeforeEof(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor),
            Prism::IoCarrier::Type::Tcp,
            MakeStreamPacketSteps({Prism::Fault::Code::Eof}));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;

        const auto PacketError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(PacketError.Succeeded());
        EXPECT_EQ(Packet.Target.Port, 80);
        EXPECT_EQ(PayloadText(Packet.Payload), "abc");
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        const auto TerminalError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(TerminalError.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        const auto RetryError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(RetryError.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyMaximumStreamPayloadBeforeEof(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        constexpr std::size_t PayloadSize = 0xFFFFU;
        std::vector<std::uint8_t> Payload(PayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::uint8_t>((Index * 37U + Index / 251U) & 0xFFU);
        }
        const auto ExpectedPayload = Payload;

        std::deque<ReadStep> Steps;
        Steps.push_back({{0x05, 0x02, 0, 1, 0, 1, 1, 0, static_cast<std::uint8_t>(PayloadSize >> 8U),
                             static_cast<std::uint8_t>(PayloadSize & 0xFFU)},
            {}});
        Steps.push_back({{0x01}, {}});
        Steps.push_back({{1, 2, 3, 4}, {}});
        Steps.push_back({{0, 80}, {}});
        Steps.push_back({std::move(Payload), {Prism::Fault::Code::Eof}});

        auto Upstream = std::make_shared<ScriptedTransport>(std::move(Executor),
            Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;

        const auto PacketError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(PacketError.Succeeded());
        EXPECT_EQ(Packet.Target.Port, 80U);
        EXPECT_EQ(Packet.Payload.size(), ExpectedPayload.size());
        EXPECT_TRUE(std::equal(
            Packet.Payload.begin(), Packet.Payload.end(), ExpectedPayload.begin(), ExpectedPayload.end()));
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        const auto TerminalError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(TerminalError.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyStreamHeaderTerminal(
        Net::any_io_executor Executor,
        Prism::Fault::Failure Terminal,
        const Prism::Fault::Code ExpectedError)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({
            {0x05, 0x02, 0, 1, 0, 1, 1, 0, 0, 3}, Terminal});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;
        Packet.Target.Port = 123;
        Packet.Payload = MakePayload("x");

        const auto FirstError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(FirstError.Code, ExpectedError);
        EXPECT_EQ(FirstError.Native, Terminal.Native);
        EXPECT_EQ(Packet.Target.Port, 123);
        EXPECT_EQ(PayloadText(Packet.Payload), "x");
        EXPECT_EQ(Upstream->ReadsDone, 1U);

        const auto RetryError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(RetryError.Code, ExpectedError);
        EXPECT_EQ(RetryError.Native, Terminal.Native);
        EXPECT_EQ(Upstream->ReadsDone, 1U);

        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyMalformedStreamHeaderBeforeEof(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        std::deque<ReadStep> Steps;
        Steps.push_back({
            {0x04, 0x02, 0, 1, 0, 1, 1, 0, 0, 3},
            {Prism::Fault::Code::Eof}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;
        Packet.Target.Port = 123;
        Packet.Payload = MakePayload("x");

        const auto ParseError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(ParseError.Native,
            static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BadMessage)));
        EXPECT_EQ(Packet.Target.Port, 123U);
        EXPECT_EQ(PayloadText(Packet.Payload), "x");
        EXPECT_EQ(Upstream->ReadsDone, 1U);

        const auto TerminalError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(TerminalError.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Upstream->ReadsDone, 1U);

        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

    auto VerifyStreamPartialPayloadReset(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Steps = MakeStreamPacketSteps({});
        Steps.back() = {{'a'}, {
            Prism::Fault::Code::IoError,
            std::make_error_code(std::errc::connection_reset)}};
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        auto Dgram = std::make_shared<Tuic::Dgram<>>(Upstream);
        Tuic::ReceivedDatagram Packet;
        Packet.Target.Port = 123;
        Packet.Payload = MakePayload("x");

        const auto FirstError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(FirstError.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(FirstError.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Packet.Target.Port, 123);
        EXPECT_EQ(PayloadText(Packet.Payload), "x");
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        const auto RetryError = co_await Dgram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(RetryError.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(RetryError.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Upstream->ReadsDone, 5U);

        EXPECT_TRUE(co_await CloseAndDrain(*Dgram));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
    }

} // namespace

TEST(TuicTerminalRead, DatagramBytesPrecedeIoError)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyDatagramBeforeIoError(IoContext.get_executor()));
}

TEST(TuicTerminalRead, DatagramBytesPrecedeNativeError)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyDatagramBeforeNativeError(IoContext.get_executor()));
}

TEST(TuicTerminalRead, StreamFrameBytesPrecedeEof)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyStreamDatagramBeforeEof(IoContext.get_executor()));
}

TEST(TuicTerminalRead, MaximumStreamPayloadBytesPrecedeEof)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyMaximumStreamPayloadBeforeEof(IoContext.get_executor()));
}

TEST(TuicTerminalRead, CompleteStreamHeaderEofIsSticky)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyStreamHeaderTerminal(
            IoContext.get_executor(),
            {Prism::Fault::Code::Eof},
            Prism::Fault::Code::Eof));
}

TEST(TuicTerminalRead, CompleteStreamHeaderResetIsSticky)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyStreamHeaderTerminal(
            IoContext.get_executor(),
            {Prism::Fault::Code::IoError,
             std::make_error_code(std::errc::connection_reset)},
            Prism::Fault::Code::IoError));
}

TEST(TuicTerminalRead, CompleteMalformedStreamHeaderPrecedesEof)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyMalformedStreamHeaderBeforeEof(IoContext.get_executor()));
}

TEST(TuicTerminalRead, PartialStreamPayloadResetIsSticky)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyStreamPartialPayloadReset(IoContext.get_executor()));
}
