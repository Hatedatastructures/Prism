/**
 * @file ErrorTest.cpp
 * @brief Hysteria2 datagram 错误、截断和关闭状态测试。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <TestSupport/Prism/MockTransport.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Hysteria2 = Prism::Hysteria2;
    using Prism::AsU8Span;
    using Prism::Error;
    using Prism::PrismMockTransport;

    /** @brief 运行顶层协程并保留异常。 */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context &IoContext, Awaitable Operation) -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(
            IoContext,
            std::move(Operation),
            [&Failure, &IoContext](std::exception_ptr ErrorValue)
            {
                Failure = ErrorValue;
                IoContext.stop();
            });
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief 构造 Hysteria2 datagram mock。 */
    auto MakeMock(Net::any_io_executor Executor)
        -> std::shared_ptr<PrismMockTransport>
    {
        auto Mock = std::make_shared<PrismMockTransport>(Executor);
        Mock->EofOnDrain = true;
        Mock->TransportKind = Prism::Transmission::Type::Udp;
        return Mock;
    }

    /** @brief 构造固定 IPv4 目标。 */
    auto MakeHysteria2Address() -> Hysteria2::Address
    {
        Hysteria2::Address Address{};
        Address.Type = Hysteria2::AddressType::Ipv4;
        Address.Host = "1.2.3.4";
        Address.Port = 80;
        return Address;
    }

    /** @brief 构造 Hysteria2 datagram 头。 */
    auto MakeHysteria2Head(const std::uint8_t Atyp)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Head{0x02, 0, 0, 0, 0, 0, 0, 0, 0};
        Head.push_back(Atyp);
        return Head;
    }

    [[nodiscard]] auto FormatEndpoint(const Hysteria2::Address& Destination) -> std::string
    {
        if (Destination.Type == Hysteria2::AddressType::Ipv6)
            return '[' + Destination.Host + "]:" + std::to_string(Destination.Port);
        return Destination.Host + ':' + std::to_string(Destination.Port);
    }

    struct StandardSendRequest final
    {
        const Hysteria2::Address& Destination;
        const std::string& Payload;
        std::uint32_t SessionId;
        std::uint16_t PacketId;
    };

    [[nodiscard]] auto ExpectedStandardSend(const StandardSendRequest& Request) -> std::vector<std::uint8_t>
    {
        const auto Text = FormatEndpoint(Request.Destination);
        Hysteria2::Detail::ReferenceUdpBuildInput Input{Request.SessionId, Request.PacketId, 0U, 1U, Text,
            AsU8Span(Request.Payload)};
        std::vector<std::uint8_t> Wire;
        EXPECT_TRUE(Hysteria2::Detail::BuildReferenceUdpFragment(Input, Wire));
        return Wire;
    }

    struct DgramErrorRequest final
    {
        Net::io_context &IoContext;
        std::vector<std::uint8_t> Wire;
        Error Expected;
        bool FailRead{false};
        bool FailWrite{false};
        bool Send{false};
        bool ExpectEmpty{false};
    };

    /** @brief 执行一次 datagram wire 错误场景并验证真实结果。 */
    auto RunDgramError(DgramErrorRequest Request) -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Request.IoContext.get_executor());
        Raw->ToRead = std::move(Request.Wire);
        Raw->FailNextRead = Request.FailRead;
        Raw->FailNextWrite = Request.FailWrite;
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw);
        if (Request.Send)
        {
            const std::string Payload = "x";
            const auto ErrorValue = co_await Datagram->AsyncSendTo(
                MakeHysteria2Address(), AsU8Span(Payload), 0);
            EXPECT_EQ(ErrorValue.Code, Prism::Fault::ToCode(Prism::make_error_code(Request.Expected)));
            co_return;
        }

        Hysteria2::Address Source;
        std::vector<std::uint8_t> Payload;
        std::uint32_t SessionId = 0;
        const auto ErrorValue =
            co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(ErrorValue, Request.Expected);
        if (Request.ExpectEmpty)
        {
            EXPECT_TRUE(Payload.empty());
        }
    }

    /** @brief 验证关闭后的发送与接收错误。 */
    auto RunClosedStateOperations(Net::io_context &IoContext)
        -> Net::awaitable<void>
    {
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(
            MakeMock(IoContext.get_executor()));
        const auto Close = Datagram->Close();
        EXPECT_TRUE(Close);
        const auto Activity = Datagram->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity) co_return;
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
        if (!Drained) co_return;
        const std::string Payload = "x";
        const auto SendError = co_await Datagram->AsyncSendTo(
            MakeHysteria2Address(), AsU8Span(Payload), 0);
        EXPECT_EQ(SendError.Code, Prism::Fault::Code::Canceled);
        Hysteria2::Address Source;
        std::vector<std::uint8_t> Received;
        std::uint32_t SessionId = 0;
        const auto ReceiveError =
            co_await Datagram->AsyncReceiveFrom(Source, Received, SessionId);
        EXPECT_EQ(ReceiveError, Error::Canceled);
    }

    auto VerifyNativeSendFailure(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Raw = MakeMock(std::move(Executor));
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->SetWriteError(Native);
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw);
        const std::string Payload{"native failure"};
        const auto Failure = co_await Datagram->AsyncSendTo(MakeHysteria2Address(), AsU8Span(Payload), 1);
        EXPECT_EQ(Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Failure.Native, Native);
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    auto VerifyNativeSendFailureTest() -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, VerifyNativeSendFailure(Io.get_executor()),
            [&Failure](std::exception_ptr ErrorValue) { Failure = std::move(ErrorValue); });
        Io.run();
        EXPECT_FALSE(Failure);
    }

    auto VerifyEndpointCacheSwitch(Net::io_context& IoContext) -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw, true);
        const std::array<Hysteria2::Address, 4U> Destinations{{
            {Hysteria2::AddressType::Ipv4, "1.2.3.4", 80U},
            {Hysteria2::AddressType::Ipv6, "2001:db8::1234", 443U},
            {Hysteria2::AddressType::Domain, "example.com", 53U},
            {Hysteria2::AddressType::Ipv4, "1.2.3.4", 80U},
        }};
        const std::string Payload{"endpoint-cache"};
        for (std::size_t Index = 0U; Index < Destinations.size(); ++Index)
        {
            const auto Result =
                co_await Datagram->AsyncSendTo(Destinations[Index], AsU8Span(Payload), 0x12345678U);
            EXPECT_TRUE(Result.Succeeded());
            EXPECT_EQ(Raw->Written,
                ExpectedStandardSend(StandardSendRequest{Destinations[Index], Payload, 0x12345678U,
                    static_cast<std::uint16_t>(Index)}));
            Raw->Written.clear();
        }
        const auto WritesBeforeInvalid = Raw->WritesDone;
        const Hysteria2::Address Invalid{Hysteria2::AddressType::Ipv6, "not-an-ip", 80U};
        const auto InvalidResult = co_await Datagram->AsyncSendTo(Invalid, AsU8Span(Payload), 1U);
        EXPECT_EQ(InvalidResult.Code, Prism::Fault::ToCode(Prism::make_error_code(Error::BadAddress)));
        EXPECT_EQ(Raw->WritesDone, WritesBeforeInvalid);
        EXPECT_TRUE(Raw->Written.empty());
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    TEST(Hysteria2DgramErr, SendWriteFail)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, {}, Error::IoError, false, true, true, false}));
        VerifyNativeSendFailureTest();
    }

    TEST(Hysteria2DgramErr, ReceiveHeadEof)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, {}, Error::UnexpectedEof}));
    }

    TEST(Hysteria2DgramErr, ReceiveShortHead)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, {0x02, 0, 0, 0, 0}, Error::NeedMore}));
    }

    TEST(Hysteria2DgramErr, ReceiveBadKind)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, {0x01, 0, 0, 0, 0, 0, 0, 0, 0x01},
            Error::BadMessage}));
    }

    TEST(Hysteria2DgramErr, ReceiveBadAtyp)
    {
        Net::io_context IoContext;
        auto Wire = MakeHysteria2Head(0x99);
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, std::move(Wire), Error::BadMessage}));
    }

    TEST(Hysteria2DgramErr, ReceiveDomainTruncated)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, {0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x05, 'a', 'b'},
            Error::NeedMore}));
    }

    TEST(Hysteria2DgramErr, ReceivePortEof)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, {0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 1, 2, 3, 4},
            Error::NeedMore}));
    }

    TEST(Hysteria2DgramErr, ReceivePayloadIoError)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext,
            {0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 1, 2, 3, 4, 0x00, 0x50},
            Error::IoError, true}));
    }

    TEST(Hysteria2DgramErr, ReceiveEmptyPayloadAccepted)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext,
            {0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 1, 2, 3, 4, 0x00, 0x50},
            Error::None, false, false, false, true}));
    }

    TEST(Hysteria2DgramErr, ReceiveIpv6Truncated)
    {
        Net::io_context IoContext;
        auto Wire = MakeHysteria2Head(0x03);
        Wire.insert(Wire.end(), 8, 0x21);
        RunCoroutine(IoContext, RunDgramError(DgramErrorRequest{
            IoContext, std::move(Wire), Error::NeedMore}));
    }

    TEST(Hysteria2DgramErr, ClosedStateOperations)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunClosedStateOperations(IoContext));
    }

    TEST(Hysteria2DgramErr, StandardWireRefreshesRepeatedAndAlternatingEndpoints)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, VerifyEndpointCacheSwitch(IoContext));
    }
}
