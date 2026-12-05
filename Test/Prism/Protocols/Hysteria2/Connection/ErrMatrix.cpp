/**
 * @file ErrMatrix.cpp
 * @brief Hysteria2 连接握手及数据报错误路径测试。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <gtest/gtest.h>

#include "ConnIo.hpp"

namespace
{
    namespace Hysteria2 = Prism::Hysteria2;

    /**
     * @brief 运行测试协程并传播其异常。
     * @tparam Awaitable 测试协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值移交的测试协程。
     * @note 主协程完成即停止本次事件循环，可能留下尚未执行的回调。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context &IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
                      [&](std::exception_ptr ExceptionPointer)
                      {
                          Exception = ExceptionPointer;
                          IoContext.stop();
                      });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 请求关闭测试载体并检查其 I/O 活动排空结果。
     * @param Carrier 借用的测试载体，须在协程完成前保持有效。
     * @return 关闭请求和可用活动的排空结果检查结束后完成。
     */
    auto CloseAndDrain(Prism::IoCarrier &Carrier)
        -> Net::awaitable<void>
    {
        const auto Closed = Carrier.Close();
        EXPECT_TRUE(Closed);
        const auto Activity = Carrier.Activity();
        EXPECT_TRUE(Activity != nullptr);
        if (Activity)
        {
            const auto Drained = co_await Activity->Drain();
            EXPECT_TRUE(Drained);
        }
    }

    /**
     * @brief 检查底层测试载体的 I/O 活动排空结果。
     * @param Carrier 借用的测试载体，须在协程完成前保持有效。
     * @return 可用活动的排空结果检查结束后完成。
     */
    auto DrainActivity(Prism::IoCarrier &Carrier)
        -> Net::awaitable<void>
    {
        const auto Activity = Carrier.Activity();
        EXPECT_TRUE(Activity != nullptr);
        if (Activity)
        {
            const auto Drained = co_await Activity->Drain();
            EXPECT_TRUE(Drained);
        }
    }

    /// 构造 hysteria2 目标地址
    auto MakeAddress(Hysteria2::AddressType Type, std::string Host, std::uint16_t Port)
        -> Hysteria2::Address
    {
        Hysteria2::Address AddressValue{};
        AddressValue.Type = Type;
        AddressValue.Host = std::move(Host);
        AddressValue.Port = Port;
        return AddressValue;
    }

    /** @brief 配置连接写入错误矩阵的输入与期望。 */
    struct WriteCase final
    {
        Net::io_context &IoContext;
        bool Fail{false};
        bool Throw{false};
        std::size_t Limit{std::numeric_limits<std::size_t>::max()};
        Hysteria2::Address Target;
        Prism::Error Expected{Prism::Error::IoError};
        bool CheckWritten{false};
    };

    auto RunWriteCase(WriteCase Request)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(Request.IoContext.get_executor());
        Raw->WriteFail = Request.Fail;
        Raw->WriteThrow = Request.Throw;
        Raw->WriteLimit = Request.Limit;
        auto Connection = std::make_shared<Hysteria2::Conn<>>(Raw, "pw");
        const auto ErrorValue = co_await Connection->WriteHandshake(Request.Target);
        EXPECT_EQ(ErrorValue, Request.Expected);
        if (Request.CheckWritten)
        {
            EXPECT_FALSE(Raw->Written.empty());
        }
    }
    /** @brief 配置连接读取错误矩阵的输入与期望。 */
    struct ReadCase final
    {
        Net::io_context &IoContext;
        std::vector<std::uint8_t> Wire;
        Prism::Error Expected;
    };

    auto RunReadCase(ReadCase Request)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(Request.IoContext.get_executor());
        Raw->ToRead = std::move(Request.Wire);
        Raw->EofOnDrain = true;
        auto Connection = std::make_shared<Hysteria2::Conn<>>(Raw, "pw");
        auto [ErrorValue, MessageValue] = co_await Connection->ReadHandshake();
        EXPECT_EQ(ErrorValue, Request.Expected);
        (void)MessageValue;
    }

    enum class DatagramMode
    {
        Send,
        Receive
    };

    /** @brief 配置数据报错误矩阵的输入与期望。 */
    struct DgramCase final
    {
        Net::io_context &IoContext;
        std::vector<std::uint8_t> Wire;
        Prism::Error Expected;
        DatagramMode Mode;
        bool OverreportRead{false};
        bool OverreportWrite{false};
        bool FailRead{false};
        bool FailWrite{false};
        bool PassthroughWrite{false};
    };

    auto RunDgramCase(DgramCase Request)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(Request.IoContext.get_executor());
        Raw->ToRead = std::move(Request.Wire);
        Raw->OverreportRead = Request.OverreportRead;
        Raw->OverreportWrite = Request.OverreportWrite;
        auto ReadFailAt = std::numeric_limits<std::size_t>::max();
        if (Request.FailRead)
        {
            ReadFailAt = 1U;
        }
        Raw->ReadFailAt = ReadFailAt;
        Raw->WriteFail = Request.FailWrite;
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw);
        if (Request.Mode == DatagramMode::Send)
        {
            const std::string Text = "x";
            if (Request.PassthroughWrite)
            {
                const auto Result = co_await Datagram->WriteSome(
                    std::as_bytes(std::span<const std::uint8_t>(
                        reinterpret_cast<const std::uint8_t *>(Text.data()), Text.size())));
                EXPECT_TRUE(Result.Failure.Failed());
                EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::IoError);
                co_return;
            }
            const auto Target = MakeAddress(Hysteria2::AddressType::Ipv4, "1.2.3.4", 80);
            const auto Payload = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t *>(Text.data()), Text.size());
            const auto Failure = co_await Datagram->AsyncSendTo(Target, Payload, 0);
            EXPECT_EQ(Failure.Code, Prism::Fault::ToCode(Prism::make_error_code(Request.Expected)));
            if (Request.Expected == Prism::Error::BadLength)
                EXPECT_EQ(Failure.Native, static_cast<std::error_code>(Prism::make_error_code(Request.Expected)));
            co_return;
        }
        Hysteria2::Address Source;
        Hysteria2::DatagramPayload Payload;
        std::uint32_t SessionId = 0;
        EXPECT_EQ(co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId), Request.Expected);
    }

    auto RunPassthrough(Net::io_context &IoContext)
        -> Net::awaitable<void>
    {
        auto [ClientValue, ServerValue] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        auto Stream = std::make_shared<Prism::MemStream>(std::move(ClientValue));
        auto ServerMemory = std::make_shared<Prism::MemStream>(std::move(ServerValue));
        auto Connection = std::make_shared<Hysteria2::Conn<>>(Stream, "pw");
        const auto Target = MakeAddress(Hysteria2::AddressType::Ipv4, "1.2.3.4", 80);
        EXPECT_EQ(co_await Connection->WriteHandshake(Target),
                  Prism::Error::None);
        EXPECT_TRUE(ServerMemory->Close());
        std::array<std::byte, 64> Buffer{};
        const auto ReadResult = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(ReadResult.Bytes, 0u);
        EXPECT_EQ(ReadResult.Failure.Code, Prism::Fault::Code::Eof);
        const auto WriteResult = co_await Connection->WriteSome(
            std::span<const std::byte>(Buffer.data(), 4));
        EXPECT_EQ(WriteResult.Bytes, 0u);
        EXPECT_EQ(WriteResult.Failure.Code, Prism::Fault::Code::ConnectionAborted);
    }

    TEST(Hysteria2ConnError, WriteHandshakeAuthSendFail)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunWriteCase(WriteCase{
            IoContext, true, false, std::numeric_limits<std::size_t>::max(),
            MakeAddress(Hysteria2::AddressType::Ipv4, "1.2.3.4", 80),
            Prism::Error::IoError, false}));
    }

    TEST(Hysteria2ConnError, WriteHandshakeAuthSendThrow)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunWriteCase(WriteCase{
            IoContext, false, true, std::numeric_limits<std::size_t>::max(),
            MakeAddress(Hysteria2::AddressType::Ipv4, "1.2.3.4", 80),
            Prism::Error::IoError, false}));
    }

    TEST(Hysteria2ConnError, WriteHandshakeTcpFrameSendFail)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunWriteCase(WriteCase{
            IoContext, false, false, 1,
            MakeAddress(Hysteria2::AddressType::Domain, "example.com", 443),
            Prism::Error::IoError, true}));
    }

    TEST(Hysteria2ConnError, ReadHandshakeEofOnAuthHead)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunReadCase({IoContext, {}, Prism::Error::IoError}));
    }

    TEST(Hysteria2ConnError, ReadHandshakeEofOnAuthBody)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunReadCase({IoContext, {0x01, 0x10}, Prism::Error::IoError}));
    }

    TEST(Hysteria2ConnError, ReadHandshakeEofOnTargetAddress)
    {
        Net::io_context IoContext;
        const auto Auth = Hysteria2::MakeAuthRequest("pw");
        std::vector<std::uint8_t> Wire(Auth.begin(), Auth.end());
        Wire.insert(Wire.end(), {0x01, 0x01, 0xAA});
        RunCoroutine(IoContext, RunReadCase({IoContext, std::move(Wire), Prism::Error::UnexpectedEof}));
    }

    TEST(Hysteria2ConnError, ReadHandshakeRejectsUnknownKindBeforeAddress)
    {
        Net::io_context IoContext;
        const auto Auth = Hysteria2::MakeAuthRequest("pw");
        const auto Target = MakeAddress(Hysteria2::AddressType::Ipv4, "1.2.3.4", 80);
        const std::span<const std::uint8_t> EmptyPayload;
        auto Frame = Hysteria2::BuildTcp(Target, EmptyPayload);
        ASSERT_FALSE(Frame.empty());
        Frame[0] = 0x7F;
        std::vector<std::uint8_t> Wire(Auth.begin(), Auth.end());
        Wire.insert(Wire.end(), Frame.begin(), Frame.end());
        RunCoroutine(IoContext, RunReadCase({IoContext, std::move(Wire), Prism::Error::BadMessage}));
    }

    TEST(Hysteria2ConnError, ReadHandshakeBadAtypTargetFrame)
    {
        Net::io_context IoContext;
        const auto Auth = Hysteria2::MakeAuthRequest("pw");
        std::vector<std::uint8_t> Wire(Auth.begin(), Auth.end());
        Wire.insert(Wire.end(), {0x01, 0x99});
        RunCoroutine(IoContext, RunReadCase({IoContext, std::move(Wire), Prism::Error::BadMessage}));
    }

    TEST(Hysteria2ConnError, DgramRejectsOverreportedRead)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({IoContext, {}, Prism::Error::BadLength, DatagramMode::Receive, true}));
    }

    TEST(Hysteria2DgramError, SendToRejectsOverreportedWrite)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({IoContext, {}, Prism::Error::BadLength, DatagramMode::Send, false, true}));
    }

    TEST(Hysteria2ConnError, ReadHandshakeAddressBodyEof)
    {
        Net::io_context IoContext;
        const auto Auth = Hysteria2::MakeAuthRequest("pw");
        std::vector<std::uint8_t> Wire(Auth.begin(), Auth.end());
        Wire.insert(Wire.end(), {0x01, 0x02, 0x05, 'a', 'b'});
        RunCoroutine(IoContext, RunReadCase({IoContext, std::move(Wire), Prism::Error::UnexpectedEof}));
    }

    TEST(Hysteria2ConnError, PassthroughPeerClosed)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunPassthrough(IoContext));
    }

    TEST(Hysteria2DgramError, SendToIoError)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({IoContext, {}, Prism::Error::IoError, DatagramMode::Send,
                                               false, false, false, true}));
    }

    TEST(Hysteria2DgramError, ReceiveTruncatedPort)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({
            IoContext, {0, 0, 0, 0, 0, 0, 0, 1, 10, '1', '.', '2', '.', '3', '.', '4', ':', '8'},
            Prism::Error::BadMessage, DatagramMode::Receive}));
    }

    TEST(Hysteria2DgramError, ReceiveEmptyPayload)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({
            IoContext, {0, 0, 0, 0, 0, 0, 0, 1, 10, '1', '.', '2', '.', '3', '.', '4', ':', '8', '0'},
            Prism::Error::None, DatagramMode::Receive}));
    }

    TEST(Hysteria2DgramError, ReceiveIoError)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({
            IoContext, {0, 0, 0, 0, 0, 0, 0, 1, 10, '1', '.', '2', '.', '3', '.', '4', ':', '8', '0'},
            Prism::Error::IoError, DatagramMode::Receive, false, false, true}));
    }

    TEST(Hysteria2DgramError, ReceiveTruncatedAddressBody)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({
            IoContext, {0, 0, 0, 0, 0, 0, 0, 1, 5, 'a', 'b'},
            Prism::Error::BadMessage, DatagramMode::Receive}));
    }

    TEST(Hysteria2DgramError, PassthroughWriteIoError)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunDgramCase({
            IoContext, {}, Prism::Error::IoError, DatagramMode::Send,
            false, false, false, true, true}));
    }

    /** @brief 精确字段保留部分字节并在终态后停止重读。 */
    auto RunReadExactRetainsCompletedPrefixAndStopsOnTerminal(
        Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(std::move(Executor));
        Raw->ToRead = {0xD1, 0xD2};
        Raw->ReadFailureWithBytesAtEnd = true;
        std::array<std::uint8_t, 4> Destination{};
        std::optional<Prism::Fault::Failure> PendingTerminal;
        EXPECT_TRUE(co_await Hysteria2::Detail::ReadExact(
            Raw, Destination, PendingTerminal));
        EXPECT_EQ(Raw->ReadsDone, 1U);
        co_await CloseAndDrain(*Raw);
        EXPECT_EQ(Destination[0], 0xD1);
        EXPECT_EQ(Destination[1], 0xD2);
        EXPECT_TRUE(PendingTerminal.has_value());
        EXPECT_TRUE(co_await Hysteria2::Detail::ReadExact(
            Raw, Destination, PendingTerminal));
        EXPECT_EQ(Raw->ReadsDone, 1U);
    }

    /** @brief Dgram 数据报保留本次读取中已交付的完整 payload。 */
    auto RunDgramReceiveFromRetainsPayloadWithTerminal(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto Target = MakeAddress(Hysteria2::AddressType::Ipv4, "1.2.3.4", 80);
        const Hysteria2::DatagramPayload Payload{0xC1, 0xC2};
        const std::vector<std::uint8_t> Wire{0, 0, 0, 9, 0, 13, 0, 1, 10,
            '1', '.', '2', '.', '3', '.', '4', ':', '8', '0', 0xC1, 0xC2};
        auto Raw = std::make_shared<ScriptedTransmission>(std::move(Executor));
        Raw->ToRead = Wire;
        Raw->ReadFailureWithBytesAtEnd = true;
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw);
        Hysteria2::Address Source;
        Hysteria2::DatagramPayload Received;
        std::uint32_t SessionId = 0;
        const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Source, Received, SessionId);
        EXPECT_EQ(ErrorValue, Prism::Error::None);
        EXPECT_EQ(SessionId, 9U);
        EXPECT_EQ(Source.Type, Target.Type);
        EXPECT_EQ(Source.Host, Target.Host);
        EXPECT_EQ(Source.Port, Target.Port);
        EXPECT_EQ(Received, Payload);
        EXPECT_EQ(Raw->ReadPosition(), Wire.size());
        const auto Reads = Raw->ReadsDone;
        EXPECT_EQ(
            co_await Datagram->AsyncReceiveFrom(Source, Received, SessionId),
            Prism::Error::IoError);
        EXPECT_EQ(
            co_await Datagram->AsyncReceiveFrom(Source, Received, SessionId),
            Prism::Error::IoError);
        EXPECT_EQ(Raw->ReadsDone, Reads);
        co_await CloseAndDrain(*Datagram);
        co_await DrainActivity(*Raw);
    }

    TEST(Hysteria2ConnError, ReadExactRetainsCompletedPrefixAndStopsOnTerminal)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext,
            RunReadExactRetainsCompletedPrefixAndStopsOnTerminal(IoContext.get_executor()));
    }

    TEST(Hysteria2DgramError, ReceiveFromRetainsPayloadWithTerminal)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext,
            RunDgramReceiveFromRetainsPayloadWithTerminal(IoContext.get_executor()));
    }
} // namespace
