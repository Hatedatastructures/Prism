/**
 * @file EndTest.cpp
 * @brief Hysteria2 完整目标帧与同次读取终态的顺序回归。
 */
#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Hysteria2/Conn.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Hysteria2/Types.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Hysteria2 = Prism::Hysteria2;

    /** @brief 按预设输入和终态完成读取的测试载体。 */
    class TerminalTransmission final : public Prism::IoCarrier
    {
    public:
        TerminalTransmission(
            Net::any_io_executor Executor,
            std::vector<std::uint8_t> Input,
            Fault::Failure Terminal)
            : Prism::IoCarrier(std::move(Executor)),
              Input_(std::move(Input)), Terminal_(std::move(Terminal))
        {
        }

        [[nodiscard]] auto ReadsDone() const noexcept
            -> std::size_t
        {
            return ReadsDone_;
        }

        auto SetTransportType(const Type Value) noexcept
            -> void
        {
            TransportType_ = Value;
        }

        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return TransportType_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadsDone_;
            const auto Count = (std::min)(Buffer.size(), Input_.size() - Offset_);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), Input_.data() + Offset_, Count);
                Offset_ += Count;
            }
            Fault::Failure Failure;
            if (Offset_ == Input_.size())
            {
                Failure = Terminal_;
            }
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::vector<std::uint8_t> Input_;
        Fault::Failure Terminal_;
        std::size_t Offset_{0};
        std::size_t ReadsDone_{0};
        Type TransportType_{Type::Tcp};
    };

    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset,
                std::make_error_code(std::errc::connection_reset)};
    }

    [[nodiscard]] auto EofFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Eof};
    }

    [[nodiscard]] auto CanceledFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Canceled};
    }

    [[nodiscard]] auto TimeoutFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Timeout,
                std::make_error_code(std::errc::timed_out)};
    }

    [[nodiscard]] auto ErrorForTerminal(const Fault::Failure &Terminal) noexcept
        -> Prism::Error
    {
        switch (Terminal.Code)
        {
        case Fault::Code::Eof: return Prism::Error::UnexpectedEof;
        case Fault::Code::Canceled: return Prism::Error::Canceled;
        case Fault::Code::Timeout: return Prism::Error::Timeout;
        default: return Prism::Error::IoError;
        }
    }

    /** @brief 手工构造标准数据报，供终态顺序测试使用。 */
    [[nodiscard]] auto StandardDatagramWire()
        -> std::vector<std::uint8_t>
    {
        return {0, 0, 0, 3, 0, 5, 0, 1, 13,
            '1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '4', '4', '3',
            0xA1U, 0xB2U, 0xC3U};
    }

    /**
     * @brief 请求关闭并等待传输活动排空。
     * @param Carrier 借用的传输，须保持有效至协程结束。
     * @return 等待结束后，关闭和排空均成功时返回 true，否则返回 false。
     */
    auto CloseAndDrain(Prism::IoCarrier &Carrier)
        -> Net::awaitable<bool>
    {
        const auto Closed = Carrier.Close();
        const auto Activity = Carrier.Activity();
        if (!Activity)
        {
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_return Closed.has_value() && Drained.has_value();
    }

    /**
     * @brief 等待已由上层关闭的底层传输活动排空。
     * @param Carrier 借用的传输，须保持有效至协程结束。
     * @return 等待结束后，活动存在且排空成功时返回 true，否则返回 false。
     */
    auto DrainActivity(Prism::IoCarrier &Carrier)
        -> Net::awaitable<bool>
    {
        const auto Activity = Carrier.Activity();
        if (!Activity)
        {
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_return Drained.has_value();
    }

    [[nodiscard]] auto HandshakeWire()
        -> std::vector<std::uint8_t>
    {
        const auto Auth = Hysteria2::MakeAuthRequest("terminal-test");
        const auto Target = Hysteria2::Address{
            Hysteria2::AddressType::Ipv4, "127.0.0.1", 443};
        const std::vector<std::uint8_t> EmptyPayload;
        const auto Frame = Hysteria2::BuildTcp(Target, EmptyPayload);
        std::vector<std::uint8_t> Wire(Auth.begin(), Auth.end());
        Wire.insert(Wire.end(), Frame.begin(), Frame.end());
        return Wire;
    }

    /**
     * @brief 在旧连接尚未退役期间验证截断握手终态保持不变。
     * @param Terminal 注入读取操作的终态。
     * @return 等待断言及连接活动排空。
     */
    auto RunPartialHandshakeTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        const auto Auth = Hysteria2::MakeAuthRequest("terminal-test");
        auto ExtraLengthRead = 0U;
        if ((Auth[1] >> 6U) != 0U)
        {
            ExtraLengthRead = 1U;
        }
        const auto ExpectedReads = 7U + ExtraLengthRead;
        auto Wire = HandshakeWire();
        Wire.pop_back();
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::move(Wire), Terminal);
        auto Connection = std::make_shared<Hysteria2::Conn<>>(Raw, "terminal-test");

        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_EQ(Handshake.first, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), ExpectedReads);
        const auto Reads = Raw->ReadsDone();
        const auto RetryResult = co_await Connection->ReadHandshake();
        EXPECT_EQ(RetryResult.first, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    auto RunHandshakeFieldTerminal(
        Fault::Failure Terminal,
        const std::size_t FrameBytes)
        -> Net::awaitable<void>
    {
        auto Wire = HandshakeWire();
        const auto AuthSize = Hysteria2::MakeAuthRequest("terminal-test").size();
        EXPECT_LT(FrameBytes, Wire.size() - AuthSize);
        if (FrameBytes >= Wire.size() - AuthSize)
        {
            co_return;
        }
        Wire.resize(AuthSize + FrameBytes);
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::move(Wire), Terminal);
        auto Connection = std::make_shared<Hysteria2::Conn<>>(Raw, "terminal-test");

        const auto HandshakeResult = co_await Connection->ReadHandshake();
        EXPECT_EQ(HandshakeResult.first, ErrorForTerminal(Terminal));
        const auto Reads = Raw->ReadsDone();

        const auto RetryResult = co_await Connection->ReadHandshake();
        EXPECT_EQ(RetryResult.first, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    auto RunDgramDatagramTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, StandardDatagramWire(), Terminal);
        Raw->SetTransportType(Prism::IoCarrier::Type::Udp);
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw);
        Hysteria2::Address Source{};
        Hysteria2::DatagramPayload Payload;
        std::uint32_t SessionId = 0;

        const auto First = co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(First, Prism::Error::None);
        EXPECT_EQ(Source.Host, "127.0.0.1");
        EXPECT_EQ(Source.Port, 443U);
        EXPECT_EQ(SessionId, 3U);
        EXPECT_EQ(Payload, (Hysteria2::DatagramPayload{0xA1U, 0xB2U, 0xC3U}));
        const auto Reads = Raw->ReadsDone();

        const auto Next = co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(Next, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        const auto Retry = co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(Retry, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), Reads);

        EXPECT_TRUE(co_await CloseAndDrain(*Datagram));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 验证无效数据报先于同次读取终态交付。
     * @param Terminal 底层读取终态。
     * @param Wire 按值接收的无效数据报。
     * @return 等待错误、粘滞终态与载体排空检查完成。
     */
    auto RunDgramInvalidDatagramTerminal(
        Fault::Failure Terminal,
        std::vector<std::uint8_t> Wire)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::move(Wire), Terminal);
        Raw->SetTransportType(Prism::IoCarrier::Type::Udp);
        auto Datagram = std::make_shared<Hysteria2::Dgram<>>(Raw);
        Hysteria2::Address Source{};
        Hysteria2::DatagramPayload Payload;
        std::uint32_t SessionId = 0;

        const auto First = co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(First, Prism::Error::BadMessage);
        EXPECT_EQ(Raw->ReadsDone(), 1U);
        const auto Pending = Datagram->ReceiveTerminal();
        EXPECT_TRUE(Pending.has_value());
        if (Pending)
        {
            EXPECT_EQ(Pending->Code, Terminal.Code);
            EXPECT_EQ(Pending->Native, Terminal.Native);
        }
        const auto Reads = Raw->ReadsDone();
        const auto Retry = co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(Retry, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        const auto StickyRetry = co_await Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(StickyRetry, ErrorForTerminal(Terminal));
        EXPECT_EQ(Raw->ReadsDone(), Reads);

        EXPECT_TRUE(co_await CloseAndDrain(*Datagram));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 截断标准数据报并检查接收终态。
     * @param Terminal 底层读取终态。
     * @param DatagramBytes 保留的数据报字节数，须小于原始长度。
     * @return 等待错误与载体排空检查完成。
     */
    auto RunDgramPartialDatagramTerminal(
        Fault::Failure Terminal,
        const std::size_t DatagramBytes)
        -> Net::awaitable<void>
    {
        auto Wire = StandardDatagramWire();
        EXPECT_LT(DatagramBytes, Wire.size());
        if (DatagramBytes >= Wire.size())
        {
            co_return;
        }
        Wire.resize(DatagramBytes);
        co_await RunDgramInvalidDatagramTerminal(Terminal, std::move(Wire));
    }

    auto RunCoroutine(Net::awaitable<void> Operation)
        -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    TEST(Hysteria2ConnTerminalRead, PartialFrameEofIsSticky)
    {
        RunCoroutine(RunPartialHandshakeTerminal(EofFailure()));
    }

    TEST(Hysteria2ConnTerminalRead, PartialFrameResetIsSticky)
    {
        RunCoroutine(RunPartialHandshakeTerminal(ResetFailure()));
    }

    TEST(Hysteria2ConnTerminalRead, PartialHeaderResetMapsIoError)
    {
        RunCoroutine(RunHandshakeFieldTerminal(ResetFailure(), 1U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialHeaderCancellationMapsCanceled)
    {
        RunCoroutine(RunHandshakeFieldTerminal(CanceledFailure(), 1U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialHeaderTimeoutMapsTimeout)
    {
        RunCoroutine(RunHandshakeFieldTerminal(TimeoutFailure(), 1U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialAddressResetMapsIoError)
    {
        RunCoroutine(RunHandshakeFieldTerminal(ResetFailure(), 4U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialAddressCancellationMapsCanceled)
    {
        RunCoroutine(RunHandshakeFieldTerminal(CanceledFailure(), 4U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialAddressTimeoutMapsTimeout)
    {
        RunCoroutine(RunHandshakeFieldTerminal(TimeoutFailure(), 4U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialPortResetMapsIoError)
    {
        RunCoroutine(RunHandshakeFieldTerminal(ResetFailure(), 7U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialPortCancellationMapsCanceled)
    {
        RunCoroutine(RunHandshakeFieldTerminal(CanceledFailure(), 7U));
    }

    TEST(Hysteria2ConnTerminalRead, PartialPortTimeoutMapsTimeout)
    {
        RunCoroutine(RunHandshakeFieldTerminal(TimeoutFailure(), 7U));
    }

    TEST(Hysteria2DgramTerminalRead, DatagramPacketPrecedesEof)
    {
        RunCoroutine(RunDgramDatagramTerminal(EofFailure()));
    }

    TEST(Hysteria2DgramTerminalRead, DatagramPacketPrecedesReset)
    {
        RunCoroutine(RunDgramDatagramTerminal(ResetFailure()));
    }

    TEST(Hysteria2DgramTerminalRead, DatagramPacketPrecedesCancellation)
    {
        RunCoroutine(RunDgramDatagramTerminal(CanceledFailure()));
    }

    TEST(Hysteria2DgramTerminalRead, DatagramPacketPrecedesTimeout)
    {
        RunCoroutine(RunDgramDatagramTerminal(TimeoutFailure()));
    }

    TEST(Hysteria2DgramTerminalRead, PartialHeaderKeepsBadMessageBeforeStickyEof)
    {
        RunCoroutine(RunDgramPartialDatagramTerminal(EofFailure(), 3U));
    }

    TEST(Hysteria2DgramTerminalRead, PartialHeaderKeepsBadMessageBeforeStickyReset)
    {
        RunCoroutine(RunDgramPartialDatagramTerminal(ResetFailure(), 3U));
    }

    TEST(Hysteria2DgramTerminalRead, InvalidFragmentCountPrecedesStickyReset)
    {
        auto Wire = StandardDatagramWire();
        Wire[7] = 0U;
        RunCoroutine(RunDgramInvalidDatagramTerminal(ResetFailure(), std::move(Wire)));
    }

    TEST(Hysteria2DgramTerminalRead, PartialAddressKeepsBadMessageBeforeStickyCancellation)
    {
        RunCoroutine(RunDgramPartialDatagramTerminal(CanceledFailure(), 12U));
    }

    TEST(Hysteria2DgramTerminalRead, PartialPortKeepsBadMessageBeforeStickyTimeout)
    {
        RunCoroutine(RunDgramPartialDatagramTerminal(TimeoutFailure(), 21U));
    }
} // namespace
