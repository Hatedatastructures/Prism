/**
 * @file UdpEndTest.cpp
 * @brief VLESS UDP 长度帧与同次读取终态的顺序回归。
 */
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/Frames.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Vless = Prism::Vless;

    /** @brief 回放输入字节并在末尾同时交付指定终态的测试载体。 */
    class TerminalTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 保存脚本输入和终态。
         * @param Executor 交付结果使用的执行器。
         * @param Input 待回放的字节。
         * @param Terminal 输入耗尽时交付的终态。
         */
        TerminalTransmission(Net::any_io_executor Executor, std::vector<std::byte> Input,
            Fault::Failure Terminal)
            : Prism::IoTransport(std::move(Executor)), Input_(std::move(Input)),
              Terminal_(std::move(Terminal))
        {
        }

        /**
         * @brief 获取测试载体收到的读取次数。
         * @return 已发起的读取次数。
         */
        [[nodiscard]] auto ReadsDone() const noexcept
            -> std::size_t
        {
            return ReadsDone_;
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
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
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
        /** @brief 按顺序回放的输入字节。 */
        std::vector<std::byte> Input_;
        /** @brief 输入结束时交付的状态。 */
        Fault::Failure Terminal_;
        /** @brief 已消费的输入字节数。 */
        std::size_t Offset_{0};
        /** @brief 已发起的读取次数。 */
        std::size_t ReadsDone_{0};
    };

    /** @brief 保存帧读取测试的输入及预期结果。 */
    struct ReadScenario final
    {
        std::vector<std::byte> Input;
        Fault::Failure Terminal;
        bool CompleteFrame{false};
        Fault::Code FirstCode{Fault::Code::IoError};
        std::size_t FirstTransferred{0};
        std::size_t ExpectedReads{0};
    };

    /**
     * @brief 创建携带原生原因的连接重置终态。
     * @return 测试使用的失败值。
     */
    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)};
    }

    /**
     * @brief 创建文件结束终态。
     * @return 测试使用的 EOF 失败值。
     */
    [[nodiscard]] auto EofFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Eof};
    }

    /**
     * @brief 关闭测试载体并等待其活动排空。
     * @param Carrier 借用的载体，须保持有效至协程结束。
     * @return 关闭和排空均成功时返回 true，否则返回 false。
     */
    auto CloseAndDrain(Prism::IoTransport& Carrier)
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
     * @brief 等待底层测试载体的活动排空。
     * @param Carrier 借用的载体，须保持有效至协程结束。
     * @return 排空成功时返回 true，否则返回 false。
     */
    auto DrainActivity(Prism::IoTransport& Carrier)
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

    /**
     * @brief 构造含两字节载荷的长度帧。
     * @return 包含帧头和载荷的字节。
     */
    [[nodiscard]] auto CompleteFrameWire()
        -> std::vector<std::byte>
    {
        return {std::byte{0x00}, std::byte{0x02}, std::byte{0xA1}, std::byte{0xA2}};
    }

    /**
     * @brief 验证帧和同次读取终态的交付顺序。
     * @param Scenario 移交的输入及预期结果。
     * @return 等待读取断言及载体排空结束。
     */
    auto RunScenario(ReadScenario Scenario)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Raw =
            std::make_shared<TerminalTransmission>(Executor, std::move(Scenario.Input), Scenario.Terminal);
        const auto Uuid = std::array<std::uint8_t, Vless::UuidLen>{};
        auto Stream = std::make_shared<Vless::Conn<>>(Raw, Uuid);
        Vless::UdpFrames Frames(Stream, std::chrono::milliseconds::zero(), Executor);

        std::vector<std::uint8_t> Frame;
        const auto First = co_await Frames.Read(Frame);
        EXPECT_EQ(static_cast<bool>(First), Scenario.CompleteFrame);
        if (First)
        {
            EXPECT_TRUE(Scenario.CompleteFrame);
            EXPECT_EQ(Frame, (std::vector<std::uint8_t>{0x00, 0x02, 0xA1, 0xA2}));
        }
        else
        {
            EXPECT_FALSE(Scenario.CompleteFrame);
            EXPECT_EQ(First.error().Cause.Code, Scenario.FirstCode);
            EXPECT_EQ(First.error().Cause.Native, Scenario.Terminal.Native);
            EXPECT_EQ(First.error().Transferred, Scenario.FirstTransferred);
            EXPECT_TRUE(Frame.empty());
        }

        const auto Reads = Raw->ReadsDone();
        EXPECT_EQ(Reads, Scenario.ExpectedReads);
        const auto Next = co_await Frames.Read(Frame);
        EXPECT_FALSE(Next);
        if (!Next)
        {
            EXPECT_EQ(Next.error().Cause.Code, Scenario.Terminal.Code);
            EXPECT_EQ(Next.error().Cause.Native, Scenario.Terminal.Native);
            EXPECT_EQ(Next.error().Transferred, 0U);
            EXPECT_TRUE(Frame.empty());
        }
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        EXPECT_TRUE(co_await CloseAndDrain(*Stream));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 验证连续读取帧时复用输出缓冲。
     * @return 等待读取断言及载体排空结束。
     */
    auto RunReuseScenario()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        std::vector<std::byte> Input{std::byte{0x00}, std::byte{0x02}, std::byte{0xA1}, std::byte{0xA2},
            std::byte{0x00}, std::byte{0x01}, std::byte{0xB1}};
        auto Raw = std::make_shared<TerminalTransmission>(Executor, std::move(Input), EofFailure());
        const auto Uuid = std::array<std::uint8_t, Vless::UuidLen>{};
        auto Stream = std::make_shared<Vless::Conn<>>(Raw, Uuid);
        Vless::UdpFrames Frames(Stream, std::chrono::milliseconds::zero(), Executor);
        std::vector<std::uint8_t> Frame;

        const auto First = co_await Frames.Read(Frame);
        EXPECT_TRUE(First);
        if (First)
        {
            EXPECT_EQ(Frame, (std::vector<std::uint8_t>{0x00, 0x02, 0xA1, 0xA2}));
            const auto Capacity = Frame.capacity();

            const auto Second = co_await Frames.Read(Frame);
            EXPECT_TRUE(Second);
            if (Second)
            {
                EXPECT_EQ(Frame.capacity(), Capacity);
                EXPECT_EQ(Frame, (std::vector<std::uint8_t>{0x00, 0x01, 0xB1}));
            }

            const auto End = co_await Frames.Read(Frame);
            EXPECT_FALSE(End);
            if (!End)
            {
                EXPECT_EQ(End.error().Cause.Code, Fault::Code::Eof);
            }
            EXPECT_TRUE(Frame.empty());
        }

        EXPECT_TRUE(co_await CloseAndDrain(*Stream));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 验证大帧后释放过大的输出缓冲容量。
     * @return 等待读取断言及载体排空结束。
     */
    auto RunLargeFrameReuseScenario()
        -> Net::awaitable<void>
    {
        constexpr std::size_t LargePayloadSize = 0xFFFFU;
        const auto Executor = co_await Net::this_coro::executor;
        std::vector<std::byte> Input(LargePayloadSize + 2U, std::byte{0xA5});
        Input[0] = std::byte{0xFF};
        Input[1] = std::byte{0xFF};
        Input.push_back(std::byte{0x00});
        Input.push_back(std::byte{0x02});
        Input.push_back(std::byte{0xB1});
        Input.push_back(std::byte{0xB2});

        auto Raw = std::make_shared<TerminalTransmission>(Executor, std::move(Input), EofFailure());
        const auto Uuid = std::array<std::uint8_t, Vless::UuidLen>{};
        auto Stream = std::make_shared<Vless::Conn<>>(Raw, Uuid);
        Vless::UdpFrames Frames(Stream, std::chrono::milliseconds::zero(), Executor);
        std::vector<std::uint8_t> Frame;

        const auto Large = co_await Frames.Read(Frame);
        EXPECT_TRUE(Large);
        if (Large)
        {
            EXPECT_EQ(Frame.size(), LargePayloadSize + 2U);
            EXPECT_EQ(Frame[0], 0xFFU);
            EXPECT_EQ(Frame[1], 0xFFU);
            EXPECT_TRUE(std::all_of(Frame.begin() + 2, Frame.end(),
                [](const std::uint8_t Byte) { return Byte == 0xA5U; }));
            const auto LargeCapacity = Frame.capacity();
            EXPECT_GT(LargeCapacity, Vless::UdpFrames::MaxRetainedFrameCapacity);

            const auto Small = co_await Frames.Read(Frame);
            EXPECT_TRUE(Small);
            if (Small)
            {
                EXPECT_EQ(Frame, (std::vector<std::uint8_t>{0x00, 0x02, 0xB1, 0xB2}));
                EXPECT_LE(Frame.capacity(), Vless::UdpFrames::MaxRetainedFrameCapacity);
                EXPECT_LT(Frame.capacity(), LargeCapacity);
            }

            const auto End = co_await Frames.Read(Frame);
            EXPECT_FALSE(End);
            if (!End)
            {
                EXPECT_EQ(End.error().Cause.Code, Fault::Code::Eof);
                EXPECT_EQ(End.error().Transferred, 0U);
            }
            EXPECT_TRUE(Frame.empty());
            EXPECT_LE(Frame.capacity(), Vless::UdpFrames::MaxRetainedFrameCapacity);
        }

        EXPECT_TRUE(co_await CloseAndDrain(*Stream));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 验证等待帧头或载荷时的读取期限。
     * @param SendHeader 为 true 时先发送帧头，否则直接等待帧头。
     * @return 等待读取断言及载体排空结束。
     */
    auto RunFrameTimeoutScenario(const bool SendHeader)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [Client, Server] = Prism::MakeMemoryPair(Executor);
        auto Raw = std::make_shared<Prism::MemStream>(std::move(Server));
        const auto Uuid = std::array<std::uint8_t, Vless::UuidLen>{};
        auto Stream = std::make_shared<Vless::Conn<>>(Raw, Uuid);
        Vless::UdpFrames Frames(Stream, std::chrono::milliseconds(100), Executor);
        std::vector<std::uint8_t> Frame;

        if (SendHeader)
        {
            const std::array<std::byte, 2> Header{std::byte{0x00}, std::byte{0x01}};
            Net::co_spawn(Executor, Client.WriteExact(Header), Net::detached);
            co_await Net::post(Executor, Net::use_awaitable);
            const auto Result = co_await Frames.Read(Frame);
            EXPECT_FALSE(Result);
            if (!Result)
            {
                EXPECT_EQ(Result.error().Cause.Code, Fault::Code::Timeout);
                EXPECT_EQ(Result.error().Transferred, 0U);
            }
        }
        else
        {
            const auto Result = co_await Frames.Read(Frame);
            EXPECT_FALSE(Result);
            if (!Result)
            {
                EXPECT_EQ(Result.error().Cause.Code, Fault::Code::Timeout);
                EXPECT_EQ(Result.error().Transferred, 0U);
            }
        }
        EXPECT_TRUE(Frame.empty());
        (void)Client.Close();
        EXPECT_TRUE(co_await CloseAndDrain(*Stream));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 驱动测试协程并重新抛出异常。
     * @param Operation 待运行的测试协程。
     */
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

    TEST(VlessUdpTunnelTerminalRead, CompleteFramePrecedesEof)
    {
        RunCoroutine(RunScenario({CompleteFrameWire(), EofFailure(), true, Fault::Code::IoError, 0U, 2U}));
    }

    TEST(VlessUdpTunnelTerminalRead, CompleteFramePrecedesReset)
    {
        RunCoroutine(RunScenario({CompleteFrameWire(), ResetFailure(), true, Fault::Code::IoError, 0U, 2U}));
    }

    TEST(VlessUdpTunnelTerminalRead, PartialHeaderEofIsSticky)
    {
        RunCoroutine(RunScenario({{std::byte{0x00}}, EofFailure(), false, Fault::Code::BadMessage, 1U, 1U}));
    }

    TEST(VlessUdpTunnelTerminalRead, PartialHeaderResetIsSticky)
    {
        RunCoroutine(
            RunScenario({{std::byte{0x00}}, ResetFailure(), false, Fault::Code::ConnectionReset, 1U, 1U}));
    }

    TEST(VlessUdpTunnelTerminalRead, PartialPayloadEofIsSticky)
    {
        RunCoroutine(RunScenario({{std::byte{0x00}, std::byte{0x02}, std::byte{0xA1}}, EofFailure(), false,
            Fault::Code::BadMessage, 1U, 2U}));
    }

    TEST(VlessUdpTunnelTerminalRead, PartialPayloadResetIsSticky)
    {
        RunCoroutine(RunScenario({{std::byte{0x00}, std::byte{0x02}, std::byte{0xA1}}, ResetFailure(), false,
            Fault::Code::ConnectionReset, 1U, 2U}));
    }

    TEST(VlessUdpTunnelTerminalRead, CleanBoundaryEofIsStable)
    {
        RunCoroutine(RunScenario({{}, EofFailure(), false, Fault::Code::Eof, 0U, 1U}));
    }

    TEST(VlessUdpTunnelFrames, ReusesOutputCapacityAcrossFrames)
    {
        RunCoroutine(RunReuseScenario());
    }

    TEST(VlessUdpTunnelFrames, ReleasesLargeCapacityBeforeSmallFrameAndEof)
    {
        RunCoroutine(RunLargeFrameReuseScenario());
    }

    TEST(VlessUdpTunnelFrames, HeaderStallUsesFrameTimeout)
    {
        RunCoroutine(RunFrameTimeoutScenario(false));
    }

    TEST(VlessUdpTunnelFrames, PayloadStallUsesFrameTimeout)
    {
        RunCoroutine(RunFrameTimeoutScenario(true));
    }
} // namespace
