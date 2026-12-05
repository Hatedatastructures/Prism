/**
 * @file TermRdTest.cpp
 * @brief VLESS 完整请求与同次读取终态的交付顺序回归。
 */
#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Protocols/Vless/AddrCodec.hpp>
#include <Prism/Protocols/Vless/Conn.hpp>
#include <Prism/Protocols/Vless/ReqCodec.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Vless = Prism::Vless;

    /** @brief 读完注入数据时同时交付配置的终态。 */
    class TerminalTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建可分段读取的测试载体。
         * @param Executor 交付结果使用的执行器。
         * @param Input 待回放的字节。
         * @param Terminal 输入耗尽时交付的终态。
         */
        TerminalTransmission(Net::any_io_executor Executor, std::vector<std::byte> Input,
            Fault::Failure Terminal)
            : Prism::IoCarrier(std::move(Executor)),
              Input_(std::move(Input)), Terminal_(std::move(Terminal))
        {
        }

        /**
         * @brief 设置每次读取可交付的最大字节数。
         * @param MaximumRead 单次读取的字节上限。
         */
        auto LimitReads(const std::size_t MaximumRead) noexcept
            -> void
        {
            MaximumRead_ = MaximumRead;
        }

        /**
         * @brief 获取已发起的读取次数。
         * @return 读取次数。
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
            const auto Count = (std::min)({Buffer.size(), Input_.size() - Offset_, MaximumRead_});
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
        std::vector<std::byte> Input_;
        Fault::Failure Terminal_;
        std::size_t MaximumRead_{(std::numeric_limits<std::size_t>::max)()};
        std::size_t Offset_{0};
        std::size_t ReadsDone_{0};
    };

    using Uuid = std::array<std::uint8_t, Vless::UuidLen>;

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

    /**
     * @brief 等待测试载体活动排空。
     * @param Carrier 借用的载体，须保持有效至协程结束。
     * @return 排空成功时返回 true，否则返回 false。
     */
    auto DrainActivity(Prism::IoCarrier& Carrier)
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
     * @brief 关闭测试载体并等待活动排空。
     * @param Carrier 借用的载体，须保持有效至协程结束。
     * @return 关闭和排空均成功时返回 true，否则返回 false。
     */
    auto CloseAndDrain(Prism::IoCarrier& Carrier)
        -> Net::awaitable<bool>
    {
        const auto Closed = Carrier.Close();
        if (!Closed)
        {
            co_return false;
        }
        co_return co_await DrainActivity(Carrier);
    }

    [[nodiscard]] auto TestUuid()
        -> Uuid
    {
        return {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    }

    /**
     * @brief 构造包含固定域名目标的请求字节。
     * @param UuidValue 请求使用的 UUID。
     * @return 拥有的请求字节。
     */
    [[nodiscard]] auto RequestWire(const Uuid& UuidValue)
        -> std::vector<std::byte>
    {
        Vless::RequestHeader Request;
        Request.Version = Vless::ProtocolVersion;
        Request.Uuid = UuidValue;
        Request.Cmd = Vless::Command::Tcp;
        Request.Target = Vless::Address{
            Vless::AddressType::Domain, "example.com", 443};
        const auto Wire = Vless::BuildRequest(Request);
        const auto Bytes = std::as_bytes(std::span(Wire));
        return {Bytes.begin(), Bytes.end()};
    }

    /**
     * @brief 验证完整或截断请求与同次读取终态的交付顺序。
     * @param Terminal 模拟载体的读取终态。
     * @param CompleteRequest 是否发送完整请求和一个后续载荷字节。
     * @return 等待握手、读取断言及载体排空结束。
     */
    auto RunHandshakeTerminal(Fault::Failure Terminal,
                              const bool CompleteRequest)
        -> Net::awaitable<void>
    {
        const auto UuidValue = TestUuid();
        auto Wire = RequestWire(UuidValue);
        if (!CompleteRequest)
        {
            Wire.resize(Wire.size() / 2U);
        }
        else
        {
            Wire.push_back(std::byte{0xA5});
        }
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::move(Wire), Terminal);
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, UuidValue);
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_EQ(bool(Handshake), CompleteRequest);
        EXPECT_EQ(Raw->ReadsDone(), 1U);
        if (CompleteRequest && Handshake)
        {
            EXPECT_EQ(Handshake->Version, Vless::ProtocolVersion);
            EXPECT_EQ(Handshake->Uuid, UuidValue);
            EXPECT_EQ(Handshake->Cmd, Vless::Command::Tcp);
            EXPECT_EQ(Handshake->Target.Type, Vless::AddressType::Domain);
            EXPECT_EQ(Handshake->Target.Host, "example.com");
            EXPECT_EQ(Handshake->Target.Port, 443U);
        }
        if (!CompleteRequest && !Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Terminal.Code);
            EXPECT_EQ(Handshake.error().Native, Terminal.Native);
        }
        std::array<std::byte, 8> Buffer{};
        const auto Reads = Raw->ReadsDone();
        if (CompleteRequest)
        {
            const auto Data = co_await Connection->ReadSome(Buffer);
            EXPECT_EQ(Data.Bytes, 1U);
            EXPECT_EQ(Data.Failure.Code, Terminal.Code);
            EXPECT_EQ(Data.Failure.Native, Terminal.Native);
            EXPECT_EQ(Buffer[0], std::byte{0xA5});
            EXPECT_EQ(Raw->ReadsDone(), Reads);
        }
        const auto Read = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Terminal.Code);
        EXPECT_EQ(Read.Failure.Native, Terminal.Native);
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 在目标地址字段中断流并验证终态粘滞。
     * @param Terminal 模拟载体的读取终态。
     * @param InputBytes 要保留的请求前缀长度。
     * @return 等待握手、读取断言及载体排空结束。
     */
    auto RunPartialAddressFieldTerminal(Fault::Failure Terminal,
                                        const std::size_t InputBytes)
        -> Net::awaitable<void>
    {
        auto Wire = RequestWire(TestUuid());
        EXPECT_LT(InputBytes, Wire.size());
        if (InputBytes >= Wire.size())
        {
            co_return;
        }
        Wire.resize(InputBytes);
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::move(Wire), Terminal);
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());

        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Terminal.Code);
            EXPECT_EQ(Handshake.error().Native, Terminal.Native);
        }
        EXPECT_EQ(Raw->ReadsDone(), 1U);

        const auto Reads = Raw->ReadsDone();
        std::array<std::byte, 8> Buffer{};
        for (std::size_t Attempt = 0; Attempt != 2U; ++Attempt)
        {
            const auto Read = co_await Connection->ReadSome(Buffer);
            EXPECT_EQ(Read.Bytes, 0U);
            EXPECT_EQ(Read.Failure.Code, Terminal.Code);
            EXPECT_EQ(Read.Failure.Native, Terminal.Native);
            EXPECT_EQ(Raw->ReadsDone(), Reads);
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 验证请求边界上的 EOF 保持粘滞。
     * @return 等待握手、读取断言及载体排空结束。
     */
    auto RunCleanBoundaryEof()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::vector<std::byte>{}, EofFailure());
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Fault::Code::Eof);
        }
        EXPECT_EQ(Raw->ReadsDone(), 1U);
        const auto Reads = Raw->ReadsDone();
        std::array<std::byte, 8> Buffer{};
        const auto Read = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(Read.Failure.Code, Fault::Code::Eof);
        EXPECT_EQ(Raw->ReadsDone(), Reads);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 验证分片握手、后续载荷和终态的交付顺序。
     * @return 等待握手、读取断言及载体排空结束。
     */
    auto RunFragmentedHandshake()
        -> Net::awaitable<void>
    {
        auto Wire = RequestWire(TestUuid());
        const std::array Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33},
                                 std::byte{0x44}, std::byte{0x55}, std::byte{0x66}};
        Wire.insert(Wire.end(), Payload.begin(), Payload.end());
        const auto ExpectedReads = (Wire.size() + 2U) / 3U;
        auto Raw = std::make_shared<TerminalTransmission>(
            co_await Net::this_coro::executor, std::move(Wire), ResetFailure());
        Raw->LimitReads(3U);
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());
        const auto Handshake = co_await Connection->ReadHandshake();
        EXPECT_TRUE(Handshake);
        if (!Handshake)
        {
            EXPECT_TRUE(co_await CloseAndDrain(*Connection));
            EXPECT_TRUE(co_await DrainActivity(*Raw));
            co_return;
        }
        EXPECT_EQ(Handshake->Target.Host, "example.com");
        std::array<std::byte, Payload.size()> Output{};
        std::size_t Offset = 0U;
        Fault::Failure Terminal;
        while (Offset < Output.size())
        {
            const auto Read = co_await Connection->ReadSome(std::span(Output).subspan(Offset));
            EXPECT_GT(Read.Bytes, 0U);
            if (Read.Bytes == 0U)
            {
                EXPECT_TRUE(co_await CloseAndDrain(*Connection));
                EXPECT_TRUE(co_await DrainActivity(*Raw));
                co_return;
            }
            Offset += Read.Bytes;
            if (Read.Failure.Failed()) Terminal = Read.Failure;
        }
        EXPECT_EQ(Output, Payload);
        EXPECT_EQ(Terminal.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Terminal.Native, ResetFailure().Native);
        EXPECT_EQ(Raw->ReadsDone(), ExpectedReads);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 驱动测试协程并重抛完成时的异常。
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

    TEST(VlessConnTerminalRead, CompleteRequestPrecedesReset)
    {
        RunCoroutine(RunHandshakeTerminal(ResetFailure(), true));
    }

    TEST(VlessConnTerminalRead, CompleteRequestPrecedesEof)
    {
        RunCoroutine(RunHandshakeTerminal(EofFailure(), true));
    }

    TEST(VlessConnTerminalRead, PartialRequestResetIsSticky)
    {
        RunCoroutine(RunHandshakeTerminal(ResetFailure(), false));
    }

    TEST(VlessConnTerminalRead, PartialRequestEofIsSticky)
    {
        RunCoroutine(RunHandshakeTerminal(EofFailure(), false));
    }

    TEST(VlessConnTerminalRead, TerminalBeforeDomainLengthIsSticky)
    {
        constexpr std::size_t PrefixBeforePort = 1U + Vless::UuidLen + 1U + 1U;
        constexpr std::size_t PrefixBeforeAddress = PrefixBeforePort + 2U;
        RunCoroutine(RunPartialAddressFieldTerminal(
            ResetFailure(), PrefixBeforeAddress + 1U));
    }

    TEST(VlessConnTerminalRead, PartialDomainContentEofIsSticky)
    {
        constexpr std::size_t PrefixBeforePort = 1U + Vless::UuidLen + 1U + 1U;
        constexpr std::size_t PrefixBeforeAddress = PrefixBeforePort + 2U;
        constexpr std::size_t DomainLength = sizeof("example.com") - 1U;
        RunCoroutine(RunPartialAddressFieldTerminal(
            EofFailure(), PrefixBeforeAddress + 2U + DomainLength - 1U));
    }

    TEST(VlessConnTerminalRead, PartialPortResetIsSticky)
    {
        constexpr std::size_t PrefixBeforePort = 1U + Vless::UuidLen + 1U + 1U;
        RunCoroutine(RunPartialAddressFieldTerminal(ResetFailure(), PrefixBeforePort + 1U));
    }

    TEST(VlessConnTerminalRead, CleanBoundaryEofIsStable)
    {
        RunCoroutine(RunCleanBoundaryEof());
    }

    TEST(VlessConnTerminalRead, FragmentedHandshakePreservesPayloadAndReset)
    {
        RunCoroutine(RunFragmentedHandshake());
    }
} // namespace
