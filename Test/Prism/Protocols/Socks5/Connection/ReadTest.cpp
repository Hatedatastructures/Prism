/**
 * @file ReadTest.cpp
 * @brief SOCKS5 完整请求与同次读取终态的顺序回归。
 */
#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Socks5/Conn.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Socks5 = Prism::Socks5;

    /** @brief 按预设字节和终态交付读取结果的测试载体。 */
    class TerminalTransmission final : public Prism::IoCarrier
    {
    public:
        TerminalTransmission(Net::any_io_executor Executor, std::vector<std::byte> Input,
                             Fault::Failure Terminal)
            : Prism::IoCarrier(std::move(Executor)), Input_(std::move(Input)), Terminal_(std::move(Terminal))
        {
        }

        [[nodiscard]] auto ReadsDone() const noexcept
            -> std::size_t
        {
            return ReadsDone_;
        }

        /**
         * @brief 限制每次底层读取交付的字节数。
         * @param Limit 每次读取最多交付的字节数。
         */
        auto LimitRead(std::size_t Limit) noexcept
            -> void
        {
            ReadLimit_ = Limit;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadsDone_;
            const auto Count = (std::min)({Buffer.size(), Input_.size() - Offset_, ReadLimit_});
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
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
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
        std::size_t Offset_{0};
        std::size_t ReadsDone_{0};
        /** @brief 每次底层读取最多交付的字节数。 */
        std::size_t ReadLimit_{(std::numeric_limits<std::size_t>::max)()};
    };

    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)};
    }

    [[nodiscard]] auto EofFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Eof};
    }

    /** @brief 关闭传输并等待它自己的所有 I/O 预约退出。 */
    auto CloseAndDrain(Prism::IoCarrier& Carrier)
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

    /** @brief 等待已由上层关闭的底层传输退出。 */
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

    [[nodiscard]] auto RequestWire()
        -> std::vector<std::byte>
    {
        return {std::byte{0x05}, std::byte{0x01}, std::byte{0x00}, std::byte{0x05}, std::byte{0x01},
                std::byte{0x00}, std::byte{0x01}, std::byte{0x7F}, std::byte{0x00}, std::byte{0x00},
                std::byte{0x01}, std::byte{0x01}, std::byte{0xBB}};
    }

    auto RunHandshakeTerminal(Fault::Failure Terminal, const bool CompleteRequest)
        -> Net::awaitable<void>
    {
        auto Wire = RequestWire();
        if (!CompleteRequest)
        {
            Wire.resize(8U);
        }
        const auto ExpectedReads = 1U;
        auto Raw = std::make_shared<TerminalTransmission>(co_await Net::this_coro::executor, std::move(Wire),
                                                          Terminal);
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;
        Config.EnableAuth = false;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_EQ(static_cast<bool>(Handshake), CompleteRequest);
        EXPECT_EQ(Raw->ReadsDone(), ExpectedReads);
        if (CompleteRequest && Handshake)
        {
            EXPECT_EQ(Handshake->Cmd, Socks5::Command::Connect);
            EXPECT_EQ(Handshake->Target.Type, Socks5::AddressType::Ipv4);
            EXPECT_EQ(Handshake->Target.Host, "127.0.0.1");
            EXPECT_EQ(Handshake->Target.Port, 443U);
        }
        else if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Terminal.Code);
            EXPECT_EQ(Handshake.error().Native, Terminal.Native);
        }

        const auto Reads = Raw->ReadsDone();
        std::array<std::byte, 8> Buffer{};
        for (std::size_t Attempt = 0; Attempt < 2U; ++Attempt)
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

    auto RunCleanBoundaryEof()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<TerminalTransmission>(co_await Net::this_coro::executor,
                                                          std::vector<std::byte>{}, EofFailure());
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;
        Config.EnableAuth = false;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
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

    /** @brief 握手前零字节 native reset 后重复读取应返回原错误且不重读。 */
    auto RunZeroByteNativeReset()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<TerminalTransmission>(co_await Net::this_coro::executor,
                                                          std::vector<std::byte>{}, ResetFailure());
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;
        Config.EnableAuth = false;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Handshake.error().Native, ResetFailure().Native);
        }
        EXPECT_EQ(Raw->ReadsDone(), 1U);

        std::array<std::byte, 8> Buffer{};
        for (std::size_t Attempt = 0; Attempt != 2U; ++Attempt)
        {
            const auto Read = co_await Connection->ReadSome(Buffer);
            EXPECT_EQ(Read.Bytes, 0U);
            EXPECT_EQ(Read.Failure.Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Read.Failure.Native, ResetFailure().Native);
            EXPECT_EQ(Raw->ReadsDone(), 1U);
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /** @brief 握手与首个应用载荷同读时，先交付载荷再报告终态。 */
    auto RunCoalescedPayloadBeforeTerminal()
        -> Net::awaitable<void>
    {
        auto Wire = RequestWire();
        const std::array<std::byte, 4> Payload{std::byte{0x64}, std::byte{0x61}, std::byte{0x74},
                                               std::byte{0x61}};
        Wire.insert(Wire.end(), Payload.begin(), Payload.end());
        auto Raw = std::make_shared<TerminalTransmission>(co_await Net::this_coro::executor, std::move(Wire),
                                                          ResetFailure());
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;
        Config.EnableAuth = false;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_TRUE(Handshake);
        if (!Handshake)
        {
            EXPECT_TRUE(co_await CloseAndDrain(*Connection));
            EXPECT_TRUE(co_await DrainActivity(*Raw));
            co_return;
        }

        std::array<std::byte, 8> Buffer{};
        const auto PayloadRead = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(PayloadRead.Bytes, Payload.size());
        EXPECT_FALSE(PayloadRead.Failure.Failed());
        EXPECT_TRUE(std::equal(Payload.begin(), Payload.end(), Buffer.begin()));

        const auto TerminalRead = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(TerminalRead.Bytes, 0U);
        EXPECT_EQ(TerminalRead.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(TerminalRead.Failure.Native, ResetFailure().Native);
        EXPECT_EQ(Raw->ReadsDone(), 1U);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 按字节接收握手和载荷，核对数据、终态及退休顺序。
     * @param ClientSide 为 true 时检查客户端，否则检查服务端。
     * @return 等待握手、读取及活动排空结束。
     */
    auto RunFragmentedHandshake(const bool ClientSide)
        -> Net::awaitable<void>
    {
        auto Wire = RequestWire();
        if (ClientSide)
        {
            Wire = {std::byte{0x05}, std::byte{0x00}, std::byte{0x05}, std::byte{0x00},
                    std::byte{0x00}, std::byte{0x01}, std::byte{0x7F}, std::byte{0x00},
                    std::byte{0x00}, std::byte{0x01}, std::byte{0x01}, std::byte{0xBB}};
        }
        const std::array<std::byte, 3> Payload{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}};
        Wire.insert(Wire.end(), Payload.begin(), Payload.end());
        const auto ExpectedReads = Wire.size();
        auto Raw = std::make_shared<TerminalTransmission>(co_await Net::this_coro::executor, std::move(Wire),
                                                          EofFailure());
        Raw->LimitRead(1U);
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        bool Handshaken = false;
        if (ClientSide)
        {
            Socks5::Request Request;
            Request.Target.Type = Socks5::AddressType::Ipv4;
            Request.Target.Host = "127.0.0.1";
            Request.Target.Port = 443U;
            const auto Handshake = co_await Connection->WriteHandshake(Request, Socks5::ClientConfig{});
            EXPECT_TRUE(Handshake);
            Handshaken = Handshake.has_value();
        }
        else
        {
            const auto Handshake = co_await Connection->ReadHandshake(Socks5::ServerConfig{});
            EXPECT_TRUE(Handshake);
            Handshaken = Handshake.has_value();
            if (Handshake)
            {
                EXPECT_EQ(Handshake->Cmd, Socks5::Command::Connect);
                EXPECT_EQ(Handshake->Target.Host, "127.0.0.1");
                EXPECT_EQ(Handshake->Target.Port, 443U);
            }
        }
        if (Handshaken)
        {
            std::array<std::byte, 1> Buffer{};
            std::size_t Delivered = 0;
            bool SawEof = false;
            for (const auto Byte : Payload)
            {
                const auto Read = co_await Connection->ReadSome(Buffer);
                EXPECT_EQ(Read.Bytes, 1U);
                if (Read.Bytes == 1U)
                {
                    EXPECT_EQ(Buffer[0], Byte);
                    ++Delivered;
                }
                if (Read.Failure.Failed())
                {
                    EXPECT_EQ(Read.Failure.Code, Fault::Code::Eof);
                    SawEof = Read.Failure.Code == Fault::Code::Eof;
                    break;
                }
                if (Read.Bytes != 1U)
                    break;
            }
            EXPECT_EQ(Delivered, Payload.size());
            if (!SawEof)
            {
                const auto End = co_await Connection->ReadSome(Buffer);
                EXPECT_EQ(End.Bytes, 0U);
                EXPECT_EQ(End.Failure.Code, Fault::Code::Eof);
            }
            EXPECT_GE(Raw->ReadsDone(), ExpectedReads);
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 检查认证用户名或密码截断后的错误和活动排空。
     * @param Password 为 true 时截断密码，否则截断用户名。
     * @return 等待握手失败和活动排空。
     */
    auto RunAuthTruncation(const bool Password)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Wire{std::byte{0x05}, std::byte{0x01}, std::byte{0x02},
                                    std::byte{0x01}, std::byte{0x05}, std::byte{'u'}};
        if (Password)
        {
            Wire = {std::byte{0x05}, std::byte{0x01}, std::byte{0x02}, std::byte{0x01},
                    std::byte{0x01}, std::byte{'u'}, std::byte{0x05}, std::byte{'p'}};
        }
        auto Raw = std::make_shared<TerminalTransmission>(co_await Net::this_coro::executor, std::move(Wire),
                                                          EofFailure());
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;
        Config.EnableAuth = true;
        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_FALSE(Handshake);
        if (!Handshake)
            EXPECT_EQ(Handshake.error().Code, Fault::Code::Eof);
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
    }

    /**
     * @brief 检查握手读取进度越界时的失败和活动排空。
     * @return 等待握手断言、连接关闭及底层活动排空。
     */
    auto RunOverreportedHandshakeRead()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<Prism::MockTrans>(co_await Net::this_coro::executor);
        Raw->OverreportRead = true;
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Fault::Code::InvalidArgument);
        }
        EXPECT_EQ(Raw->ReadsDone, 1U);
        EXPECT_TRUE(Raw->Written.empty());
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
        EXPECT_TRUE(Raw->Activity()->IsRetired());
    }

    /**
     * @brief 检查方法选择回复进度越界时的失败和活动排空。
     * @return 等待握手断言、连接关闭及底层活动排空。
     */
    auto RunOverreportedHandshakeWrite()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<Prism::MockTrans>(co_await Net::this_coro::executor);
        Raw->InjectRead({0x05, 0x01, 0x00});
        Raw->OverreportWrite = true;
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Fault::Code::IoError);
        }
        EXPECT_EQ(Raw->WritesDone, 1U);
        EXPECT_TRUE(Raw->Written.empty());
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
        EXPECT_TRUE(Raw->Activity()->IsRetired());
    }

    /**
     * @brief 检查完整 greeting 与 reset 同次到达时的顺序和首因。
     * @return 等待握手断言、连接关闭及底层活动排空。
     */
    auto RunGreetingBeforeReset()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<Prism::MockTrans>(co_await Net::this_coro::executor);
        Raw->InjectRead({0x05, 0x01, 0x00});
        Raw->ReadErrorBytes = 3U;
        Raw->SetReadError(std::make_error_code(std::errc::connection_reset));
        auto Connection = std::make_shared<Socks5::Conn<>>(Raw);
        Socks5::ServerConfig Config;

        const auto Handshake = co_await Connection->ReadHandshake(Config);
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Handshake.error().Native, ResetFailure().Native);
        }
        EXPECT_EQ(Raw->ReadsDone, 1U);
        EXPECT_GE(Raw->Written.size(), 2U);
        if (Raw->Written.size() >= 2U)
        {
            EXPECT_EQ(Raw->Written[0], 0x05U);
            EXPECT_EQ(Raw->Written[1], 0x00U);
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Raw));
        EXPECT_TRUE(Raw->Activity()->IsRetired());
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

    TEST(Socks5ConnTerminalRead, CompleteRequestPrecedesReset)
    {
        RunCoroutine(RunHandshakeTerminal(ResetFailure(), true));
    }

    TEST(Socks5ConnTerminalRead, CompleteRequestPrecedesEof)
    {
        RunCoroutine(RunHandshakeTerminal(EofFailure(), true));
    }

    TEST(Socks5ConnTerminalRead, PartialAddressResetIsSticky)
    {
        RunCoroutine(RunHandshakeTerminal(ResetFailure(), false));
    }

    TEST(Socks5ConnTerminalRead, PartialAddressEofIsSticky)
    {
        RunCoroutine(RunHandshakeTerminal(EofFailure(), false));
    }

    TEST(Socks5ConnTerminalRead, ZeroByteNativeResetIsSticky)
    {
        RunCoroutine(RunZeroByteNativeReset());
    }

    TEST(Socks5ConnTerminalRead, CoalescedPayloadPrecedesNativeFailure)
    {
        RunCoroutine(RunCoalescedPayloadBeforeTerminal());
    }

    TEST(Socks5ConnTerminalRead, FragmentedHandshakePreservesPayloadAndEof)
    {
        RunCoroutine(RunFragmentedHandshake(false));
    }

    TEST(Socks5ConnTerminalRead, FragmentedClientHandshakePreservesPayloadAndEof)
    {
        RunCoroutine(RunFragmentedHandshake(true));
    }

    TEST(Socks5ConnTerminalRead, TruncatedUserpassPreservesEofAndDrains)
    {
        RunCoroutine(RunAuthTruncation(false));
        RunCoroutine(RunAuthTruncation(true));
    }

    TEST(Socks5ConnTerminalRead, CleanBoundaryEofIsStable)
    {
        RunCoroutine(RunCleanBoundaryEof());
    }

    TEST(Socks5ConnTerminalRead, RejectsOverreportedHandshakeRead)
    {
        RunCoroutine(RunOverreportedHandshakeRead());
    }

    TEST(Socks5ConnTerminalRead, RejectsOverreportedHandshakeWrite)
    {
        RunCoroutine(RunOverreportedHandshakeWrite());
    }

    TEST(Socks5ConnTerminalRead, CompleteGreetingPrecedesReset)
    {
        RunCoroutine(RunGreetingBeforeReset());
    }
} // namespace
