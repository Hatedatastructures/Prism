/**
 * @file Errors.cpp
 * @brief VLESS 请求解析和连接握手错误矩阵测试。
 */

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/LengthFrame.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>
#include <Prism/Protocols/Proxy/Vless/Types.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Address.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Request.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Vless = Prism::Vless;
    using Prism::AsBytes;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    /**
     * @brief 检查接入工厂返回的领域失败及空原生错误。
     * @param Result 待检查的接入结果。
     * @param Expected 预期的领域错误码。
     */
    auto ExpectFactoryFailure(const std::expected<Vless::AcceptedConnection, Prism::Fault::Failure>& Result,
        const Prism::Fault::Code Expected)
        -> void
    {
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Expected);
        EXPECT_FALSE(Result.error().Native);
    }

    /**
     * @brief 驱动测试协程并重抛完成时的异常。
     * @tparam A 测试协程类型。
     * @param IoContext 驱动协程的事件循环；协程完成时停止。
     * @param Coroutine 待运行的测试协程。
     */
    template <typename A>
    auto RunCoroutine(Net::io_context& IoContext, A Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
            [&](std::exception_ptr ErrorValue)
            {
                Exception = ErrorValue;
                IoContext.stop();
            });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    constexpr auto MakeUuid = []() -> std::array<std::uint8_t, 16>
    { return {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}; };

    /**
     * @brief 验证握手部分写入时保留原生失败并排空载体。
     * @param IoContext 驱动测试的事件循环，须保持至协程结束。
     * @return 等待握手断言及排空结束。
     */
    auto RunPartialNativeWriteFailure(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->WriteErrorBytes = 1;
        Raw->SetWriteError(Native);
        Vless::ClientConfig Config;
        Config.uuid = MakeUuid();
        const auto Target = Vless::Address{Vless::AddressType::Domain, "example.com", 443};
        auto Result = co_await Vless::Connect(Vless::ConnectParameters{Raw, Config, Target});
        EXPECT_FALSE(Result);
        if (Result)
            co_return;
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.error().Native, Native);
        EXPECT_EQ(Raw->Written.size(), 1u);
        EXPECT_TRUE(Raw->IsClosed());
        const auto Drain = co_await Raw->Activity()->Drain();
        EXPECT_TRUE(Drain);
    }

    /**
     * @brief 验证握手部分读取时保留原生失败并排空载体。
     * @param IoContext 驱动测试的事件循环，须保持至协程结束。
     * @return 等待握手断言及排空结束。
     */
    auto RunPartialNativeReadFailure(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->InjectRead({Vless::ProtocolVersion});
        Raw->ReadErrorBytes = 1;
        Raw->SetReadError(Native);
        Vless::ServerConfig Config;
        Config.uuid = MakeUuid();
        auto Result = co_await Vless::Accept(Raw, Config);
        EXPECT_FALSE(Result);
        if (Result)
            co_return;
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.error().Native, Native);
        EXPECT_EQ(Raw->ReadsDone, 1u);
        (void)Raw->Close();
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    /**
     * @brief 验证精确读取先交付完整字段并保留同读终态。
     * @param IoContext 驱动测试的事件循环，须保持至协程结束。
     * @return 等待读取断言及连接排空结束。
     */
    auto RunExactReadCopiesBytesBeforeNativeFailure(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, MakeUuid());
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->InjectRead({0xA5});
        Raw->ReadErrorBytes = 1;
        Raw->SetReadError(Native);
        Raw->EofOnDrain = true;
        std::array<std::uint8_t, 1> Buffer{};

        const auto ReadFailed = co_await Connection->ReadExact(Buffer);
        EXPECT_FALSE(ReadFailed);
        EXPECT_EQ(Buffer[0], 0xA5U);
        EXPECT_EQ(Raw->ReadsDone, 1U);
        std::array<std::byte, 1> TerminalBuffer{};
        const auto Terminal = co_await Connection->ReadSome(TerminalBuffer);
        EXPECT_EQ(Terminal.Bytes, 0U);
        EXPECT_EQ(Terminal.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Terminal.Failure.Native, Native);
        EXPECT_EQ(Raw->ReadsDone, 1U);
        const auto Closed = Connection->Close();
        EXPECT_TRUE(Closed);
        const auto ConnectionDrain = co_await Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        EXPECT_TRUE(Connection->Activity()->IsRetired());
        const auto RawDrain = co_await Raw->Activity()->Drain();
        EXPECT_TRUE(RawDrain);
        EXPECT_TRUE(Raw->Activity()->IsRetired());
    }

    /** @brief 保存服务端拒绝请求用例的输入和预期错误。 */
    struct RejectServerRequest final
    {
        std::shared_ptr<MemStream> Server;
        Vless::ServerConfig Config;
        Prism::Fault::Code Expected;
    };

    /**
     * @brief 接收请求并检查预期的拒绝结果。
     * @param Request 按值持有的载体、配置和预期错误。
     * @return 等待接入断言结束。
     */
    auto AcceptRejectedRequest(RejectServerRequest Request)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Vless::Accept(Request.Server, Request.Config);
        ExpectFactoryFailure(Result, Request.Expected);
    }

    /** @brief 描述服务端拒绝请求用例的 wire 和关闭条件。 */
    struct RejectScenario final
    {
        std::vector<std::uint8_t> Wire;
        Prism::Fault::Code Expected;
        bool CloseClientWrite;
        bool AssertWriteSucceeded;
    };

    /**
     * @brief 驱动服务端拒绝指定请求并排空两端载体。
     * @param IoContext 驱动测试的事件循环，须保持至协程结束。
     * @param Scenario 按值持有的请求字节和预期条件。
     * @return 等待拒绝断言及两端排空结束。
     */
    auto RunServerRejectScenario(Net::io_context& IoContext, RejectScenario Scenario)
        -> Net::awaitable<void>
    {
        auto [ClientEndpoint, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        auto Client = std::make_shared<MemStream>(std::move(ClientEndpoint));
        Vless::ServerConfig Config;
        Config.uuid = MakeUuid();
        auto Server = std::make_shared<MemStream>(std::move(ServerMemory));
        auto ServerTask = Net::co_spawn(IoContext.get_executor(),
            AcceptRejectedRequest(RejectServerRequest{Server, Config, Scenario.Expected}),
            Net::use_awaitable);
        std::error_code ErrorCode;
        const auto Write = co_await Client->WriteExact(AsBytes(std::span<const std::uint8_t>(Scenario.Wire)));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        EXPECT_EQ(Write.Bytes, Scenario.Wire.size());
        if (Scenario.AssertWriteSucceeded)
        {
            EXPECT_FALSE(ErrorCode);
        }
        if (Scenario.CloseClientWrite)
        {
            const auto ClientClose = Client->Close();
            EXPECT_TRUE(ClientClose);
        }
        co_await std::move(ServerTask);
        const auto ClientClose = Client->Close();
        EXPECT_TRUE(ClientClose);
        const auto ServerClose = Server->Close();
        EXPECT_TRUE(ServerClose);
        const auto ClientDrain = co_await Client->Activity()->Drain();
        EXPECT_TRUE(ClientDrain);
        const auto ServerDrain = co_await Server->Activity()->Drain();
        EXPECT_TRUE(ServerDrain);
    }

    TEST(VlessConnErrorMatrix, PartialHandshakeWritePreservesNativeFailure)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunPartialNativeWriteFailure(IoContext));
    }

    TEST(VlessConnErrorMatrix, PartialHandshakeReadPreservesNativeFailure)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunPartialNativeReadFailure(IoContext));
    }

    TEST(VlessConnErrorMatrix, ExactReadCopiesBytesBeforePropagatingNativeFailure)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunExactReadCopiesBytesBeforeNativeFailure(IoContext));
    }

    TEST(VlessCodec, ParseRequestRejectsUnknownAtyp)
    {
        std::vector<std::uint8_t> Wire{Vless::ProtocolVersion};
        const auto Uuid = MakeUuid();
        Wire.insert(Wire.end(), Uuid.begin(), Uuid.end());
        Wire.insert(Wire.end(), {0x00, static_cast<std::uint8_t>(Vless::Command::Tcp), 0x01, 0xBB, 0x09});
        Vless::RequestHeader Request;
        std::size_t Consumed = 17;

        EXPECT_EQ(Vless::ParseRequest(Wire, Request, Consumed), Error::BadMessage);
        EXPECT_EQ(Consumed, 17U);
    }

    TEST(VlessCodec, ParseRequestKeepsNeedMoreForTruncatedIpv4)
    {
        std::vector<std::uint8_t> Wire{Vless::ProtocolVersion};
        const auto Uuid = MakeUuid();
        Wire.insert(Wire.end(), Uuid.begin(), Uuid.end());
        Wire.insert(Wire.end(),
            {0x00, static_cast<std::uint8_t>(Vless::Command::Tcp), 0x01, 0xBB,
                static_cast<std::uint8_t>(Vless::AddressType::Ipv4), 127, 0});
        Vless::RequestHeader Request;
        std::size_t Consumed = 17;

        EXPECT_EQ(Vless::ParseRequest(Wire, Request, Consumed), Error::NeedMore);
        EXPECT_EQ(Consumed, 17U);
    }

    TEST(VlessConnErrorMatrix, BadUuid)
    {
        Net::io_context IoContext;
        std::vector<std::uint8_t> Wire{Vless::ProtocolVersion};
        Wire.insert(Wire.end(), 16, 0xAB); // 错误 UUID
        // addonsLen + cmd + port + atyp + addr(4B)：完整合法请求，仅 UUID 错误
        Wire.insert(Wire.end(), {0x00, 0x01, 0x01, 0xBB, 0x01, 0x01, 0x00, 0x50, 0x01});
        RunCoroutine(IoContext,
            RunServerRejectScenario(IoContext,
                RejectScenario{std::move(Wire), Prism::Fault::Code::AuthFailed, true, true}));
    }

    TEST(VlessConnErrorMatrix, BadVersion)
    {
        Net::io_context IoContext;
        std::vector<std::uint8_t> Wire{0x99}; // 错误版本
        Wire.insert(Wire.end(), 16, 0x01);
        Wire.insert(Wire.end(), {0x00, 0x01, 0x01, 0xBB, 0x01, 0x01, 0x00, 0x50});
        RunCoroutine(IoContext,
            RunServerRejectScenario(IoContext,
                RejectScenario{std::move(Wire), Prism::Fault::Code::BadMessage, false, false}));
    }

    TEST(VlessConnErrorMatrix, BadCommand)
    {
        Net::io_context IoContext;
        std::vector<std::uint8_t> Wire{Vless::ProtocolVersion};
        Wire.insert(Wire.end(), 16, 0x01);
        Wire.insert(Wire.end(), {0x00, 0x99, 0x01, 0xBB, 0x01, 0x01, 0x00, 0x50}); // 命令 0x99
        RunCoroutine(IoContext,
            RunServerRejectScenario(IoContext,
                RejectScenario{std::move(Wire), Prism::Fault::Code::BadMessage, false, false}));
    }

    TEST(VlessConnErrorMatrix, BadAddressType)
    {
        Net::io_context IoContext;
        std::vector<std::uint8_t> Wire{Vless::ProtocolVersion};
        Wire.insert(Wire.end(), 16, 0x01);
        Wire.insert(Wire.end(), {0x00, 0x01, 0x01, 0xBB, 0x09, 0x01, 0x00, 0x50}); // ATYP=9
        RunCoroutine(IoContext,
            RunServerRejectScenario(IoContext,
                RejectScenario{std::move(Wire), Prism::Fault::Code::BadMessage, false, false}));
    }

    TEST(VlessConnErrorMatrix, TruncatedHeader)
    {
        Net::io_context IoContext;
        std::vector<std::uint8_t> Wire{Vless::ProtocolVersion};
        Wire.insert(Wire.end(), 16, 0x01);
        Wire.insert(Wire.end(), {0x00, 0x01, 0x01, 0xBB}); // 截断
        RunCoroutine(IoContext,
            RunServerRejectScenario(IoContext,
                RejectScenario{std::move(Wire), Prism::Fault::Code::Eof, true, false}));
    }

} // namespace
