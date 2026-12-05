/**
 * @file ErrorTest.cpp
 * @brief VLESS 数据报收发与隧道错误边界测试。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Contract/Services/Datagram.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Vless = Prism::Vless;
    namespace Fault = Prism::Fault;
    using Prism::AsBytes;
    using Prism::AsU8;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::MockTrans;
    using Prism::IoCarrier;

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
    /**
     * @brief 创建输入耗尽后返回 EOF 的数据报测试桩。
     * @param Executor 测试桩使用的执行器。
     * @return 新建的测试传输。
     */
    auto MakeMock(Net::any_io_executor Executor)
        -> std::shared_ptr<MockTrans>
    {
        auto Mock = std::make_shared<MockTrans>(Executor);
        Mock->EofOnDrain = true;
        Mock->TransportKind = Prism::IoCarrier::Type::Udp;
        return Mock;
    }

    /**
     * @brief 验证帧发送遇到写入错误时的进度和失败。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待发送断言结束。
     */
    auto RunSendWriteFail(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->FailNextWrite = true;
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        const std::string Payload = "x";
        const auto Result = co_await Datagram->AsyncSendDatagram(AsU8(Payload));
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::IoError);
        EXPECT_EQ(Result.WireBytes, 0U);
    }

    /**
     * @brief 验证读取帧头前遇到 EOF。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceiveHeadEof(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::Eof);
        EXPECT_EQ(Result.WireBytes, 0U);
    }

    /**
     * @brief 验证长度前缀截断时的错误和进度。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceiveTruncatedLengthPrefix(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->ToRead = {0x00};
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::BadMessage);
        EXPECT_EQ(Result.WireBytes, 1U);
    }

    /**
     * @brief 验证载荷部分到达后截断时的错误和进度。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceiveTruncatedPayload(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->ToRead = {0x00, 0x02, 'a'};
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::BadMessage);
        EXPECT_EQ(Result.WireBytes, 3U);
    }

    /**
     * @brief 验证读完长度后缺少载荷时的错误和进度。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceiveLengthWithoutPayload(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->ToRead = {0x00, 0x01};
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::BadMessage);
        EXPECT_EQ(Result.WireBytes, 2U);
    }

    /**
     * @brief 验证读取载荷时的 I/O 错误和帧进度。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceivePayloadIoError(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->ToRead = {0x00, 0x01};
        Raw->ReadFailAt = 2;
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::IoError);
        EXPECT_EQ(Result.WireBytes, 2U);
    }

    /**
     * @brief 验证读取载荷时遇到 EOF。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceivePayloadEof(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->ToRead = {0x00, 0x01};
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::BadMessage);
        EXPECT_EQ(Result.WireBytes, 2U);
    }

    /**
     * @brief 验证读取帧头时保留原生失败和已读字节。
     * @param Io 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待接收断言结束。
     */
    auto RunReceivePartialHeaderNative(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(Io.get_executor());
        Raw->ToRead = {0x00, 0x04, 0x21, 0x22};
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->SetReadError(Native);
        Raw->ReadErrorBytes = 2;
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload;
        const auto Result = co_await Datagram->AsyncReceiveDatagram(Payload);
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Failure.Native, Native);
        EXPECT_EQ(Result.WireBytes, 2U);
    }

    /** @brief 保存解析失败测试的隧道、对端和观测数据。 */
    struct UdpTunnelResolverFailureRequest final
    {
        std::shared_ptr<Vless::UdpTunnel> Tunnel;
        MemStream PeerMemory;
        std::error_code Native;
        std::shared_ptr<Prism::Testing::TrafficRecorder> Traffic;
    };

    /**
     * @brief 验证解析失败经运行、排空和流量事件保留原生原因。
     * @param Request 移交的隧道、对端和预期失败。
     * @return 等待断言和排空尝试结束。
     */
    auto RunUdpTunnelResolverFailure(UdpTunnelResolverFailureRequest Request)
        -> Net::awaitable<void>
    {
        const auto RunResult = co_await Request.Tunnel->Run();
        EXPECT_FALSE(RunResult);
        if (!RunResult) EXPECT_EQ(RunResult.error().Code, Fault::Code::ConnectionReset);
        const auto Drained = co_await Request.Tunnel->Drain();
        EXPECT_FALSE(Drained);
        if (!Drained)
        {
            EXPECT_EQ(Drained.error().Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Drained.error().Native, Request.Native);
        }
        EXPECT_EQ(Request.Traffic->Calls, 1);
        EXPECT_EQ(Request.Traffic->LastEvent.Failure.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Request.Traffic->LastEvent.Failure.Native, Request.Native);
        (void)Request.PeerMemory.Close();
    }

    /**
     * @brief 验证关闭后的 VLESS 数据报发送与接收均返回状态错误。
     * @param IoContext 驱动测试载体的事件循环，须保持至协程结束。
     * @return 等待排空及收发断言结束。
     */
    auto RunClosedStateOperations(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        auto Datagram = std::make_shared<Vless::Dgram<>>(Raw);
        Datagram->Close();
        const auto Activity = Datagram->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
        {
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        if (!Drained)
        {
            co_return;
        }
        const std::string Payload = "x";
        const auto Send = co_await Datagram->AsyncSendDatagram(AsU8(Payload));
        EXPECT_TRUE(Send.Failure.Failed());
        std::vector<std::uint8_t> Output;
        const auto Receive = co_await Datagram->AsyncReceiveDatagram(Output);
        EXPECT_TRUE(Receive.Failure.Failed());
    }
} // namespace

TEST(VlessDgramErr, SendWriteFail)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunSendWriteFail(Ioc));
}

TEST(VlessDgramErr, ReceiveHeadEof)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceiveHeadEof(Ioc));
}

TEST(VlessDgramErr, ReceiveTruncatedLengthPrefix)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceiveTruncatedLengthPrefix(Ioc));
}

TEST(VlessDgramErr, ReceiveTruncatedPayload)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceiveTruncatedPayload(Ioc));
}

TEST(VlessDgramErr, ReceiveLengthWithoutPayload)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceiveLengthWithoutPayload(Ioc));
}

TEST(VlessDgramErr, ReceivePayloadIoError)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceivePayloadIoError(Ioc));
}

TEST(VlessDgramErr, ReceivePayloadEof)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceivePayloadEof(Ioc));
}

TEST(VlessDgramErr, ReceivePartialHeaderPreservesNative)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunReceivePartialHeaderNative(Ioc));
}

TEST(VlessDgramErr, ClosedStateOperations)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, RunClosedStateOperations(IoContext));
}

TEST(VlessDgramErr, UdpTunnelCleanFrameBoundaryEofDrainsSuccessfully)
{
    Net::io_context Ioc;
    auto [ClientMemory, PeerMemory] = MakeMemoryPair(Ioc.get_executor());
    auto Peer = std::make_shared<MemStream>(std::move(PeerMemory));
    auto Connection = std::make_shared<Vless::Conn<>>(
        std::make_shared<MemStream>(std::move(ClientMemory)),
        std::array<std::uint8_t, Vless::UuidLen>{});
    Vless::UdpTunnelOptions Options;
    Options.Target = Vless::Address{Vless::AddressType::Ipv4, "127.0.0.1", 53};
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(
        std::move(Connection), std::move(Options));

    RunCoroutine(Ioc, [&]() -> Net::awaitable<void>
    {
        const auto PeerShutdown = co_await Peer->WriteShutdown();
        EXPECT_TRUE(PeerShutdown.has_value());
        EXPECT_TRUE((co_await Tunnel->Run()).has_value());
        const auto Drained = co_await Tunnel->Drain();
        EXPECT_TRUE(Drained);
        const auto PeerClosed = Peer->Close();
        EXPECT_TRUE(PeerClosed.has_value());
    });
}

TEST(VlessDgramErr, UdpTunnelResolverFailurePreservesNativeThroughDrain)
{
    Net::io_context Ioc;
    auto [ClientMemory, PeerMemory] = MakeMemoryPair(Ioc.get_executor());
    auto Connection = std::make_shared<Vless::Conn<>>(
        std::make_shared<MemStream>(std::move(ClientMemory)),
        std::array<std::uint8_t, Vless::UuidLen>{});
    Vless::UdpTunnelOptions Options;
    auto Traffic = std::make_shared<Prism::Testing::TrafficRecorder>();
    Options.Services.Traffic = Traffic;
    Options.Target = Vless::Address{
        Vless::AddressType::Domain, "resolver.invalid", 53};
    const auto Native = std::make_error_code(std::errc::connection_reset);
    Options.Services.Resolve = [Native](Prism::Network::Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Fault::Failure>>
    {
        co_return std::unexpected(Fault::Failure{Fault::Code::ConnectionReset, Native});
    };
    auto Tunnel = std::make_shared<Vless::UdpTunnel>(
        std::move(Connection), std::move(Options));

    RunCoroutine(Ioc, RunUdpTunnelResolverFailure(
        UdpTunnelResolverFailureRequest{
            Tunnel, std::move(PeerMemory), Native, Traffic}));
}

