/**
 * @file E2ETest.cpp
 * @brief VMess TCP 监听接入与中继测试。
 * @details 覆盖认证、半关闭和空闲超时。
 */

#include "VmessFix.hpp"

namespace
{
    TEST(TcpListener, VmessTcpConnectFullChain)
    {
        const auto Result = RunVmessConnect(
            Vmess::Address{Vmess::AddressType::Domain, "example.com", 443},
            Vmess::ClientConfig{TestUuid()},
            Vmess::ServerConfig{TestUuid()});
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::Success);
        EXPECT_EQ(Result.Echo, "vmess runtime payload");
        EXPECT_EQ(Result.Host, "example.com");
        EXPECT_EQ(Result.Port, "443");
    }

    TEST(TcpListener, VmessTcpConnectIpv4)
    {
        const auto Result = RunVmessConnect(
            Vmess::Address{Vmess::AddressType::Ipv4, "1.2.3.4", 80},
            Vmess::ClientConfig{TestUuid()},
            Vmess::ServerConfig{TestUuid()});
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::Success);
        EXPECT_EQ(Result.Echo, "vmess runtime payload");
        EXPECT_EQ(Result.Host, "1.2.3.4");
        EXPECT_EQ(Result.Port, "80");
    }

    TEST(TcpListener, VmessTcpConnectIpv6)
    {
        std::string WireHost(16, '\0');
        WireHost.back() = '\x01';
        const auto Result = RunVmessConnect(
            Vmess::Address{Vmess::AddressType::Ipv6, std::move(WireHost), 80},
            Vmess::ClientConfig{TestUuid()},
            Vmess::ServerConfig{TestUuid()});
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Failure.Code, Fault::Code::Success);
        EXPECT_EQ(Result.Echo, "vmess runtime payload");
        // 正式网络目标将 16 字节 loopback 呈现为数值文本。
        const auto Host = Network::ParseHost(Result.Host);
        ASSERT_TRUE(Host);
        const auto Address = Network::IpAddress(*Host);
        ASSERT_TRUE(Address);
        ASSERT_TRUE(Address->is_v6());
        EXPECT_EQ(Address->to_v6().to_bytes(),
            Net::ip::address_v6::loopback().to_bytes());
        EXPECT_EQ(Result.Port, "80");
    }

    TEST(TcpListener, VmessTcpConnectBadUuid)
    {
        // 服务端期望 TestUuid，客户端使用全零；检查连接失败且无回显。
        const auto Result = RunVmessConnect(
            Vmess::Address{Vmess::AddressType::Domain, "example.net", 22},
            Vmess::ClientConfig{},
            Vmess::ServerConfig{TestUuid()});
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_TRUE(Result.Echo.empty());
    }

    TEST(TcpListener, VmessTcpConnectDialRefused)
    {
        Net::io_context Io;
        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VmessSessionFactory{
                {}, Vmess::ServerConfig{TestUuid()}, {}, {}, true},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{2})});

        bool SawClose = false;
        RunCoro(Io, RunVmessDialRefusedFlow(
            VmessDialRefusedFlow{Io, Listener, SawClose}));
        EXPECT_TRUE(SawClose);
    }

    TEST(TcpListener, VmessTcpConnectHalfCloseClient)
    {
        Net::io_context Io;
        auto Echo = StartVmessTcpEcho(Io);
        const auto EchoPort = Echo.Acceptor->local_endpoint().port();
        auto StateObj = std::make_shared<VmessChain>(
            VmessChain{Io.get_executor(), EchoPort});
        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VmessSessionFactory{
                StateObj, Vmess::ServerConfig{TestUuid()}},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{3})});

        bool CleanEof = false;
        RunCoro(Io, RunVmessHalfCloseFlow(
            VmessHalfCloseFlow{Io, Listener, Echo, CleanEof}));
        EXPECT_TRUE(CleanEof);
        EXPECT_FALSE(*Echo.Failure);
    }

    TEST(TcpListener, VmessTcpLargePayloadHalfCloseDrain)
    {
        Net::io_context Io;
        auto Echo = StartVmessTcpEcho(Io);
        const auto EchoPort = Echo.Acceptor->local_endpoint().port();
        auto StateObj = std::make_shared<VmessChain>(
            VmessChain{Io.get_executor(), EchoPort});

        Runtime::TcpListen Listen(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VmessSessionFactory{
                StateObj, Vmess::ServerConfig{TestUuid()}},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{5})});

        VmessLargePayloadResult Result;
        const auto Expected = MakeVmessLargePayload();
        Result.Sent = Expected;
        RunCoro(Io, RunVmessLargePayloadFlow(
            VmessLargePayloadFlow{Io, Listen, Echo, Result}));

        EXPECT_TRUE(Result.Failure.Succeeded())
            << Prism::Fault::Describe(Result.Failure.Code);
        EXPECT_TRUE(Result.SameExecutor);
        EXPECT_TRUE(Result.ShutdownDelivered);
        EXPECT_TRUE(Result.CleanEof);
        EXPECT_TRUE(Result.Closed);
        EXPECT_TRUE(Result.Drained);
        EXPECT_EQ(Result.Sent.size(), VmessLargePayloadSize);
        EXPECT_EQ(Result.Received.size(), VmessLargePayloadSize);
        EXPECT_TRUE(Result.Received == Expected);
        EXPECT_FALSE(*Echo.Failure);
    }

    TEST(TcpListener, VmessTcpConnectIdleTimeout)
    {
        Net::io_context Io;
        auto Echo = StartVmessTcpEcho(Io);
        const auto EchoPort = Echo.Acceptor->local_endpoint().port();
        auto StateObj = std::make_shared<VmessChain>(
            VmessChain{Io.get_executor(), EchoPort});

        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VmessSessionFactory{
                StateObj, Vmess::ServerConfig{TestUuid()}, std::chrono::milliseconds(150)},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{4})});

        bool Closed = false;
        RunCoro(Io, RunVmessIdleFlow(
            VmessIdleFlow{Io, Listener, Echo, Closed}));
        EXPECT_TRUE(Closed);
        EXPECT_FALSE(*Echo.Failure);
    }
} // namespace
