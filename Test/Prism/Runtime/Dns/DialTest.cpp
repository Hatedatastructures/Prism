/**
 * @file DialTest.cpp
 * @brief Runtime Session 通过 DNS 感知拨号完成真实回声链路。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Net/HostText.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Runtime/Session.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Fixtures/StreamFact.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Network = Prism::Network;
    using Tcp = Net::ip::tcp;
    using Prism::SharedIoCarrier;

    using Completion = Net::experimental::channel<void(boost::system::error_code, Fault::Code)>;

    /**
     * @brief 解析目标主机并按返回顺序尝试拨号。
     * @param Executor 按值接收的解析和拨号执行器。
     * @param Target 借用的目标地址，须保持至协程结束。
     * @return 首次成功返回共享载体；解析失败返回其错误，无地址返回 DnsFailed，全部拨号失败返回 Unreachable。
     */
    auto DialWithDns(Net::any_io_executor Executor, const Network::Target& Target)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        Network::Dns::Resolver Resolver(Executor);
        const auto Text = Prism::Network::ToText(Target.Host);
        auto Addresses = co_await Resolver.AsyncResolve(std::string(Text.View()));
        if (!Addresses)
        {
            co_return std::unexpected(Addresses.error());
        }
        if (Addresses->Empty())
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::DnsFailed});
        }
        const auto Port = Target.Port;
        for (const auto& Address : *Addresses)
        {
            std::error_code DialError;
            Network::DialEgress Dialer({Executor, {}, std::chrono::seconds(10)});
            auto Dialed = co_await Dialer.Connect(
                {Prism::Network::ParseHost(Address.to_string()).value_or(Prism::Network::Host{}), Port});
            SharedIoCarrier Connection;
            if (Dialed)
            {
                Connection = std::move(*Dialed);
                DialError.clear();
            }
            else
            {
                DialError = Fault::ToNative(Dialed.error());
            }
            if (!DialError && Connection)
            {
                co_return std::move(Connection);
            }
        }
        co_return std::unexpected(Fault::Failure{Fault::Code::Unreachable});
    }

    /**
     * @brief 将入站流包装为目标 localhost 的数据面。
     * @param Input 按值接收的入站流信息。
     * @param Port 测试回显服务端口。
     * @return 构造完成后返回携带入站流和目标的接纳结果。
     */
    auto AdmitDnsStream(Prism::Contract::StreamAcceptInput Input, std::uint16_t Port)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Input.Inbound)};
        Plane.Target.Route = Prism::Network::RouteKind::Forward;
        Plane.Target.Host = *Prism::Network::ParseHost("localhost");
        Plane.Target.Port = Port;
        co_return Plane;
    }

    /**
     * @brief 逐个接受连接并对单次读取的数据尝试回写。
     * @param Acceptor 借用的共享句柄本身须保持至协程结束。
     * @return 接受操作失败后完成；每条连接只处理一次读取。
     */
    auto RunEchoServer(const std::shared_ptr<Tcp::acceptor>& Acceptor)
        -> Net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code Error;
            auto Socket = co_await Acceptor->async_accept(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return;
            }
            std::array<std::byte, 4096> Buffer{};
            const auto Bytes = co_await Socket.async_read_some(
                Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
            if (!Error && Bytes != 0U)
            {
                co_await Socket.async_write_some(Net::buffer(Buffer, Bytes),
                                                 Net::redirect_error(Net::use_awaitable, Error));
            }
        }
    }

    /** @brief 保存会话 DNS 拨号与回显测试所需的状态。 */
    struct DnsSessionScenario final
    {
        /** @brief 借用的事件循环，须覆盖场景使用。 */
        Net::io_context& Io;
        /** @brief 共享持有的回显监听器。 */
        std::shared_ptr<Tcp::acceptor> EchoAcceptor;
        /** @brief 回显监听器绑定的端口。 */
        std::uint16_t EchoPort{0};
        /** @brief 客户端发送并检查的负载。 */
        std::string Payload;
        /** @brief 读取结果是否与负载相同。 */
        bool Echoed{false};
    };

    /**
     * @brief 运行使用 DNS 拨号的会话并检查回显和完成结果。
     * @param[in,out] Scenario 借用的场景状态，须保持至协程结束。
     * @return 收到会话完成报告并请求关闭双端内存流后完成。
     */
    auto RunDnsSessionScenario(DnsSessionScenario& Scenario)
        -> Net::awaitable<void>
    {
        auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Scenario.Io.get_executor());
        auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
        auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
        Options.Services->AcceptProtocol = std::make_shared<Prism::Testing::StreamFact>(
            [Port = Scenario.EchoPort](Prism::Contract::StreamAcceptInput Input)
            { return AdmitDnsStream(std::move(Input), Port); });
        Options.Services->Dial = [&Scenario](const Network::Target& Target)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Fault::Failure>>
        {
            auto Dialed = co_await DialWithDns(Scenario.Io.get_executor(), Target);
            if (!Dialed)
                co_return std::unexpected(Dialed.error());
            co_return Prism::Network::DialStream{std::move(*Dialed)};
        };
        auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
        auto Done = std::make_shared<Completion>(Scenario.Io.get_executor(), 1);
        Net::co_spawn(Scenario.Io, Session->Run(Server),
                      [Done](std::exception_ptr Error, Fault::Failure Result)
                      {
                          if (Error)
                          {
                              (void)Done->try_send(boost::system::error_code{}, Fault::Code::IoError);
                              return;
                          }
                          (void)Done->try_send(boost::system::error_code{}, Result.Code);
                      });

        std::error_code Error;
        const auto Write = co_await Client->WriteExact(std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(Scenario.Payload.data()), Scenario.Payload.size()));
        Error = Fault::ToNative(Write.Failure);
        EXPECT_FALSE(Error);
        (void)co_await Client->WriteShutdown();
        std::array<std::byte, 64> Buffer{};
        const auto Read = co_await Client->ReadSome(Buffer);
        Error = Fault::ToNative(Read.Failure);
        const auto Bytes = Read.Bytes;
        EXPECT_FALSE(Error);
        Scenario.Echoed =
            std::string(reinterpret_cast<const char*>(Buffer.data()), Bytes) == Scenario.Payload;
        Fault::Code SessionCode = Fault::Code::IoError;
        boost::system::error_code CompletionError;
        SessionCode = co_await Done->async_receive(Net::redirect_error(Net::use_awaitable, CompletionError));
        EXPECT_FALSE(CompletionError);
        EXPECT_EQ(SessionCode, Fault::Code::Success);
        (void)Client->Close();
        (void)Server->Close();
    }

    TEST(DnsDialSuite, RejectsScopedIpv6Address)
    {
        auto Address = Net::ip::make_address_v6("fe80::1");
        Address.scope_id(3);
        const auto Host = Network::ParseHost(Address.to_string());
        ASSERT_FALSE(Host);
        EXPECT_EQ(Host.error().Code, Fault::Code::InvalidArgument);
        EXPECT_TRUE(Network::ParseHost("fe80::1"));
    }

    TEST(DnsDialSuite, SessionDialViaDns)
    {
        Net::io_context Io;
        auto EchoAcceptor = std::make_shared<Tcp::acceptor>(Io, Tcp::endpoint(Tcp::v4(), 0));
        DnsSessionScenario Scenario{Io, EchoAcceptor, EchoAcceptor->local_endpoint().port(), "dns Dial"};
        Net::co_spawn(Io, RunEchoServer(EchoAcceptor), Net::detached);
        Prism::Testing::RunCoro(Io, RunDnsSessionScenario(Scenario));
        boost::system::error_code Error;
        EchoAcceptor->close(Error);
        EXPECT_TRUE(Scenario.Echoed);
    }

} // namespace
