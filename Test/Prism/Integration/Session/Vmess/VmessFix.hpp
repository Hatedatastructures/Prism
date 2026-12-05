/**
 * @file VmessFix.hpp
 * @brief VMess TCP 监听接入与中继测试。
 * @details 覆盖认证、半关闭和空闲超时。
 */

#pragma once

#include <gtest/gtest.h>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>
#include "TcpHelp.hpp"

namespace
{
    /** @brief 测试使用的 Boost.Asio 命名空间。 */
    namespace Net = boost::asio;
    /** @brief 测试使用的运行时命名空间。 */
    namespace Runtime = Prism::Runtime;
    /** @brief 测试使用的网络服务命名空间。 */
    namespace Network = Prism::Network;
    /** @brief 测试使用的 VMess 协议命名空间。 */
    namespace Vmess = Prism::Vmess;
    /** @brief 测试使用的故障类型命名空间。 */
    namespace Fault = Prism::Fault;
    using Prism::Error;
    using Prism::SharedIoCarrier;
    /** @brief 测试使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;

    /** @brief VMess 端到端测试的共享辅助命名空间。 */
    namespace VmessSupport = Prism::Testing::VmessTcpE2E;
    using VmessSupport::CloseVmessConnection;
    using VmessSupport::ConnectResult;
    using VmessSupport::DialVmessListener;
    using VmessSupport::FinishVmessListener;
    using VmessSupport::FinishVmessTcpFlow;
    using VmessSupport::StartVmessListener;
    using VmessSupport::StartVmessTcpEcho;
    using VmessSupport::TestUuid;
    using VmessSupport::VmessSessionFactory;
    using VmessSupport::VmessTcpEchoOwner;
    using VmessSupport::VmessChain;

    // 公共样板（RunCoro/echo 上游/尾部读取见 <TestSupport/Fixtures/RunHelp.hpp>）
    using Prism::Testing::RunCoro;

    /** @brief 组织 VMess 建连场景；借用对象须保持至协程结束。 */
    struct VmessConnectFlow final
    {
        /** @brief 驱动建连和回显的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 接收入站连接的监听器。 */
        Runtime::TcpListen& Listener;
        /** @brief 上游 TCP 回显服务。 */
        VmessTcpEchoOwner& Echo;
        /** @brief 客户端请求的目标地址。 */
        const Vmess::Address& Target;
        /** @brief 客户端握手配置。 */
        const Vmess::ClientConfig& ClientConfig;
        /** @brief 保存请求目标的共享链路状态。 */
        std::shared_ptr<VmessChain> Chain;
        /** @brief 接收连接、目标及回显结果。 */
        ConnectResult& Result;
    };

    /**
     * @brief 驱动 VMess 监听、准入、拨号和回显链路。
     * @param Flow 场景资源和结果；借用项须保持有效至协程结束。
     * @return 等待链路运行和监听器、回显服务收口。
     */
    auto RunVmessConnectFlow(VmessConnectFlow Flow)
        -> Net::awaitable<void>
    {
        auto &Result = Flow.Result;
        std::exception_ptr FirstFailure;
        std::shared_ptr<Vmess::Conn<>> Proxy;
        try
        {
            if (!co_await StartVmessListener(Flow.Listener))
            {
                Result.Failure = Prism::Testing::FailureFromProtocolError(
                    Prism::Error::IoError);
            }
            else
            {
                auto Raw = co_await DialVmessListener(Flow.Ioc, Flow.Listener);
                if (!Raw)
                {
                    Result.Failure = Raw.error();
                }
                else
                {
                    auto ProtocolConnect = co_await Vmess::Connect(
                        Vmess::ConnectParameters{
                            std::move(*Raw), Flow.ClientConfig, Flow.Target,
                            Vmess::Command::Tcp});
                    if (!ProtocolConnect)
                    {
                        Result.Failure = ProtocolConnect.error();
                    }
                    else if (!*ProtocolConnect)
                    {
                        Result.Failure = {Fault::Code::InvalidArgument, {}};
                    }
                    else
                    {
                        Proxy = std::move(*ProtocolConnect);
                    }
                    if (Proxy)
                    {
                        const std::string Payload = "vmess runtime payload";
                        const auto Write = co_await Proxy->WriteExact(std::span<const std::byte>(
                            reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
                        auto IoFailure = Write.Failure;
                        if (!IoFailure.Failed() && Write.Bytes != Payload.size())
                        {
                            IoFailure = {Fault::Code::IoError};
                        }
                        std::array<std::byte, 64> Buffer{};
                        std::size_t Received = 0;
                        while (!IoFailure.Failed() && Received < Payload.size())
                        {
                            const auto Read = co_await Proxy->ReadSome(
                                std::span<std::byte>(Buffer).subspan(Received));
                            const auto Remaining = Payload.size() - Received;
                            if (Read.Bytes > Remaining)
                            {
                                IoFailure = {Fault::Code::InvalidArgument, Read.Failure.Native};
                                break;
                            }
                            Received += Read.Bytes;
                            if (Read.Failure.Failed())
                            {
                                IoFailure = Read.Failure;
                                break;
                            }
                            if (Read.Bytes == 0U)
                            {
                                IoFailure = {Fault::Code::Eof};
                                break;
                            }
                        }
                        if (IoFailure.Failed())
                        {
                            Result.Failure = IoFailure;
                        }
                        Result.Echo.assign(reinterpret_cast<const char *>(Buffer.data()), Received);
                        Result.Host = Flow.Chain->RequestedHost;
                        Result.Port = Flow.Chain->RequestedPort;
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        CloseVmessConnection(Proxy, FirstFailure);
        co_await FinishVmessTcpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    /** @brief 组织拨号拒绝场景；借用对象须保持至协程结束。 */
    struct VmessDialRefusedFlow final
    {
        /** @brief 驱动建连和读取的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 接收入站连接的监听器。 */
        Runtime::TcpListen& Listener;
        /** @brief 读取零字节或失败时置为 true。 */
        bool& SawClose;
    };

    /**
     * @brief 观察 VMess 拨号拒绝后的读取结果。
     * @param Flow 场景资源和关闭观察值；借用项须保持有效至协程结束。
     * @return 等待读取和监听器收口。
     */
    auto RunVmessDialRefusedFlow(VmessDialRefusedFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        std::shared_ptr<Vmess::Conn<>> Proxy;
        try
        {
            if (co_await StartVmessListener(Flow.Listener))
            {
                auto Raw = co_await DialVmessListener(Flow.Ioc, Flow.Listener);
                if (Raw)
                {
                    const auto ClientConfig = Vmess::ClientConfig{TestUuid()};
                    const auto Target = Vmess::Address{
                        Vmess::AddressType::Domain, "example.com", 80};
                    auto ProtocolConnect = co_await Vmess::Connect(
                        Vmess::ConnectParameters{
                            std::move(*Raw), ClientConfig, Target, Vmess::Command::Tcp});
                    if (!ProtocolConnect)
                    {
                        ADD_FAILURE() << "Unexpected protocol handshake failure: "
                            << Prism::Fault::Describe(ProtocolConnect.error().Code)
                            << " Native=" << ProtocolConnect.error().Native.category().name()
                            << ":" << ProtocolConnect.error().Native.value();
                    }
                    else if (!*ProtocolConnect)
                    {
                        ADD_FAILURE() << "Protocol Connect succeeded without a connection owner";
                    }
                    else
                    {
                        Proxy = std::move(*ProtocolConnect);
                    }
                    if (Proxy)
                    {
                        std::array<std::byte, 8> Buffer{};
                        const auto Read = co_await Proxy->ReadSome(Buffer);
                        Flow.SawClose = Read.Bytes == 0U || Read.Failure.Failed();
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        CloseVmessConnection(Proxy, FirstFailure);
        co_await FinishVmessListener(Flow.Listener, FirstFailure);
    }

    /** @brief 组织半关闭场景；借用对象须保持至协程结束。 */
    struct VmessHalfCloseFlow final
    {
        /** @brief 驱动建连和回显的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 接收入站连接的监听器。 */
        Runtime::TcpListen& Listener;
        /** @brief 上游 TCP 回显服务。 */
        VmessTcpEchoOwner& Echo;
        /** @brief 尾部读取为空且报告 EOF 时置为 true。 */
        bool& CleanEof;
    };

    /**
     * @brief 驱动 VMess 回显、写半关闭和尾部 EOF 检查。
     * @param Flow 场景资源和 EOF 观察值；借用项须保持有效至协程结束。
     * @return 等待回显检查和监听器、回显服务收口。
     */
    auto RunVmessHalfCloseFlow(VmessHalfCloseFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        std::shared_ptr<Vmess::Conn<>> Proxy;
        try
        {
            if (co_await StartVmessListener(Flow.Listener))
            {
                auto Raw = co_await DialVmessListener(Flow.Ioc, Flow.Listener);
                if (Raw)
                {
                    const auto ClientConfig = Vmess::ClientConfig{TestUuid()};
                    const auto Target = Vmess::Address{
                        Vmess::AddressType::Domain, "example.com", 80};
                    auto ProtocolConnect = co_await Vmess::Connect(
                        Vmess::ConnectParameters{
                            std::move(*Raw), ClientConfig, Target, Vmess::Command::Tcp});
                    if (!ProtocolConnect)
                    {
                        ADD_FAILURE() << "Unexpected protocol handshake failure: "
                            << Prism::Fault::Describe(ProtocolConnect.error().Code)
                            << " Native=" << ProtocolConnect.error().Native.category().name()
                            << ":" << ProtocolConnect.error().Native.value();
                    }
                    else if (!*ProtocolConnect)
                    {
                        ADD_FAILURE() << "Protocol Connect succeeded without a connection owner";
                    }
                    else
                    {
                        Proxy = std::move(*ProtocolConnect);
                    }
                    if (Proxy)
                    {
                        const std::string Payload = "half-Close Probe";
                        const auto Write = co_await Proxy->WriteExact(std::span<const std::byte>(
                            reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
                        auto IoFailure = Write.Failure;
                        if (!IoFailure.Failed() && Write.Bytes != Payload.size())
                        {
                            IoFailure = {Fault::Code::IoError};
                        }
                        std::array<std::byte, 64> Buffer{};
                        std::size_t Received = 0;
                        while (!IoFailure.Failed() && Received < Payload.size())
                        {
                            const auto Read = co_await Proxy->ReadSome(
                                std::span<std::byte>(Buffer).subspan(Received));
                            const auto Remaining = Payload.size() - Received;
                            if (Read.Bytes > Remaining)
                            {
                                IoFailure = {Fault::Code::InvalidArgument, Read.Failure.Native};
                                break;
                            }
                            Received += Read.Bytes;
                            if (Read.Failure.Failed())
                            {
                                IoFailure = Read.Failure;
                                break;
                            }
                            if (Read.Bytes == 0U)
                            {
                                IoFailure = {Fault::Code::Eof};
                                break;
                            }
                        }
                        EXPECT_EQ(Received, Payload.size());
                        EXPECT_FALSE(IoFailure.Failed());
                        const auto Shutdown = co_await Proxy->WriteShutdown();
                        EXPECT_TRUE(Shutdown);
                        std::array<std::byte, 8> Tail{};
                        const auto TailResult = co_await Prism::Testing::TailReadOutcomeGuarded(Proxy, Tail);
                        Flow.CleanEof = TailResult.Result.Bytes == 0 &&
                            TailResult.Result.Failure.Code == Prism::Fault::Code::Eof;
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        CloseVmessConnection(Proxy, FirstFailure);
        co_await FinishVmessTcpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    /** @brief 大载荷场景发送的数据字节数。 */
    inline constexpr std::size_t VmessLargePayloadSize{65537};
    /**
     * @brief 生成大载荷场景使用的测试字节。
     * @return 指定长度的非零循环字节序列。
     */
    auto MakeVmessLargePayload()
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(VmessLargePayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index % 251U) + 1U);
        }
        return Payload;
    }
    /** @brief 记录大载荷读写的错误、字节数和半关闭状态。 */
    struct VmessLargeIoOutcome final
    {
        /** @brief 本次读写或半关闭的失败原因。 */
        Fault::Failure Failure{};
        /** @brief 本次读写处理的字节数。 */
        std::size_t Bytes{0};
        /** @brief 写入完成后的半关闭是否成功。 */
        bool ShutdownDelivered{false};
    };

    /**
     * @brief 写入完整大载荷并请求写半关闭。
     * @param Proxy 借用的连接句柄，须保持有效至协程结束。
     * @param Payload 借用的载荷，须保持有效且不变至协程结束。
     * @return 等待写入及半关闭尝试，返回字节数、失败和半关闭结果。
     */
    auto WriteVmessLargePayload(
        const std::shared_ptr<Vmess::Conn<>> &Proxy,
        const std::span<const std::byte> Payload)
        -> Net::awaitable<VmessLargeIoOutcome>
    {
        const auto Write = co_await Proxy->WriteExact(Payload);
        if (Write.Bytes > Payload.size())
        {
            (void)Proxy->Close();
            co_return VmessLargeIoOutcome{Fault::Failure{Fault::Code::InvalidArgument, Write.Failure.Native},
                Write.Bytes, false};
        }
        if (Write.Failure.Failed())
        {
            (void)Proxy->Close();
            co_return VmessLargeIoOutcome{Write.Failure, Write.Bytes, false};
        }
        if (Write.Bytes != Payload.size())
        {
            (void)Proxy->Close();
            co_return VmessLargeIoOutcome{Fault::Failure{Fault::Code::IoError}, Write.Bytes, false};
        }
        const auto Shutdown = co_await Proxy->WriteShutdown();
        if (!Shutdown)
        {
            (void)Proxy->Close();
            co_return VmessLargeIoOutcome{Shutdown.error(), Write.Bytes, false};
        }
        co_return VmessLargeIoOutcome{Fault::Failure{}, Write.Bytes, true};
    }

    /**
     * @brief 分次读取大载荷。
     * @param Proxy 借用的连接句柄，须保持有效直至协程结束。
     * @param[out] Output 借用的输出缓冲区，须保持有效直至协程结束。
     * @return 等待接收结束，返回已接收字节数及失败原因。
     * @note 最后一次读取同时填满缓冲区并报告 EOF 时按成功处理。
     */
    auto ReadVmessLargePayload(
        const std::shared_ptr<Vmess::Conn<>> &Proxy,
        const std::span<std::byte> Output)
        -> Net::awaitable<VmessLargeIoOutcome>
    {
        std::size_t Received = 0;
        while (Received < Output.size())
        {
            const auto Read = co_await Proxy->ReadSome(Output.subspan(Received));
            const auto Remaining = Output.size() - Received;
            if (Read.Bytes > Remaining)
            {
                (void)Proxy->Close();
                co_return VmessLargeIoOutcome{Fault::Failure{Fault::Code::InvalidArgument, Read.Failure.Native},
                    Received, false};
            }
            Received += Read.Bytes;
            if (Read.Failure.Failed())
            {
                if (Received == Output.size() && Read.Failure.Code == Fault::Code::Eof)
                {
                    co_return VmessLargeIoOutcome{Fault::Failure{}, Received, false};
                }
                (void)Proxy->Close();
                co_return VmessLargeIoOutcome{Read.Failure, Received, false};
            }
            if (Read.Bytes == 0U)
            {
                (void)Proxy->Close();
                co_return VmessLargeIoOutcome{Fault::Failure{Fault::Code::Eof}, Received, false};
            }
        }
        co_return VmessLargeIoOutcome{Fault::Failure{}, Received, false};
    }

    /** @brief 记录大载荷收发、执行器和关闭排空结果。 */
    struct VmessLargePayloadResult final
    {
        /** @brief 大载荷场景记录的失败原因。 */
        Fault::Failure Failure{};
        /** @brief 待发送的测试载荷。 */
        std::vector<std::byte> Sent;
        /** @brief 接收到的回显载荷。 */
        std::vector<std::byte> Received;
        /** @brief 协程和连接是否使用同一执行器。 */
        bool SameExecutor{};
        /** @brief 写半关闭是否成功。 */
        bool ShutdownDelivered{};
        /** @brief 尾部读取是否为空且报告 EOF。 */
        bool CleanEof{};
        /** @brief 连接关闭请求是否成功。 */
        bool Closed{};
        /** @brief 连接活动的排空是否成功。 */
        bool Drained{};
    };

    /** @brief 组织大载荷场景；借用对象须保持至协程结束。 */
    struct VmessLargePayloadFlow final
    {
        /** @brief 驱动建连和回显的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 接收入站连接的监听器。 */
        Runtime::TcpListen& Listener;
        /** @brief 上游 TCP 回显服务。 */
        VmessTcpEchoOwner& Echo;
        /** @brief 接收大载荷运行及收口结果。 */
        VmessLargePayloadResult& Result;
    };

    /**
     * @brief 尝试关闭连接并排空连接活动。
     * @param Proxy 借用的连接句柄，须保持有效至协程结束；可为空。
     * @param[in,out] Result 接收关闭、排空及首个失败结果。
     * @param[in,out] FirstFailure 尚无异常时接收本次异常。
     * @return 等待关闭和排空尝试结束，结果写入传入的状态。
     */
    auto CloseAndDrainVmessLargePayload(const std::shared_ptr<Vmess::Conn<>> &Proxy,
        VmessLargePayloadResult &Result, std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            if (!Proxy)
            {
                co_return;
            }
            const auto Closed = Proxy->Close();
            Result.Closed = static_cast<bool>(Closed);
            if (!Closed && Result.Failure.Succeeded())
            {
                Result.Failure = Closed.error();
            }
            if (Closed)
            {
                const auto Dispatched = co_await Proxy->AwaitCloseDispatch();
                if (!Dispatched && Result.Failure.Succeeded())
                    Result.Failure = Dispatched.error();
            }
            const auto Activity = Proxy->Activity();
            if (!Activity)
            {
                co_return;
            }
            const auto Drained = co_await Activity->Drain();
            Result.Drained = static_cast<bool>(Drained);
            if (!Drained && Result.Failure.Succeeded())
            {
                Result.Failure = Drained.error();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
    }

    /**
     * @brief 并发收发大载荷并验证半关闭、关闭和排空。
     * @param Flow 场景资源和结果；借用项须保持有效至协程结束。
     * @return 等待收发检查及连接、监听器和回显服务收口。
     */
    auto RunVmessLargePayloadFlow(VmessLargePayloadFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        std::shared_ptr<Vmess::Conn<>> Proxy;
        try
        {
            if (co_await StartVmessListener(Flow.Listener))
            {
                auto Raw = co_await DialVmessListener(Flow.Ioc, Flow.Listener);
                if (Raw)
                {
                    const auto Target = Vmess::Address{
                        Vmess::AddressType::Domain, "example.com", 80};
                    auto ProtocolConnect = co_await Vmess::Connect(
                        Vmess::ConnectParameters{
                            std::move(*Raw), Vmess::ClientConfig{TestUuid()}, Target,
                            Vmess::Command::Tcp});
                    if (!ProtocolConnect)
                    {
                        Flow.Result.Failure = ProtocolConnect.error();
                    }
                    else if (!*ProtocolConnect)
                    {
                        Flow.Result.Failure = {Fault::Code::InvalidArgument};
                    }
                    else
                    {
                        Proxy = std::move(*ProtocolConnect);
                    }
                    if (Proxy)
                    {
                        Flow.Result.Received.resize(Flow.Result.Sent.size());
                        const auto CurrentExecutor = co_await Net::this_coro::executor;
                        Flow.Result.SameExecutor =
                            CurrentExecutor == Proxy->Executor();
                        using Net::experimental::awaitable_operators::operator&&;
                        auto [Write, Read] = co_await (
                            WriteVmessLargePayload(Proxy, Flow.Result.Sent) &&
                            ReadVmessLargePayload(Proxy, Flow.Result.Received));
                        Flow.Result.ShutdownDelivered = Write.ShutdownDelivered;
                        if (Write.Failure.Failed())
                        {
                            Flow.Result.Failure = Write.Failure;
                        }
                        else if (Read.Failure.Failed())
                        {
                            Flow.Result.Failure = Read.Failure;
                        }
                        else if (Read.Bytes != Flow.Result.Received.size())
                        {
                            Flow.Result.Failure = {Fault::Code::Eof};
                        }
                        else
                        {
                            std::array<std::byte, 8> Tail{};
                            const auto TailResult = co_await Prism::Testing::TailReadOutcomeGuarded(Proxy, Tail);
                            Flow.Result.CleanEof = TailResult.Result.Bytes == 0 &&
                                TailResult.Result.Failure.Code == Fault::Code::Eof;
                        }
                    }
                }
                else
                {
                    Flow.Result.Failure = Raw.error();
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        co_await CloseAndDrainVmessLargePayload(Proxy, Flow.Result, FirstFailure);
        co_await FinishVmessTcpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    /** @brief 组织空闲关闭场景；借用对象须保持至协程结束。 */
    struct VmessIdleFlow final
    {
        /** @brief 驱动连接和计时器的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 接收入站连接的监听器。 */
        Runtime::TcpListen& Listener;
        /** @brief 上游 TCP 回显服务。 */
        VmessTcpEchoOwner& Echo;
        /** @brief 读取零字节或失败时置为 true。 */
        bool& Closed;
    };

    /**
     * @brief 等待 VMess 空闲场景并观察读取结果。
     * @param Flow 场景资源和关闭观察值；借用项须保持有效至协程结束。
     * @return 等待读取和监听器、回显服务收口。
     */
    auto RunVmessIdleFlow(VmessIdleFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        std::shared_ptr<Vmess::Conn<>> Proxy;
        try
        {
            if (co_await StartVmessListener(Flow.Listener))
            {
                auto Raw = co_await DialVmessListener(Flow.Ioc, Flow.Listener);
                if (Raw)
                {
                    const auto ClientConfig = Vmess::ClientConfig{TestUuid()};
                    const auto Target = Vmess::Address{
                        Vmess::AddressType::Domain, "example.com", 80};
                    auto ProtocolConnect = co_await Vmess::Connect(
                        Vmess::ConnectParameters{
                            std::move(*Raw), ClientConfig, Target, Vmess::Command::Tcp});
                    if (!ProtocolConnect)
                    {
                        ADD_FAILURE() << "Unexpected protocol handshake failure: "
                            << Prism::Fault::Describe(ProtocolConnect.error().Code)
                            << " Native=" << ProtocolConnect.error().Native.category().name()
                            << ":" << ProtocolConnect.error().Native.value();
                    }
                    else if (!*ProtocolConnect)
                    {
                        ADD_FAILURE() << "Protocol Connect succeeded without a connection owner";
                    }
                    else
                    {
                        Proxy = std::move(*ProtocolConnect);
                    }
                    if (Proxy)
                    {
                        Net::steady_timer Timer(
                            Flow.Ioc.get_executor(), std::chrono::milliseconds(400));
                        co_await Timer.async_wait(Net::use_awaitable);
                        std::array<std::byte, 8> Buffer{};
                        const auto Read = co_await Proxy->ReadSome(Buffer);
                        Flow.Closed = Read.Bytes == 0U || Read.Failure.Failed();
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        CloseVmessConnection(Proxy, FirstFailure);
        co_await FinishVmessTcpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    /**
     * @brief 运行 VMess TCP 监听、认证和回显链路。
     * @param Target 借用的目标地址，在本次同步调用期间有效。
     * @param ClientConfig 按值持有的客户端配置。
     * @param ServerConfig 按值持有的服务端配置。
     * @return 已收集的连接、目标和回显结果。
     */
    auto RunVmessConnect(const Vmess::Address& Target, Vmess::ClientConfig ClientConfig = {},
        Vmess::ServerConfig ServerConfig = {})
        -> ConnectResult
    {
        ConnectResult Result;
        Net::io_context Io;
        auto Echo = StartVmessTcpEcho(Io);
        const auto EchoPort = Echo.Acceptor->local_endpoint().port();
        auto StateObj = std::make_shared<VmessChain>(
            VmessChain{Io.get_executor(), EchoPort});
        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VmessSessionFactory{StateObj, ServerConfig},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{1})});

        RunCoro(Io, RunVmessConnectFlow(VmessConnectFlow{
            Io, Listener, Echo, Target, ClientConfig, StateObj, Result}));
        EXPECT_FALSE(*Echo.Failure);
        return Result;
    }


} // namespace
