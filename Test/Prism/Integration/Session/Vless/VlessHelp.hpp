/**
 * @file VlessHelp.hpp
 * @brief VLESS Runtime Session 测试共用的连接和生命周期辅助。
 * @details 包含监听器与 echo 收口操作。
 */

#pragma once

#include <gtest/gtest.h>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <string_view>
#include <system_error>
#include <utility>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>

namespace Prism::Testing::VlessE2E
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace Vless = Prism::Vless;
    namespace Fault = Prism::Fault;

    using Prism::Error;
    using Prism::SharedIoCarrier;
    /** @brief VLESS 纵向测试的链路状态类型。 */
    using VlessChainState = Prism::Testing::ChainState;
    /** @brief VLESS 纵向测试使用的流量记录器类型。 */
    using TrafficRecorder = Prism::Testing::TrafficRecorder;
    /** @brief Boost.Asio TCP 协议类型。 */
    using Tcp = Net::ip::tcp;

    /** @brief 通知 TCP 回显协程结束及异常状态的通道类型。 */
    using TcpEchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 持有 TCP 回显监听器、完成信号和异常状态。 */
    struct VlessTcpEchoOwner final
    {
        /** @brief 接受回环 TCP 连接的监听器。 */
        std::shared_ptr<Tcp::acceptor> Acceptor;
        /** @brief 接受协程结束时发送通知的通道。 */
        std::shared_ptr<TcpEchoDone> Done;
        /** @brief 保存接受及回显协程捕获到的首个异常。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };

    /**
     * @brief 在临时 IPv4 端口启动 TCP echo 上游。
     * @param Io 拨号和接受协程共用的事件循环，借用至协程结束。
     * @return 持有监听器、完成通道和异常状态的所有者。
     */
    inline auto StartVlessTcpEcho(Net::io_context &Io)
        -> VlessTcpEchoOwner
    {
        VlessTcpEchoOwner Owner;
        Owner.Acceptor = std::make_shared<Tcp::acceptor>(
            Io, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        Owner.Done = std::make_shared<TcpEchoDone>(Io.get_executor(), 1);
        Owner.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(
            Io.get_executor(), Prism::Testing::AcceptEchoLoop(*Owner.Acceptor),
            [Owner](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue && !*Owner.Failure)
                {
                    *Owner.Failure = ErrorValue;
                }
                (void)Owner.Done->try_send(
                    boost::system::error_code{}, true);
            });
        return Owner;
    }

    /**
     * @brief 关闭 echo 接受器并等待接受协程结束。
     * @param Owner 非空接受器、完成通道和异常状态，借用至协程结束。
     * @return 等待完成信号；接受协程发生异常时重新抛出。
     * @note 接受器关闭错误码未检查。
     */
    inline auto StopVlessTcpEcho(VlessTcpEchoOwner &Owner)
        -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        Owner.Acceptor->close(ErrorCode);
        (void)co_await Owner.Done->async_receive(Net::use_awaitable);
        if (*Owner.Failure)
        {
            std::rethrow_exception(*Owner.Failure);
        }
    }

    /**
     * @brief 依次等待 echo 和监听器的关闭操作。
     * @param Echo echo 所有者，借用至协程结束。
     * @param Listener 测试监听器，借用至协程结束。
     * @param[in,out] FirstFailure 保存首个异常；借用至协程结束。
     * @return 等待两项操作结束；有异常时重新抛出首个异常。
     * @note 监听器 Shutdown 的错误返回值未检查。
     */
    inline auto FinishVlessTcpFlow(
        VlessTcpEchoOwner &Echo, Runtime::TcpListen &Listener,
        std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            co_await StopVlessTcpEcho(Echo);
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        try
        {
            co_await Listener.Shutdown();
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        if (FirstFailure)
        {
            std::rethrow_exception(FirstFailure);
        }
    }

    /**
     * @brief 等待 VLESS 监听器的关闭操作。
     * @param Listener 测试监听器，借用至协程结束。
     * @param[in,out] FirstFailure 保存首个异常；借用至协程结束。
     * @return 等待关闭操作结束；有异常时重新抛出首个异常。
     * @note 监听器 Shutdown 的错误返回值未检查。
     */
    inline auto FinishVlessListener(
        Runtime::TcpListen &Listener,
        std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            co_await Listener.Shutdown();
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        if (FirstFailure)
        {
            std::rethrow_exception(FirstFailure);
        }
    }

    /**
     * @brief 在临时端口启动 VLESS 测试监听器并检查结果。
     * @param Listener 借用的监听器，须保持有效直至协程结束。
     * @return 启动结果为 Success 时返回 true，否则返回 false。
     */
    inline auto StartVlessListener(Runtime::TcpListen &Listener)
        -> Net::awaitable<bool>
    {
        const auto Result = co_await Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Result, Fault::Code::Success);
        co_return Result == Fault::Code::Success;
    }

    /**
     * @brief 通过 VLESS listener 建立测试 client 的 TCP 连接。
     * @param Ioc 拨号使用的事件循环，借用至协程结束。
     * @param Listener 用于读取端口的监听器，借用至协程结束。
     * @return 等待拨号；成功返回共享传输，失败返回拨号错误。
     */
    inline auto DialVlessListener(
        Net::io_context &Ioc, Runtime::TcpListen &Listener)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        Network::Dialer::Dialer Dialer(Ioc.get_executor());
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Listener.LocalEndpoint().port()});
        if (!Dialed)
        {
            co_return std::unexpected(Dialed.error());
        }
        SharedIoCarrier Connection =
            std::make_shared<Prism::Transport::Reliable>(std::move(*Dialed));
        co_return Connection;
    }

    /**
     * @brief 请求关闭 VLESS 客户端载体，并保存首个关闭异常。
     * @param Proxy 借用的客户端载体句柄；为空时不执行关闭。
     * @param[in,out] FirstFailure 保存首个异常。
     * @note 关闭返回值未检查，本函数不等待排空。
     */
    inline auto CloseVlessTransmission(
        SharedIoCarrier &Proxy, std::exception_ptr &FirstFailure)
        -> void
    {
        try
        {
            if (Proxy)
            {
                Proxy->Close();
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
     * @brief 生成供 VLESS client 使用的测试 UUID。
     * @return 测试连接配置使用的 UUID 字节数组。
     */
    inline auto TestUuid()
        -> std::array<std::uint8_t, Vless::UuidLen>
    {
        return Prism::Testing::MakeUuid();
    }

    /**
     * @brief 使用固定测试 UUID 建立 VLESS 客户端连接。
     * @param Upstream 协程共享持有的上游传输。
     * @param Target 目标地址，借用至协程结束。
     * @return 等待连接；成功返回连接，失败或空连接返回错误。
     */
    inline auto ConnectVlessWithTestUuid(
        SharedIoCarrier Upstream, const Vless::Address &Target)
        -> Net::awaitable<std::expected<Vless::SharedConn, Fault::Failure>>
    {
        Vless::ClientConfig Config;
        Config.uuid = TestUuid();
        auto Result = co_await Vless::Connect(
            Vless::ConnectParameters{std::move(Upstream), Config, Target});
        if (!Result)
        {
            co_return std::unexpected(Result.error());
        }
        if (!*Result)
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        }
        co_return Result;
    }

    /**
     * @brief 委托共享测试辅助连接 VLESS 上游。
     * @param State 借用的场景状态句柄，须保持有效直至协程结束。
     * @param Target 借用的目标，须保持有效直至协程结束。
     * @return 等待并返回底层拨号结果。
     */
    inline auto DialVlessUpstream(
        const std::shared_ptr<VlessChainState> &State,
        const Network::Target &Target)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        co_return co_await Prism::Testing::DialUpstream(State, Target);
    }

    /** @brief 为 VLESS Runtime Session 构造协议服务和上游拨号策略。 */
    struct VlessSessionFactory final
    {
        /** @brief 拨号回环上游时使用的共享链路状态。 */
        std::shared_ptr<VlessChainState> Chain;
        /** @brief 构造 VLESS ingress 时使用的服务端配置。 */
        Vless::ServerConfig Configuration;
        /** @brief 非零时覆盖 session 的 relay 空闲超时。 */
        std::chrono::milliseconds RelayIdleTimeout{0};
        /** @brief 可选的流量记录器共享所有者。 */
        std::shared_ptr<TrafficRecorder> Traffic;
        /** @brief 是否将本次 session 的拨号固定为 ConnectionRefused。 */
        bool RejectDial{false};

        /**
         * @brief 按 admission 和当前测试配置创建 Runtime Session。
         * @param Admission 按值接收的 admission；其中 Inbound 必须有效。
         * @return 持有本次 VLESS 服务配置和拨号策略的新 session。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Runtime::Session>
        {
            Runtime::SessionOptions Options;
            Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8});
            auto UseState = Prism::Testing::MakeProtocolIngressUseState();
            Options.Services->GenerationUseState = UseState;
            Options.Services->AcceptProtocol = Prism::Testing::MakeVlessIngress(
                Configuration, Prism::Testing::ProtocolIngressResources{
                    {}, UseState, Admission.Inbound->Executor()}, Prism::Vless::IngressRoute{});
            if (RejectDial)
            {
                Options.Services->Dial = [](const Network::Target &)
                    -> Net::awaitable<std::expected<Prism::Network::DialStream,
                        Fault::Failure>>
                { co_return std::unexpected(Fault::Failure{Fault::Code::ConnectionRefused}); };
            }
            else
            {
                const auto ChainValue = Chain;
                Options.Services->Dial = [ChainValue](const Network::Target &Target)
                    -> Net::awaitable<std::expected<Prism::Network::DialStream,
                        Fault::Failure>>
                {
                    auto Dialed = co_await DialVlessUpstream(ChainValue, Target);
                    if (!Dialed) co_return std::unexpected(Dialed.error());
                    co_return Prism::Network::DialStream{std::move(*Dialed)};
                };
            }
            if (RelayIdleTimeout.count() != 0)
            {
                Options.Services->RelayIdleTimeout = RelayIdleTimeout;
            }
            Options.Services->Traffic = Traffic;
            return std::make_shared<Runtime::Session>(std::move(Options));
        }
    };

} // namespace Prism::Testing::VlessE2E
