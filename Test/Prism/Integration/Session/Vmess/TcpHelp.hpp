/**
 * @file TcpHelp.hpp
 * @brief VMess TCP 接入测试的上游与 listener 辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Testing::VmessTcpE2E
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace Vmess = Prism::Vmess;
    namespace Fault = Prism::Fault;
    using Prism::SharedIoCarrier;
    /** @brief Boost.Asio TCP 协议类型。 */
    using Tcp = Net::ip::tcp;
    /** @brief VMess 纵向连接测试的结果类型。 */
    using ConnectResult = Prism::Testing::ConnectResult;
    /** @brief VMess 测试链路和目标记录状态。 */
    using VmessChain = Prism::Testing::ChainState;
    /** @brief VMess 纵向测试使用的流量记录器。 */
    using TrafficRecorder = Prism::Testing::TrafficRecorder;

    /** @brief 通知 TCP 回显协程完成及异常状态的通道类型。 */
    using TcpEchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 持有 TCP 回显监听器、完成信号和异常状态。 */
    struct VmessTcpEchoOwner final
    {
        /** @brief 接受回环 TCP 连接的监听器。 */
        std::shared_ptr<Tcp::acceptor> Acceptor;
        /** @brief 接受协程结束时发送通知的通道。 */
        std::shared_ptr<TcpEchoDone> Done;
        /** @brief 保存接受及回显协程捕获到的首个异常。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };

    /**
     * @brief 在临时 IPv4 端口启动 TCP 回显协程。
     * @param Io 拨号和接受协程共用的事件循环，借用至协程结束。
     * @return 持有监听器、完成通道和异常状态的所有者。
     */
    inline auto StartVmessTcpEcho(Net::io_context &Io)
        -> VmessTcpEchoOwner
    {
        VmessTcpEchoOwner Owner;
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
     * @brief 关闭回显监听器并等待接受协程结束。
     * @param Owner 含有效监听器、完成通道和异常状态的借用对象。
     * @return 等待完成通知；接受协程记录了异常时重新抛出。
     * @note acceptor close 的错误码未检查。
     */
    inline auto StopVmessTcpEcho(VmessTcpEchoOwner &Owner)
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
     * @brief 等待 echo 协程及 listener 的 Shutdown 调用结束。
     * @param Echo 借用的 echo 状态，须存活至等待结束。
     * @param Listener 借用的 listener，须存活至等待结束。
     * @param[in,out] FirstFailure 保存已有或首次捕获的异常。
     * @return 等待两项清理尝试；存在已记录异常时重新抛出。
     */
    inline auto FinishVmessTcpFlow(
        VmessTcpEchoOwner &Echo, Runtime::TcpListen &Listener,
        std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            co_await StopVmessTcpEcho(Echo);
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
     * @brief 等待 VMess listener 的 Shutdown 调用结束。
     * @param Listener 借用的 listener，须存活至等待结束。
     * @param[in,out] FirstFailure 保存已有或首次捕获的异常。
     * @return 等待关闭尝试；存在已记录异常时重新抛出。
     */
    inline auto FinishVmessListener(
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
     * @brief 启动 VMess 测试 listener，并统一处理启动结果。
     * @param Listener 借用的 listener，须保持有效至等待结束。
     * @return 启动返回 Success 时为 true，否则为 false。
     */
    inline auto StartVmessListener(Runtime::TcpListen &Listener)
        -> Net::awaitable<bool>
    {
        const auto Result = co_await Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Result, Fault::Code::Success);
        co_return Result == Fault::Code::Success;
    }

    /**
     * @brief 通过 VMess listener 建立测试 client 的 TCP 连接。
     * @param Ioc 借用的事件循环，须存活至拨号结束。
     * @param Listener 借用的 listener，须存活至拨号结束。
     * @return 等待拨号完成；成功交付共享连接，失败交付原始错误。
     */
    inline auto DialVmessListener(
        Net::io_context &Ioc, Runtime::TcpListen &Listener)
        -> Net::awaitable<std::expected<SharedIoCarrier, Prism::Fault::Failure>>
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
     * @brief 尝试关闭 VMess client connection，并保存首个异常。
     * @param Proxy 可为空的连接共享句柄，借用至本次同步调用结束。
     * @param[in,out] FirstFailure 保存已有异常；无已有异常时记录本次捕获的异常。
     * @note Close 返回值不检查，且本函数不等待活动排空。
     */
    inline auto CloseVmessConnection(
        std::shared_ptr<Vmess::Conn<>> &Proxy,
        std::exception_ptr &FirstFailure)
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
     * @brief 生成 VMess 纵向测试使用的 UUID。
     * @return 测试连接配置使用的 16 字节 UUID。
     */
    inline auto TestUuid()
        -> std::array<std::uint8_t, 16>
    {
        return Prism::Testing::MakeUuid();
    }

    /**
     * @brief 连接 VMess 纵向测试的回环上游。
     * @param State 借用的链路状态，须保持有效至等待结束。
     * @param Target 借用的拨号目标，须保持有效至等待结束。
     * @return 等待拨号结束；成功返回共享载体，失败返回拨号错误。
     */
    inline auto DialVmessUpstream(
        const std::shared_ptr<VmessChain> &State,
        const Network::Target &Target)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        co_return co_await Prism::Testing::DialUpstream(State, Target);
    }

    /** @brief 根据链路、协议配置和拨号选项创建 VMess 测试会话。 */
    struct VmessSessionFactory final
    {
        /** @brief 拨号回环上游时使用的共享链路状态。 */
        std::shared_ptr<VmessChain> Chain;
        /** @brief 构造 VMess ingress 时使用的服务端配置。 */
        Vmess::ServerConfig Configuration;
        /** @brief 非零时覆盖 session 的 relay 空闲超时。 */
        std::chrono::milliseconds RelayIdleTimeout{0};
        /** @brief 可选的流量记录器共享所有者。 */
        std::shared_ptr<TrafficRecorder> Traffic;
        /** @brief 是否将本次 session 的拨号固定为 ConnectionRefused。 */
        bool RejectDial{false};

        /**
         * @brief 按 admission 和当前测试配置创建 Runtime Session。
         * @param Admission 按值接收的 admission；其中 Inbound 必须有效。
         * @return 持有本次 VMess 服务配置和拨号策略的新 session。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Runtime::Session>
        {
            Runtime::SessionOptions Options;
            Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8});
            auto UseState = Prism::Testing::MakeProtocolIngressUseState();
            Options.Services->GenerationUseState = UseState;
            Options.Services->AcceptProtocol = Prism::Testing::MakeVmessIngress(
                Configuration, Prism::Testing::VmessIngressResources{
                    {}, {}, {}, UseState, Admission.Inbound->Executor()}, Prism::Vmess::IngressRoute{});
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
                    auto Dialed = co_await DialVmessUpstream(ChainValue, Target);
                    if (!Dialed) co_return std::unexpected(Dialed.error());
                    co_return Prism::Network::DialStream{std::move(*Dialed)};
                };
            }
            if (RelayIdleTimeout.count() != 0) Options.Services->RelayIdleTimeout = RelayIdleTimeout;
            Options.Services->Traffic = Traffic;
            return std::make_shared<Runtime::Session>(std::move(Options));
        }
    };

}
