/**
 * @file RunHelp.hpp
 * @brief Trojan runtime TCP E2E 共用 fixture 与 listener 生命周期。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>

namespace Prism::Testing::TrojanE2E
{
    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace Trojan = Prism::Trojan;
    namespace Fault = Prism::Fault;
    using Prism::SharedIoCarrier;
    using Tcp = Net::ip::tcp;

    /**
     * @brief 请求关闭协议连接并等待其活动排空。
     * @param Connection 协程持有的连接；为空时直接返回。
     * @return 排空结束后完成；关闭和排空失败由测试断言记录。
     */
    inline auto CloseAndDrain(SharedIoCarrier Connection)
        -> Net::awaitable<void>
    {
        if (!Connection)
        {
            co_return;
        }
        const auto Close = Connection->Close();
        EXPECT_TRUE(Close);
        const auto Drain = co_await Connection->Activity()->Drain();
        EXPECT_TRUE(Drain);
    }

    /** @brief 服务端 echo 协程的完成信号通道。 */
    using TcpEchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 持有 echo 监听器、完成信号和异常记录。 */
    struct TrojanTcpEchoOwner final
    {
        /** @brief 测试上游监听器。 */
        std::shared_ptr<Tcp::acceptor> Acceptor;
        /** @brief 接收 echo 协程完成信号的通道。 */
        std::shared_ptr<TcpEchoDone> Done;
        /** @brief echo 协程记录的首个异常。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };

    /**
     * @brief 启动回环 TCP echo 监听器。
     * @param Io 驱动接受协程的事件循环。
     * @return 持有监听器和完成状态的夹具。
     */
    inline auto StartTrojanTcpEcho(Net::io_context &Io)
        -> TrojanTcpEchoOwner
    {
        TrojanTcpEchoOwner Owner;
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
     * @brief 关闭 echo 监听器并等待其协程完成。
     * @param Owner 借用的夹具，须保持有效直至协程完成。
     * @return 收到完成信号后完成；服务端记录的异常会重新抛出。
     */
    inline auto StopTrojanTcpEcho(TrojanTcpEchoOwner &Owner)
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
     * @brief 等待 Trojan TCP echo 和监听器的关闭尝试。
     * @param Echo 借用的 echo 状态，须保持有效直至协程完成。
     * @param Listener 借用的监听器，须保持有效直至协程完成。
     * @param[in,out] FirstFailure 保存已有或首次捕获的异常，须保持有效直至协程完成。
     * @return 两项收尾尝试结束后完成；存在已记录异常时重新抛出。
     */
    inline auto FinishTrojanTcpFlow(
        TrojanTcpEchoOwner &Echo, Runtime::TcpListen &Listener,
        std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            co_await StopTrojanTcpEcho(Echo);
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
     * @brief 等待没有 echo 夹具的 Trojan TCP 监听器关闭。
     * @param Listener 借用的监听器，须保持有效直至协程完成。
     * @param[in,out] FirstFailure 保存已有或首次捕获的异常，须保持有效直至协程完成。
     * @return 关闭尝试结束后完成；存在已记录异常时重新抛出。
     */
    inline auto FinishTrojanListener(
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

    // 公共样板（RunCoro/echo 上游/尾部读取见 <TestSupport/Fixtures/RunHelp.hpp>）

    using ConnectResult = Prism::Testing::ConnectResult;
    using Prism::Testing::RunCoro;
    using Prism::Testing::AcceptEchoLoop;
    using Prism::Testing::TcpEchoServer;
    using TrafficRecorder = Prism::Testing::TrafficRecorder;

    using boost::asio::experimental::awaitable_operators::operator||;

    /// Trojan 纵向测试共享状态（复用公共 Prism::Testing::ChainState）
    using TrojanChainState = Prism::Testing::ChainState;

    /**
     * @brief 记录请求目标并连接 Trojan 纵向测试的回环上游。
     * @param State 共享状态的引用，须保持有效直至协程完成。
     * @param Target 客户端请求的目标，须保持有效直至协程完成。
     * @return 等待拨号后返回传输，失败时返回拨号错误。
     */
    inline auto DialTrojanUpstream(
        const std::shared_ptr<TrojanChainState> &State,
        const Network::Target &Target)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        co_return co_await Prism::Testing::DialUpstream(State, Target);
    }

    /**
     * @brief 为监听器测试构造账户和代次状态。
     * @param Configuration 提供密码的服务端配置。
     * @param Generation 测试代次标识。
     * @return 持有账户和代次状态的测试夹具。
     */
    inline auto MakeTrojanListenerAccounts(
        const Trojan::ServerConfig &Configuration,
        const Prism::GenerationId Generation)
        -> std::shared_ptr<Prism::Testing::ProtocolIngressAccounts>
    {
        return Prism::Testing::MakeProtocolIngressAccounts(
            Prism::Testing::ProtocolIngressAccountInput{
                .CredentialValue = Trojan::PrepareAccountCredential(Configuration.Password),
                .Id = Prism::AccountId{1},
                .GenerationId = Generation,
                .GenerationUseState = Prism::Testing::MakeProtocolIngressUseState()});
    }

    /** @brief 根据监听器准入信息构造 Trojan 测试会话。 */
    struct TrojanSessionFactory final
    {
        /** @brief 回环上游和测试记录的共享状态。 */
        std::shared_ptr<TrojanChainState> Chain;
        /** @brief 测试协议配置。 */
        Trojan::ServerConfig Configuration;
        /** @brief 入站账户和代次状态。 */
        std::shared_ptr<Prism::Testing::ProtocolIngressAccounts> Accounts;
        /** @brief 非零时设置会话中继的空闲超时。 */
        std::chrono::milliseconds RelayIdleTimeout{0};
        /** @brief 接收会话流量事件的记录器。 */
        std::shared_ptr<TrafficRecorder> Traffic;
        /** @brief 是否让测试拨号回调返回拒绝连接。 */
        bool RejectDial{false};
        /** @brief 是否为会话配置原生中继缓冲池。 */
        bool EnableNativeRelayBuffers{true};
        /** @brief 会话共享的有界字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{
            std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8})};

        /**
         * @brief 使用监听器准入信息创建测试会话。
         * @param Admission 按值接收的入站准入信息。
         * @return 创建的会话；账户或代次状态不匹配时抛出逻辑错误。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Runtime::Session>
        {
            if (!Accounts || !Accounts->Generation ||
                Admission.Generation != Accounts->Generation || !Accounts->GenerationUseState)
            {
                throw std::logic_error("Trojan listener admission owner mismatch");
            }
            Runtime::SessionOptions Options;
            Options.Services->Bytes = Bytes;
            if (EnableNativeRelayBuffers)
            {
                Options.Services->RelayBuffers =
                    std::make_shared<Prism::Transport::BufferPool>(
                        Bytes, Admission.Inbound->Executor());
            }
            auto UseState = Accounts->GenerationUseState;
            Options.Services->GenerationUseState = UseState;
            Options.Services->AcceptProtocol = Prism::Testing::MakeTrojanIngress(
                Configuration, Prism::Testing::ProtocolIngressResources{
                    .Datagrams = {}, .UseState = UseState,
                    .Executor = Admission.Inbound->Executor(), .Accounts = Accounts},
                Prism::Trojan::IngressRoute{});
            if (RejectDial)
            {
                Options.Services->Dial = [](const Network::Target &)
                    -> Net::awaitable<std::expected<Prism::Network::DialStream,
                        Fault::Failure>>
                { co_return std::unexpected(Fault::Failure{Fault::Code::ConnectionRefused, {}}); };
            }
            else
            {
                const auto ChainValue = Chain;
                Options.Services->Dial = [ChainValue](const Network::Target &Target)
                    -> Net::awaitable<std::expected<Prism::Network::DialStream,
                        Fault::Failure>>
                {
                    auto Dialed = co_await DialTrojanUpstream(ChainValue, Target);
                    if (!Dialed) co_return std::unexpected(Dialed.error());
                    co_return Prism::Network::DialStream{std::move(*Dialed)};
                };
            }
            if (RelayIdleTimeout.count() != 0) Options.Services->RelayIdleTimeout = RelayIdleTimeout;
            Options.Services->Traffic = Traffic;
            return std::make_shared<Runtime::Session>(std::move(Options));
        }
    };

} // namespace Prism::Testing::TrojanE2E
