/**
 * @file ScnTypes.hpp
 * @brief 配置化 Mux 单根场景的状态与传输 owner。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>

#include <expected>

// 单根与双根场景共用配置、认证和传输夹具。
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Application/Composition/Provider/Catalog.hpp>
#include <Prism/Application/Configuration/Model/GenerationBuilder.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/Prep/Acceptors.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Vless/Wire/Request.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <TestSupport/Prism/Ingress/GenPublish.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <vector>

#include "../Scenario/PeerDial.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Application = Prism::Application;
    namespace Provider = Prism::Composition::Provider;
    /** @brief 本文件使用的 TCP 端点类型。 */
    using Tcp = Net::ip::tcp;
    /** @brief 领域故障码的本地简称。 */
    using FaultCode = Prism::Fault::Code;
    /** @brief 以错误码唤醒场景协程的信号通道。 */
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 单根场景首段回显负载。 */
    constexpr std::string_view Payload{"P4-S5-REAL-MUX-ECHO"};
    /** @brief 首段回显后的继续传输负载。 */
    constexpr std::string_view Continuation{"P4-MAX1-CONTINUATION"};
    /** @brief 替换子流使用的回显负载。 */
    constexpr std::string_view ReplacementPayload{"P4-FIN-REPLACEMENT"};

    using Prism::Testing::ConfiguredMuxProvider::DialPeer;
    using Prism::Testing::ConfiguredMuxProvider::ProtocolFamily;

    /** @brief 单根 Mux 测试执行的场景分支。 */
    enum class ScenarioKind
    {
        /** @brief 单子流回显。 */
        Echo,
        /** @brief 在子流读取等待期间取消。 */
        CancelPending,
        /** @brief 检查第二个子流的配额拒绝。 */
        QuotaSecond,
        /** @brief 首个子流结束后打开替换子流。 */
        Replacement,
    };

    /**
     * @brief 格式化领域失败及其原生错误身份。
     * @param FailureValue 待格式化的失败值。
     * @return 包含领域码、原生分类、数值和消息的文本。
     */
    auto DescribeMuxFailure(const Prism::Fault::Failure& FailureValue)
        -> std::string
    {
        const auto& Native = FailureValue.Native;
        return "fault-code=" + std::to_string(static_cast<int>(FailureValue.Code)) +
            " native=" + Native.category().name() + ":" + std::to_string(Native.value()) + " (" +
            Native.message() + ")";
    }

    /**
     * @brief 格式化根会话操作结果。
     * @param Result 待格式化的结果。
     * @return 成功时返回固定文本，否则返回失败详情。
     */
    auto DescribeMuxResult(const std::expected<void, Prism::Fault::Failure>& Result)
        -> std::string
    {
        if (Result)
        {
            return "success";
        }
        return DescribeMuxFailure(Result.error());
    }

    /**
     * @brief 取得场景协议对应的配置名称。
     * @param Family 协议族。
     * @return 返回静态字符串视图；Socks5 为 socks5，Ss2022 为 ss2022。
     */
    auto ProtocolName(const ProtocolFamily Family)
        -> std::string_view
    {
        if (Family == ProtocolFamily::Socks5)
        {
            return "socks5";
        }
        return "ss2022";
    }

    /** @brief 持有单根场景的传输、协调信号和观察结果。 */
    struct ScenarioState final
    {
        /**
         * @brief 创建场景状态及回环上游和内存流对。
         * @param FamilyValue 要使用的协议族。
         * @param KindValue 要执行的场景分支。
         */
        ScenarioState(const ProtocolFamily FamilyValue, const ScenarioKind KindValue)
            : Executor(Io.get_executor()), Bytes(std::make_shared<Prism::Memory::BytePool>(
                                               Prism::Memory::BytePoolOptions{.BlockCount = 8})),
              Acceptor(Executor, Tcp::endpoint(Net::ip::make_address("127.0.0.1"), 0)), Deadline(Executor),
              Done(Executor, 4), ClientReadPending(Executor, 1), BackendReceived(Executor, 1),
              FirstBackendDone(Executor, 1)
        {
            Family = FamilyValue;
            Kind = KindValue;
            BackendPort = Acceptor.local_endpoint().port();
            LoopbackBound = Acceptor.local_endpoint().address().is_loopback();
            auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Executor);
            Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
            Server = std::make_shared<Prism::MemStream>(std::move(ServerValue));
        }

        /** @brief 请求关闭场景资源并尝试解除等待；重复调用不操作。 */
        auto Stop() noexcept
            -> void
        {
            if (StopRequested)
                return;
            StopRequested = true;
            if (Root)
            {
                Root->Close();
            }
            if (Client)
            {
                (void)Client->Close();
            }
            if (Server)
            {
                (void)Server->Close();
            }
            if (BackendSocket)
            {
                boost::system::error_code SocketError;
                BackendSocket->cancel(SocketError);
                BackendSocket->close(SocketError);
            }
            boost::system::error_code Error;
            Acceptor.close(Error);
            Deadline.cancel();
            (void)ClientReadPending.try_send(Error);
            (void)BackendReceived.try_send(Error);
            (void)FirstBackendDone.try_send(Error);
        }

        /** @brief 驱动本场景异步任务的事件循环。 */
        Net::io_context Io;
        /** @brief 本场景选择的接入协议族。 */
        ProtocolFamily Family{ProtocolFamily::Socks5};
        /** @brief 本场景执行的测试分支。 */
        ScenarioKind Kind{ScenarioKind::Echo};
        /** @brief 供场景传输、计时器和信号共用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 供单根数据面使用的字节块池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 接收本机测试上游连接的监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 限制场景等待时间的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 汇总场景完成通知的通道。 */
        Signal Done;
        /** @brief 通知客户端读取已进入等待的通道。 */
        Signal ClientReadPending;
        /** @brief 通知上游已收到数据的通道。 */
        Signal BackendReceived;
        /** @brief 通知首个上游任务结束的通道。 */
        Signal FirstBackendDone;
        /** @brief 系统分配的测试上游端口。 */
        std::uint16_t BackendPort{0};
        /** @brief 根会话客户端侧内存传输。 */
        Prism::SharedIoTransport Client;
        /** @brief 根会话服务端侧内存传输。 */
        Prism::SharedIoTransport Server;
        /** @brief 处理子流目标拨号的测试出口。 */
        std::shared_ptr<Prism::Contract::StreamEgress> Egress;
        /** @brief 持有并运行的根 Mux 会话。 */
        std::shared_ptr<Prism::Contract::MuxSession> Root;
        /** @brief 观察根会话是否释放的弱引用。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakRoot;
        /** @brief 创建单根子流的协议工厂。 */
        std::shared_ptr<Prism::Contract::StreamFactory> Factory;
        /** @brief 供场景认证使用的测试账户目录。 */
        std::shared_ptr<const Prism::Testing::ProvAcct> Directory;
        /** @brief 发布场景接入代际的对象。 */
        std::shared_ptr<Prism::Runtime::GenPublish> AdmissionPublication;
        /** @brief 已绑定协议和账户的提供者目录。 */
        std::shared_ptr<Provider::BoundCatalog> Bound;
        /** @brief 本场景选中的账户绑定记录。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        /** @brief 记录接入代际仍在使用的状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 传给根会话的请求元数据。 */
        Prism::Contract::RequestMetadata Metadata;
        /** @brief 当前测试上游 TCP 套接字。 */
        std::shared_ptr<Tcp::socket> BackendSocket;
        /** @brief 异步场景任务捕获的异常。 */
        std::exception_ptr Failure;
        /** @brief 记录场景首个失败的诊断文本。 */
        std::string FailureMessage;
        /** @brief 客户端首段读取的错误文本。 */
        std::string ClientReadError;
        /** @brief 第二段客户端读取的错误文本。 */
        std::string SecondReadError;
        /** @brief 客户端首段半关闭操作的错误文本。 */
        std::string FirstClientFinError;
        /** @brief 根会话运行结果；初值用 IoError 表示尚未完成。 */
        std::expected<void, Prism::Fault::Failure> RunStatus{
            std::unexpected(Prism::Fault::Failure{FaultCode::IoError})};
        /** @brief 本场景认证使用的账户编号。 */
        Prism::AccountId AccountId{};
        /** @brief 测试出口收到的拨号次数。 */
        std::size_t Dials{0};
        /** @brief 上游收到的首段字节数。 */
        std::size_t BackendBytes{0};
        /** @brief 上游收到的继续传输字节数。 */
        std::size_t BackendContinuationBytes{0};
        /** @brief 上游在半关闭后的尾部字节数。 */
        std::size_t BackendTailBytes{0};
        /** @brief 替换子流上游收到的首段字节数。 */
        std::size_t ReplacementBackendBytes{0};
        /** @brief 替换子流半关闭后的尾部字节数。 */
        std::size_t ReplacementTailBytes{0};
        /** @brief 首段客户端半关闭回执计数。 */
        std::size_t FirstClientFinCount{0};
        /** @brief 客户端读取完成次数。 */
        std::size_t ClientReadCount{0};
        /** @brief 第二段客户端读取完成次数。 */
        std::size_t SecondReadCount{0};
        /** @brief 客户端认证是否成功。 */
        bool Authenticated{false};
        /** @brief 账户流租约是否有效。 */
        bool LeaseValid{false};
        /** @brief 根数据面是否包含 Mux 传输。 */
        bool PlaneMux{false};
        /** @brief 认证记录是否与预期账户记录相同。 */
        bool SameRecord{false};
        /** @brief 首段回显时的账户计数是否符合预期。 */
        bool CountersAtEcho{false};
        /** @brief 根会话结束后账户计数是否排空。 */
        bool CountersDrained{false};
        /** @brief 测试上游是否接受了连接。 */
        bool BackendAccepted{false};
        /** @brief 测试上游是否收到首段负载。 */
        bool BackendReceivedPayload{false};
        /** @brief 测试上游是否收到继续传输负载。 */
        bool BackendContinuationReceived{false};
        /** @brief 测试上游是否回显了继续传输负载。 */
        bool BackendContinuationEchoed{false};
        /** @brief 客户端是否收到继续传输回显。 */
        bool ContinuationEchoed{false};
        /** @brief 继续传输时首个上游是否仍打开。 */
        bool BackendOpenAtContinuation{false};
        /** @brief 首个上游本端是否已关闭。 */
        bool FirstBackendClosed{false};
        /** @brief 首个上游是否观察到对端关闭。 */
        bool FirstBackendPeerClosed{false};
        /** @brief 客户端首段半关闭操作是否已返回。 */
        bool FirstClientFinReturned{false};
        /** @brief 首个子流租约是否已释放。 */
        bool FirstLeaseReleased{false};
        /** @brief 替换子流回显时账户计数是否符合预期。 */
        bool CountersAtReplacementEcho{false};
        /** @brief 首个子流结束后替换子流是否打开。 */
        bool ReplacementOpened{false};
        /** @brief 替换子流上游是否收到负载。 */
        bool ReplacementBackendReceived{false};
        /** @brief 客户端是否收到替换子流回显。 */
        bool ReplacementEchoed{false};
        /** @brief 替换子流上游是否观察到对端关闭。 */
        bool ReplacementBackendPeerClosed{false};
        /** @brief 客户端读取等待通知是否已发出。 */
        bool ClientReadPendingSignaled{false};
        /** @brief 客户端挂起读取是否已返回。 */
        bool ClientReadReturned{false};
        /** @brief 取消前账户计数是否符合预期。 */
        bool PreCancelCounters{false};
        /** @brief 第二个子流是否成功打开。 */
        bool SecondOpened{false};
        /** @brief 第二个子流是否被配额拒绝。 */
        bool SecondRejected{false};
        /** @brief 第二个子流被拒时首个子流是否仍活动。 */
        bool FirstStillActiveAtReject{false};
        /** @brief 第二个子流读取是否已返回。 */
        bool SecondReadReturned{false};
        /** @brief 第二个子流应答码；0xff 表示尚未收到。 */
        std::uint8_t SecondStatus{0xff};
        /** @brief 上游监听器是否绑定到回环地址。 */
        bool LoopbackBound{false};
        /** @brief 场景停止请求是否已处理。 */
        bool StopRequested{false};
        /** @brief 测试上游是否完成数据回显。 */
        bool BackendEchoed{false};
        /** @brief 测试上游本端是否已关闭。 */
        bool BackendClosed{false};
        /** @brief 测试上游是否观察到对端关闭。 */
        bool BackendPeerClosed{false};
        /** @brief 上游协程是否已返回。 */
        bool BackendReturned{false};
        /** @brief 客户端传输是否已关闭。 */
        bool ClientClosed{false};
        /** @brief 客户端协程是否已返回。 */
        bool ClientReturned{false};
        /** @brief 服务端协程是否已返回。 */
        bool ServerReturned{false};
        /** @brief 根会话运行协程是否已返回。 */
        bool RunReturned{false};
        /** @brief 流目录是否已完成排空。 */
        bool CatalogDrained{false};
        /** @brief 流目录排空失败时记录的错误。 */
        Prism::Fault::Failure CatalogDrainFailure{};
        /** @brief 流目录排空后的代际使用计数。 */
        std::size_t GenerationUsesAfterDrain{0};
        /** @brief 根会话弱引用是否已失效。 */
        bool WeakRootExpired{false};
        /** @brief 场景是否触发超时。 */
        bool TimedOut{false};
    };

    /** @brief 将测试子流拨号到指定 IP 目标并记录次数。 */
    class LocalEgress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 记录场景状态的弱引用。
         * @param Owner 场景状态的弱引用。
         */
        explicit LocalEgress(std::weak_ptr<ScenarioState> Owner) : Owner_(std::move(Owner))
        {
        }

        /**
         * @brief 连接测试子流的目标端点。
         * @param Target 按值接收的目标；非零端口的主机须可转换为 IP 地址。
         * @return 等待拨号完成；成功返回传输，场景已释放返回 Canceled，端口为零返回 InvalidArgument，连接失败返回 Unreachable。
         */
        auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            const auto Owner = Owner_.lock();
            if (!Owner)
            {
                co_return std::unexpected(Prism::Fault::Failure{FaultCode::Canceled});
            }
            ++Owner->Dials;
            const auto Port = Target.Port;
            if (Port == 0)
            {
                co_return std::unexpected(Prism::Fault::Failure{FaultCode::InvalidArgument});
            }

            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code ConnectError;
            co_await Socket.async_connect(
                Tcp::endpoint(*Prism::Network::IpAddress(Target.Host), static_cast<std::uint16_t>(Port)),
                Net::redirect_error(Net::use_awaitable, ConnectError));
            if (ConnectError)
            {
                co_return std::unexpected(Prism::Fault::Failure{FaultCode::Unreachable});
            }
            co_return std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        }

    private:
        /** @brief 避免出站对象延长场景状态的生命周期。 */
        std::weak_ptr<ScenarioState> Owner_;
    };

    /**
     * @brief 尝试向场景协调者发送一条完成信号。
     * @param State 持有完成通道的场景状态。
     */
    auto NotifyDone(const std::shared_ptr<ScenarioState>& State)
        -> void
    {
        (void)State->Done.try_send(boost::system::error_code{});
    }

} // namespace
