/**
 * @file RootsTypes.hpp
 * @brief 配置化 Mux 双 root 场景的状态与 egress owner.
 */
#pragma once

#include <Prism/Infra/Memory/Pool/Bytes.hpp>

#include <expected>

#include "../Topo/ScnTypes.hpp"

namespace
{
    /** @brief 双根场景两条客户端发送的负载。 */
    constexpr std::array<std::string_view, 2> MultiRootPayloads{"P4-MULTI-ROOT-FIRST",
        "P4-MULTI-ROOT-SECOND"};

    /** @brief 持有双根场景的端点、协调信号和生命周期观察结果。 */
    struct MultiRootState final
    {
        /**
         * @brief 初始化两个根场景的回环上游、内存流和协调信号。
         * @param FamilyValue 要使用的协议族。
         */
        explicit MultiRootState(const ProtocolFamily FamilyValue)
            : Family(FamilyValue), Executor(Io.get_executor()),
              Bytes{
                  std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8}),
                  std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})},
              Deadline(Executor), RootReady(Executor, 2), BackendReady(Executor, 2), FirstEcho(Executor, 1),
              SecondPending(Executor, 1), FirstCloseRequest(Executor, 1), FirstClientClosed(Executor, 1),
              FirstBackendEof(Executor, 1), SecondEchoGate(Executor, 1), SecondEcho(Executor, 1),
              RootDone(Executor, 2), BackendDone(Executor, 2), ClientFinished(Executor, 2),
              DrainEntered(Executor, 2), DrainDone(Executor, 2), TasksDone(Executor, 8)
        {
            LoopbackBound = true;
            for (std::size_t Index = 0; Index < BackendAcceptor.size(); ++Index)
            {
                BackendAcceptor[Index] = std::make_shared<Tcp::acceptor>(Executor,
                    Tcp::endpoint(Net::ip::make_address("127.0.0.1"), 0));
                BackendPort[Index] = BackendAcceptor[Index]->local_endpoint().port();
                LoopbackBound =
                    LoopbackBound && BackendAcceptor[Index]->local_endpoint().address().is_loopback();
            }
            for (std::size_t Index = 0; Index < Client.size(); ++Index)
            {
                auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Executor);
                Client[Index] = std::make_shared<Prism::MemStream>(std::move(ClientValue));
                Server[Index] = std::make_shared<Prism::MemStream>(std::move(ServerValue));
            }
        }

        /**
         * @brief 输出当前场景阶段和错误文本。
         * @param Event 本次诊断事件文本，仅在调用期间借用。
         */
        auto DebugState(const char* Event) noexcept
            -> void
        {
            auto FamilyLabel = "ss2022";
            if (Family == ProtocolFamily::Socks5)
            {
                FamilyLabel = "socks5";
            }
            std::fprintf(stderr,
                "[ConfiguredMuxSession] event=%s family=%s failure=%s coordinator=%s "
                "backend0=%s backend1=%s server0=%s server1=%s client0=%s client1=%s\n",
                Event, FamilyLabel, FailureMessage.c_str(), CoordinatorStage.c_str(), BackendStage[0].c_str(),
                BackendStage[1].c_str(), ServerStage[0].c_str(), ServerStage[1].c_str(),
                ClientStage[0].c_str(), ClientStage[1].c_str());
            std::fflush(stderr);
        }

        /**
         * @brief 请求关闭双根资源并尝试解除协调等待。
         * @param Origin 首次停止时输出的诊断来源，仅在调用期间借用。
         * @details 重复调用不操作。
         */
        auto Stop(const char* Origin = "unspecified") noexcept
            -> void
        {
            if (StopRequested)
                return;
            StopRequested = true;
            if (!StopLogged)
            {
                StopLogged = true;
                DebugState(Origin);
            }
            for (const auto& Value : Root)
            {
                if (Value)
                {
                    Value->Close();
                }
            }
            for (const auto& Value : Client)
            {
                if (Value)
                {
                    (void)Value->Close();
                }
            }
            for (const auto& Value : Server)
            {
                if (Value)
                {
                    (void)Value->Close();
                }
            }
            for (const auto& Value : BackendSocket)
            {
                if (Value)
                {
                    boost::system::error_code Error;
                    Value->cancel(Error);
                    Value->close(Error);
                }
            }
            for (const auto& Value : BackendAcceptor)
            {
                if (Value)
                {
                    boost::system::error_code Error;
                    Value->close(Error);
                }
            }
            boost::system::error_code Error;
            Deadline.cancel();
            (void)RootReady.try_send(Error);
            (void)RootReady.try_send(Error);
            (void)BackendReady.try_send(Error);
            (void)BackendReady.try_send(Error);
            (void)FirstEcho.try_send(Error);
            (void)SecondPending.try_send(Error);
            (void)FirstCloseRequest.try_send(Error);
            (void)FirstClientClosed.try_send(Error);
            (void)FirstBackendEof.try_send(Error);
            (void)SecondEchoGate.try_send(Error);
            (void)SecondEcho.try_send(Error);
            (void)RootDone.try_send(Error);
            (void)RootDone.try_send(Error);
            (void)BackendDone.try_send(Error);
            (void)BackendDone.try_send(Error);
            (void)ClientFinished.try_send(Error);
            (void)ClientFinished.try_send(Error);
            (void)DrainEntered.try_send(Error);
            (void)DrainEntered.try_send(Error);
            (void)DrainDone.try_send(Error);
            (void)DrainDone.try_send(Error);
        }

        /** @brief 驱动两个根场景异步任务的事件循环。 */
        Net::io_context Io;
        /** @brief 两个根场景共用的接入协议族。 */
        ProtocolFamily Family;
        /** @brief 供双根场景资源共用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 分别供两个根场景使用的字节块池。 */
        std::array<std::shared_ptr<Prism::Memory::BytePool>, 2> Bytes;
        /** @brief 限制双根场景等待时间的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 通知根会话达到就绪阶段的通道。 */
        Signal RootReady;
        /** @brief 通知两个上游监听器就绪的通道。 */
        Signal BackendReady;
        /** @brief 通知首个根的负载已回显的通道。 */
        Signal FirstEcho;
        /** @brief 通知第二个子流已进入挂起阶段的通道。 */
        Signal SecondPending;
        /** @brief 通知首个根收到关闭请求的通道。 */
        Signal FirstCloseRequest;
        /** @brief 通知首个客户端传输关闭的通道。 */
        Signal FirstClientClosed;
        /** @brief 通知首个上游观察到 EOF 的通道。 */
        Signal FirstBackendEof;
        /** @brief 控制第二个根何时开始回显的通道。 */
        Signal SecondEchoGate;
        /** @brief 通知第二个根的负载已回显的通道。 */
        Signal SecondEcho;
        /** @brief 分别通知两个根会话协程结束的通道。 */
        Signal RootDone;
        /** @brief 分别通知两个上游协程结束的通道。 */
        Signal BackendDone;
        /** @brief 分别通知两个客户端协程结束的通道。 */
        Signal ClientFinished;
        /** @brief 分别通知两个根进入排空的通道。 */
        Signal DrainEntered;
        /** @brief 分别通知两个根排空尝试结束的通道。 */
        Signal DrainDone;
        /** @brief 汇总双根场景辅助任务结束的通道。 */
        Signal TasksDone;
        /** @brief 两个根场景的客户端内存传输。 */
        std::array<Prism::SharedIoTransport, 2> Client;
        /** @brief 两个根场景的服务端内存传输。 */
        std::array<Prism::SharedIoTransport, 2> Server;
        /** @brief 分别接收两个测试上游连接的监听器。 */
        std::array<std::shared_ptr<Tcp::acceptor>, 2> BackendAcceptor;
        /** @brief 分别创建两个根子流的协议工厂。 */
        std::array<std::shared_ptr<Prism::Contract::StreamFactory>, 2> Factory;
        /** @brief 分别绑定两个根场景的配置结果。 */
        std::array<std::shared_ptr<Prism::Mux::RootBind>, 2> RootBinding;
        /** @brief 持有两个根 Mux 会话。 */
        std::array<std::shared_ptr<Prism::Contract::MuxSession>, 2> Root;
        /** @brief 观察两个根会话是否释放的弱引用。 */
        std::array<std::weak_ptr<Prism::Contract::MuxSession>, 2> WeakRoot;
        /** @brief 分别驱动两个客户端 Mux 协议的会话。 */
        std::array<std::shared_ptr<Prism::Mux::Smux::Client<>>, 2> ClientMux;
        /** @brief 分别连接两个根会话的子流传输。 */
        std::array<Prism::SharedIoTransport, 2> Child;
        /** @brief 分别连接两个测试上游的套接字。 */
        std::array<std::shared_ptr<Tcp::socket>, 2> BackendSocket;
        /** @brief 两个根会话的运行结果；初值为 IoError 哨兵。 */
        std::array<std::expected<void, Prism::Fault::Failure>, 2> RunStatus{
            std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError}),
            std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError})};
        /** @brief 两个上游收到的首段字节数。 */
        std::array<std::size_t, 2> BackendBytes{};
        /** @brief 两个上游半关闭后收到的尾部字节数。 */
        std::array<std::size_t, 2> BackendTailBytes{};
        /** @brief 两个根的客户端认证结果。 */
        std::array<bool, 2> Authenticated{};
        /** @brief 两个根的账户流租约有效状态。 */
        std::array<bool, 2> LeaseValid{};
        /** @brief 两个上游是否收到客户端负载。 */
        std::array<bool, 2> BackendReceived{};
        /** @brief 两个上游本端是否已关闭。 */
        std::array<bool, 2> BackendClosed{};
        /** @brief 两个上游是否观察到对端关闭。 */
        std::array<bool, 2> BackendPeerClosed{};
        /** @brief 两个根会话协程是否已返回。 */
        std::array<bool, 2> RootReturned{};
        /** @brief 两个客户端任务是否已完成。 */
        std::array<bool, 2> ClientDone{};
        /** @brief 两个客户端读取协程是否已返回。 */
        std::array<bool, 2> ClientReadReturned{};
        /** @brief 共享流目录是否已完成排空。 */
        bool CatalogDrained{false};
        /** @brief 共享流目录排空失败时记录的错误。 */
        Prism::Fault::Failure CatalogDrainFailure{};
        /** @brief 两个根的排空尝试是否成功。 */
        std::array<bool, 2> DrainSucceeded{};
        /** @brief 两个根的排空尝试是否失败。 */
        std::array<bool, 2> DrainFailed{};
        /** @brief 两个根排空失败时各自记录的错误。 */
        std::array<Prism::Fault::Failure, 2> DrainFailure{};
        /** @brief 供两个根子流使用的测试拨号器。 */
        std::shared_ptr<Prism::Contract::StreamEgress> Egress;
        /** @brief 发布双根场景接入代际的对象。 */
        std::shared_ptr<Prism::Runtime::GenPublish> AdmissionPublication;
        /** @brief 双根场景绑定后的提供者目录。 */
        std::shared_ptr<Provider::BoundCatalog> Bound;
        /** @brief 供双根场景认证的测试账户目录。 */
        std::shared_ptr<const Prism::Testing::ProvAcct> Directory;
        /** @brief 双根场景使用的账户绑定记录。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        /** @brief 固定双根场景使用的配置代际。 */
        Prism::Foundation::GenerationPin Pin;
        /** @brief 记录双根场景代际使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 观察配置代际是否释放的弱引用。 */
        std::weak_ptr<const Prism::Foundation::GenerationLifetime> WeakGeneration;
        /** @brief 观察账户绑定是否释放的弱引用。 */
        std::weak_ptr<const Prism::Account::AccountBinding> WeakRecord;
        /** @brief 双根场景任务捕获的异常。 */
        std::exception_ptr Failure;
        /** @brief 记录场景准备失败的文本。 */
        std::string SetupError;
        /** @brief 记录场景首个失败的诊断文本。 */
        std::string FailureMessage;
        /** @brief 协调任务当前报告的阶段文本。 */
        std::string CoordinatorStage;
        /** @brief 两个上游任务当前报告的阶段文本。 */
        std::array<std::string, 2> BackendStage;
        /** @brief 两个服务端任务当前报告的阶段文本。 */
        std::array<std::string, 2> ServerStage;
        /** @brief 两个客户端任务当前报告的阶段文本。 */
        std::array<std::string, 2> ClientStage;
        /** @brief 两个上游尾部读取或写入的错误文本。 */
        std::array<std::string, 2> BackendTailError;
        /** @brief 系统分配的两个测试上游端口。 */
        std::array<std::uint16_t, 2> BackendPort{};
        /** @brief 测试出口收到的拨号总次数。 */
        std::size_t Dials{0};
        /** @brief 关闭根会话前的账户连接数。 */
        std::size_t ConnectionsBeforeClose{0};
        /** @brief 关闭根会话前的账户流数。 */
        std::size_t StreamsBeforeClose{0};
        /** @brief 关闭首个根后的账户连接数。 */
        std::size_t ConnectionsAfterFirstClose{0};
        /** @brief 关闭首个根后的账户流数。 */
        std::size_t StreamsAfterFirstClose{0};
        /** @brief 两个根排空后的账户连接数。 */
        std::size_t ConnectionsAfterDrain{0};
        /** @brief 两个根排空后的账户流数。 */
        std::size_t StreamsAfterDrain{0};
        /** @brief 两个测试上游监听器是否都绑定回环地址。 */
        bool LoopbackBound{false};
        /** @brief 测试是否确认未走冷路径认证。 */
        bool NoColdAuthentication{false};
        /** @brief 两个根是否使用不同的协议工厂。 */
        bool DistinctFactories{false};
        /** @brief 两个根是否使用不同的绑定结果。 */
        bool DistinctRootBindings{false};
        /** @brief 首个根的负载是否已回显。 */
        bool FirstEchoed{false};
        /** @brief 第二个根的客户端是否收到完整回显。 */
        bool SecondPayloadEchoed{false};
        /** @brief 第二个根的上游是否完成回显。 */
        bool SecondBackendEchoed{false};
        /** @brief 第二个根的挂起阶段通知是否已发出。 */
        bool SecondPendingSignaled{false};
        /** @brief 首个根关闭时第二个根是否仍活动。 */
        bool FirstRootClosedSiblingActive{false};
        /** @brief 双根场景是否触发超时。 */
        bool TimedOut{false};
        /** @brief 停止时的诊断信息是否已输出。 */
        bool StopLogged{false};
        /** @brief 双根场景停止请求是否已处理。 */
        bool StopRequested{false};
        /** @brief 已启动的辅助任务数。 */
        std::size_t TasksStarted{0};
        /** @brief 已完成的辅助任务数。 */
        std::size_t TasksCompleted{0};
    };

    /** @brief 将双根场景的子流拨号到指定 IP 目标并记录次数。 */
    class MultiRootEgress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 记录场景状态的弱引用。
         * @param Owner 场景状态的弱引用。
         */
        explicit MultiRootEgress(std::weak_ptr<MultiRootState> Owner) : Owner_(std::move(Owner))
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
        std::weak_ptr<MultiRootState> Owner_;
    };

} // namespace
