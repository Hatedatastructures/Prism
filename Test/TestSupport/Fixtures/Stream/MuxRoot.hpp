/** @file MuxRoot.hpp @brief 正式 Trojan factory、generic mux 和本地 TCP echo 的行为设施。 */
#pragma once
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Trojan/Admission.hpp>
#include <Prism/Protocols/Proxy/Trojan/Binding.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Transport/Mux/Yamux/Yamux.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <barrier>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <optional>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RootPrep.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <thread>

namespace Prism::Testing::MuxRoot
{
    /** @brief Boost.Asio 的命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief 本地 TCP 测试套接字类型。 */
    using Tcp = Net::ip::tcp;
    /** @brief 测试使用的故障代码枚举。 */
    using Code = Prism::Fault::Code;
    /** @brief 驱动协程事件等待的单次信号通道。 */
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 回显请求中的固定测试负载。 */
    constexpr std::string_view Literal{"A4-FORMAL-ROOT-ECHO"};
    /** @brief 测试认证使用的口令常量。 */
    constexpr std::string_view Password{"task4-consumer-password"};

    /**
     * @brief 准备并创建一个多路复用根。
     * @param Binding 接收创建请求的根绑定。
     * @param Inbound 交给新根会话的传输载体。
     * @return 根创建结果；准备或创建失败时交付对应错误。
     */
    inline auto CreateRoot(std::shared_ptr<Prism::Mux::RootBind> Binding, Prism::SharedIoTransport Inbound)
        -> Net::awaitable<std::expected<Prism::Mux::RootCreateResult, Prism::Fault::Failure>>
    {
        auto Prepared = co_await PrepareCreate(std::move(Inbound), Binding->GenerationUseState());
        if (!Prepared)
            co_return std::unexpected(Prepared.error());
        co_return Binding->Create(std::move(*Prepared->Request));
    }

    /**
     * @brief 在测试 executor 仍存活时重试并收集局部失败退休 owner。
     * @param Io 驱动重试与回收的事件循环。
     * @param Storage 保存待重试 owner 的关闭存储。
     * @return 队列清空时为 true；四轮后仍有条目时为 false。
     */
    inline auto RetryRetained(Net::io_context& Io,
        const std::shared_ptr<Prism::Executor::CloseStore>& Storage)
        -> bool
    {
        for (std::size_t Attempt = 0; Attempt < 4 && Storage->Pending() != 0; ++Attempt)
        {
            Io.restart();
            Storage->Retry();
            Io.run();
            Storage->Collect();
        }
        return Storage->Pending() == 0;
    }

    /** @brief 持有多路复用根会话测试的双端流和完成信号。 */
    struct Peer final
    {
        /**
         * @brief 创建一对内存流并初始化完成信号。
         * @param Ex 两个内存流及信号共用的执行器。
         */
        explicit Peer(Net::any_io_executor Ex) : Ready(Ex, 1), Done(Ex, 1)
        {
            auto [C, S] = Prism::MakeMemoryPair(Ex);
            Client = std::make_shared<Prism::MemStream>(std::move(C));
            Server = std::make_shared<Prism::MemStream>(std::move(S));
        }

        /** @brief 客户端侧传输载体。 */
        Prism::SharedIoTransport Client;
        /** @brief Trojan 入站侧传输载体。 */
        Prism::SharedIoTransport Server;
        /** @brief 已接收认证请求并运行多路复用的根会话。 */
        std::shared_ptr<Prism::Contract::MuxSession> Root;
        /** @brief 用于观察根会话是否已释放的弱引用。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakRoot;
        /** @brief 本 peer 根会话使用的代际占用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState{
            std::make_shared<Prism::Foundation::GenerationUseState>()};
        /** @brief 传给 Trojan 入站接收流程的请求元数据。 */
        Prism::Contract::RequestMetadata Metadata;
        /** @brief 入站认证和根会话准备结果通知。 */
        Signal Ready;
        /** @brief 根会话协程返回通知。 */
        Signal Done;
        /** @brief 根会话运行结果；开始前以 I/O 错误占位。 */
        std::expected<void, Prism::Fault::Failure> Status{
            std::unexpected(Prism::Fault::Failure{Code::IoError})};
        /** @brief Trojan 接收失败时保存的故障。 */
        std::optional<Prism::Fault::Failure> AcceptFailure;
        /** @brief 入站请求是否取得账户租约。 */
        bool Authenticated{false};
        /** @brief 根会话协程是否已经返回。 */
        bool Returned{false};
    };

    /** @brief 持有多路复用根夹具的执行器、监听器和共享资源。 */
    struct State final : std::enable_shared_from_this<State>
    {
        /**
         * @brief 创建监听器、超时器和测试资源。
         * @param Ex 驱动根会话 fixture 的执行器。
         */
        explicit State(Net::any_io_executor Ex)
            : Executor(Ex), Acceptor(Ex, Tcp::endpoint(Tcp::v4(), 0)), Deadline(Ex),
              Tasks(std::make_shared<Prism::Lifecycle::TaskRegistry>(Ex)), Reported(Ex, 32),
              DialStarted(Ex, 1), Bytes(std::make_shared<Prism::Memory::BytePool>(
                                      Prism::Memory::BytePoolOptions{.BlockCount = 64}))
        {
            Accounts = Prism::Testing::ProviderAccount(
                Prism::Account::Credential::Token(Prism::Trojan::Credential(Password)),
                Prism::AccountId{4700}, {.MaxConnections = 8, .MaxStreams = 8});
            Record = Accounts->Store->FindById(Prism::AccountId{4700});
            EXPECT_TRUE(Record);
        }

        /** @brief 关闭绑定、peer、监听器、计时器和已接受套接字。 */
        auto Stop()
            -> void
        {
            if (Binding)
                Binding->Close();
            if (Provider)
                Provider->Close();
            for (const auto& P : Peers)
            {
                if (P->Root)
                    P->Root->Close();
                if (P->Client)
                    (void)P->Client->Close();
                if (P->Server)
                    (void)P->Server->Close();
            }
            boost::system::error_code Error;
            Acceptor.close(Error);
            Deadline.cancel();
            for (const auto& S : Sockets)
                S->close(Error);
        }

        /** @brief 执行根场景的 Asio 执行器。 */
        Net::any_io_executor Executor;
        /** @brief 接收本地 TCP 回显连接的监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 触发场景超时并关闭资源的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 跟踪 Accept 与 Echo 协程的任务注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        /** @brief 收到子流报告时发出的通知通道。 */
        Signal Reported;
        /** @brief 受控拨号开始时发出的通知通道。 */
        Signal DialStarted;
        /** @brief 供多路复用服务和子流共享的字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 根绑定使用的代际占用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState{
            std::make_shared<Prism::Foundation::GenerationUseState>()};
        /** @brief 提供测试账户和认证器的 provider 账户集合。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Accounts;
        /** @brief 测试口令对应的账户绑定。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        /** @brief 一个监听生命周期只有一份 provider/route owner，多个 peer 对应多条 inbound。 */
        std::shared_ptr<const Prism::Trojan::Binding> Provider;
        /** @brief 接收 Trojan 请求并分派 mux 根的入站工厂。 */
        std::shared_ptr<Prism::Trojan::IngressFac> Factory;
        /** @brief 管理根会话创建、关闭和排空的绑定。 */
        std::shared_ptr<Prism::Mux::RootBind> Binding;
        /** @brief 本场景创建的 peer 状态。 */
        std::vector<std::shared_ptr<Peer>> Peers;
        /** @brief 已由本地监听器接受的 TCP 套接字。 */
        std::vector<std::shared_ptr<Tcp::socket>> Sockets;
        /** @brief 从根会话收到的子流结果报告。 */
        std::vector<Prism::Mux::ChildReport> Reports;
        /** @brief Egress::Connect 的调用次数。 */
        std::size_t Dials{0};
        /** @brief 是否让受控拨号等待以便测试取消。 */
        bool HoldDial{false};
        /** @brief 受控拨号等待是否因取消而结束。 */
        bool DialCanceled{false};
        /** @brief 被跟踪协程交付的未处理异常。 */
        std::exception_ptr Failure;
        /** @brief 场景 watchdog 是否到期。 */
        bool TimedOut{false};
    };

    /** @brief 为根会话场景提供受控的流出站连接。 */
    class Egress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 创建引用 fixture 状态的受控拨号器。
         * @param Owner 拨号计数和取消状态所属的 fixture。
         */
        explicit Egress(std::weak_ptr<State> Owner) : Owner_(std::move(Owner))
        {
        }

        /**
         * @brief 连接指定 TCP 目标并返回可靠流载体。
         * @param Target 要连接的主机和端口。
         * @return 成功时交付连接载体；取消或连接失败时交付故障。
         */
        auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            if (const auto S = Owner_.lock())
            {
                ++S->Dials;
                if (S->HoldDial)
                {
                    (void)S->DialStarted.try_send(boost::system::error_code{});
                    Net::steady_timer Timer(co_await Net::this_coro::executor);
                    Timer.expires_after(std::chrono::milliseconds(500));
                    boost::system::error_code Error;
                    co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                    S->DialCanceled = Error == Net::error::operation_aborted;
                    co_return std::unexpected(Prism::Fault::Failure{Code::Canceled});
                }
            }
            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code Error;
            co_await Socket.async_connect(Tcp::endpoint(*Prism::Network::IpAddress(Target.Host), Target.Port),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            co_return Prism::SharedIoTransport{
                std::make_shared<Prism::Transport::Reliable>(std::move(Socket))};
        }

    private:
        /** @brief 不延长 fixture 生命周期的状态引用。 */
        std::weak_ptr<State> Owner_;
    };

    /** @brief 持有并发根登记场景的执行域、载体和创建结果。 */
    struct ConcurrentRegistryScenario final
    {
        /** @brief 并发根准入准备结果的类型。 */
        using Prepare = std::expected<PreparedCreate, Prism::Fault::Failure>;
        /** @brief 根绑定创建操作的结果类型。 */
        using Create = std::expected<Prism::Mux::RootCreateResult, Prism::Fault::Failure>;
        /** @brief 并发准备和登记根 A 的事件循环。 */
        Net::io_context IoA;
        /** @brief 并发准备和登记根 B 的事件循环。 */
        Net::io_context IoB;
        /** @brief 驱动根绑定 Drain 的事件循环。 */
        Net::io_context DrainIo;
        /** @brief 根 A 的客户端端点。 */
        Prism::SharedIoTransport ClientA;
        /** @brief 根 B 的客户端端点。 */
        Prism::SharedIoTransport ClientB;
        /** @brief 保活锚点的客户端端点。 */
        Prism::SharedIoTransport AnchorClient;
        /** @brief 根 A 的入站端点。 */
        std::shared_ptr<Prism::MemStream> InboundA;
        /** @brief 根 B 的入站端点。 */
        std::shared_ptr<Prism::MemStream> InboundB;
        /** @brief 保活锚点的入站端点。 */
        std::shared_ptr<Prism::MemStream> AnchorInbound;
        /** @brief 三个根请求共用的代际占用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState{
            std::make_shared<Prism::Foundation::GenerationUseState>()};
        /** @brief 持有账户和 Trojan provider 的 fixture。 */
        std::shared_ptr<State> Fixture;
        /** @brief 接收并发根创建请求的绑定。 */
        std::shared_ptr<Prism::Mux::RootBind> Binding;
        /** @brief 根 A 的准入和创建请求。 */
        std::optional<Prepare> PreparedA;
        /** @brief 根 B 的准入和创建请求。 */
        std::optional<Prepare> PreparedB;
        /** @brief 锚点的准入和创建请求。 */
        std::optional<Prepare> PreparedAnchor;
        /** @brief 准备根 A 时的协程异常。 */
        std::exception_ptr PrepareFailureA;
        /** @brief 准备根 B 时的协程异常。 */
        std::exception_ptr PrepareFailureB;
        /** @brief 准备锚点时的协程异常。 */
        std::exception_ptr PrepareFailureAnchor;
        /** @brief 已创建的保活锚点结果。 */
        std::optional<Create> AnchorCreated;
        /** @brief 并发创建根 A 的结果。 */
        std::optional<Create> CreatedA;
        /** @brief 并发创建根 B 的结果。 */
        std::optional<Create> CreatedB;
        /** @brief 创建根 A 时的线程异常。 */
        std::exception_ptr CreateFailureA;
        /** @brief 创建根 B 时的线程异常。 */
        std::exception_ptr CreateFailureB;
        /** @brief 根绑定 Drain 的异步结果。 */
        std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
        /** @brief 驱动 Drain 协程时的异常。 */
        std::exception_ptr DrainException;
        /** @brief 锚点根会话的观察引用。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakAnchor;
        /** @brief 根 A 会话的观察引用。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakA;
        /** @brief 根 B 会话的观察引用。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakB;
        /** @brief 关闭绑定后是否仍未退休。 */
        bool NotRetiredAtSeal{false};
        /** @brief 根 A 创建是否成功。 */
        bool RegisteredA{false};
        /** @brief 根 B 创建是否成功。 */
        bool RegisteredB{false};
        /** @brief 两个并发准备结果是否可用。 */
        bool PreparedReady{false};
        /** @brief 两个登记线程是否正常返回结果。 */
        bool RegistrationReady{false};
    };

    /**
     * @brief 准备两个并发根请求和一个保活锚点。
     * @param Scenario 保存执行域、端点及准备结果的场景。
     */
    inline auto PrepareConcurrentRegistryRoots(ConcurrentRegistryScenario& Scenario)
        -> void
    {
        auto [ClientA, ServerA] = Prism::MakeMemoryPair(Scenario.IoA.get_executor());
        auto [ClientB, ServerB] = Prism::MakeMemoryPair(Scenario.IoB.get_executor());
        Scenario.ClientA = std::make_shared<Prism::MemStream>(std::move(ClientA));
        Scenario.ClientB = std::make_shared<Prism::MemStream>(std::move(ClientB));
        Scenario.InboundA = std::make_shared<Prism::MemStream>(std::move(ServerA));
        Scenario.InboundB = std::make_shared<Prism::MemStream>(std::move(ServerB));
        Scenario.Fixture = std::make_shared<State>(Scenario.IoA.get_executor());
        Scenario.Binding = std::make_shared<Prism::Mux::RootBind>(
            Prism::Mux::RootOpts{.Services = {.Egress = std::make_shared<Egress>(Scenario.Fixture)},
                .GenerationUseState = Scenario.UseState});
        Net::co_spawn(Scenario.IoA, PrepareCreate(Scenario.InboundA, Scenario.UseState),
            [&Scenario](std::exception_ptr Failure, ConcurrentRegistryScenario::Prepare Value)
            {
                Scenario.PrepareFailureA = std::move(Failure);
                Scenario.PreparedA = std::move(Value);
            });
        Net::co_spawn(Scenario.IoB, PrepareCreate(Scenario.InboundB, Scenario.UseState),
            [&Scenario](std::exception_ptr Failure, ConcurrentRegistryScenario::Prepare Value)
            {
                Scenario.PrepareFailureB = std::move(Failure);
                Scenario.PreparedB = std::move(Value);
            });
        Scenario.IoA.run();
        Scenario.IoB.run();
        Scenario.PreparedReady = !Scenario.PrepareFailureA && !Scenario.PrepareFailureB &&
            Scenario.PreparedA && *Scenario.PreparedA && Scenario.PreparedB && *Scenario.PreparedB;
        if (!Scenario.PreparedReady)
            return;

        auto [AnchorClient, AnchorServer] = Prism::MakeMemoryPair(Scenario.IoA.get_executor());
        Scenario.AnchorClient = std::make_shared<Prism::MemStream>(std::move(AnchorClient));
        Scenario.AnchorInbound = std::make_shared<Prism::MemStream>(std::move(AnchorServer));
        Net::co_spawn(Scenario.IoA, PrepareCreate(Scenario.AnchorInbound, Scenario.UseState),
            [&Scenario](std::exception_ptr Failure, ConcurrentRegistryScenario::Prepare Value)
            {
                Scenario.PrepareFailureAnchor = std::move(Failure);
                Scenario.PreparedAnchor = std::move(Value);
            });
        Scenario.IoA.restart();
        Scenario.IoA.run();
        if (Scenario.PrepareFailureAnchor || !Scenario.PreparedAnchor || !*Scenario.PreparedAnchor)
            return;
        Scenario.AnchorCreated.emplace(
            Scenario.Binding->Create(std::move(*Scenario.PreparedAnchor->value().Request)));
        if (!*Scenario.AnchorCreated)
            return;
        Scenario.WeakAnchor = Scenario.AnchorCreated->value().Session;
        if (auto* Mux = Scenario.AnchorCreated->value().Plane.Mux())
            Mux->Session.reset();
        Scenario.AnchorCreated->value().Session.reset();
    }

    /**
     * @brief 并发登记两个根并关闭根绑定。
     * @param Scenario 保存请求、登记结果和退休观察值的场景。
     */
    inline auto RegisterConcurrentRootsAndClose(ConcurrentRegistryScenario& Scenario)
        -> void
    {
        std::barrier Gate(4);
        std::thread RegisterA(
            [&Scenario, &Gate]
            {
                Gate.arrive_and_wait();
                try
                {
                    Scenario.CreatedA.emplace(
                        Scenario.Binding->Create(std::move(*Scenario.PreparedA->value().Request)));
                }
                catch (...)
                {
                    Scenario.CreateFailureA = std::current_exception();
                }
            });
        std::thread RegisterB(
            [&Scenario, &Gate]
            {
                Gate.arrive_and_wait();
                try
                {
                    Scenario.CreatedB.emplace(
                        Scenario.Binding->Create(std::move(*Scenario.PreparedB->value().Request)));
                }
                catch (...)
                {
                    Scenario.CreateFailureB = std::current_exception();
                }
            });
        std::thread Seal(
            [&Scenario, &Gate]
            {
                Gate.arrive_and_wait();
                Scenario.Binding->Close();
                Scenario.NotRetiredAtSeal = !Scenario.Binding->IsRetired();
            });
        Gate.arrive_and_wait();
        RegisterA.join();
        RegisterB.join();
        Seal.join();
        Scenario.RegistrationReady =
            !Scenario.CreateFailureA && !Scenario.CreateFailureB && Scenario.CreatedA && Scenario.CreatedB;
        if (!Scenario.RegistrationReady)
            return;
        Scenario.RegisteredA = static_cast<bool>(*Scenario.CreatedA);
        Scenario.RegisteredB = static_cast<bool>(*Scenario.CreatedB);
        if (*Scenario.CreatedA)
        {
            Scenario.WeakA = (*Scenario.CreatedA)->Session;
            if (auto* Mux = (*Scenario.CreatedA)->Plane.Mux())
                Mux->Session.reset();
            (*Scenario.CreatedA)->Session.reset();
        }
        if (*Scenario.CreatedB)
        {
            Scenario.WeakB = (*Scenario.CreatedB)->Session;
            if (auto* Mux = (*Scenario.CreatedB)->Plane.Mux())
                Mux->Session.reset();
            (*Scenario.CreatedB)->Session.reset();
        }
    }

    /**
     * @brief 驱动根绑定排空并等待两个根执行域退出。
     * @param Scenario 保存根绑定和三个事件循环的场景。
     */
    inline auto DrainConcurrentRoots(ConcurrentRegistryScenario& Scenario)
        -> void
    {
        Net::co_spawn(Scenario.DrainIo, Scenario.Binding->Drain(),
            [&Scenario](std::exception_ptr Failure, std::expected<void, Prism::Fault::Failure> Value)
            {
                Scenario.DrainException = std::move(Failure);
                Scenario.Drained = std::move(Value);
            });
        Scenario.IoA.restart();
        Scenario.IoB.restart();
        auto WorkA = Net::make_work_guard(Scenario.IoA);
        auto WorkB = Net::make_work_guard(Scenario.IoB);
        std::thread RunA([&Scenario] { Scenario.IoA.run(); });
        std::thread RunB([&Scenario] { Scenario.IoB.run(); });
        Scenario.DrainIo.run();
        WorkA.reset();
        WorkB.reset();
        RunA.join();
        RunB.join();
    }

    /**
     * @brief 将接收的数据原样写回，结束后关闭套接字。
     * @param Socket 回显协程持有的套接字。
     * @return 执行回显并关闭套接字的异步任务。
     */
    inline auto Echo(std::shared_ptr<Tcp::socket> Socket)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 256> Bytes{};
        boost::system::error_code Error;
        for (;;)
        {
            const auto N = co_await Socket->async_read_some(Net::buffer(Bytes),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error || N == 0)
                break;
            co_await Net::async_write(*Socket, Net::buffer(Bytes.data(), N),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                break;
        }
        Socket->close(Error);
    }

    /**
     * @brief 接受本地 TCP 连接并启动回显协程。
     * @param S 持有监听器和任务注册表的 fixture。
     * @return 监听器关闭或 accept 失败后完成的任务。
     */
    inline auto Accept(std::shared_ptr<State> S)
        -> Net::awaitable<void>
    {
        while (S->Acceptor.is_open())
        {
            auto Socket = std::make_shared<Tcp::socket>(S->Executor);
            boost::system::error_code Error;
            co_await S->Acceptor.async_accept(*Socket, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                break;
            S->Sockets.push_back(Socket);
            EXPECT_TRUE(S->Tasks->SpawnTracked({.StartOnSubmit = true}, Echo(Socket)));
        }
    }

    /** @brief 配置根会话场景的流上限和空闲期限。 */
    struct ScenarioOptions final
    {
        /** @brief 根会话允许创建的最大子流数。 */
        std::size_t MaxStreams{256};
        /** @brief 子流空闲期限；零表示不启用期限。 */
        std::chrono::milliseconds IdleTimeout{};
    };

    /**
     * @brief 构造 Trojan provider、mux 根绑定和本地回显监听器。
     * @param Ex 驱动 fixture 协程的执行器。
     * @param Wire 新建根绑定使用的 mux wire 模式。
     * @param Scenario 根会话子流上限和空闲期限。
     * @return 持有已配置根绑定和本地监听器的共享场景状态。
     */
    inline auto Make(Net::any_io_executor Ex, Prism::Mux::Mode Wire, ScenarioOptions Scenario = {})
        -> std::shared_ptr<State>
    {
        auto S = std::make_shared<State>(Ex);
        const auto Weak = std::weak_ptr<State>(S);
        Prism::Mux::RootOpts Options{.Wire = Wire,
            .MaxStreams = Scenario.MaxStreams,
            .Services = {.Egress = std::make_shared<Egress>(S),
                .IdleTimeout = Scenario.IdleTimeout,
                .Bytes = S->Bytes},
            .GenerationUseState = S->UseState};
        Options.Observe = [Weak](Prism::Mux::ChildReport Report)
        {
            if (const auto Owner = Weak.lock())
            {
                Owner->Reports.push_back(std::move(Report));
                (void)Owner->Reported.try_send(boost::system::error_code{});
            }
        };
        S->Binding = std::make_shared<Prism::Mux::RootBind>(std::move(Options));
        auto Prepared = Prism::Trojan::PrepareProviderBinding(Prism::Trojan::ProviderRequest{
            .Instance = "mux-root-fixture",
            .Authentication = {S->Accounts->Generation, S->Accounts->Credentials, S->Accounts->Authenticator},
            .GenerationUseState = S->UseState,
            .Executor = S->Executor,
            .EnableTcp = true,
            .EnableUdp = true,
            .EnableMux = true});
        EXPECT_TRUE(Prepared);
        if (Prepared)
        {
            S->Provider = Prism::Trojan::BindProvider(std::move(*Prepared));
            S->Factory = S->Provider->WithIngress({.Mux = S->Binding});
            EXPECT_TRUE(S->Factory);
        }
        EXPECT_TRUE(S->Tasks->SpawnTracked({.StartOnSubmit = true}, Accept(S)));
        return S;
    }

    /**
     * @brief 接收 Trojan mux 请求并运行对应根会话。
     * @param S 提供入站工厂和代际状态的 fixture。
     * @param P 保存端点、通知和运行结果的 peer。
     * @return 入站处理与根会话运行结束后完成的任务。
     */
    inline auto RunPeer(std::shared_ptr<State> S, std::shared_ptr<Peer> P)
        -> Net::awaitable<void>
    {
        if (!S->Factory)
        {
            P->AcceptFailure = Prism::Fault::Failure{Code::Canceled};
            (void)P->Ready.try_send(boost::system::error_code{});
            P->Returned = true;
            (void)P->Done.try_send(boost::system::error_code{});
            co_return;
        }
        auto Plane = co_await S->Factory->Accept({P->Server, P->Metadata, S->Bytes});
        if (!Plane)
        {
            P->AcceptFailure = Plane.error();
            P->Authenticated = false;
            (void)P->Ready.try_send(boost::system::error_code{});
            P->Returned = true;
            (void)P->Done.try_send(boost::system::error_code{});
            co_return;
        }
        P->AcceptFailure.reset();
        P->Authenticated = bool(Plane->AccountLease);
        if (Plane)
        {
            P->Root = Plane->Mux()->Session;
            P->WeakRoot = P->Root;
            // Plane 只是交接视图；正式 owner 已转给 Peer/Root，避免测试协程返回前多持一份。
            if (auto* Mux = Plane->Mux())
                Mux->Session.reset();
            (void)P->Ready.try_send(boost::system::error_code{});
            Prism::Contract::MuxRootRequest Request{.Lease = std::move(Plane->AccountLease),
                .Metadata = P->Metadata,
                .GenerationUseState = S->UseState};
            P->Status = co_await P->Root->Run(std::move(Request));
            P->Root.reset();
        }
        P->Returned = true;
        (void)P->Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 等待一次信号或两秒期限。
     * @param Event 借用的信号通道，须保持有效至等待结束。
     * @return 信号先到时为 true；两秒计时器先到时为 false。
     */
    inline auto Wait(Signal& Event)
        -> Net::awaitable<bool>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Timer(co_await Net::this_coro::executor);
        Timer.expires_after(std::chrono::seconds(2));
        const auto Outcome =
            co_await (Event.async_receive(Net::use_awaitable) || Timer.async_wait(Net::use_awaitable));
        co_return Outcome.index() == 0;
    }

    /**
     * @brief 启动 peer 并等待 Trojan 入站处理发出就绪信号。
     * @param S 保存工厂、执行器和 peer 列表的 fixture。
     * @param Metadata 交给入站工厂的请求元数据。
     * @return 就绪通知对应的 peer；认证失败保存在其 AcceptFailure 中。
     */
    inline auto Start(std::shared_ptr<State> S, Prism::Contract::RequestMetadata Metadata = {})
        -> Net::awaitable<std::shared_ptr<Peer>>
    {
        auto P = std::make_shared<Peer>(S->Executor);
        P->Metadata = std::move(Metadata);
        S->Peers.push_back(P);
        EXPECT_TRUE(S->Tasks->SpawnTracked({.StartOnSubmit = true}, RunPeer(S, P)));
        const auto Auth =
            Prism::Trojan::BuildRequest(Prism::Trojan::Credential(Password), Prism::Trojan::Command::Mux,
                Prism::Trojan::Address{Prism::Trojan::AddressType::Ipv4, "127.0.0.1", 80});
        const auto Written = co_await P->Client->WriteExact(std::as_bytes(std::span(Auth)));
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Auth.size());
        EXPECT_TRUE(co_await Wait(P->Ready));
        if (P->AcceptFailure)
        {
            ADD_FAILURE() << "Mux Accept failed Code=" << static_cast<std::int32_t>(P->AcceptFailure->Code)
                          << " Native=" << P->AcceptFailure->Native.category().name() << ":"
                          << P->AcceptFailure->Native.value();
        }
        EXPECT_TRUE(P->Authenticated);
        co_return P;
    }

    /**
     * @brief 按指定 wire 模式连接多路复用客户端。
     * @tparam Client 要构造和连接的客户端类型。
     * @param P 已启动且持有客户端传输的 peer。
     * @param Wire 客户端连接使用的 mux wire 模式。
     * @return 已连接客户端；模式不受支持或连接失败时为空指针。
     * @details Auto 或未知模式会关闭 peer。
     * @note peer 的关闭或取消请求失败时抛出 std::system_error。
     */
    template <class Client>
    auto Connect(std::shared_ptr<Peer> P, Prism::Mux::Mode Wire)
        -> Net::awaitable<std::shared_ptr<Client>>
    {
        std::uint8_t WireTag{};
        switch (Wire)
        {
        case Prism::Mux::Mode::Smux:
            WireTag = 0;
            break;
        case Prism::Mux::Mode::Yamux:
            WireTag = 1;
            break;
        case Prism::Mux::Mode::H2Mux:
            WireTag = 2;
            break;
        case Prism::Mux::Mode::Auto:
        default:
            if (P && P->Client)
            {
                const auto CancelResult = P->Client->Cancel();
                const auto CloseResult = P->Client->Close();
                if (!CancelResult)
                {
                    throw std::system_error(Prism::Fault::ToNative(CancelResult.error()),
                        "Mux test fixture rejected a peer control command");
                }
                if (!CloseResult)
                {
                    throw std::system_error(Prism::Fault::ToNative(CloseResult.error()),
                        "Mux test fixture rejected a peer control command");
                }
            }
            co_return std::shared_ptr<Client>{};
        }
        const std::array<std::byte, 2> Envelope{std::byte{0}, std::byte{WireTag}};
        const auto Written = co_await P->Client->WriteExact(Envelope);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Envelope.size());
        auto C = std::make_shared<Client>();
        const auto Connected = C->Connect(P->Client);
        EXPECT_TRUE(Connected);
        if (!Connected)
            co_return nullptr;
        co_return C;
    }

    /**
     * @brief 通过 mux 子流执行本地 TCP 回显往返。
     * @tparam Client 提供 OpenStream 的已连接客户端类型。
     * @param S 提供本地回显监听端口和测试负载的场景。
     * @param ClientValue 用于打开子流的多路复用客户端。
     * @return 已打开并执行回显读写断言的子流；无法打开时为空指针。
     */
    template <class Client>
    auto RoundTrip(std::shared_ptr<State> S, std::shared_ptr<Client> ClientValue)
        -> Net::awaitable<Prism::SharedIoTransport>
    {
        auto Stream = co_await ClientValue->OpenStream();
        EXPECT_TRUE(Stream);
        if (!Stream)
            co_return nullptr;
        const auto Port = S->Acceptor.local_endpoint().port();
        std::vector<std::byte> Request{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Port >> 8)},
            std::byte{static_cast<std::uint8_t>(Port)}};
        const auto Bytes = std::as_bytes(std::span(Literal));
        Request.insert(Request.end(), Bytes.begin(), Bytes.end());
        const auto Written = co_await Stream->WriteExact(Request);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Request.size());
        std::array<std::byte, Literal.size() + 1> Reply{};
        const auto Read = co_await Stream->ReadExact(Reply);
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Reply.size());
        EXPECT_EQ(Reply[0], std::byte{0});
        EXPECT_TRUE(std::equal(Reply.begin() + 1, Reply.end(), Bytes.begin()));
        co_return Stream;
    }

    /**
     * @brief 关闭客户端所属的多路复用会话。
     * @tparam Client 提供 Session 的客户端类型。
     * @param ClientValue 要关闭会话的客户端。
     * @return 等待会话关闭结果并完成断言的任务。
     */
    template <class Client>
    auto Close(std::shared_ptr<Client> ClientValue)
        -> Net::awaitable<void>
    {
        const auto Drained = co_await ClientValue->Session()->Close();
        EXPECT_TRUE(Drained);
    }

    /**
     * @brief 排空根绑定和跟踪任务并核对资源释放。
     * @param S 持有根绑定、任务和 peer 状态的 fixture。
     * @return 根与任务排空检查结束后完成的任务。
     */
    inline auto Finish(std::shared_ptr<State> S)
        -> Net::awaitable<void>
    {
        S->Binding->Close();
        const auto Drained = co_await S->Binding->Drain();
        EXPECT_TRUE(Drained || S->Binding->IsRetired());
        S->Stop();
        co_await S->Tasks->Drain();
        EXPECT_EQ(S->UseState->Outstanding(), 0U);
        EXPECT_TRUE(S->UseState->CloseAdmissionIfUnused());
        EXPECT_EQ(S->Tasks->Stats().Active, 0U);
        EXPECT_FALSE(S->Tasks->IsDrainBlocked());
        EXPECT_EQ(S->Record->Runtime()->ActiveConnections(), 0U);
        EXPECT_EQ(S->Record->Runtime()->ActiveStreams(), 0U);
        for (const auto& P : S->Peers)
        {
            EXPECT_TRUE(P->Returned);
            EXPECT_TRUE(P->WeakRoot.expired());
        }
    }

    /**
     * @brief 等待四秒 watchdog 并在到期时关闭 fixture。
     * @param S 要在超时时关闭的 fixture。
     * @return 计时器取消或到期后完成的任务。
     */
    inline auto Watchdog(std::shared_ptr<State> S)
        -> Net::awaitable<void>
    {
        S->Deadline.expires_after(std::chrono::seconds(4));
        boost::system::error_code Error;
        co_await S->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            S->TimedOut = true;
            S->Stop();
        }
    }

    /**
     * @brief 驱动一个根场景操作并检查异常或超时。
     * @tparam Driver 场景协程的可调用对象类型。
     * @param Mode 新建根绑定使用的 mux wire 模式。
     * @param Operation 接收 fixture 并返回异步场景操作的回调。
     * @param Options 根会话子流上限和空闲期限。
     */
    template <class Driver>
    auto Scenario(Prism::Mux::Mode Mode, Driver Operation, ScenarioOptions Options = {})
        -> void
    {
        Net::io_context Io;
        auto S = Make(Io.get_executor(), Mode, Options);
        const auto Completed = [S](std::exception_ptr Error)
        {
            if (Error)
            {
                S->Failure = Error;
                S->Stop();
            }
        };
        Net::co_spawn(Io, Operation(S), Completed);
        Net::co_spawn(Io, Watchdog(S), Completed);
        Io.run();
        if (S->Failure)
            try
            {
                std::rethrow_exception(S->Failure);
            }
            catch (const std::exception& Error)
            {
                ADD_FAILURE() << Error.what();
            }
        EXPECT_FALSE(S->Failure);
        EXPECT_FALSE(S->TimedOut);
    }
} // namespace Prism::Testing::MuxRoot
