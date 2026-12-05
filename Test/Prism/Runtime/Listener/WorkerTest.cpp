/**
 * @file WorkerTest.cpp
 * @brief 验证 listener admission 在 worker executor 上创建 session 并保留身份。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include "ListenHelp.hpp"

namespace
{
    /** @brief 记录监听器准入和会话运行所在线程的测试状态。 */
    struct WorkerAdmissionState final
    {
        /**
         * @brief 保存准入测试借用的工作线程组。
         * @param GroupValue 借用的线程组，须保持有效至测试协程结束。
         */
        explicit WorkerAdmissionState(Prism::Runtime::WorkGroup& GroupValue) : Workers(&GroupValue)
        {
        }

        // ProcessValue 和 WorkerGroupRunner 在 RunCoro 完整等待期间持有 Workers。
        /** @brief 测试期间借用的工作线程组。 */
        Prism::Runtime::WorkGroup* Workers;
        /** @brief 监听器启动结果。 */
        Prism::Fault::Code StartResult{Prism::Fault::Code::GenericError};
        /** @brief 会话工厂是否在选中 worker 的执行域调用。 */
        std::atomic<bool> FactoryOnWorker{false};
        /** @brief 入站接受操作是否在选中 worker 的执行域调用。 */
        std::atomic<bool> SessionOnWorker{false};
        /** @brief 会话工厂调用线程标识的哈希值。 */
        std::atomic<std::uint64_t> FactoryThread{0};
        /** @brief 入站接受操作线程标识的哈希值。 */
        std::atomic<std::uint64_t> SessionThread{0};
        /** @brief 入站元数据中的会话标识。 */
        std::atomic<std::uint64_t> ObservedSession{0};
        /** @brief 入站元数据中的工作线程标识。 */
        std::atomic<std::uint64_t> ObservedWorker{0};
        /** @brief 入站元数据中的代次标识。 */
        std::atomic<std::uint64_t> ObservedGeneration{0};
    };

    /**
     * @brief 记录接受操作的执行域和入站任务身份。
     * @param State 按值保活的非空测试状态。
     * @param Selected 借用的目标 worker；可为空，非空时须保持有效直至协程结束。
     * @param Input 按值接收的入站输入。
     * @return 完成记录后返回 BadMessage 对应的协议失败。
     */
    auto AcceptWorkerAdmission(std::shared_ptr<WorkerAdmissionState> State, Prism::Runtime::Worker* Selected,
                               Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        State->SessionOnWorker.store(Selected && Selected->IsOnExecutor(), std::memory_order_release);
        State->SessionThread.store(
            static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id())),
            std::memory_order_release);
        State->ObservedSession.store(Input.Metadata.TaskIdentity.SessionId.Value(),
                                     std::memory_order_release);
        State->ObservedWorker.store(Input.Metadata.TaskIdentity.WorkerId.Value(), std::memory_order_release);
        State->ObservedGeneration.store(Input.Metadata.TaskIdentity.Generation.Value(),
                                        std::memory_order_release);
        co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::BadMessage));
    }

    /** @brief 为工作线程准入测试转发入站接受操作。 */
    struct WorkerAdmissionAcceptFactory final
    {
        /** @brief 共享的准入观察状态。 */
        std::shared_ptr<WorkerAdmissionState> State;
        /** @brief 借用的目标 worker；非空时须保持有效至接受操作结束。 */
        Prism::Runtime::Worker* Selected;

        /**
         * @brief 将入站输入交给准入观察协程。
         * @param Input 按值接收的入站输入。
         * @return 返回记录执行域和身份的异步操作。
         */
        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AcceptWorkerAdmission(State, Selected, std::move(Input));
        }
    };

    /**
     * @brief 创建带准入观察工厂的测试会话。
     * @param State 按值接收并由会话工厂共享持有的非空状态。
     * @param Selected 借用的目标 worker；可为空，非空时须保持有效至接受操作结束。
     * @param WorkerIndex 用于选择会话资源的 worker 下标。
     * @return 新建的共享测试会话。
     */
    auto MakeWorkerAdmissionSession(std::shared_ptr<WorkerAdmissionState> State,
                                    Prism::Runtime::Worker* Selected, const std::size_t WorkerIndex)
        -> std::shared_ptr<Prism::Runtime::Session>
    {
        auto Options = MakeListenerWorkerSessionOptions(State->Workers, WorkerIndex);
        Options.Services->AcceptProtocol =
            std::make_shared<Prism::Testing::StreamFact>(WorkerAdmissionAcceptFactory{State, Selected});
        return std::make_shared<Prism::Runtime::Session>(std::move(Options));
    }

    /** @brief 记录工厂执行位置并创建工作线程会话。 */
    struct WorkerAdmissionSessionFactory final
    {
        /** @brief 共享的准入观察状态。 */
        std::shared_ptr<WorkerAdmissionState> State;

        /**
         * @brief 记录会话工厂所在执行域并创建测试会话。
         * @param Admission 按值接收的入站准入信息。
         * @return 返回新建的共享会话；分配异常向调用方传播。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            const auto WorkerIndex = static_cast<std::size_t>(Admission.Worker.Value() - 1U);
            auto* Selected = State->Workers->Find(Admission.Worker);
            State->FactoryOnWorker.store(Selected && Selected->IsOnExecutor(), std::memory_order_release);
            State->FactoryThread.store(
                static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id())),
                std::memory_order_release);
            return MakeWorkerAdmissionSession(State, Selected, WorkerIndex);
        }
    };

    /** @brief 持有工作线程准入探测的监听器和状态。 */
    struct WorkerAdmissionProbeRequest final
    {
        /** @brief 测试客户端拨号使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 探测使用的共享监听器。 */
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        /** @brief 接收探测结果的共享状态。 */
        std::shared_ptr<WorkerAdmissionState> State;
    };

    /**
     * @brief 启动监听器并通过回环连接触发 worker 准入。
     * @param Request 按值接收并保活监听器和观察状态的探测输入。
     * @return 等待本轮启动、拨号、观察及适用的停机处理结束；失败时可能提前结束。
     */
    auto RunWorkerAdmissionProbe(WorkerAdmissionProbeRequest Request)
        -> Net::awaitable<void>
    {
        Request.State->StartResult =
            co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Request.State->StartResult, Prism::Fault::Code::Success);
        if (Request.State->StartResult != Prism::Fault::Code::Success)
        {
            co_return;
        }

        std::error_code Error;
        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.Listener->LocalEndpoint().port()});
        Prism::SharedIoCarrier Client;
        if (Dialed)
        {
            Client = std::move(*Dialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(Error);
        EXPECT_NE(Client, nullptr);
        if (Error || !Client)
        {
            co_return;
        }

        const auto Greeting = Socks5Greeting();
        const auto Write = co_await Client->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
        Error = Prism::Fault::ToNative(Write.Failure);
        EXPECT_FALSE(Error);

        for (int Attempt = 0;
             Attempt < 100 && !Request.State->SessionOnWorker.load(std::memory_order_acquire); ++Attempt)
        {
            Net::steady_timer Tick(Request.Executor);
            Tick.expires_after(std::chrono::milliseconds(1));
            co_await Tick.async_wait(Net::use_awaitable);
        }
        co_await Request.Listener->Shutdown();
        (void)Client->Close();
    }
}

TEST(TcpListener, AdmissionUsesWorkerExecutorAndPreservesIdentity)
{
    Net::io_context ListenerIo;
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{31};
    ProcessOptions.Generation = Prism::GenerationId{47};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    ProcessOptions.MailboxCapacity = 4;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    auto& Workers = ProcessValue.Workers();
    auto* WorkerValue = Workers.Find(Prism::WorkerId{1});
    ASSERT_NE(WorkerValue, nullptr);
    WorkerGroupRunner Runner(Workers);

    const auto ListenerThread =
        static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
    auto State = std::make_shared<WorkerAdmissionState>(Workers);

    Prism::Runtime::TcpListen::Options ListenerOptions;
    ListenerOptions.Executor = ListenerIo.get_executor();
    ListenerOptions.Workers = &Workers;
    ListenerOptions.Publication = ProcessOptions.Publication;
    ListenerOptions.Factory = WorkerAdmissionSessionFactory{State};
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(ListenerOptions));

    RunCoro(ListenerIo,
            RunWorkerAdmissionProbe(WorkerAdmissionProbeRequest{ListenerIo.get_executor(), Listener, State}));

    EXPECT_EQ(State->StartResult, Prism::Fault::Code::Success);
    EXPECT_TRUE(State->FactoryOnWorker.load(std::memory_order_acquire));
    EXPECT_TRUE(State->SessionOnWorker.load(std::memory_order_acquire));
    EXPECT_NE(State->FactoryThread.load(std::memory_order_acquire), ListenerThread);
    EXPECT_NE(State->SessionThread.load(std::memory_order_acquire), ListenerThread);
    EXPECT_GT(State->ObservedSession.load(std::memory_order_acquire), std::uint64_t{0});
    EXPECT_EQ(State->ObservedWorker.load(std::memory_order_acquire), std::uint64_t{1});
    EXPECT_EQ(State->ObservedGeneration.load(std::memory_order_acquire), std::uint64_t{47});
}
