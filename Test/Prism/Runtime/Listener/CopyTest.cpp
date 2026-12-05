/** @file CopyTest.cpp @brief 真实监听器的逐连接工厂复制失败与准入回收。 */
#include "ListenHelp.hpp"

#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/redirect_error.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <utility>

namespace
{
    /** @brief 保存会话工厂复制失败测试的连接、事件和代次状态。 */
    struct FactoryCopyState final
    {
        /**
         * @brief 初始化双端 socket、看门狗、事件通道和代次使用状态。
         * @param Io 借用的事件循环，须覆盖创建的异步对象使用。
         */
        explicit FactoryCopyState(Net::io_context& Io)
            : First(Io), Second(Io), Watchdog(Io),
              CopyFailed(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              Entered(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              Progress(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              WatchdogDone(std::make_shared<ListenerTestEvents>(Io.get_executor(), 1)),
              Use(std::make_shared<Prism::Foundation::GenerationUseState>())
        {
        }

        /** @brief 触发工厂复制失败的第一条客户端连接。 */
        Tcp::socket First;
        /** @brief 验证后续接纳的第二条客户端连接。 */
        Tcp::socket Second;
        /** @brief 限制测试等待的看门狗定时器。 */
        Net::steady_timer Watchdog;
        /** @brief 通知工厂复制失败的通道。 */
        std::shared_ptr<ListenerTestEvents> CopyFailed;
        /** @brief 通知后续接纳进入的通道。 */
        std::shared_ptr<ListenerTestEvents> Entered;
        /** @brief 通知关闭资源取得进度的通道。 */
        std::shared_ptr<ListenerTestEvents> Progress;
        /** @brief 通知看门狗回调结束的通道。 */
        std::shared_ptr<ListenerTestEvents> WatchdogDone;
        /** @brief 记录代次租约使用量的共享状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> Use;
        /** @brief 借用的工作组，须覆盖场景使用。 */
        Prism::Runtime::WorkGroup* Workers{nullptr};
        /** @brief 下次复制工厂时是否注入异常。 */
        std::atomic<bool> ThrowNext{false};
        /** @brief 分别记录复制失败、工厂调用和监听器失败次数。 */
        std::atomic<std::size_t> CopyFailures{0}, FactoryCalls{0}, ListenerFailures{0};
        /** @brief 分别记录复制失败时的租约数和后续接纳的代次。 */
        std::atomic<std::uint64_t> UsesAtFailure{0}, AcceptedGeneration{0};
        /** @brief 后续接纳是否携带已预约的代次租约。 */
        std::atomic<bool> AcceptedWithLease{false};
        /** @brief 看门狗是否触发中止。 */
        bool TimedOut{false};
    };

    /** @brief 把关闭资源的进度通知转发给测试事件通道。 */
    class FactoryCopyProgress final : public Prism::Executor::ClosingProgressObserver
    {
    public:
        /**
         * @brief 保存接收进度通知的事件通道。
         * @param Value 按值接收的共享通道。
         */
        explicit FactoryCopyProgress(std::shared_ptr<ListenerTestEvents> Value) : Events_(std::move(Value))
        {
        }

        /**
         * @brief 尝试向通道发送一次进度事件。
         * @param 1 未使用的进度序号。
         * @note 发送异常被忽略。
         */
        auto OnProgress(std::uint64_t) noexcept
            -> void override
        {
            try
            {
                (void)Events_->try_send(boost::system::error_code{});
            }
            catch (...)
            {
            }
        }

    private:
        /** @brief 接收进度通知的共享通道。 */
        std::shared_ptr<ListenerTestEvents> Events_;
    };

    /** @brief 为工厂复制失败测试启动保持在途的准入操作。 */
    struct FactoryCopyAccept final
    {
        /** @brief 接收准入已进入通知的共享通道。 */
        std::shared_ptr<ListenerTestEvents> Entered;

        /**
         * @brief 转交入站载体并等待测试准入结束。
         * @param Input 按值接收的接纳输入。
         * @return 入站读取结束并请求关闭后交付 Canceled。
         */
        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AwaitHeldAdmission(std::move(Input.Inbound), Entered);
        }
    };

    /** @brief 在测试指定时机复制时抛出异常的会话工厂。 */
    class ThrowingCopyFactory final
    {
    public:
        /**
         * @brief 保存共享的复制失败测试状态。
         * @param State 按值接收的共享状态。
         */
        explicit ThrowingCopyFactory(std::shared_ptr<FactoryCopyState> State) : State_(std::move(State))
        {
        }

        /**
         * @brief 转移工厂持有的共享状态。
         * @param 1 被移动的工厂。
         */
        ThrowingCopyFactory(ThrowingCopyFactory&&) noexcept = default;

        /**
         * @brief 复制共享状态并按标志注入复制失败。
         * @param Other 被复制的源工厂。
         * @note 消耗注入标志后记录租约数、通知失败并抛出 std::bad_alloc。
         */
        ThrowingCopyFactory(const ThrowingCopyFactory& Other) : State_(Other.State_)
        {
            if (State_->ThrowNext.exchange(false, std::memory_order_acq_rel))
            {
                State_->UsesAtFailure.store(State_->Use->Outstanding(), std::memory_order_release);
                State_->CopyFailures.fetch_add(1U, std::memory_order_relaxed);
                (void)State_->CopyFailed->try_send(boost::system::error_code{});
                throw std::bad_alloc{};
            }
        }

        /**
         * @brief 记录接纳身份并创建保持在途的测试会话。
         * @param Admission 按值接收的会话准入信息。
         * @return 新建测试会话的准入结果。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            State_->FactoryCalls.fetch_add(1U, std::memory_order_relaxed);
            std::uint64_t AcceptedGeneration = 0U;
            if (Admission.Generation)
            {
                AcceptedGeneration = Admission.Generation->Id().Value();
            }
            State_->AcceptedGeneration.store(AcceptedGeneration, std::memory_order_release);
            State_->AcceptedWithLease.store(Admission.GenerationUseReserved, std::memory_order_release);
            const auto Index = static_cast<std::size_t>(Admission.Worker.Value() - 1U);
            auto Options = MakeListenerWorkerSessionOptions(State_->Workers, Index);
            Options.Services->Generation = Admission.Generation;
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(FactoryCopyAccept{State_->Entered});
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }

    private:
        /** @brief 工厂共享的注入与观测状态。 */
        std::shared_ptr<FactoryCopyState> State_;
    };

    /**
     * @brief 等待代次使用量归零或进度通道接收失败。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @return 观察到租约数为零时为 true；等待事件失败时为 false。
     */
    [[nodiscard]] auto WaitForCopyLeaseReturn(const std::shared_ptr<FactoryCopyState>& State)
        -> Net::awaitable<bool>
    {
        while (State->Use->Outstanding() != 0U)
        {
            if (!co_await ReceiveListenerTestEvent(*State->Progress))
                co_return false;
        }
        co_return true;
    }

    /**
     * @brief 触发一次复制失败，再验证监听器可接纳后续连接。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @param Listener 借用的监听器句柄，须保持至协程结束。
     * @return 场景断言结束或启动、连接、事件等待失败时提前完成。
     */
    [[nodiscard]] auto RunFactoryCopyScenario(const std::shared_ptr<FactoryCopyState>& State,
                                              const std::shared_ptr<Prism::Runtime::TcpListen>& Listener)
        -> Net::awaitable<void>
    {
        const auto Started = co_await Listener->Start(Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        EXPECT_EQ(Started, Prism::Fault::Code::Success);
        if (Started != Prism::Fault::Code::Success)
            co_return;
        State->ThrowNext.store(true, std::memory_order_release);
        boost::system::error_code Error;
        co_await State->First.async_connect(Listener->LocalEndpoint(),
                                            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        if (Error || !co_await ReceiveListenerTestEvent(*State->CopyFailed))
            co_return;
        std::array<std::byte, 1> Buffer{};
        const auto Read = co_await State->First.async_read_some(
            Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Read, 0U);
        EXPECT_TRUE(Error == Net::error::eof || Error == Net::error::connection_reset);
        const bool Returned = co_await WaitForCopyLeaseReturn(State);
        EXPECT_TRUE(Returned);
        EXPECT_EQ(State->UsesAtFailure.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(State->Use->Outstanding(), 0U);
        EXPECT_EQ(State->CopyFailures.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(State->FactoryCalls.load(std::memory_order_acquire), 0U);
        EXPECT_TRUE(Listener->IsReady());
        EXPECT_FALSE(Listener->IsFailed());
        EXPECT_EQ(State->ListenerFailures.load(std::memory_order_acquire), 0U);
        if (!Returned || State->TimedOut)
            co_return;
        Error.clear();
        co_await State->Second.async_connect(Listener->LocalEndpoint(),
                                             Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        if (Error || !co_await ReceiveListenerTestEvent(*State->Entered))
            co_return;
        EXPECT_EQ(State->FactoryCalls.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(State->AcceptedGeneration.load(std::memory_order_acquire), 87U);
        EXPECT_TRUE(State->AcceptedWithLease.load(std::memory_order_acquire));
        EXPECT_EQ(State->Use->Outstanding(), 1U);
    }

    /**
     * @brief 运行复制失败场景并依次关闭监听器、工作组和看门狗。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @param Listener 借用的监听器句柄，须保持至协程结束。
     * @return 正常路径等待租约归还、工作组停机及看门狗回调后完成。
     */
    auto RunFactoryCopyProbe(const std::shared_ptr<FactoryCopyState>& State,
                             const std::shared_ptr<Prism::Runtime::TcpListen>& Listener)
        -> Net::awaitable<void>
    {
        co_await RunFactoryCopyScenario(State, Listener);
        boost::system::error_code Error;
        State->First.close(Error);
        State->Second.close(Error);
        const auto Shutdown = co_await Listener->Shutdown();
        EXPECT_TRUE(Shutdown);
        EXPECT_TRUE(co_await WaitForCopyLeaseReturn(State));
        EXPECT_EQ(State->Use->Outstanding(), 0U);
        const auto WorkersShutdown = co_await State->Workers->Shutdown(State->Watchdog.expiry());
        EXPECT_TRUE(WorkersShutdown);
        State->Watchdog.cancel();
        (void)co_await ReceiveListenerTestEvent(*State->WatchdogDone);
    }

    /**
     * @brief 标记超时、关闭事件通道与客户端并请求停止监听器。
     * @param[in,out] State 同步借用并更新的场景状态。
     * @param Listener 同步借用的监听器弱引用；失效时不请求停止。
     */
    auto AbortFactoryCopyProbe(FactoryCopyState& State,
                               const std::weak_ptr<Prism::Runtime::TcpListen>& Listener)
        -> void
    {
        State.TimedOut = true;
        State.CopyFailed->close();
        State.Entered->close();
        State.Progress->close();
        boost::system::error_code Ignored;
        State.First.close(Ignored);
        State.Second.close(Ignored);
        if (const auto Owner = Listener.lock())
            Owner->Stop();
    }

    /**
     * @brief 设置五秒看门狗并在回调结束时通知测试。
     * @param State 同步借用并由回调共享持有的场景状态。
     * @param Listener 同步借用并以弱引用交给回调的监听器。
     */
    auto ArmFactoryCopyWatchdog(const std::shared_ptr<FactoryCopyState>& State,
                                const std::shared_ptr<Prism::Runtime::TcpListen>& Listener)
        -> void
    {
        const std::weak_ptr<Prism::Runtime::TcpListen> Weak = Listener;
        State->Watchdog.expires_after(std::chrono::seconds(5));
        State->Watchdog.async_wait(
            [State, Weak](const boost::system::error_code Error)
            {
                if (!Error)
                    AbortFactoryCopyProbe(*State, Weak);
                (void)State->WatchdogDone->try_send(boost::system::error_code{});
            });
    }
}

TEST(TcpListener, FactoryCopyFailureReturnsLeaseAndQuotaAndKeepsAccepting)
{
    Net::io_context Io;
    auto State = std::make_shared<FactoryCopyState>(Io);
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Progress = std::make_shared<FactoryCopyProgress>(State->Progress);
    Storage->ObserveProgress(Progress);
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{86};
    ProcessOptions.Generation = Prism::GenerationId{87};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    ProcessOptions.Storage = Storage;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    State->Workers = &ProcessValue.Workers();
    WorkerGroupRunner Runner(ProcessValue.Workers());

    Prism::Runtime::TcpListen::Options Options;
    Options.Executor = Io.get_executor();
    Options.Workers = &ProcessValue.Workers();
    Options.Publication = ProcessOptions.Publication;
    Options.MaxConnections = 1;
    Options.Factory = ThrowingCopyFactory(State);
    Options.AcquireGenerationUse = [Use = State->Use](const Prism::Foundation::GenerationPin& Pin)
        -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>
    {
        if (!Pin || Pin->Id() != Prism::GenerationId{87})
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        return Use->Acquire();
    };
    Options.OnFailure = [State](Prism::Fault::Code) { State->ListenerFailures.fetch_add(1U); };
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(Options));
    ArmFactoryCopyWatchdog(State, Listener);
    RunCoro(Io, RunFactoryCopyProbe(State, Listener));
    Storage->ObserveProgress({});
    EXPECT_FALSE(State->TimedOut);
}
