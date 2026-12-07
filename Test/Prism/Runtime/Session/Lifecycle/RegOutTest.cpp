/** @file RegOutTest.cpp @brief SessionRegistry 关闭、取消与退休回归。 */
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/use_future.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <future>
#include <memory>
#include <optional>
#include <thread>
#include <utility>

#include "RegHelp.hpp"

namespace Prism::Runtime
{

    /** @brief 为注册表退休测试设置故障并访问内部状态。 */
    class SessionRegistryTestAccess final
    {
    public:
        static auto FailNextRemovalCompaction(SessionRegistry& Registry)
            -> void
        {
            Registry.State_->FailNextRemovalCompaction.store(1, std::memory_order_release);
        }

        static auto FailNextMetricsHookInstallation(SessionRegistry& Registry)
            -> void
        {
            Registry.State_->FailNextMetricsHookInstallation.store(1, std::memory_order_release);
        }

        static auto BlockDrain(SessionControl& Control)
            -> bool
        {
            const auto Binding = Control.State_->Bound.load(std::memory_order_acquire);
            if (!Binding || !Binding->Tasks)
            {
                return false;
            }
            Binding->Tasks->Block();
            return true;
        }

        static auto Compact(SessionRegistry& Registry)
            -> void
        {
            SessionRegistry::Storage::TryCompact(Registry.State_);
        }
    };

} // namespace Prism::Runtime

namespace
{
    namespace net = boost::asio;

    using Prism::Testing::RegistrySupport::MakeInfo;
    using Prism::Testing::RegistrySupport::RegisterForTest;
    using Prism::Testing::RegistrySupport::SessionRegistryTestExecutor;

    auto WaitForCancellation(std::shared_ptr<net::steady_timer> Timer, std::promise<void>& Started,
        std::atomic<bool>& Completed)
        -> net::awaitable<void>
    {
        Started.set_value();
        boost::system::error_code Error;
        co_await Timer->async_wait(net::redirect_error(net::use_awaitable, Error));
        Completed.store(Error == net::error::operation_aborted, std::memory_order_release);
    }

    using RegistrySignal = net::experimental::channel<void(boost::system::error_code)>;
    using RegistryDrainResult = std::optional<std::expected<void, Prism::Fault::Failure>>;

    /** @brief 账户排空场景借用的注册表、信号和退休结果。 */
    struct AccountDrainRequest final
    {
        /** @brief 驱动两个协程的事件循环。 */
        net::io_context& Io;
        /** @brief 接收账户排空请求的注册表。 */
        Prism::Runtime::SessionRegistry& Registry;
        /** @brief 待排空的账户。 */
        const Prism::AccountId& Account;
        /** @brief 待排空的账户运行时身份。 */
        const Prism::Account::AccountRuntimeIdentity& Runtime;
        /** @brief 子协程启动时发送的信号。 */
        std::shared_ptr<RegistrySignal>& Started;
        /** @brief 子协程结束前发送的信号。 */
        std::shared_ptr<RegistrySignal>& Done;
        /** @brief 接收排空结果。 */
        RegistryDrainResult& Result;
        /** @brief 等待期间释放的旧注册。 */
        Prism::Runtime::SessionRegistry::Registration& Retiring;
    };

    /**
     * @brief 发起账户排空并通知父协程。
     * @param Request 借用的注册表、账户、信号和结果。
     * @return 等待排空结束并发送完成信号。
     */
    auto RunAccountDrain(AccountDrainRequest Request)
        -> net::awaitable<void>
    {
        auto& Registry = Request.Registry;
        const auto& Account = Request.Account;
        const auto& Runtime = Request.Runtime;
        auto& Started = Request.Started;
        auto& Done = Request.Done;
        auto& Result = Request.Result;
        (void)Started->try_send(boost::system::error_code{});
        Result = co_await Registry.CancelAccountAndDrain(Account, Runtime);
        (void)Done->try_send(boost::system::error_code{});
    }

    /**
     * @brief 启动账户排空，在确认等待后释放旧注册。
     * @param Request 借用的测试状态，须保持有效至两个协程结束。
     * @return 等待子协程通知排空结果。
     */
    auto RunAccountRetirement(AccountDrainRequest Request)
        -> net::awaitable<void>
    {
        auto& Io = Request.Io;
        auto& Started = Request.Started;
        auto& Done = Request.Done;
        auto& Result = Request.Result;
        auto& Old = Request.Retiring;
        net::co_spawn(
            Io, [Request]() -> net::awaitable<void> { return RunAccountDrain(Request); }, net::detached);
        co_await Started->async_receive(net::use_awaitable);
        co_await net::post(Io, net::use_awaitable);
        EXPECT_FALSE(Done->ready());
        EXPECT_FALSE(Result.has_value());
        Old.Reset();
        co_await Done->async_receive(net::use_awaitable);
    }

    /**
     * @brief 排空账户并记录异常，然后通知父协程。
     * @param Request 借用的注册表、账户和结果。
     * @param[out] CompletionError 接收异常，须保持有效至协程结束。
     * @return 等待排空结束并发送完成信号。
     */
    auto RunAccountDrainWithError(AccountDrainRequest Request, std::exception_ptr& CompletionError)
        -> net::awaitable<void>
    {
        auto& Registry = Request.Registry;
        const auto& Account = Request.Account;
        const auto& Runtime = Request.Runtime;
        auto& Started = Request.Started;
        auto& Done = Request.Done;
        auto& Result = Request.Result;
        (void)Started->try_send(boost::system::error_code{});
        try
        {
            Result = co_await Registry.CancelAccountAndDrain(Account, Runtime);
        }
        catch (...)
        {
            CompletionError = std::current_exception();
        }
        (void)Done->try_send(boost::system::error_code{});
    }

    /**
     * @brief 等待账户排空进入阻塞阶段，再释放已移除的注册。
     * @param Request 借用的测试状态，须保持有效至两个协程结束。
     * @param[out] CompletionError 接收子协程异常。
     * @return 等待子协程通知排空结果。
     */
    auto RunBlockedAccountRetirement(AccountDrainRequest Request, std::exception_ptr& CompletionError)
        -> net::awaitable<void>
    {
        auto& Io = Request.Io;
        auto& Started = Request.Started;
        auto& Done = Request.Done;
        auto& Result = Request.Result;
        auto& Removed = Request.Retiring;
        net::co_spawn(
            Io, [Request, &CompletionError]() -> net::awaitable<void>
            { return RunAccountDrainWithError(Request, CompletionError); }, net::detached);
        co_await Started->async_receive(net::use_awaitable);
        co_await net::post(Io, net::use_awaitable);
        EXPECT_FALSE(Done->ready());
        EXPECT_FALSE(Result.has_value());
        Removed.Reset();
        co_await Done->async_receive(net::use_awaitable);
    }

    /** @brief 单会话排空场景借用的结果和看门狗。 */
    struct BlockedDrainRequest final
    {
        /** @brief 接收排空请求的注册表。 */
        Prism::Runtime::SessionRegistry& Registry;
        /** @brief 待排空的会话标识。 */
        std::uint64_t Id;
        /** @brief 接收排空结果。 */
        RegistryDrainResult& Result;
        /** @brief 接收协程异常。 */
        std::exception_ptr& CompletionError;
        /** @brief 接收协程完成标志。 */
        bool& Completed;
        /** @brief 完成后取消的看门狗。 */
        std::shared_ptr<net::steady_timer>& Watchdog;
    };

    /**
     * @brief 排空单个会话并记录结果或异常。
     * @param Request 借用的测试状态，须保持有效至协程结束。
     * @return 等待排空结束并取消看门狗。
     */
    auto RunBlockedDrain(BlockedDrainRequest Request)
        -> net::awaitable<void>
    {
        auto& Registry = Request.Registry;
        auto& Result = Request.Result;
        auto& CompletionError = Request.CompletionError;
        auto& Completed = Request.Completed;
        auto& Watchdog = Request.Watchdog;
        const auto Id = Request.Id;
        try
        {
            Result = co_await Registry.CancelAndDrain(Id);
        }
        catch (...)
        {
            CompletionError = std::current_exception();
        }
        Completed = true;
        (void)Watchdog->cancel();
    }

    TEST(SessionRegistry, RegisteredControlCancelsAndClosesBeforeTokenRemoval)
    {
        boost::asio::io_context Io;
        Prism::Runtime::SessionRegistry Registry;
        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        std::size_t CancelCalls = 0;
        std::size_t CloseCalls = 0;
        ASSERT_TRUE(Control->AddCancelHook([&CancelCalls] { ++CancelCalls; }));
        ASSERT_TRUE(Control->SetCloseAction(
            [&CloseCalls]() -> std::expected<void, Prism::Fault::Failure>
            {
                ++CloseCalls;
                return {};
            }));

        auto Registration = Registry.Register(MakeInfo(41), Control);
        ASSERT_TRUE(Registration);
        Io.run();

        Io.restart();
        EXPECT_TRUE(Registry.Cancel(41));
        EXPECT_TRUE(Control->IsCancelled());
        EXPECT_EQ(Control->Metrics().CancelRequests, 1U);
        Prism::Runtime::SessionInfo Found;
        EXPECT_TRUE(Registry.Find(41, Found));

        EXPECT_TRUE(Control->CloseOnce());
        EXPECT_TRUE(Control->CloseOnce());
        Io.restart();
        Io.run();
        EXPECT_EQ(CancelCalls, 1U);
        EXPECT_EQ(CloseCalls, 1U);
        EXPECT_TRUE(Control->IsClosed());

        Registration.Reset();
        EXPECT_FALSE(Registry.Find(41, Found));
        EXPECT_EQ(Registry.Size(), 0U);
        Io.restart();
        Io.run();
    }

    TEST(SessionRegistry, ReuseWaitsForOldRegistrationRetirement)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto OldRegistration = Registry.Register(MakeInfo(71),
            std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor()));
        ASSERT_TRUE(OldRegistration);

        EXPECT_TRUE(Registry.Remove(71));
        auto NewRegistration = Registry.Register(MakeInfo(71),
            std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor()));
        EXPECT_FALSE(NewRegistration);
        EXPECT_EQ(Registry.PendingRemovals(), 1U);
        EXPECT_EQ(Registry.Size(), 0U);

        OldRegistration.Reset();
        EXPECT_EQ(Registry.PendingRemovals(), 0U);
        NewRegistration = Registry.Register(MakeInfo(71),
            std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor()));
        ASSERT_TRUE(NewRegistration);
        OldRegistration.Reset();

        Prism::Runtime::SessionInfo Found;
        EXPECT_TRUE(Registry.Find(71, Found));
        EXPECT_EQ(Found.identity, "user-71");
        EXPECT_EQ(Registry.Size(), 1U);

        NewRegistration.Reset();
    }

    TEST(SessionRegistry, AccountRetirementWaitsForRemovedOwnerBeforeIdReuse)
    {
        namespace Net = boost::asio;
        using Signal = Net::experimental::channel<void(boost::system::error_code)>;

        Net::io_context Io;
        Prism::Runtime::SessionRegistry Registry;
        const auto Account = Prism::AccountId{81};
        const auto Runtime = Prism::Account::AccountRuntime{Account, 1}.RuntimeIdentity();
        auto OldInfo = MakeInfo(81);
        OldInfo.AccountRuntime = Runtime;
        auto Old = Registry.Register(std::move(OldInfo),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor()));
        ASSERT_TRUE(Old);
        ASSERT_TRUE(Registry.Remove(81));
        EXPECT_EQ(Registry.PendingRemovals(), 1U);
        EXPECT_FALSE(Registry.Register(MakeInfo(81),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor())));
        EXPECT_EQ(Registry.PendingRemovals(), 1U);
        EXPECT_EQ(Registry.Size(), 0U);

        auto Unrelated = Registry.Register(MakeInfo(82),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor()));
        ASSERT_TRUE(Unrelated);
        EXPECT_EQ(Registry.PendingRemovals(), 1U);

        auto Started = std::make_shared<Signal>(Io.get_executor(), 1U);
        auto Done = std::make_shared<Signal>(Io.get_executor(), 1U);
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        const auto Run = [&]() -> Net::awaitable<void>
        { return RunAccountRetirement({Io, Registry, Account, Runtime, Started, Done, Result, Old}); };
        auto Future = Net::co_spawn(Io, Run(), Net::use_future);
        Io.run();
        ASSERT_NO_THROW(Future.get());
        ASSERT_TRUE(Result);
        EXPECT_TRUE(*Result);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);

        ASSERT_TRUE(Registry.ReleaseAccountRuntimeGate(Account, Runtime));
        auto Replacement = Registry.Register(MakeInfo(81),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor()));
        ASSERT_TRUE(Replacement);
        EXPECT_EQ(Registry.Size(), 2U);
        Unrelated.Reset();
        Replacement.Reset();
    }

    TEST(SessionRegistry, CancelAndDrainDoesNotAwaitReceiptAfterBlockedDrain)
    {
        namespace Net = boost::asio;

        Net::io_context Io;
        Prism::Runtime::SessionRegistry Registry;
        constexpr std::uint64_t Id = 94;
        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        auto Registration = Registry.Register(MakeInfo(Id), Control);
        ASSERT_TRUE(Registration);
        ASSERT_TRUE(Control->Cancel());
        ASSERT_TRUE(Prism::Runtime::SessionRegistryTestAccess::BlockDrain(*Control));

        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        std::exception_ptr CompletionError;
        auto Completed = false;
        auto Watchdog = std::make_shared<Net::steady_timer>(Io);
        Watchdog->expires_after(std::chrono::seconds(1));
        auto WatchdogExpired = false;
        Watchdog->async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    WatchdogExpired = true;
                    Io.stop();
                }
            });
        Net::co_spawn(
            Io, [&]() -> Net::awaitable<void>
            { return RunBlockedDrain({Registry, Id, Result, CompletionError, Completed, Watchdog}); },
            Net::detached);
        Io.run();

        EXPECT_TRUE(Completed) << "Blocked Drain must not wait for an unpublished receipt";
        EXPECT_FALSE(WatchdogExpired);
        EXPECT_EQ(CompletionError, nullptr);
        ASSERT_TRUE(Result.has_value());
        ASSERT_FALSE(static_cast<bool>(*Result));
        EXPECT_EQ(Result->error().Code, Prism::Fault::Code::Blocked);

        if (!Completed)
        {
            Registration.Reset();
            Io.restart();
            Io.run();
        }
        (void)Watchdog->cancel();
        Registration.Reset();
        Io.restart();
        Io.run();
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);
    }

    TEST(SessionRegistry, AccountDrainConfirmsSafeReceiptsBeforeReturningBlocked)
    {
        namespace Net = boost::asio;
        using Signal = Net::experimental::channel<void(boost::system::error_code)>;

        Net::io_context Io;
        Prism::Runtime::SessionRegistry Registry;
        const auto Account = Prism::AccountId{96};
        const auto Runtime = Prism::Account::AccountRuntime{Account, 1}.RuntimeIdentity();
        auto RemovedInfo = MakeInfo(96);
        RemovedInfo.AccountRuntime = Runtime;
        auto Removed = Registry.Register(std::move(RemovedInfo),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor()));
        ASSERT_TRUE(Removed);
        ASSERT_TRUE(Registry.Remove(96));
        ASSERT_EQ(Registry.PendingRemovals(), 1U);

        auto BlockedInfo = MakeInfo(97);
        BlockedInfo.AccountId = Account;
        BlockedInfo.AccountRuntime = Runtime;
        auto BlockedControl = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        auto Blocked = Registry.Register(std::move(BlockedInfo), BlockedControl);
        ASSERT_TRUE(Blocked);
        ASSERT_TRUE(Prism::Runtime::SessionRegistryTestAccess::BlockDrain(*BlockedControl));

        auto Started = std::make_shared<Signal>(Io.get_executor(), 1U);
        auto Done = std::make_shared<Signal>(Io.get_executor(), 1U);
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        std::exception_ptr CompletionError;
        const auto Run = [&]() -> Net::awaitable<void>
        {
            return RunBlockedAccountRetirement(
                {Io, Registry, Account, Runtime, Started, Done, Result, Removed}, CompletionError);
        };
        auto Future = Net::co_spawn(Io, Run(), Net::use_future);
        Io.run();
        ASSERT_NO_THROW(Future.get());
        EXPECT_EQ(CompletionError, nullptr);
        ASSERT_TRUE(Result.has_value());
        ASSERT_FALSE(static_cast<bool>(*Result));
        EXPECT_EQ(Result->error().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);

        Blocked.Reset();
        ASSERT_TRUE(Registry.ReleaseAccountRuntimeGate(Account, Runtime));
        EXPECT_EQ(Registry.Size(), 0U);
        Io.restart();
        Io.run();
    }

    TEST(SessionRegistry, ResetKeepsLogicalRemovalWhenCompactionAllocationFails)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto RemovedControl = std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor());
        auto LiveControl = std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor());
        auto Removed = Registry.Register(MakeInfo(73), RemovedControl);
        auto Live = Registry.Register(MakeInfo(74), LiveControl);
        ASSERT_TRUE(Removed);
        ASSERT_TRUE(Live);
        const auto OldSnapshot = Registry.Snapshot();

        Prism::Runtime::SessionRegistryTestAccess::FailNextRemovalCompaction(Registry);
        Removed.Reset();

        Prism::Runtime::SessionInfo Found;
        EXPECT_FALSE(Registry.Find(73, Found));
        EXPECT_EQ(Registry.Size(), 1U);
        EXPECT_EQ(Registry.PendingRemovals(), 1U);
        EXPECT_FALSE(Registry.Cancel(73));
        EXPECT_TRUE(Registry.Cancel(74));
        EXPECT_EQ(LiveControl->Metrics().CancelRequests, 1U);
        EXPECT_TRUE(Registry.Find(74, Found));
        EXPECT_EQ(Found.identity, "user-74");
        ASSERT_EQ(OldSnapshot->size(), 2U);
        EXPECT_EQ(OldSnapshot->at(73).identity, "user-73");
        EXPECT_EQ(OldSnapshot->at(74).identity, "user-74");

        auto Inserted = RegisterForTest(Registry, Execution.Io, MakeInfo(75));
        ASSERT_TRUE(Inserted);

        EXPECT_EQ(Registry.PendingRemovals(), 1U);
        EXPECT_EQ(Registry.Size(), 2U);
        EXPECT_FALSE(Registry.Find(73, Found));
        EXPECT_TRUE(Registry.Find(74, Found));
        EXPECT_TRUE(Registry.Find(75, Found));
        EXPECT_EQ(OldSnapshot->size(), 2U);

        Prism::Runtime::SessionRegistryTestAccess::Compact(Registry);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);

        Live.Reset();
        EXPECT_EQ(Registry.Size(), 1U);
        Inserted.Reset();
        EXPECT_EQ(Registry.Size(), 0U);
    }

    TEST(SessionRegistry, RetiredGenerationHooksCannotReportForReusedId)
    {
        constexpr std::uint64_t SessionId = 76;
        boost::asio::io_context Io;
        Prism::Runtime::SessionRegistry Registry;
        std::atomic<std::size_t> ErrorReports{0};
        std::atomic<std::size_t> MetricsReports{0};
        Registry.SetErrorHook([&ErrorReports](std::uint64_t, Prism::Fault::Failure)
            { ErrorReports.fetch_add(1, std::memory_order_relaxed); });
        Registry.SetMetricsHook([&MetricsReports](std::uint64_t, const Prism::Runtime::SessionMetrics&)
            { MetricsReports.fetch_add(1, std::memory_order_relaxed); });

        auto OldControl = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        auto OldRegistration = Registry.Register(MakeInfo(SessionId), OldControl);
        ASSERT_TRUE(OldRegistration);
        EXPECT_TRUE(Registry.Remove(SessionId));
        OldRegistration.Reset();

        auto NewControl = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        auto NewRegistration = Registry.Register(MakeInfo(SessionId), NewControl);
        ASSERT_TRUE(NewRegistration);

        OldControl->ReportError(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        (void)OldControl->Cancel();
        Io.run();

        EXPECT_EQ(ErrorReports.load(std::memory_order_relaxed), 0U);
        EXPECT_EQ(MetricsReports.load(std::memory_order_relaxed), 0U);
        Prism::Runtime::SessionInfo Found;
        EXPECT_TRUE(Registry.Find(SessionId, Found));

        OldRegistration.Reset();
        EXPECT_TRUE(Registry.Find(SessionId, Found));
        NewRegistration.Reset();
    }

    TEST(SessionRegistry, HookInstallFailureRetiresPublishedRecord)
    {
        boost::asio::io_context Io;
        Prism::Runtime::SessionRegistry Registry;
        std::atomic<std::size_t> ErrorReports{0};
        Registry.SetErrorHook([&ErrorReports](std::uint64_t, Prism::Fault::Failure)
            { ErrorReports.fetch_add(1, std::memory_order_relaxed); });
        Registry.SetMetricsHook([](std::uint64_t, const Prism::Runtime::SessionMetrics&) {});

        auto FailedControl = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        Prism::Runtime::SessionRegistryTestAccess::FailNextMetricsHookInstallation(Registry);
        const auto FailedRegistration = Registry.Register(MakeInfo(77), FailedControl);
        EXPECT_FALSE(FailedRegistration);

        Prism::Runtime::SessionInfo Found;
        EXPECT_FALSE(Registry.Find(77, Found));
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);

        FailedControl->ReportError(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        Io.run();
        EXPECT_EQ(ErrorReports.load(std::memory_order_relaxed), 0U);

        auto Replacement = Registry.Register(MakeInfo(77),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor()));
        ASSERT_TRUE(Replacement);
        Replacement.Reset();
        Io.restart();
        Io.run();
    }

    TEST(SessionRegistry, CancelAndResetOverlapHasOneLinearizedOutcome)
    {
        constexpr std::size_t IterationCount = 16;
        boost::asio::io_context Io;
        Prism::Runtime::SessionRegistry Registry;

        for (std::size_t Index = 0; Index < IterationCount; ++Index)
        {
            const auto Id = static_cast<std::uint64_t>(100 + Index);
            auto Control = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
            auto Registration = Registry.Register(MakeInfo(Id), Control);
            ASSERT_TRUE(Registration);

            std::barrier StartGate(3);
            std::atomic<bool> CancelResult{false};
            std::thread CancelThread(
                [&]
                {
                    StartGate.arrive_and_wait();
                    CancelResult.store(Registry.Cancel(Id), std::memory_order_release);
                });
            std::thread ResetThread(
                [&]
                {
                    StartGate.arrive_and_wait();
                    Registration.Reset();
                });

            StartGate.arrive_and_wait();
            CancelThread.join();
            ResetThread.join();

            EXPECT_EQ(CancelResult.load(std::memory_order_acquire), Control->IsCancelled());
            Prism::Runtime::SessionInfo Found;
            EXPECT_FALSE(Registry.Find(Id, Found));
            EXPECT_EQ(Registry.Size(), 0U);
        }

        Io.run();
    }

    TEST(SessionRegistry, ShutdownReturnsBlockedForActiveBlockedDrain)
    {
        Prism::Runtime::SessionRegistry Registry;
        boost::asio::io_context Io;
        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor());
        auto Registration = Registry.Register(MakeInfo(93), Control);
        ASSERT_TRUE(Registration);

        std::promise<void> Started;
        auto StartedFuture = Started.get_future();
        std::atomic<bool> OperationCompleted{false};
        auto Timer = std::make_shared<net::steady_timer>(Io);
        Timer->expires_after(std::chrono::hours(1));
        ASSERT_TRUE(Control->Start(Prism::Lifecycle::TaskRequest{},
            WaitForCancellation(Timer, Started, OperationCompleted)));

        std::thread IoThread([&Io] { Io.run(); });
        if (StartedFuture.wait_for(std::chrono::seconds(1)) != std::future_status::ready)
        {
            Io.stop();
            IoThread.join();
            ADD_FAILURE() << "Control operation did not start before the 1 s deadline";
            return;
        }

        ASSERT_TRUE(Prism::Runtime::SessionRegistryTestAccess::BlockDrain(*Control));

        auto Watchdog = std::make_shared<net::steady_timer>(Io);
        Watchdog->expires_after(std::chrono::seconds(1));
        std::atomic<bool> WatchdogExpired{false};
        Watchdog->async_wait(
            [&Io, &WatchdogExpired](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    WatchdogExpired.store(true, std::memory_order_release);
                    Io.stop();
                }
            });

        bool ShutdownCompleted = false;
        std::exception_ptr ShutdownFailure;
        Prism::Fault::Failure ShutdownResult{Prism::Fault::Code::GenericError};
        std::size_t ActiveAtReturn = 0;
        net::co_spawn(Io, Registry.Shutdown(),
            [&](std::exception_ptr Failure, std::expected<void, Prism::Fault::Failure> Result)
            {
                ShutdownFailure = std::move(Failure);
                ShutdownResult = Prism::Testing::RegistrySupport::ResultFailure(Result);
                ActiveAtReturn = Control->Metrics().Active;
                ShutdownCompleted = true;
                (void)Timer->cancel();
                (void)Watchdog->cancel();
            });
        IoThread.join();

        EXPECT_TRUE(ShutdownCompleted) << "Shutdown did not return a bounded blocked result";
        EXPECT_FALSE(WatchdogExpired.load(std::memory_order_acquire));
        EXPECT_EQ(ShutdownFailure, nullptr);
        EXPECT_EQ(ShutdownResult.Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(ActiveAtReturn, 1U);
        EXPECT_TRUE(Control->IsCancelled());
        EXPECT_EQ(Control->Metrics().CancelRequests, 1U);
        EXPECT_EQ(Registry.Size(), 1U);
        EXPECT_TRUE(OperationCompleted.load(std::memory_order_acquire));
        Registration.Reset();
    }

} // namespace
