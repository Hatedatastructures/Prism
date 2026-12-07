/**
 * @file RegTest.cpp
 * @brief 会话注册表的注册、更新和快照测试。
 * @details 覆盖并发注册与批量移除。
 */

#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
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
#include <new>
#include <string>
#include <thread>
#include <vector>

#include "../Lifecycle/RegHelp.hpp"

namespace
{

    namespace net = boost::asio;

    using Prism::Testing::RegistrySupport::MakeInfo;
    using Prism::Testing::RegistrySupport::RegisterForTest;
    using Prism::Testing::RegistrySupport::SessionRegistryTestExecutor;

    /**
     * @brief 等待定时器结束并发布完成标志。
     * @param Timer 非空定时器，由协程共享持有。
     * @param[out] Completed 接收完成标志，须活到等待结束。
     * @return 定时器完成后结束；取消也会设置完成标志。
     */
    auto WaitForTimer(std::shared_ptr<net::steady_timer> Timer, std::atomic<bool>& Completed)
        -> net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await Timer->async_wait(net::redirect_error(net::use_awaitable, Error));
        Completed.store(true, std::memory_order_release);
    }

    /**
     * @brief 等待注册表排空尝试并观察操作完成状态。
     * @param Registry 借用的注册表，须活到等待结束。
     * @param OperationCompleted 被观察的完成标志，须活到等待结束。
     * @return 排空尝试返回时操作未完成为 true，否则为 false。
     */
    auto DrainAndReportEarly(Prism::Runtime::SessionRegistry& Registry,
        const std::atomic<bool>& OperationCompleted)
        -> net::awaitable<bool>
    {
        co_await Registry.Drain();
        co_return !OperationCompleted.load(std::memory_order_acquire);
    }

    /**
     * @brief 并发更新入站元数据并记录失败或不一致。
     * @details 借用状态须活到对应线程退出。
     */
    struct AdmissionUpdateRequest final
    {
        /** @brief 接收更新并提供查询的注册表。 */
        Prism::Runtime::SessionRegistry& Registry;
        /** @brief 按写入线程编号索引的注册句柄。 */
        std::vector<Prism::Runtime::SessionRegistry::Registration>& Registrations;
        /** @brief 每轮更新前的线程屏障。 */
        std::barrier<>& Start;
        /** @brief 更新失败或读取不一致的次数。 */
        std::atomic<std::size_t>& Incomplete;
        /** @brief 当前写入线程在句柄数组中的索引。 */
        std::size_t Writer;
        /** @brief 此线程执行的更新轮数。 */
        std::size_t Rounds;
    };

    /**
     * @brief 按轮同步后更新并核对当前线程的会话记录。
     * @param Request 测试状态与线程编号；借用项须活到本函数返回。
     */
    auto RunAdmissionUpdate(AdmissionUpdateRequest Request)
        -> void
    {
        const auto Id = static_cast<std::uint64_t>(Request.Writer + 1);
        for (std::size_t Round = 0; Round < Request.Rounds; ++Round)
        {
            auto Info = MakeInfo(Id);
            const auto Label = std::to_string(Id) + "-" + std::to_string(Round);
            Info.identity = "account-" + Label;
            Info.peer = "peer-" + Label;
            Info.Target = "target-" + Label + ":443";
            Info.Worker = Prism::WorkerId{Id};
            Info.Generation = Prism::GenerationId{9};
            Request.Start.arrive_and_wait();
            const auto Updated = Request.Registrations[Request.Writer].Update(Info);
            Prism::Runtime::SessionInfo Found;
            const auto Present = Request.Registry.Find(Id, Found);
            if (!Updated || !Present || Found.identity != Info.identity || Found.peer != Info.peer ||
                Found.Target != Info.Target || Found.AccountId != Info.AccountId ||
                Found.Worker != Info.Worker || Found.Generation != Info.Generation)
            {
                Request.Incomplete.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    /**
     * @brief 保存一个并发注册任务的输入与输出。
     * @details 借用状态须活到对应线程退出。
     */
    struct ConcurrentRegisterRequest final
    {
        /** @brief 接收注册的注册表。 */
        Prism::Runtime::SessionRegistry& Registry;
        /** @brief 开始注册前的线程屏障。 */
        std::barrier<>& StartGate;
        /** @brief 保存各线程注册句柄的数组。 */
        std::vector<Prism::Runtime::SessionRegistry::Registration>& Registrations;
        /** @brief 为会话控制器提供执行器的事件循环。 */
        net::io_context& Io;
        /** @brief 当前线程在句柄数组中的索引。 */
        std::size_t Index;
    };

    /**
     * @brief 等待起始屏障后注册当前线程的会话。
     * @param Request 测试状态与线程编号；借用项须活到本函数返回。
     */
    auto RunConcurrentRegister(ConcurrentRegisterRequest Request)
        -> void
    {
        const auto Id = static_cast<std::uint64_t>(Request.Index + 1);
        auto Info = MakeInfo(Id);
        Info.identity = "identity-" + std::to_string(Id) + std::string(64, 'i');
        Info.peer = "peer-" + std::to_string(Id) + std::string(64, 'p');
        Info.Target = "target-" + std::to_string(Id) + std::string(64, 't');
        Info.Protocol = static_cast<std::uint16_t>(100 + Request.Index);
        Info.StartedAt = 100000 + Id;

        Request.StartGate.arrive_and_wait();
        Request.Registrations[Request.Index] = Request.Registry.Register(std::move(Info),
            std::make_shared<Prism::Runtime::SessionControl>(Request.Io.get_executor()));
    }

    TEST(SessionRegistry, RegisterFindRemove)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto First = RegisterForTest(Registry, Execution.Io, MakeInfo(1));
        auto Second = RegisterForTest(Registry, Execution.Io, MakeInfo(2));
        ASSERT_TRUE(First);
        ASSERT_TRUE(Second);

        EXPECT_EQ(Registry.Size(), 2);
        Prism::Runtime::SessionInfo Found;
        EXPECT_TRUE(Registry.Find(1, Found));
        EXPECT_EQ(Found.identity, "user-1");
        EXPECT_TRUE(Registry.Find(2, Found));
        EXPECT_EQ(Found.peer, "127.0.0.1");

        EXPECT_FALSE(Registry.Find(99, Found));

        EXPECT_TRUE(Registry.Remove(1));
        EXPECT_FALSE(Registry.Find(1, Found));
        EXPECT_EQ(Registry.Size(), 1);
        EXPECT_FALSE(Registry.Remove(1));
    }

    TEST(SessionRegistry, SnapshotIsolation)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto First = RegisterForTest(Registry, Execution.Io, MakeInfo(1));
        ASSERT_TRUE(First);

        auto Before = Registry.Snapshot();
        auto Second = RegisterForTest(Registry, Execution.Io, MakeInfo(2)); // 后续修改
        ASSERT_TRUE(Second);
        Registry.Remove(1);

        // 旧快照不受影响（值拷贝隔离）
        ASSERT_EQ(Before->size(), 1);
        EXPECT_EQ(Before->at(1).identity, "user-1");
        EXPECT_EQ(Registry.Size(), 1);
    }

    TEST(SessionRegistry, SnapshotTraversalSafe)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        std::vector<Prism::Runtime::SessionRegistry::Registration> Registrations;
        Registrations.reserve(10);
        for (std::uint64_t Index = 1; Index <= 10; ++Index)
        {
            auto Registration = RegisterForTest(Registry, Execution.Io, MakeInfo(Index));
            ASSERT_TRUE(Registration);
            Registrations.push_back(std::move(Registration));
        }

        const auto Snapshot = Registry.Snapshot();
        std::uint64_t SumIds = 0;
        for (const auto& [Id, Info] : *Snapshot)
        {
            SumIds += Id;
            EXPECT_EQ(Info.StartedAt, Id * 100);
        }
        EXPECT_EQ(SumIds, 55);

        // 快照与注册表解耦（修改注册表不影响遍历中的快照）
        Registry.Remove(5);
        EXPECT_EQ(Snapshot->size(), 10);
        EXPECT_EQ(Registry.Size(), 9);
    }

    TEST(SessionRegistry, RegistrationUpdatePublishesAdmissionMetadataAndKeepsSnapshot)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto Initial = MakeInfo(7);
        Initial.Worker = Prism::WorkerId{2};
        Initial.Generation = Prism::GenerationId{9};
        auto Registration = RegisterForTest(Registry, Execution.Io, std::move(Initial));
        ASSERT_TRUE(Registration);
        const auto Before = Registry.Snapshot();

        Prism::Runtime::SessionInfo Update;
        Update.Id = 7;
        Update.AccountId = Prism::AccountId{42};
        Update.AccountRuntime = Prism::Account::AccountRuntime{Update.AccountId, 1}.RuntimeIdentity();
        Update.identity = "admitted-account";
        Update.peer = "127.0.0.2";
        Update.Target = "127.0.0.1:8080";
        Update.Protocol = 4;
        Update.Worker = Prism::WorkerId{2};
        Update.Generation = Prism::GenerationId{9};
        ASSERT_TRUE(Registration.Update(std::move(Update)));

        Prism::Runtime::SessionInfo Found;
        ASSERT_TRUE(Registry.Find(7, Found));
        EXPECT_EQ(Found.AccountId, Prism::AccountId{42});
        EXPECT_TRUE(Found.AccountRuntime.IsValid());
        EXPECT_EQ(Found.identity, "admitted-account");
        EXPECT_EQ(Found.Target, "127.0.0.1:8080");
        EXPECT_EQ(Found.Protocol, 4U);
        EXPECT_EQ(Found.Worker, Prism::WorkerId{2});
        EXPECT_EQ(Found.Generation, Prism::GenerationId{9});
        EXPECT_EQ(Found.StartedAt, 700U);
        EXPECT_EQ(Before->at(7).AccountId, Prism::AccountId{7});
        EXPECT_EQ(Before->at(7).Target, "example.com:443");

        Prism::Runtime::SessionInfo Stale;
        Stale.Id = 7;
        Stale.AccountId = Prism::AccountId{99};
        Stale.AccountRuntime = Prism::Account::AccountRuntime{Stale.AccountId, 1}.RuntimeIdentity();
        Stale.Generation = Prism::GenerationId{8};
        EXPECT_FALSE(Registration.Update(std::move(Stale)));

        auto ZeroGeneration = Found;
        ZeroGeneration.Generation = Prism::GenerationId{};
        EXPECT_FALSE(Registration.Update(std::move(ZeroGeneration)));
        auto OtherWorker = Found;
        OtherWorker.Worker = Prism::WorkerId{3};
        EXPECT_FALSE(Registration.Update(std::move(OtherWorker)));

        Registration.Reset();
        Prism::Runtime::SessionInfo Late;
        Late.Id = 7;
        Late.AccountId = Prism::AccountId{99};
        Late.AccountRuntime = Prism::Account::AccountRuntime{Late.AccountId, 1}.RuntimeIdentity();
        EXPECT_FALSE(Registration.Update(std::move(Late)));
    }

    TEST(SessionRegistry, ConcurrentAdmissionUpdatesPreserveCompleteMetadata)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        constexpr std::size_t Writers = 4;
        constexpr std::size_t Rounds = 100;
        std::vector<Prism::Runtime::SessionRegistry::Registration> Registrations;
        for (std::uint64_t Id = 1; Id <= 64; ++Id)
        {
            auto Info = MakeInfo(Id);
            Info.Worker = Prism::WorkerId{Id};
            Info.Generation = Prism::GenerationId{9};
            auto Registration = RegisterForTest(Registry, Execution.Io, std::move(Info));
            ASSERT_TRUE(Registration);
            Registrations.push_back(std::move(Registration));
        }
        const auto Before = Registry.Snapshot();
        std::barrier Start(static_cast<std::ptrdiff_t>(Writers));
        std::atomic<std::size_t> Incomplete{0};
        std::vector<std::thread> Threads;
        for (std::size_t Writer = 0; Writer < Writers; ++Writer)
        {
            Threads.emplace_back(RunAdmissionUpdate,
                AdmissionUpdateRequest{Registry, Registrations, Start, Incomplete, Writer, Rounds});
        }
        for (auto& Thread : Threads)
            Thread.join();
        EXPECT_EQ(Incomplete.load(std::memory_order_relaxed), 0U);
        EXPECT_EQ(Registry.Size(), 64U);
        EXPECT_EQ(Before->at(1).identity, "user-1");
        EXPECT_EQ(Before->at(1).Target, "example.com:443");
    }

    TEST(SessionRegistry, BulkRegisterRemove)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        std::vector<Prism::Runtime::SessionRegistry::Registration> Registrations;
        Registrations.reserve(1000);
        for (std::uint64_t Index = 1; Index <= 1000; ++Index)
        {
            auto Registration = RegisterForTest(Registry, Execution.Io, MakeInfo(Index));
            ASSERT_TRUE(Registration);
            Registrations.push_back(std::move(Registration));
        }
        EXPECT_EQ(Registry.Size(), 1000);

        for (std::uint64_t Index = 1; Index <= 1000; Index += 2)
        {
            Registry.Remove(Index);
        }
        EXPECT_EQ(Registry.Size(), 500);
    }

    TEST(SessionRegistry, RejectsDuplicateId)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto First = RegisterForTest(Registry, Execution.Io, MakeInfo(1));
        ASSERT_TRUE(First);
        auto ReplacementInfo = MakeInfo(1);
        ReplacementInfo.Target = "updated";
        auto Duplicate = RegisterForTest(Registry, Execution.Io, std::move(ReplacementInfo));

        EXPECT_FALSE(Duplicate);
        EXPECT_EQ(Registry.Size(), 1);
        Prism::Runtime::SessionInfo Found;
        EXPECT_TRUE(Registry.Find(1, Found));
        EXPECT_EQ(Found.Target, "example.com:443");
    }

    TEST(SessionRegistry, ConcurrentRegisterPreservesCompleteInfoAndSnapshots)
    {
        constexpr std::size_t RegistrationCount = 32;
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        std::barrier StartGate(static_cast<std::ptrdiff_t>(RegistrationCount + 1));
        std::vector<Prism::Runtime::SessionRegistry::Registration> Registrations(RegistrationCount);
        std::vector<std::thread> Threads;
        Threads.reserve(RegistrationCount);

        for (std::size_t Index = 0; Index < RegistrationCount; ++Index)
        {
            Threads.emplace_back(RunConcurrentRegister,
                ConcurrentRegisterRequest{Registry, StartGate, Registrations, Execution.Io, Index});
        }

        StartGate.arrive_and_wait();
        for (auto& Thread : Threads)
        {
            Thread.join();
        }

        ASSERT_EQ(Registry.Size(), RegistrationCount);
        const auto Snapshot = Registry.Snapshot();
        ASSERT_EQ(Snapshot->size(), RegistrationCount);

        for (std::size_t Index = 0; Index < RegistrationCount; ++Index)
        {
            const auto Id = static_cast<std::uint64_t>(Index + 1);
            const auto Identity = "identity-" + std::to_string(Id) + std::string(64, 'i');
            const auto Peer = "peer-" + std::to_string(Id) + std::string(64, 'p');
            const auto Target = "target-" + std::to_string(Id) + std::string(64, 't');
            Prism::Runtime::SessionInfo Found;

            ASSERT_TRUE(Registrations[Index]);
            ASSERT_TRUE(Registry.Find(Id, Found));
            EXPECT_EQ(Found.Id, Id);
            EXPECT_EQ(Found.AccountId, Prism::AccountId{Id});
            EXPECT_EQ(Found.identity, Identity);
            EXPECT_EQ(Found.peer, Peer);
            EXPECT_EQ(Found.Target, Target);
            EXPECT_EQ(Found.Protocol, static_cast<std::uint16_t>(100 + Index));
            EXPECT_EQ(Found.StartedAt, 100000 + Id);

            const auto SnapshotIt = Snapshot->find(Id);
            ASSERT_NE(SnapshotIt, Snapshot->end());
            EXPECT_EQ(SnapshotIt->second.AccountId, Found.AccountId);
            EXPECT_EQ(SnapshotIt->second.identity, Found.identity);
            EXPECT_EQ(SnapshotIt->second.peer, Found.peer);
            EXPECT_EQ(SnapshotIt->second.Target, Found.Target);
            EXPECT_EQ(SnapshotIt->second.Protocol, Found.Protocol);
            EXPECT_EQ(SnapshotIt->second.StartedAt, Found.StartedAt);
        }

        for (auto& Registration : Registrations)
        {
            Registration.Reset();
        }
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Snapshot->size(), RegistrationCount);
    }

    TEST(SessionRegistry, FindAndSnapshotReturnIndependentValues)
    {
        SessionRegistryTestExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto Registration = RegisterForTest(Registry, Execution.Io, MakeInfo(72));
        ASSERT_TRUE(Registration);
        const auto Snapshot = Registry.Snapshot();

        Prism::Runtime::SessionInfo Found;
        ASSERT_TRUE(Registry.Find(72, Found));
        Found.identity = "caller-owned";
        Found.peer = "caller-peer";
        Found.Target = "caller-target";

        Prism::Runtime::SessionInfo Current;
        ASSERT_TRUE(Registry.Find(72, Current));
        EXPECT_EQ(Current.identity, "user-72");
        EXPECT_EQ(Current.peer, "127.0.0.1");
        EXPECT_EQ(Current.Target, "example.com:443");

        Registry.Remove(72);
        EXPECT_EQ(Snapshot->at(72).identity, "user-72");
        EXPECT_EQ(Snapshot->at(72).peer, "127.0.0.1");
        EXPECT_EQ(Snapshot->at(72).Target, "example.com:443");
    }

} // namespace
