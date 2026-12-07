/**
 * @file RegPubTest.cpp
 * @brief 验证 SessionRegistry 记录只有在 registration commit 后才能被查询和 drain。
 */

#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 为注册表发布测试访问内部记录。 */
    class SessionRegistryTestAccess final
    {
    public:
        /**
         * @brief 检查注册表底层快照是否包含指定记录。
         * @param Registry 同步借用的注册表。
         * @param Id 待查会话标识。
         * @return 底层快照包含记录时为 true，否则为 false；不代表记录已公开。
         */
        static auto Contains(SessionRegistry& Registry, const std::uint64_t Id)
            -> bool
        {
            return Registry.State_->Records.load(std::memory_order_acquire)->Contains(Id);
        }

        /**
         * @brief 为测试预留尚未公开的会话记录。
         * @param Registry 同步借用的注册表。
         * @param Info 按值接收的会话信息。
         * @param Control 按值接收的会话控制器。
         * @return 底层预留成功时为 true，否则为 false。
         */
        static auto StageRegistration(SessionRegistry& Registry, SessionInfo Info,
            std::shared_ptr<SessionControl> Control)
            -> bool
        {
            return Registry.StageRegistration(std::move(Info), std::move(Control));
        }

        /**
         * @brief 尝试提交已预留的会话登记。
         * @param Registry 同步借用的注册表。
         * @param Id 待提交会话的标识。
         * @return 提交成功时返回登记令牌，否则返回空令牌。
         */
        static auto CommitRegistration(SessionRegistry& Registry, const std::uint64_t Id)
            -> SessionRegistry::Registration
        {
            return Registry.CommitRegistration(Id);
        }

        /**
         * @brief 阻断控制器已绑定的任务屏障。
         * @param Control 同步借用的会话控制器。
         * @return 存在绑定及任务屏障并已请求阻断时为 true，否则为 false。
         */
        static auto BlockDrain(SessionControl& Control)
            -> bool
        {
            const auto Binding = Control.State_->Bound.load(std::memory_order_acquire);
            if (!Binding || !Binding->Tasks)
                return false;
            Binding->Tasks->Block();
            return true;
        }
    };
} // namespace Prism::Runtime

namespace
{
    namespace Net = boost::asio;

    /** @brief 在析构时驱动注册表发布测试的事件循环。 */
    struct RegistryPublicationExecutor final
    {
        /** @brief 驱动测试中控制器和注册表协程的事件循环。 */
        Net::io_context Io;

        /** @brief 必要时重启事件循环并运行至退出。 */
        ~RegistryPublicationExecutor()
        {
            if (Io.stopped())
                Io.restart();
            Io.run();
        }
    };

    /**
     * @brief 构造带账户运行身份的测试会话信息。
     * @param Id 同时用于会话和账户的标识值。
     * @return 填有身份、来源、目标和协议的会话信息。
     */
    auto MakeInfo(const std::uint64_t Id)
        -> Prism::Runtime::SessionInfo
    {
        Prism::Runtime::SessionInfo Info;
        Info.Id = Id;
        Info.AccountId = Prism::AccountId{Id};
        Info.AccountRuntime = Prism::Account::AccountRuntime{Info.AccountId, 1}.RuntimeIdentity();
        Info.identity = "user-" + std::to_string(Id);
        Info.peer = "127.0.0.1";
        Info.Target = "example.com:443";
        Info.Protocol = 1;
        return Info;
    }

    TEST(SessionRegistryPublication, PendingRecordIsInvisibleAndDrainIgnoresIt)
    {
        RegistryPublicationExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor());
        ASSERT_TRUE(
            Prism::Runtime::SessionRegistryTestAccess::StageRegistration(Registry, MakeInfo(78), Control));
        EXPECT_TRUE(Prism::Runtime::SessionRegistryTestAccess::Contains(Registry, 78));

        Prism::Runtime::SessionInfo Found;
        EXPECT_FALSE(Registry.Find(78, Found));
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);
        EXPECT_TRUE(Registry.Snapshot()->empty());
        EXPECT_FALSE(Registry.ActiveTasks(Prism::SessionId{78}));
        EXPECT_FALSE(Registry.Cancel(78));
        EXPECT_FALSE(Registry.Remove(78));

        // 若 Drain 误读 pending entry，会立即收到 Control 的 Blocked，而不是成功返回。
        ASSERT_TRUE(Prism::Runtime::SessionRegistryTestAccess::BlockDrain(*Control));
        auto Drain = Net::co_spawn(Execution.Io, Registry.Drain(), Net::use_future);
        Execution.Io.run();
        EXPECT_TRUE(Drain.get());
        EXPECT_EQ(Registry.Size(), 0U);

        auto Registration = Prism::Runtime::SessionRegistryTestAccess::CommitRegistration(Registry, 78);
        ASSERT_TRUE(Registration);
        EXPECT_TRUE(Registry.Find(78, Found));
        EXPECT_EQ(Registry.Size(), 1U);
        Registration.Reset();
        EXPECT_FALSE(Registry.Find(78, Found));
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);
    }

    TEST(SessionRegistryPublication, ShutdownFirstRetiresPendingRecord)
    {
        RegistryPublicationExecutor Execution;
        Prism::Runtime::SessionRegistry Registry;
        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Execution.Io.get_executor());
        ASSERT_TRUE(
            Prism::Runtime::SessionRegistryTestAccess::StageRegistration(Registry, MakeInfo(79), Control));
        EXPECT_TRUE(Prism::Runtime::SessionRegistryTestAccess::Contains(Registry, 79));

        Registry.BeginShutdown();
        auto Registration = Prism::Runtime::SessionRegistryTestAccess::CommitRegistration(Registry, 79);

        EXPECT_FALSE(Registration);
        EXPECT_FALSE(Control->IsCancelled());
        EXPECT_FALSE(Prism::Runtime::SessionRegistryTestAccess::Contains(Registry, 79));
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Registry.PendingRemovals(), 0U);
    }
} // namespace
