/**
 * @file Coalesce.cpp
 * @brief 测试 DNS single-flight 复用、等待与清理。
 * @details 覆盖结果发布失败和等待者唤醒。
 */

#include <Prism/Net/Dns/Coalescer.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <exception>
#include <new>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    using Prism::Network::Dns::Coalescer;
    using Prism::Network::Dns::Flight;

    /** @brief single-flight 测试中共享的地址结果类型。 */
    using TestResult = std::vector<Net::ip::address>;

    /** @brief 在移动时抛出分配异常以测试结果发布失败。 */
    struct FailingPublication final
    {
        /** @brief 创建用于注入发布失败的结果。 */
        FailingPublication() = default;

        /**
         * @brief 在结果移动时注入分配异常。
         * @param 1 被移动的测试结果。
         * @throws std::bad_alloc 每次移动时抛出。
         */
        FailingPublication(FailingPublication&&)
        {
            throw std::bad_alloc();
        }
    };

    /**
     * @brief 等待发布失败的 flight 通知并释放等待者登记。
     * @param Flight 按值持有的共享 flight。
     * @param[out] Error 接收等待错误，须保持有效直至协程完成。
     * @return 通道等待结束并释放等待者登记后完成。
     */
    auto WaitForFailedPublication(Coalescer<FailingPublication>::FlightPtr Flight,
                                  boost::system::error_code& Error)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(Flight->TryAcquireWaiter());
        co_await Flight->Timer().async_wait(Net::redirect_error(Net::use_awaitable, Error));
        Flight->ReleaseWaiter();
    }

    /** @brief 保存 leader 唤醒等待者场景的 flight 和借用结果。 */
    struct LeaderWakeWaiterRequest final
    {
        /** @brief 共享持有的 flight。 */
        Coalescer<TestResult>::FlightPtr Flight;
        /** @brief 借用的合并器，须保持有效至协程完成。 */
        Coalescer<TestResult>& Owner;
        /** @brief 借用的等待错误输出槽，须保持有效至协程完成。 */
        boost::system::error_code& WaitError;
        /** @brief 借用的结果存在标志，须保持有效至协程完成。 */
        bool& GotResult;
        /** @brief 借用的非空结果标志，须保持有效至协程完成。 */
        bool& SawValue;
    };

    /**
     * @brief 等待 leader 完成并读取共享 flight 结果。
     * @param Request 包含共享 flight 和借用的合并器、结果槽；引用须保持有效直至协程完成。
     * @return 等待通知、释放等待者登记并尝试读取结果后完成。
     */
    auto RunLeaderWakeWaiter(LeaderWakeWaiterRequest Request)
        -> Net::awaitable<void>
    {
        const auto Registered = Request.Flight->TryAcquireWaiter();
        EXPECT_TRUE(Registered);
        co_await Request.Flight->Timer().async_wait(
            Net::redirect_error(Net::use_awaitable, Request.WaitError));
        Request.Flight->ReleaseWaiter();
        if (const auto Result = Request.Owner.GetResult(*Request.Flight))
        {
            Request.GotResult = true;
            Request.SawValue = !Result->empty();
        }
    }

    /** @brief 保存并发等待者的 flight、编号和共享结果。 */
    struct ConcurrentWaiterRequest final
    {
        /** @brief 共享持有的 flight。 */
        Coalescer<TestResult>::FlightPtr Flight;
        /** @brief 借用的合并器，须保持有效至协程完成。 */
        Coalescer<TestResult>& Owner;
        /** @brief 等待者写入结果数组的下标。 */
        int Id;
        /** @brief 借用的结果数组，须覆盖下标并保持有效至协程完成。 */
        std::vector<TestResult>& Results;
        /** @brief 借用的成功读取结果计数器，须保持有效至协程完成。 */
        int& Woke;
    };

    /**
     * @brief 等待并发 single-flight 的共享结果。
     * @param Request 包含共享 flight 和借用的合并器、结果槽；引用须保持有效直至协程完成。
     * @return 等待结束、释放等待者登记并尝试复制结果后完成。
     * @details 结果槽索引须有效。
     */
    auto RunConcurrentWaiter(ConcurrentWaiterRequest Request)
        -> Net::awaitable<void>
    {
        const auto Registered = Request.Flight->TryAcquireWaiter();
        EXPECT_TRUE(Registered);
        boost::system::error_code WaitError;
        co_await Request.Flight->Timer().async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
        Request.Flight->ReleaseWaiter();
        if (const auto Result = Request.Owner.GetResult(*Request.Flight))
        {
            Request.Results[static_cast<std::size_t>(Request.Id)] = *Result;
            ++Request.Woke;
        }
    }
} // namespace

/** @brief 验证结果发布异常后唤醒并退休等待者。 */
TEST(DnsCoalescer, FailedResultPublicationWakesAndRetiresWaiter)
{
    Net::io_context Io;
    Coalescer<FailingPublication> Owner(Io.get_executor());
    const auto Lookup = Owner.FindCreate("publication.local", 1);
    ASSERT_TRUE(Lookup);
    auto Flight = Lookup->Flight;
    boost::system::error_code WaitError;
    std::exception_ptr Exception;
    bool Done = false;
    Net::co_spawn(Io, WaitForFailedPublication(Flight, WaitError),
                  [&Exception, &Done](std::exception_ptr Error)
                  {
                      Exception = Error;
                      Done = true;
                  });
    Net::post(Io, [&Owner, Flight] { Owner.SetResult(Flight, FailingPublication{}); });
    Io.run();
    EXPECT_TRUE(Done);
    EXPECT_FALSE(Exception);
    EXPECT_EQ(WaitError, Net::error::operation_aborted);
    EXPECT_TRUE(Flight->Ready());
    EXPECT_EQ(Flight->PublicationFailure().Code, Prism::Fault::Code::ResourceUnavailable);
    EXPECT_FALSE(Owner.GetResult(*Flight));
    EXPECT_EQ(Flight->Waiters(), 0U);
    Owner.CleanupFlight(Flight);
    Owner.FlushCleanup();
    EXPECT_EQ(Owner.Size(), 0U);
}

/** @brief 验证 leader 失败唤醒等待者并保留首次失败原因。 */
TEST(DnsCoalescer, LeaderStartupFailureWakesWaiterAndKeepsFirstCause)
{
    Net::io_context Io;
    Coalescer<TestResult> Owner(Io.get_executor());
    const auto Lookup = Owner.FindCreate("leader-failure.local", 1);
    ASSERT_TRUE(Lookup);
    auto Flight = Lookup->Flight;
    boost::system::error_code WaitError;
    bool GotResult = false;
    bool SawValue = false;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunLeaderWakeWaiter({Flight, Owner, WaitError, GotResult, SawValue}),
                  [&Exception](std::exception_ptr Error) { Exception = Error; });
    Net::post(Io,
              [&Owner, Flight]
              {
                  Owner.SetFailure(Flight, {Prism::Fault::Code::ResourceUnavailable});
                  Owner.SetFailure(Flight, {Prism::Fault::Code::IoError});
              });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_EQ(WaitError, Net::error::operation_aborted);
    EXPECT_FALSE(GotResult);
    EXPECT_FALSE(SawValue);
    EXPECT_TRUE(Flight->Ready());
    EXPECT_EQ(Flight->PublicationFailure().Code, Prism::Fault::Code::ResourceUnavailable);
    EXPECT_EQ(Flight->Waiters(), 0U);
    Owner.CleanupFlight(Flight);
    Owner.FlushCleanup();
    EXPECT_EQ(Owner.Size(), 0U);
}

/** @brief 验证相同查询键复用 flight，不同类型使用不同 flight。 */
TEST(DnsCoalescer, TestFindCreateReusesFlight)
{
    Net::io_context ioc;
    Coalescer<TestResult> c(ioc.get_executor());

    const auto Lookup1 = c.FindCreate("a.com", 1);
    ASSERT_TRUE(Lookup1.has_value());
    ASSERT_TRUE(Lookup1->IsNew);
    const auto& flight1 = Lookup1->Flight;
    EXPECT_EQ(flight1->Key(), "a.com:1");

    const auto Lookup2 = c.FindCreate("a.com", 1);
    ASSERT_TRUE(Lookup2.has_value());
    EXPECT_FALSE(Lookup2->IsNew);
    EXPECT_EQ(flight1, Lookup2->Flight);

    // 不同键不同 flight
    const auto Lookup3 = c.FindCreate("a.com", 28);
    ASSERT_TRUE(Lookup3.has_value());
    EXPECT_TRUE(Lookup3->IsNew);
    EXPECT_NE(flight1, Lookup3->Flight);
    EXPECT_EQ(c.Size(), 2u);
}

/** @brief 验证 leader 发布结果后唤醒等待者并可读取结果。 */
TEST(DnsCoalescer, TestLeaderWakesWaiter)
{
    Net::io_context ioc;
    Coalescer<TestResult> c(ioc.get_executor());

    const auto Lookup = c.FindCreate("wake.com", 1);
    ASSERT_TRUE(Lookup.has_value());
    ASSERT_TRUE(Lookup->IsNew);
    const auto& flight = Lookup->Flight;

    bool waiterGotResult = false;
    bool waiterSawValue = false;
    boost::system::error_code waitEc;

    Net::co_spawn(
        ioc, RunLeaderWakeWaiter(LeaderWakeWaiterRequest{flight, c, waitEc, waiterGotResult, waiterSawValue}),
        Net::detached);

    // leader 延迟完成后写入结果并唤醒
    auto leader = [&]() -> Net::awaitable<void>
    {
        Net::steady_timer delay(ioc.get_executor());
        delay.expires_after(std::chrono::milliseconds(20));
        co_await delay.async_wait(Net::use_awaitable);
        c.SetResult(flight, TestResult{Net::ip::make_address("5.5.5.5")});
        c.CleanupFlight(flight);
    };
    Net::co_spawn(ioc, leader, Net::detached);

    ioc.run();

    // 等待者被 cancel 唤醒（而非超时）且读到结果
    EXPECT_EQ(waitEc, Net::error::operation_aborted);
    EXPECT_TRUE(waiterGotResult);
    EXPECT_TRUE(waiterSawValue);
    EXPECT_EQ(flight->Ready(), true);
}

/** @brief 验证未完成的 flight 保留，完成后按两阶段清理。 */
TEST(DnsCoalescer, TestCleanupLifecycle)
{
    Net::io_context ioc;
    Coalescer<TestResult> c(ioc.get_executor());

    const auto Lookup = c.FindCreate("life.com", 1);
    ASSERT_TRUE(Lookup.has_value());
    ASSERT_TRUE(Lookup->IsNew);
    const auto& flight = Lookup->Flight;

    // 未完成时清理不生效
    c.CleanupFlight(flight);
    EXPECT_FALSE(flight->PendingCleanup());
    c.FlushCleanup();
    EXPECT_EQ(c.Size(), 1u);

    // 完成后标记 + 两阶段删除（flight 与结果槽一起移除）
    c.SetResult(flight, TestResult{Net::ip::make_address("6.6.6.6")});
    c.CleanupFlight(flight);
    EXPECT_TRUE(flight->PendingCleanup());
    c.FlushCleanup();
    EXPECT_EQ(c.Size(), 0u);
    EXPECT_EQ(c.GetResult(*flight), nullptr);
}

/** @brief 验证活动等待者阻止清理，离开后可删除 flight。 */
TEST(DnsCoalescer, TestActiveWaiterBlocksCleanup)
{
    Net::io_context ioc;
    Coalescer<TestResult> c(ioc.get_executor());

    const auto Lookup = c.FindCreate("busy.com", 1);
    ASSERT_TRUE(Lookup.has_value());
    ASSERT_TRUE(Lookup->IsNew);
    const auto& flight = Lookup->Flight;

    EXPECT_TRUE(flight->TryAcquireWaiter());
    c.SetResult(flight, TestResult{});
    c.CleanupFlight(flight);
    // 有等待者 → 不标记待清理，Flush 不删除
    EXPECT_FALSE(flight->PendingCleanup());
    c.FlushCleanup();
    EXPECT_EQ(c.Size(), 1u);

    // 等待者离开后可正常清理
    flight->ReleaseWaiter();
    c.CleanupFlight(flight);
    c.FlushCleanup();
    EXPECT_EQ(c.Size(), 0u);
}

/** @brief 验证多个等待者由一次发布唤醒并读取相同结果。 */
TEST(DnsCoalescer, TestConcurrentWaitersSingleFlight)
{
    // 多等待者并发挂在同一 flight：leader 完成一次即全部唤醒，
    // 每位等待者都读到同一结果（single-flight 语义）
    Net::io_context ioc;
    Coalescer<TestResult> c(ioc.get_executor());

    const auto Lookup = c.FindCreate("burst.com", 1);
    ASSERT_TRUE(Lookup.has_value());
    ASSERT_TRUE(Lookup->IsNew);
    const auto& flight = Lookup->Flight;

    constexpr int WaiterCount = 8;
    int woke = 0;
    std::vector<TestResult> seen(WaiterCount);

    for (int i = 0; i < WaiterCount; ++i)
    {
        Net::co_spawn(ioc, RunConcurrentWaiter(ConcurrentWaiterRequest{flight, c, i, seen, woke}),
                      Net::detached);
    }

    // leader 延迟完成后一次性唤醒所有等待者
    auto leader = [&]() -> Net::awaitable<void>
    {
        Net::steady_timer delay(ioc.get_executor());
        delay.expires_after(std::chrono::milliseconds(20));
        co_await delay.async_wait(Net::use_awaitable);
        c.SetResult(flight, TestResult{Net::ip::make_address("7.7.7.7")});
        c.CleanupFlight(flight);
    };
    Net::co_spawn(ioc, leader, Net::detached);

    ioc.run();

    EXPECT_EQ(woke, WaiterCount);
    for (int i = 1; i < WaiterCount; ++i)
    {
        ASSERT_EQ(seen[static_cast<std::size_t>(i)].size(), 1u);
        EXPECT_EQ(seen[static_cast<std::size_t>(i)][0], seen[0][0]);
    }
    EXPECT_EQ(flight->Waiters(), 0u);
    EXPECT_TRUE(flight->Ready());
}
