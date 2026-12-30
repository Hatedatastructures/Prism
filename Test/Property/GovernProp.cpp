/**
 * @file GovernProp.cpp
 * @brief 覆盖 F07、F11、F18、F19、F20、F21、F25 治理与优化项的回归与属性测试。
 */
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Application/Storage/UseLedger.hpp>
#include <Prism/Infra/Memory/Pool/ByteState.hpp>
#include <Prism/Infra/Memory/ThreadCache.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>
#include <Prism/Network/Dns/Cache.hpp>
#include <Prism/Network/Dns/Coalescer.hpp>
#include <Prism/Network/Dns/Detail/CacheResult.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/DomainName.hpp>
#include <Prism/Runtime/Session/HistoryGather.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 测试用临时目录守卫，析构时清理生成的 SQLite 文件。 */
    class ScopedTempDir final
    {
    public:
        explicit ScopedTempDir(const std::string& Suffix)
            : Path_(std::filesystem::temp_directory_path() /
                  ("prism_govern_prop_" + Suffix + "_" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())))
        {
            std::filesystem::create_directories(Path_);
        }

        ~ScopedTempDir() noexcept
        {
            std::error_code Error;
            std::filesystem::remove_all(Path_, Error);
        }

        [[nodiscard]] auto Path() const noexcept
            -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        std::filesystem::path Path_;
    };

    /** @brief 用相同 80 秒事件序列驱动 HistGather 并返回 1s 档保留点数。 */
    [[nodiscard]] auto RunHistoryTraceWithBudget(const std::uint64_t BudgetBytes, std::size_t& EffectiveBudget)
        -> std::size_t
    {
        Prism::Runtime::Detail::HistGather Gather;
        Prism::Statistics::HistogramCatalog Catalog;
        Catalog.InstanceKey = "inst-f07";
        Catalog.Incarnation = "inc-f07";
        Catalog.Generation = 1U;
        Catalog.Workers = 1U;
        Catalog.Interval = 1'000U;
        Catalog.MemoryBudgetBytes = BudgetBytes;
        Gather.Configure(std::move(Catalog), 1'000U);
        EffectiveBudget = Gather.RecordBudget();

        for (std::uint64_t Step = 1U; Step <= 80U; ++Step)
        {
            Prism::Foundation::TrafficEvent Event{};
            Event.Generation = Prism::GenerationId{1U};
            Event.Worker = Prism::WorkerId{1U};
            Event.Kind = Prism::Foundation::TrafficEventKind::Completed;
            Event.Up = 100U;
            Event.Down = 200U;
            EXPECT_TRUE(Gather.Record(Event));
            Gather.Sample(1'000U + Step * 1'000U, {});
        }

        Prism::Statistics::HistoryQuery Query;
        Query.Scope = Prism::Statistics::HistoryScope::Process;
        Query.Key = "process";
        Query.From = 1'000U;
        Query.To = 81'000U;
        Query.Metric = Prism::Statistics::HistoryMetric::Traffic;
        return Gather.Query(Query, 81'000U).Items.size();
    }

    /** @brief 生成单个 IPv4 缓存写入请求。 */
    [[nodiscard]] auto MakeDnsPut(const std::string& Domain, const std::string& Address)
        -> Prism::Network::Dns::PutInput
    {
        Prism::Network::Dns::PutInput Input;
        Input.Domain = Domain;
        Input.QType = 1U;
        Input.Ips.push_back(Net::ip::make_address(Address));
        Input.Ttl = std::chrono::seconds{60};
        return Input;
    }

    /** @brief F20 线程消费函数：重新分配、写入校验字节并归还小块。 */
    auto RunF20Consumer(std::atomic<std::size_t>& Checksum)
        -> void
    {
        std::vector<void*> Local;
        Local.reserve(128U);
        for (std::size_t Index = 0U; Index < 128U; ++Index)
        {
            auto* Block = static_cast<std::uint8_t*>(::operator new(64U));
            Block[0] = static_cast<std::uint8_t>(Index & 0xFFU);
            Local.push_back(Block);
        }
        for (void* Ptr : Local)
        {
            Checksum.fetch_add(*static_cast<std::uint8_t*>(Ptr), std::memory_order_relaxed);
            ::operator delete(Ptr);
        }
    }

    /** @brief F21 预约请求构造辅助函数。 */
    [[nodiscard]] auto MakeF21ReserveReq(const std::string& Key, const std::int64_t Start,
        const std::optional<std::int64_t> End)
        -> Prism::Account::UsageReservationRequest
    {
        Prism::Account::UsageReservationRequest Req;
        Req.RequestKey = Key;
        Req.Bytes = 1024U;
        Req.OutstandingLimit = 65536U;
        Req.Usage.AccountKey = "acct-f21";
        Req.Usage.Cycle.Start = Start;
        Req.Usage.Cycle.End = End;
        return Req;
    }

    TEST(GovernPropertyTest, F07HistoryMemoryBudgetControlsTierEviction)
    {
        std::size_t DefaultBudget = 0U;
        std::size_t TightBudget = 0U;
        const auto DefaultItems = RunHistoryTraceWithBudget(0U, DefaultBudget);
        const auto TightItems = RunHistoryTraceWithBudget(64U * 256U, TightBudget);
        EXPECT_EQ(DefaultBudget, Prism::Runtime::Detail::HistGather::MaxMemoryRecords);
        EXPECT_EQ(TightBudget, 64U);
        EXPECT_EQ(DefaultItems, 80U);
        EXPECT_LE(TightItems, 32U);
        EXPECT_GT(TightItems, 0U);
    }

    TEST(GovernPropertyTest, F11DnsCacheTouchAndSampledConcurrentPromotion)
    {
        Prism::Network::Dns::CacheOptions Options;
        Options.MaxEntries = 2U;
        Prism::Network::Dns::Cache Cache{Options};
        Cache.Put(MakeDnsPut("a.example", "1.1.1.1"));
        Cache.Put(MakeDnsPut("b.example", "2.2.2.2"));
        Cache.Touch("a.example", 1U);
        Cache.Put(MakeDnsPut("c.example", "3.3.3.3"));
        EXPECT_TRUE(Cache.Peek("a.example", 1U).has_value());
        EXPECT_FALSE(Cache.Peek("b.example", 1U).has_value());
        EXPECT_TRUE(Cache.Peek("c.example", 1U).has_value());

        Prism::Network::Dns::Cache SharedCache{Options};
        std::shared_mutex Gate;
        Prism::Memory::BytePool Pool{Prism::Memory::BytePoolOptions{4096U, 16U, 1U, 1U}};
        std::atomic<std::uint64_t> HitCount{0U};
        Prism::Network::Dns::Detail::CacheResult Results{
            Prism::Network::Dns::Detail::ResolverCacheView{SharedCache, Gate, Pool, true, false, HitCount}};
        const std::vector<Net::ip::address> AddrA{Net::ip::make_address("1.1.1.1")};
        const std::vector<Net::ip::address> AddrB{Net::ip::make_address("2.2.2.2")};
        const std::vector<Net::ip::address> AddrC{Net::ip::make_address("3.3.3.3")};
        Results.StorePositive("a.example", AddrA, std::chrono::seconds{60});
        Results.StorePositive("b.example", AddrB, std::chrono::seconds{60});
        for (std::size_t Hit = 0U; Hit < 8U; ++Hit)
        {
            const auto Peeked = Results.PeekConcurrent("a.example");
            ASSERT_TRUE(Peeked.has_value());
            ASSERT_TRUE(Peeked->has_value());
        }
        Results.StorePositive("c.example", AddrC, std::chrono::seconds{60});
        EXPECT_TRUE(Results.PeekConcurrent("a.example").has_value());
        EXPECT_FALSE(Results.PeekConcurrent("b.example").has_value());
        EXPECT_TRUE(Results.PeekConcurrent("c.example").has_value());
    }

    /**
     * @brief 检查别名改写、地址过滤、缓存复查和零期限路径。
     * @param Resolver 测试持有的本机解析器，持续有效至关闭完成。
     * @param Expected 验证跨过内置容量后仍按原顺序保留的地址。
     * @return 本组查询和维护协程均结束后返回。
     */
    [[nodiscard]] auto CheckResolverStages(Prism::Network::Dns::Resolver& Resolver,
        const std::vector<Net::ip::address>& Expected)
        -> Net::awaitable<void>
    {
        using Code = Prism::Fault::Code;
        for (const auto Name : {"alias.example", "ALIAS.EXAMPLE.", "target.example"})
        {
            const auto Found = co_await Resolver.AsyncResolve(Name);
            EXPECT_TRUE(Found.has_value());
            if (Found)
            {
                EXPECT_EQ(Found->Size(), Expected.size());
                EXPECT_TRUE(std::equal(Found->begin(), Found->end(), Expected.begin(), Expected.end()));
            }
        }
        for (const auto Name : {"192.0.2.1", "192.0.2.1.", "number.example"})
        {
            const auto Literal = co_await Resolver.AsyncResolve(Name);
            EXPECT_TRUE(Literal.has_value());
            if (Literal)
            {
                EXPECT_EQ(Literal->Size(), 1U);
                if (!Literal->Empty())
                {
                    EXPECT_EQ((*Literal)[0], Expected.front());
                }
            }
        }
        const auto Negative = co_await Resolver.AsyncResolve("empty.example");
        EXPECT_TRUE(Negative && Negative->Empty());
        const auto Blocked = co_await Resolver.AsyncResolve("deny.example");
        EXPECT_FALSE(Blocked.has_value());
        if (!Blocked)
        {
            EXPECT_EQ(Blocked.error().Code, Code::Blocked);
        }
        const auto Timeout = co_await Resolver.AsyncResolve("uncached.invalid");
        EXPECT_FALSE(Timeout.has_value());
        if (!Timeout)
        {
            EXPECT_EQ(Timeout.error().Code, Code::Timeout);
        }
        const auto Closed = co_await Resolver.Shutdown();
        EXPECT_TRUE(Closed.has_value());
        const auto Late = co_await Resolver.AsyncResolve("target.example");
        EXPECT_FALSE(Late.has_value());
        if (!Late)
        {
            EXPECT_EQ(Late.error().Code, Code::Canceled);
        }
    }

    TEST(GovernPropertyTest, DnsResolverChecksChangedNamesAndPreservesAddressOrder)
    {
        namespace Dns = Prism::Network::Dns;
        Net::io_context Io;
        Dns::Config Config;
        Config.TimeoutMs = 0U;
        Config.NegativeOnTimeout = false;
        Config.DisableIpv6 = true;
        Config.CnameRules = {{"alias.example", "target.example"}, {"number.example", "192.0.2.1"},
            {"deny.example", "blocked.example"}};
        std::vector<Net::ip::address> Expected;
        for (std::uint32_t Index = 1U; Index <= 10U; ++Index)
        {
            Expected.emplace_back(Net::ip::address_v4(0xC0000200U + Index));
        }
        auto Mixed = Expected;
        Mixed.insert(Mixed.begin(), Net::ip::address_v6::loopback());
        Config.AddressRules = {{"target.example", std::move(Mixed)}, {"blocked.example", {}},
            {"empty.example", {}, true}};
        Dns::Resolver Resolver(Io.get_executor(), Config);
        auto Checked = Net::co_spawn(Io, CheckResolverStages(Resolver, Expected), Net::use_future);
        Io.run();
        Checked.get();
    }

    TEST(GovernPropertyTest, DnsFlightReleasesIndexAndResultAfterLastWaiter)
    {
        namespace Dns = Prism::Network::Dns;
        Net::io_context Io;
        Dns::Coalescer<int> Queries(Io.get_executor(), {.MaxFlights = 1U, .MaxWaitersPerFlight = 1U});
        const std::string Name = "coalesced-request.example";
        std::weak_ptr<const int> Released;
        {
            const auto Leader = Queries.FindCreate(Name, 1U);
            ASSERT_TRUE(Leader);
            ASSERT_TRUE(Leader->IsNew);
            const auto Waiter = Queries.FindCreate(Name, 1U);
            ASSERT_TRUE(Waiter);
            ASSERT_FALSE(Waiter->IsNew);
            ASSERT_EQ(Waiter->Flight, Leader->Flight);
            ASSERT_TRUE(Waiter->Flight->TryAcquireWaiter());
            EXPECT_FALSE(Waiter->Flight->TryAcquireWaiter());
            Queries.SetResult(Leader->Flight, 42);
            Queries.CleanupFlight(Leader->Flight);
            EXPECT_EQ(Queries.Size(), 1U);
            EXPECT_FALSE(Queries.FindCreate(Name, 28U));

            Waiter->Flight->ReleaseWaiter();
            Queries.CleanupFlight(Waiter->Flight);
            EXPECT_EQ(Queries.Size(), 0U);
            const auto Result = Queries.GetResult(*Waiter->Flight);
            ASSERT_TRUE(Result);
            EXPECT_EQ(*Result, 42);
            Released = Result;

            const auto Next = Queries.FindCreate(Name, 1U);
            ASSERT_TRUE(Next);
            EXPECT_TRUE(Next->IsNew);
            Queries.CleanupFlight(Leader->Flight);
            EXPECT_EQ(Queries.Size(), 1U);
            Queries.SetFailure(Next->Flight, {Prism::Fault::Code::Canceled});
            Queries.CleanupFlight(Next->Flight);
            EXPECT_EQ(Queries.Size(), 0U);
            EXPECT_EQ(Next->Flight->PublicationFailure().Code, Prism::Fault::Code::Canceled);
        }
        EXPECT_TRUE(Released.expired());
    }

    TEST(GovernPropertyTest, DnsFlightOwnsLongestKeyAndSeparatesQueryTypes)
    {
        namespace Dns = Prism::Network::Dns;
        Net::io_context Io;
        Dns::Coalescer<int> Queries(Io.get_executor());
        const std::string Label(63U, 'a');
        const auto Name = Label + "." + Label + "." + Label + "." + std::string(61U, 'b');
        ASSERT_EQ(Name.size(), Prism::Network::DomainName::Capacity);
        constexpr auto MaxType = std::numeric_limits<std::uint16_t>::max();
        const auto First = Queries.FindCreate(std::string(Name), MaxType);
        ASSERT_TRUE(First);
        EXPECT_EQ(First->Flight->Key(), Name + ":65535");
        Queries.CleanupFlight(First->Flight);
        EXPECT_EQ(Queries.Size(), 1U);
        const auto Other = Queries.FindCreate(Name, 1U);
        ASSERT_TRUE(Other);
        EXPECT_TRUE(Other->IsNew);
        const auto Repeat = Queries.FindCreate(Name, MaxType);
        ASSERT_TRUE(Repeat);
        EXPECT_EQ(Repeat->Flight, First->Flight);
        const auto Invalid = Queries.FindCreate(Name + 'x', MaxType);
        ASSERT_FALSE(Invalid);
        EXPECT_EQ(Invalid.error().Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_EQ(Queries.Size(), 2U);
        Queries.SetResult(First->Flight, 1);
        Queries.SetResult(Other->Flight, 2);
        Queries.CleanupFlight(First->Flight);
        Queries.CleanupFlight(Other->Flight);
        EXPECT_EQ(Queries.Size(), 0U);
    }

    /** @brief 仅在拨号器发出取消后结束的候选连接，记录套接字收尾状态。 */
    struct PendingConnect final
    {
        /**
         * @brief 在拨号候选的取消槽上等待，不向目标发起网络请求。
         * @param Request 借用至等待结束的候选套接字和端点。
         * @param Slot 由拨号器持有并在到期时触发的取消槽。
         * @return 等待取消后返回原生等待错误。
         */
        [[nodiscard]] auto operator()(Prism::Network::Dialer::DialOptions::ConnectRequest Request,
            Net::cancellation_slot Slot)
            -> Net::awaitable<boost::system::error_code>
        {
            Started_ = Request.Socket.is_open();
            Net::steady_timer Pending(Request.Socket.get_executor(), Net::steady_timer::time_point::max());
            boost::system::error_code Error;
            co_await Pending.async_wait(
                Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
            Canceled_ = Error == Net::error::operation_aborted;
            Closed_ = !Request.Socket.is_open();
            co_return Error;
        }

        /** @brief 候选启动时套接字是否已打开。 */
        bool Started_{false};
        /** @brief 待决操作是否收到取消回执。 */
        bool Canceled_{false};
        /** @brief 候选退出时套接字是否已关闭。 */
        bool Closed_{false};
    };

    TEST(GovernPropertyTest, F18DialerStrictDeadlineTimeoutClosesSocket)
    {
        Net::io_context Io;
        PendingConnect Probe;
        Prism::Network::Dialer::DialOptions Options;
        Options.Timeout = std::chrono::milliseconds{25};
        Options.Outbound = Prism::Network::OutboundPolicy::AllowAll;
        Options.Connect = std::ref(Probe);
        Prism::Network::Dialer::Dialer Dialer{Io.get_executor(), Options};
        Prism::Network::Target Target;
        Target.Host = Prism::Network::Host{Prism::Network::Ipv4Bytes{{192, 0, 2, 1}}};
        Target.Port = 81U;

        std::optional<std::expected<Net::ip::tcp::socket, Prism::Fault::Failure>> Result;
        auto Future = Net::co_spawn(
            Io,
            [&]() -> Net::awaitable<void> { Result.emplace(co_await Dialer.Connect(Target)); },
            Net::use_future);
        Io.run();
        Future.get();
        ASSERT_TRUE(Result.has_value());
        ASSERT_FALSE(Result->has_value());
        EXPECT_TRUE(Result->error().Failed());
        EXPECT_EQ(Result->error().Code, Prism::Fault::Code::Timeout);
        EXPECT_TRUE(Probe.Started_);
        EXPECT_TRUE(Probe.Canceled_);
        EXPECT_TRUE(Probe.Closed_);
    }

    TEST(GovernPropertyTest, F19BytePoolReclaimBoundedCursorProgress)
    {
        Prism::Memory::BytePoolOptions Options;
        Options.BlockSize = 4096U;
        Options.BlockCount = 400U;
        Options.InitialBlockCount = 1U;
        Options.GrowthBlockCount = 1U;
        Prism::Memory::Detail::ByteState State{Options};

        std::vector<std::size_t> Reserved;
        Reserved.reserve(300U);
        for (std::size_t Index = 0U; Index < 300U; ++Index)
        {
            const auto Slot = State.TryReserve();
            ASSERT_TRUE(Slot.has_value());
            Reserved.push_back(*Slot);
        }
        EXPECT_EQ(State.CapacityBytes(), 300U * 4096U);

        // 保留首块活动，释放其余 299 块；单轮扫描有界，多轮推进应稳定收回全部空闲段。
        for (std::size_t Index = 1U; Index < Reserved.size(); ++Index)
        {
            State.Release(Reserved[Index]);
        }
        State.ReclaimIdle();
        const auto AfterFirstPass = State.CapacityBytes();
        EXPECT_LE(AfterFirstPass, 300U * 4096U);
        for (std::size_t Pass = 0U; Pass < 20U && State.CapacityBytes() > 4096U; ++Pass)
        {
            State.ReclaimIdle();
        }
        EXPECT_EQ(State.CapacityBytes(), 4096U);
        EXPECT_EQ(State.UsedBlocks(), 1U);

        State.Release(Reserved.front());
        State.ReclaimIdle();
        State.ReclaimIdle();
        EXPECT_EQ(State.CapacityBytes(), 0U);
        EXPECT_EQ(State.UsedBlocks(), 0U);
    }

    TEST(GovernPropertyTest, F20OrphanedThreadHeapReclaimSafeAcrossThreads)
    {
        std::vector<void*> CrossThreadBlocks;
        CrossThreadBlocks.reserve(256U);
        {
            std::thread Producer(
                [&CrossThreadBlocks]()
                {
                    for (std::size_t Index = 0U; Index < 256U; ++Index)
                    {
                        CrossThreadBlocks.push_back(::operator new(64U));
                    }
                });
            Producer.join();
        }
        for (void* Ptr : CrossThreadBlocks)
        {
            ::operator delete(Ptr);
        }
        CrossThreadBlocks.clear();
        Prism::Memory::ReclaimOrphanedThreadCaches();

        std::atomic<std::size_t> Checksum{0U};
        std::thread Consumer([&Checksum]() { RunF20Consumer(Checksum); });
        Consumer.join();
        Prism::Memory::ReclaimOrphanedThreadCaches();
        EXPECT_EQ(Checksum.load(std::memory_order_relaxed), 127U * 128U / 2U);
    }

    /** @brief 在存储线程上校验 F21 部分索引和有界历史预约清理。 */
    [[nodiscard]] auto VerifyF21OnStorageThread(Prism::Application::Storage::StoreRun& Store)
        -> std::expected<void, Prism::Fault::Failure>
    {
        auto Plan = Store.Ledger().Prepare(
            "EXPLAIN QUERY PLAN SELECT id FROM usage_reservation WHERE state=0");
        bool UsesActiveIndex = false;
        while (Plan.Step())
        {
            if (Plan.String(3).find("usage_reservation_active_state") != std::string::npos)
                UsesActiveIndex = true;
        }
        EXPECT_TRUE(UsesActiveIndex);

        Prism::Application::Storage::UseLedger Ledger{Store.Ledger()};
        auto OldOne = Ledger.Reserve(MakeF21ReserveReq("old-1", 100, 1000));
        auto OldTwo = Ledger.Reserve(MakeF21ReserveReq("old-2", 1000, 2000));
        auto RecentClosed = Ledger.Reserve(MakeF21ReserveReq("recent-1", 5000, 9000));
        auto PermanentClosed = Ledger.Reserve(MakeF21ReserveReq("perm-1", 9000, std::nullopt));
        auto ActiveOld = Ledger.Reserve(MakeF21ReserveReq("active-1", 100, 1000));
        EXPECT_TRUE(OldOne.has_value() && OldTwo.has_value() && RecentClosed.has_value());
        EXPECT_TRUE(PermanentClosed.has_value() && ActiveOld.has_value());
        if (!OldOne || !OldTwo || !RecentClosed || !PermanentClosed || !ActiveOld)
            return {};

        EXPECT_TRUE(Ledger.Settle({OldOne->ReservationId, 1024U, true}).has_value());
        EXPECT_TRUE(Ledger.Settle({OldTwo->ReservationId, 1024U, true}).has_value());
        EXPECT_TRUE(Ledger.Settle({RecentClosed->ReservationId, 1024U, true}).has_value());
        EXPECT_TRUE(Ledger.Settle({PermanentClosed->ReservationId, 1024U, true}).has_value());

        EXPECT_EQ(Ledger.PruneClosedReservations(5000, 1U), 1U);
        EXPECT_EQ(Ledger.PruneClosedReservations(5000, 10U), 1U);
        EXPECT_EQ(Ledger.PruneClosedReservations(5000, 10U), 0U);
        EXPECT_EQ(Store.Ledger().Scalar("SELECT COUNT(*) FROM usage_reservation"), 3);
        EXPECT_EQ(Store.Ledger().Scalar("SELECT COUNT(*) FROM usage_reservation WHERE state=0"), 1);
        return {};
    }

    /** @brief F21 异步存储检查协程：打开存储、验证部分索引与有界清理后干净关闭。 */
    [[nodiscard]] auto RunF21LedgerCheck(const std::filesystem::path& Directory)
        -> Net::awaitable<void>
    {
        Prism::Application::Storage::StorageOptions Options;
        Options.Directory = Directory;
        auto Opened = co_await Prism::Application::Storage::StoreRun::Open(std::move(Options));
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            co_return;
        }
        auto Store = std::move(*Opened);
        auto Checked = co_await Store->Domain()->Execute(
            [Store]() { return VerifyF21OnStorageThread(*Store); });
        EXPECT_TRUE(Checked.has_value());
        const auto Closed = co_await Store->Shutdown();
        EXPECT_TRUE(Closed.has_value());
        Store->Join();
    }

    TEST(GovernPropertyTest, F21SqliteLedgerActiveIndexAndBoundedClosedPrune)
    {
        ScopedTempDir Temp("f21");
        Net::io_context Io;
        auto Future = Net::co_spawn(Io, RunF21LedgerCheck(Temp.Path()), Net::use_future);
        Io.run();
        Future.get();
    }

    TEST(GovernPropertyTest, F25WorkGroupSelectPicksGloballyLightestWorker)
    {
        Prism::Runtime::WorkGroup::Options Options;
        Options.WorkerCount = 3U;
        Options.Process = Prism::ProcessId{1U};
        Options.Generation = Prism::GenerationId{1U};
        Prism::Runtime::WorkGroup Group{Options};

        ASSERT_EQ(Group.Dispatch(Prism::WorkerId{1U}, Prism::GenerationId{1U}, [] {}),
            Prism::Runtime::WorkerDispatchResult::Accepted);
        ASSERT_EQ(Group.Dispatch(Prism::WorkerId{1U}, Prism::GenerationId{1U}, [] {}),
            Prism::Runtime::WorkerDispatchResult::Accepted);
        ASSERT_EQ(Group.Dispatch(Prism::WorkerId{2U}, Prism::GenerationId{1U}, [] {}),
            Prism::Runtime::WorkerDispatchResult::Accepted);

        Prism::Runtime::WorkGroup::ListenerCursor Cursor{&Group};
        const auto* Picked = Cursor.Select();
        ASSERT_NE(Picked, nullptr);
        EXPECT_EQ(Picked->Id(), Prism::WorkerId{3U});
    }
} // namespace
