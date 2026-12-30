/**
 * @file LifecycleProp.cpp
 * @brief SessionRegistry 分片并发、IoActivity 位图槽位、SOO Strand 与 DNS 缓存/规则属性测试。
 */
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Dns/Cache.hpp>
#include <Prism/Network/Dns/Rules.hpp>
#include <Prism/Network/DomainName.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Protocols/Common/QuicState.hpp>
#include <Prism/Protocols/Quic/Lifecycle.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/network_v4.hpp>
#include <boost/asio/ip/network_v6.hpp>
#include <boost/asio/require.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <numeric>
#include <random>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 记录工作线程根任务注册表释放唯一统计引用的线程。 */
    struct WorkerReleaseProbe final : Prism::Testing::TrafficRecorder
    {
        /** @brief 由测试在驱动线程退出后读取的析构线程标识。 */
        std::shared_ptr<std::thread::id> ReleasedOn_{std::make_shared<std::thread::id>()};

        /** @brief 在最后一个持有者释放统计对象时记录线程。 */
        ~WorkerReleaseProbe() override
        {
            *ReleasedOn_ = std::this_thread::get_id();
        }
    };

    TEST(LifecyclePropertyTest, DrainWorkerRetiresRootRegistryOnWorkerThread)
    {
        Prism::Runtime::WorkGroup::Options Options;
        Options.Process = Prism::ProcessId{1U};
        Options.Generation = Prism::GenerationId{1U};
        Options.Storage = std::make_shared<Prism::Executor::CloseStore>();
        Prism::Runtime::WorkGroup Group(Options);
        const auto Id = Prism::WorkerId{1U};
        auto* Worker = Group.Find(Id);
        ASSERT_NE(Worker, nullptr);
        auto Probe = std::make_shared<WorkerReleaseProbe>();
        const std::weak_ptr<WorkerReleaseProbe> RegistrySink = Probe;
        const auto ReleasedOn = Probe->ReleasedOn_;
        ASSERT_TRUE(Worker->TaskRegistry().BindTrafficSink(std::move(Probe)).has_value());

        Net::io_context Control;
        std::jthread Driver([Worker, &Group](std::stop_token Token)
            {
                std::stop_callback Stop(Token, [&Group] { Group.Stop(); });
                Worker->Run();
            });
        const auto WorkerThread = Driver.get_id();
        Prism::Testing::RunCoro(Control,
            [&]() -> Net::awaitable<void>
            {
                const auto Drained = co_await Group.DrainWorker(Id, Options.Generation);
                EXPECT_TRUE(Drained.has_value());
                EXPECT_TRUE(RegistrySink.expired());
                EXPECT_FALSE(Group.IsStopping());
                const auto Repeated = co_await Group.DrainWorker(Id, Options.Generation);
                EXPECT_TRUE(Repeated.has_value());
            });
        Control.restart();
        Prism::Testing::RunCoro(Control,
            [&]() -> Net::awaitable<void>
            {
                const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
                const auto Shutdown = co_await Group.Shutdown(Deadline);
                EXPECT_TRUE(Shutdown.has_value());
            });
        Driver.request_stop();
        Driver.join();
        EXPECT_EQ(*ReleasedOn, WorkerThread);
        EXPECT_EQ(Options.Storage->Pending(), 0U);
    }

    TEST(LifecyclePropertyTest, DrainWorkerPreservesInvalidAndStoppedResults)
    {
        using Code = Prism::Fault::Code;
        const auto ExpectFailure = [](const auto& Result, const Code Expected)
        {
            ASSERT_FALSE(Result.has_value());
            EXPECT_EQ(Result.error().Code, Expected);
        };
        Prism::Runtime::WorkGroup::Options Options;
        Options.Generation = Prism::GenerationId{1U};
        Options.Storage = std::make_shared<Prism::Executor::CloseStore>();
        Prism::Runtime::WorkGroup Group(Options);
        const auto Id = Prism::WorkerId{1U};
        auto* Worker = Group.Find(Id);
        ASSERT_NE(Worker, nullptr);
        Net::io_context Control;
        Prism::Testing::RunCoro(Control,
            [&]() -> Net::awaitable<void>
            {
                ExpectFailure(co_await Group.DrainWorker({}, Options.Generation), Code::InvalidArgument);
                ExpectFailure(co_await Group.DrainWorker(Id, Prism::GenerationId{2U}), Code::InvalidArgument);
                EXPECT_TRUE(Worker->IsAccepting());
                Worker->Stop();
                ExpectFailure(co_await Group.DrainWorker(Id, Options.Generation), Code::Blocked);
                Group.Stop();
                ExpectFailure(co_await Group.DrainWorker(Id, Options.Generation), Code::Canceled);
            });
        EXPECT_EQ(Options.Storage->Pending(), 0U);
    }

    TEST(LifecyclePropertyTest, DrainedWorkerKeepsReceiptAfterItsExecutorStops)
    {
        Prism::Runtime::WorkGroup::Options Options;
        Options.Generation = Prism::GenerationId{1U};
        Options.Storage = std::make_shared<Prism::Executor::CloseStore>();
        Prism::Runtime::WorkGroup Group(Options);
        const auto Id = Prism::WorkerId{1U};
        auto* Worker = Group.Find(Id);
        ASSERT_NE(Worker, nullptr);
        Net::io_context Control;
        std::jthread Driver([Worker](std::stop_token Token)
            {
                std::stop_callback Stop(Token, [Worker] { Worker->Stop(); });
                Worker->Run();
            });
        Prism::Testing::RunCoro(Control,
            [&]() -> Net::awaitable<void>
            {
                const auto First = co_await Group.DrainWorker(Id, Options.Generation);
                EXPECT_TRUE(First.has_value());
                Driver.request_stop();
                Driver.join();
                EXPECT_TRUE(Worker->IsShutdownDrained());
                const auto Again = co_await Group.DrainWorker(Id, Options.Generation);
                EXPECT_TRUE(Again.has_value());
            });
        Group.Stop();
        EXPECT_EQ(Options.Storage->Pending(), 0U);
    }

    TEST(LifecyclePropertyTest, SessionRegistryShardedConcurrencyAndUniqueness)
    {
        Net::io_context Ioc;
        Prism::Runtime::SessionRegistry Registry;

        constexpr int ThreadCount = 4;
        constexpr int PerThread = 128;
        std::vector<std::vector<Prism::Runtime::SessionRegistry::Registration>> Holders(ThreadCount);
        std::atomic<int> RegisteredCount{0};
        std::atomic<int> DupRejectedCount{0};

        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);
        for (int Tid = 0; Tid < ThreadCount; ++Tid)
        {
            Threads.emplace_back(
                [&, Tid]()
                {
                    Holders[Tid].reserve(PerThread);
                    for (int Idx = 0; Idx < PerThread; ++Idx)
                    {
                        const auto Id = static_cast<std::uint64_t>(Tid * PerThread + Idx + 1);
                        Prism::Runtime::SessionInfo Info;
                        Info.Id = Id;
                        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Ioc.get_executor());
                        auto Reg = Registry.Register(Info, Control);
                        if (Reg)
                        {
                            RegisteredCount.fetch_add(1, std::memory_order_relaxed);
                            Holders[Tid].push_back(std::move(Reg));
                        }
                        // 同 ID 重复注册必须被拒绝
                        auto Dup = Registry.Register(Info, Control);
                        if (!Dup)
                        {
                            DupRejectedCount.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
        }
        for (auto& Worker : Threads)
        {
            Worker.join();
        }

        const auto Total = static_cast<std::size_t>(ThreadCount * PerThread);
        EXPECT_EQ(RegisteredCount.load(), static_cast<int>(Total));
        EXPECT_EQ(DupRejectedCount.load(), static_cast<int>(Total));
        EXPECT_EQ(Registry.Size(), Total);

        const auto Snap = Registry.Snapshot();
        ASSERT_NE(Snap, nullptr);
        EXPECT_EQ(Snap->size(), Total);

        // 校验每个分片上的查找与幂等移除
        for (std::uint64_t Id = 1; Id <= Total; ++Id)
        {
            Prism::Runtime::SessionInfo Found;
            EXPECT_TRUE(Registry.Find(Id, Found));
            EXPECT_EQ(Found.Id, Id);
        }

        Holders.clear();
        EXPECT_EQ(Registry.Size(), 0U);
        EXPECT_EQ(Registry.Snapshot()->size(), 0U);
    }

    TEST(LifecyclePropertyTest, IoActivityBitmask64SlotSaturationAndDrain)
    {
        Net::io_context Ioc;
        Prism::Testing::RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                using Prism::Transport::Detail::IoActivity;
                auto Activity = std::make_shared<IoActivity>(
                    Ioc.get_executor(), IoActivity::RetirementPolicy::OperationsDrained);
                auto Carrier = std::make_shared<int>(42);

                std::vector<std::optional<IoActivity::Operation>> Ops;
                Ops.reserve(64);
                for (int I = 0; I < 64; ++I)
                {
                    auto Op = Activity->TryAcquire(Carrier);
                    EXPECT_TRUE(Op.has_value());
                    Ops.emplace_back(std::move(*Op));
                }
                // 第 65 个数据槽预约必须失败（64 位位图饱和）
                const auto Overflow = Activity->TryAcquire(Carrier);
                EXPECT_FALSE(Overflow.has_value());
                EXPECT_FALSE(Activity->IsIdle());

                // 按随机置换顺序正常归还全部 64 个槽位
                std::vector<std::size_t> Order(64);
                std::iota(Order.begin(), Order.end(), std::size_t{0});
                std::mt19937_64 Rng(0x10AC7101ULL);
                std::shuffle(Order.begin(), Order.end(), Rng);
                for (const auto Idx : Order)
                {
                    Ops[Idx]->Returned();
                    Ops[Idx].reset();
                }
                Ops.clear();

                // 再次验证全 64 槽位无泄漏、可重复预约并正常归还
                for (int I = 0; I < 64; ++I)
                {
                    auto Op = Activity->TryAcquire(Carrier);
                    EXPECT_TRUE(Op.has_value());
                    Ops.emplace_back(std::move(*Op));
                }
                for (auto& Op : Ops)
                {
                    Op->Returned();
                    Op.reset();
                }
                Ops.clear();

                const auto Drained = co_await Activity->Drain();
                EXPECT_TRUE(Drained.has_value());
                EXPECT_TRUE(Activity->IsIdle());
            });
    }

    TEST(LifecyclePropertyTest, StrandSooUnwrapIdempotenceAndRunningInThread)
    {
        Net::io_context Ioc;
        const Net::any_io_executor Raw = Ioc.get_executor();
        const auto S1 = Prism::Executor::MakeStrand(Raw);
        Net::any_io_executor S2;
        {
            const auto Tracked = Net::any_io_executor(
                Net::require(Ioc.get_executor(), Net::execution::outstanding_work.tracked));
            S2 = Prism::Executor::MakeStrand(Tracked);
        }
        const auto S3 = Prism::Executor::MakeStrand(S1);
        const auto S4 = Prism::Executor::MakeNewStrand(S1);

        EXPECT_TRUE(Prism::Executor::IsStrand(S1));
        EXPECT_TRUE(Prism::Executor::IsStrand(S2));
        EXPECT_TRUE(Prism::Executor::IsStrand(S3));
        EXPECT_TRUE(Prism::Executor::IsStrand(S4));
        EXPECT_FALSE(Prism::Executor::IsStrand(Raw));

        // 必须全部落入 SOO 兼容的 strand<io_context::executor_type>
        EXPECT_NE(S1.target<Net::strand<Net::io_context::executor_type>>(), nullptr);
        EXPECT_NE(S2.target<Net::strand<Net::io_context::executor_type>>(), nullptr);
        EXPECT_NE(S3.target<Net::strand<Net::io_context::executor_type>>(), nullptr);
        EXPECT_NE(S4.target<Net::strand<Net::io_context::executor_type>>(), nullptr);

        // MakeStrand 对已有 strand 保持幂等；MakeNewStrand 产生独立 strand
        EXPECT_EQ(S1, S3);
        EXPECT_NE(S1, S4);

        EXPECT_FALSE(Prism::Executor::RunningInThisThread(S1));
        bool InsideS1 = false;
        bool InsideS4FromS1 = true;
        Ioc.restart();
        Net::dispatch(S1,
            [&]()
            {
                InsideS1 = Prism::Executor::RunningInThisThread(S1);
                InsideS4FromS1 = Prism::Executor::RunningInThisThread(S4);
            });
        Ioc.run();
        EXPECT_TRUE(InsideS1);
        EXPECT_FALSE(InsideS4FromS1);
    }

    TEST(LifecyclePropertyTest, DnsCacheLruAndRulesEngineExactWildcardAndIpBlacklist)
    {
        namespace Dns = Prism::Network::Dns;

        // Cache 容量与 LRU 驱逐不变量
        Dns::CacheOptions CacheOpts;
        CacheOpts.MaxEntries = 32;
        CacheOpts.TtlMin = std::chrono::seconds{5};
        CacheOpts.TtlMax = std::chrono::seconds{600};
        Dns::Cache Cache(CacheOpts);

        const auto SampleIp = Net::ip::make_address("198.51.100.7");
        for (int I = 0; I < 100; ++I)
        {
            Dns::PutInput Item;
            Item.Domain = "host-" + std::to_string(I) + ".example.com";
            Item.QType = 1U;
            Item.Ips.push_back(SampleIp);
            Item.Ttl = std::chrono::seconds{60};
            Cache.Put(Item);
            EXPECT_LE(Cache.Size(), CacheOpts.MaxEntries);
        }
        // 最新写入的条目必须命中，且 Peek 与 Get 一致
        const auto PeekHit = Cache.Peek("host-99.example.com", 1U);
        const auto GetHit = Cache.Get("host-99.example.com", 1U);
        ASSERT_TRUE(PeekHit.has_value());
        ASSERT_TRUE(GetHit.has_value());
        EXPECT_EQ(*PeekHit, *GetHit);

        // 负缓存命中返回空地址表
        Cache.PutNegative("missing.example.com", 1U);
        const auto Neg = Cache.Get("missing.example.com", 1U);
        ASSERT_TRUE(Neg.has_value());
        EXPECT_TRUE(Neg->empty());

        // RulesEngine 精确优先于通配、大小写归一化与 O(1) IPv4/IPv6 黑名单属性
        Dns::RulesOptions Opts;
        Opts.AddressRules.push_back(
            Dns::AddressRule{"*.example.org", {Net::ip::make_address("203.0.113.10")}});
        Opts.AddressRules.push_back(
            Dns::AddressRule{"exact.example.org", {Net::ip::make_address("203.0.113.99")}});

        std::mt19937_64 Rng(0xD45A01E5ULL);
        std::vector<Net::ip::address> ExpectedBlocked;
        for (int I = 0; I < 64; ++I)
        {
            const auto IpStr = "10." + std::to_string(I / 16) + "." + std::to_string(I % 16) + "." +
                std::to_string(1 + (Rng() % 250U));
            const auto Addr = Net::ip::make_address(IpStr);
            Opts.BlacklistAddrs.push_back(Addr);
            ExpectedBlocked.push_back(Addr);
        }
        Opts.BlacklistV4.push_back(Net::ip::make_network_v4("192.0.2.0/24"));
        Opts.BlacklistV6.push_back(Net::ip::make_network_v6("2001:db8:cafe::/48"));
        Opts.BlacklistAddrs.push_back(Net::ip::make_address("2001:db8::42"));

        const Dns::RulesEngine Engine(std::move(Opts));

        const auto ExactDom = Prism::Network::DomainName::Parse("EXACT.EXAMPLE.ORG.");
        const auto SubDom = Prism::Network::DomainName::Parse("Sub.Example.Org");
        const auto MissDom = Prism::Network::DomainName::Parse("other.net");
        ASSERT_TRUE(ExactDom.has_value());
        ASSERT_TRUE(SubDom.has_value());
        ASSERT_TRUE(MissDom.has_value());

        const auto* ExactMatch = Engine.Match(*ExactDom);
        const auto* SubMatch = Engine.Match(*SubDom);
        ASSERT_NE(ExactMatch, nullptr);
        ASSERT_NE(SubMatch, nullptr);
        EXPECT_EQ(Engine.Match(*MissDom), nullptr);
        ASSERT_EQ(ExactMatch->Addresses.size(), 1U);
        ASSERT_EQ(SubMatch->Addresses.size(), 1U);
        EXPECT_EQ(ExactMatch->Addresses[0].to_string(), "203.0.113.99");
        EXPECT_EQ(SubMatch->Addresses[0].to_string(), "203.0.113.10");

        for (const auto& Addr : ExpectedBlocked)
        {
            EXPECT_TRUE(Engine.IsBlacklisted(Addr));
        }
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("192.0.2.123")));
        EXPECT_FALSE(Engine.IsBlacklisted(Net::ip::make_address("192.0.3.1")));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("2001:db8::42")));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("2001:db8:cafe::99")));
        EXPECT_FALSE(Engine.IsBlacklisted(Net::ip::make_address("2001:db8:beef::1")));
    }

    TEST(LifecyclePropertyTest, BytePoolMultiThreadZeroLeakAndDisjointReserve)
    {
        Prism::Memory::BytePoolOptions Opts;
        Opts.BlockSize = 64U * 1024U;
        Opts.InitialBlockCount = 8U;
        Opts.GrowthBlockCount = 8U;
        Opts.BlockCount = 64U;
        Prism::Memory::BytePool Pool(Opts);

        constexpr int ThreadCount = 8;
        constexpr int Iterations = 500;
        std::atomic<int> CorruptionCount{0};
        std::atomic<int> AcquireFailures{0};
        std::vector<std::thread> Workers;
        Workers.reserve(ThreadCount);
        for (int T = 0; T < ThreadCount; ++T)
        {
            Workers.emplace_back(
                [&, T]()
                {
                    const auto Tag = static_cast<std::byte>(0xA0U + static_cast<unsigned>(T));
                    for (int I = 0; I < Iterations; ++I)
                    {
                        std::expected<Prism::Memory::OwnedBytes, Prism::Fault::Failure> Lease;
                        if ((I % 3) == 0)
                        {
                            Lease = Pool.TryAcquire(Opts.BlockSize);
                        }
                        else if ((I % 3) == 1)
                        {
                            Lease = Pool.TryAcquireCompact(16U * 1024U);
                        }
                        else
                        {
                            Lease = Pool.TryAcquireCompact(4U * 1024U);
                        }
                        if (!Lease)
                        {
                            AcquireFailures.fetch_add(1, std::memory_order_relaxed);
                            continue;
                        }
                        auto Bytes = Lease->WritableBytes();
                        if (Bytes.empty())
                        {
                            CorruptionCount.fetch_add(1, std::memory_order_relaxed);
                            continue;
                        }
                        Bytes.front() = Tag;
                        Bytes.back() = Tag;
                        if (Bytes.front() != Tag || Bytes.back() != Tag)
                        {
                            CorruptionCount.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
        }
        for (auto& Worker : Workers)
        {
            Worker.join();
        }
        EXPECT_EQ(CorruptionCount.load(), 0);
        EXPECT_EQ(AcquireFailures.load(), 0);
        EXPECT_EQ(Pool.UsedBytes(), 0U);
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.UsedBytes(), 0U);
    }

    TEST(LifecyclePropertyTest, IoContextOwnerThreadLocalCacheMultiContextNoDangling)
    {
        // Wave 13 属性回归：同线程反复创建/销毁 IoContextOwner，线程本地弱引用缓存永不返回悬空或过期对象。
        for (int Round = 0; Round < 32; ++Round)
        {
            auto Store = std::make_shared<Prism::Executor::CloseStore>();
            auto Owner = Prism::Executor::IoContextOwner::Create(Store);
            const Net::any_io_executor Exec = Owner->Io.get_executor();
            EXPECT_EQ(Prism::Executor::IoContextOwner::Find(Exec).get(), Owner.get());
            EXPECT_EQ(Prism::Executor::IoContextOwner::Storage(Exec).get(), Store.get());
            // 再次查询命中 TLS 缓存路径，结果完全一致。
            EXPECT_EQ(Prism::Executor::IoContextOwner::Find(Exec).get(), Owner.get());
            EXPECT_EQ(Prism::Executor::IoContextOwner::Storage(Exec).get(), Store.get());
        }
    }

    TEST(LifecyclePropertyTest, ActTransHealthyFinalizeZeroCloseStoreWritesAndDestructorSafety)
    {
        // Wave 13 属性回归：健康 Finalize 不向 CloseStore 登记，未 Finalize 析构仍安全托管并退休。
        auto Store = std::make_shared<Prism::Executor::CloseStore>();
        auto Owner = Prism::Executor::IoContextOwner::Create(Store);
        const Net::any_io_executor Exec = Prism::Executor::MakeStrand(Owner->Io.get_executor());
        Prism::Testing::RunCoro(Owner->Io,
            [&]() -> Net::awaitable<void>
            {
                const auto EpochBefore = Store->ProgressEpoch();
                {
                    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Exec);
                    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
                    auto Domain = Prism::Runtime::TransportDomain::Create(Server->Executor(), Server->Activity());
                    EXPECT_TRUE(Domain.has_value());
                    Prism::Runtime::ActTrans Active;
                    auto View = Active.StoreInbound(Server, *Domain);
                    EXPECT_TRUE(View.has_value());
                    // 健康路径 StoreInbound 不向 CloseStore 预登记。
                    EXPECT_EQ(Store->Pending(), 0U);
                    EXPECT_EQ(Store->ProgressEpoch(), EpochBefore);
                    if (View)
                        View->reset();
                    // 模拟 RelaySession 提前完成载体关闭后的同步快路径退休：零 CloseStore 写入。
                    EXPECT_TRUE(Server->Close().has_value());
                    EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
                    const auto EpochPreFinalize = Store->ProgressEpoch();
                    const auto Fin = co_await Active.Finalize();
                    EXPECT_TRUE(Fin.has_value());
                    EXPECT_TRUE(Active.IsRetired());
                    EXPECT_EQ(Store->Pending(), 0U);
                    EXPECT_EQ(Store->ProgressEpoch(), EpochPreFinalize);
                }
                EXPECT_EQ(Store->Pending(), 0U);
            });
    }

    TEST(LifecyclePropertyTest, MultiThreadedGlobalNewAndAlignedNewCrossThreadIntegrity)
    {
        // Wave 7/12 属性回归：多线程随机尺寸与过对齐 new/delete 及跨线程释放零损坏、零崩溃。
        constexpr int ThreadCount = 8;
        constexpr int PerThread = 2500;
        struct Block final
        {
            void* Ptr{nullptr};
            std::size_t Size{0};
            std::size_t Align{0};
            std::uint8_t Tag{0};
        };
        std::vector<std::vector<Block>> Handoff(ThreadCount);
        std::atomic<int> Corruptions{0};
        std::vector<std::thread> Producers;
        for (int T = 0; T < ThreadCount; ++T)
        {
            Producers.emplace_back(
                [&, T]()
                {
                    std::mt19937_64 Rng(0xA110C000ULL + static_cast<std::uint64_t>(T));
                    Handoff[static_cast<std::size_t>(T)].reserve(PerThread);
                    for (int I = 0; I < PerThread; ++I)
                    {
                        const auto Size = static_cast<std::size_t>(1U + (Rng() % 6144U));
                        const auto Tag = static_cast<std::uint8_t>((T * 31 + I) & 0xFF);
                        const bool OverAligned = (I % 4) == 0;
                        const std::size_t Align = OverAligned ? ((I % 8 == 0) ? 128U : 64U) : 0U;
                        void* P = OverAligned ? ::operator new(Size, std::align_val_t{Align})
                                              : ::operator new(Size);
                        if (OverAligned && (reinterpret_cast<std::uintptr_t>(P) % Align) != 0U)
                            Corruptions.fetch_add(1, std::memory_order_relaxed);
                        auto* Bytes = static_cast<std::uint8_t*>(P);
                        Bytes[0] = Tag;
                        if (Size > 1U)
                            Bytes[Size - 1U] = static_cast<std::uint8_t>(Tag ^ 0x5AU);
                        Handoff[static_cast<std::size_t>(T)].push_back({P, Size, Align, Tag});
                    }
                });
        }
        for (auto& W : Producers)
            W.join();
        // 由不同线程校验并释放，覆盖跨线程 RemoteFree 路径。
        std::vector<std::thread> Consumers;
        for (int T = 0; T < ThreadCount; ++T)
        {
            Consumers.emplace_back(
                [&, T]()
                {
                    const auto Src = static_cast<std::size_t>((T + 1) % ThreadCount);
                    for (const auto& B : Handoff[Src])
                    {
                        const auto* Bytes = static_cast<const std::uint8_t*>(B.Ptr);
                        if (Bytes[0] != B.Tag ||
                            (B.Size > 1U &&
                                Bytes[B.Size - 1U] != static_cast<std::uint8_t>(B.Tag ^ 0x5AU)))
                            Corruptions.fetch_add(1, std::memory_order_relaxed);
                        if (B.Align != 0U)
                            ::operator delete(B.Ptr, std::align_val_t{B.Align});
                        else
                            ::operator delete(B.Ptr);
                    }
                });
        }
        for (auto& W : Consumers)
            W.join();
        EXPECT_EQ(Corruptions.load(), 0);
    }

    TEST(LifecyclePropertyTest, QuicLifeRetriesTransientDrainAndReleasesOnce)
    {
        class RetryableQuicLife final : public Prism::Protocols::QuicLife
        {
        public:
            RetryableQuicLife(Prism::Protocols::QuicPrep Input, std::atomic<int>& CloseCountValue,
                std::atomic<int>& DrainCountValue)
                : Prism::Protocols::QuicLife(std::move(Input)), CloseCount_(CloseCountValue),
                  DrainCount_(DrainCountValue)
            {
            }

            auto CloseProtocol()
                -> void override
            {
                CloseCount_.fetch_add(1, std::memory_order_acq_rel);
            }

            [[nodiscard]] auto DrainProtocol()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
            {
                const int Attempt = DrainCount_.fetch_add(1, std::memory_order_acq_rel) + 1;
                if (Attempt == 1)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                }
                co_return std::expected<void, Prism::Fault::Failure>{};
            }

        private:
            std::atomic<int>& CloseCount_;
            std::atomic<int>& DrainCount_;
        };

        auto Owner = Prism::Executor::IoContextOwner::Create();
        auto State = std::make_shared<Prism::Protocols::QuicState>(Owner->Io.get_executor());
        std::atomic<int> CloseCount{0};
        std::atomic<int> DrainCount{0};
        std::atomic<int> ObserverCount{0};

        Prism::Protocols::QuicPrep Prep{};
        Prep.Listener.Executor = Owner->Io.get_executor();
        Prep.Listener.ProtocolExecutor = Owner->Io.get_executor();
        Prep.Request.OnClosed = [&]() { ObserverCount.fetch_add(1, std::memory_order_acq_rel); };
        Prep.Lifetime = State;

        auto Life = std::make_shared<RetryableQuicLife>(std::move(Prep), CloseCount, DrainCount);
        ASSERT_TRUE(State->Track(Life));

        auto RunDrain = [&](std::expected<void, Prism::Fault::Failure>& Out)
        {
            Owner->Io.restart();
            Prism::Testing::RunCoro(Owner->Io,
                [&]() -> Net::awaitable<void>
                {
                    Out = co_await Life->Drain();
                    co_return;
                }());
        };

        std::expected<void, Prism::Fault::Failure> FirstDrain;
        RunDrain(FirstDrain);
        ASSERT_FALSE(FirstDrain.has_value());
        EXPECT_EQ(FirstDrain.error().Code, Prism::Fault::Code::WouldBlock);
        EXPECT_EQ(ObserverCount.load(), 0);
        EXPECT_FALSE(State->PendingCloseFailure().has_value());

        std::expected<void, Prism::Fault::Failure> SecondDrain;
        RunDrain(SecondDrain);
        ASSERT_TRUE(SecondDrain.has_value());
        EXPECT_EQ(ObserverCount.load(), 1);
        EXPECT_EQ(DrainCount.load(), 2);

        std::expected<void, Prism::Fault::Failure> ThirdDrain;
        RunDrain(ThirdDrain);
        ASSERT_TRUE(ThirdDrain.has_value());
        EXPECT_EQ(ObserverCount.load(), 1);

        Life.reset();
        State->Close();
        Owner->Io.restart();
        Prism::Testing::RunCoro(Owner->Io,
            []() -> Net::awaitable<void> { co_return; }());
    }
} // namespace
