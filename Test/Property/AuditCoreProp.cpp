/**
 * @file AuditCoreProp.cpp
 * @brief 支柱 1-3 与配置/文档修复项的深度回归属性测试。
 */
#include <Prism/Application/AccountIds.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>
#include <Prism/Application/Commands/Control/FileTransaction.hpp>
#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Application/Configuration/Check/Valid.hpp>
#include <Prism/Application/Configuration/Parser.hpp>
#include <Prism/Application/RestartPolicy.hpp>
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Infra/Crypto/PasswordHash.hpp>
#include <Prism/Infra/Executor/TimeoutWheel.hpp>
#include <Prism/Infra/Lifecycle/CancelTree.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Resource/Executor.hpp>
#include <Prism/Infra/Sqlite.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Infra/Text/Redaction.hpp>
#include <Prism/Network/AddressPolicy.hpp>
#include <Prism/Network/Dns/Rules.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;

    /** @brief 自动创建并在析构时递归清理的唯一临时测试目录。 */
    class TempDirGuard final
    {
    public:
        explicit TempDirGuard(const std::string_view Prefix)
        {
            static std::atomic<std::uint64_t> Sequence{0U};
            const auto Stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            const auto Serial = Sequence.fetch_add(1U, std::memory_order_relaxed);
            Path_ = std::filesystem::temp_directory_path() /
                (std::string(Prefix) + "-" + std::to_string(Stamp) + "-" + std::to_string(Serial));
            std::filesystem::create_directories(Path_);
        }

        ~TempDirGuard() noexcept
        {
            std::error_code Error;
            std::filesystem::remove_all(Path_, Error);
        }

        TempDirGuard(const TempDirGuard&) = delete;

        auto operator=(const TempDirGuard&) -> TempDirGuard& = delete;

        [[nodiscard]] auto Path() const noexcept
            -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        std::filesystem::path Path_;
    };

    /** @brief 从当前目录向上定位仓库内的相对文件。 */
    [[nodiscard]] auto LocateRepoFile(const std::string_view RelativePath)
        -> std::filesystem::path
    {
        auto Current = std::filesystem::current_path();
        for (int Depth = 0; Depth < 6; ++Depth)
        {
            const auto Candidate = Current / RelativePath;
            std::error_code Error;
            if (std::filesystem::is_regular_file(Candidate, Error))
            {
                return Candidate;
            }
            if (!Current.has_parent_path() || Current.parent_path() == Current)
            {
                break;
            }
            Current = Current.parent_path();
        }
        return std::filesystem::path(RelativePath);
    }

    /** @brief 在单线程 io_context 上驱动协程完成并取回结果。 */
    template <typename Awaitable>
    auto RunCoro(Net::io_context& Io, Awaitable Coro)
    {
        Io.restart();
        auto Future = Net::co_spawn(Io, std::move(Coro), Net::use_future);
        Io.run();
        return Future.get();
    }

    /** @brief 粗粒度超时轮测试目标，支持在回调中重入注销自身。 */
    struct WheelTarget final
    {
        std::atomic<bool> Finished{false};
        std::size_t WheelSlot{Prism::Executor::InvalidWheelSlot};
        std::atomic<std::uint32_t> Hits{0U};
        std::function<void()> Action{};
    };

    struct WheelPolicy final
    {
        static auto OnTimeout(WheelTarget& Target)
            -> void
        {
            Target.Hits.fetch_add(1U, std::memory_order_relaxed);
            if (Target.Action)
            {
                Target.Action();
            }
        }
    };

    using TestWheelReg = Prism::Executor::CoarseTimeoutRegistration<WheelTarget, WheelPolicy, 20>;

    /** @brief 在收到父取消时同步脱离兄弟节点的测试观察者。 */
    class DetachSiblingObserver final : public Prism::Lifecycle::CancellationObserver
    {
    public:
        DetachSiblingObserver(std::shared_ptr<Prism::Lifecycle::CancelTree>& Sibling,
            std::atomic<std::uint32_t>& Counter) noexcept
            : Sibling_(Sibling), Counter_(Counter)
        {
        }

        auto OnCancellation()
            -> void override
        {
            Counter_.fetch_add(1U, std::memory_order_relaxed);
            if (Sibling_)
            {
                Sibling_->Detach();
                Sibling_.reset();
            }
        }

    private:
        std::shared_ptr<Prism::Lifecycle::CancelTree>& Sibling_;
        std::atomic<std::uint32_t>& Counter_;
    };

    /** @brief 计数型取消观察者。 */
    class CountingObserver final : public Prism::Lifecycle::CancellationObserver
    {
    public:
        explicit CountingObserver(std::atomic<std::uint32_t>& Counter) noexcept : Counter_(Counter) {}

        auto OnCancellation()
            -> void override
        {
            Counter_.fetch_add(1U, std::memory_order_relaxed);
        }

    private:
        std::atomic<std::uint32_t>& Counter_;
    };

    /** @brief 读取文件全部文本内容。 */
    [[nodiscard]] auto ReadAllText(const std::filesystem::path& FilePath)
        -> std::string
    {
        std::ifstream Input(FilePath, std::ios::binary);
        std::ostringstream Buffer;
        Buffer << Input.rdbuf();
        return Buffer.str();
    }

    /** @brief 用于验证 Storage::Executor 析构不在存储工作线程执行自 Join 的令牌。 */
    struct ExecutorWorkToken final
    {
        std::shared_ptr<Prism::Resource::Storage::Executor> KeepAlive;
        std::thread::id* DestroyedOn{nullptr};

        ~ExecutorWorkToken() noexcept
        {
            if (DestroyedOn && KeepAlive)
            {
                *DestroyedOn = std::this_thread::get_id();
            }
        }
    };

    /** @brief 在调用线程协程内把最后一份 Executor 引用移交给工作闭包执行。 */
    [[nodiscard]] auto RunExecutorSelfJoinCheck(std::shared_ptr<Prism::Resource::Storage::Executor>& Domain,
        std::thread::id& WorkThread, std::thread::id& DestroyThread)
        -> Net::awaitable<std::expected<int, Prism::Fault::Failure>>
    {
        auto Token = std::make_shared<ExecutorWorkToken>(ExecutorWorkToken{Domain, &DestroyThread});
        Domain.reset();
        co_return co_await Token->KeepAlive->Execute(
            [Token, &WorkThread]() -> std::expected<int, Prism::Fault::Failure>
            {
                WorkThread = std::this_thread::get_id();
                return 42;
            });
    }

    /** @brief 在存储线程校验空 string_view 绑定为空文本而非 SQLITE_NULL。 */
    [[nodiscard]] auto ProbeEmptyTextBinding(const std::shared_ptr<Prism::Application::Storage::StoreRun>& Store)
        -> std::expected<std::string, Prism::Fault::Failure>
    {
        Store->Ledger().Execute("CREATE TABLE IF NOT EXISTS empty_text_probe (val TEXT NOT NULL);");
        auto Insert = Store->Ledger().Prepare(
            "INSERT INTO empty_text_probe (val) VALUES (?1);");
        const std::string_view NullDataEmpty{};
        Insert.Text(1, NullDataEmpty);
        EXPECT_FALSE(Insert.Step());
        auto Query = Store->Ledger().Prepare(
            "SELECT typeof(val), length(val) FROM empty_text_probe;");
        EXPECT_TRUE(Query.Step());
        return Query.String(0) + ":" + std::to_string(Query.Signed(1));
    }

    /** @brief 单次空操作追踪协程，在执行域上完成并递增计数。 */
    [[nodiscard]] auto RunTrackedNoop(Net::io_context& Io, std::atomic<std::uint32_t>& Completed)
        -> Net::awaitable<void>
    {
        co_await Net::post(Io.get_executor(), Net::use_awaitable);
        Completed.fetch_add(1U, std::memory_order_relaxed);
    }

    /** @brief 并发向 TaskRegistry 提交一批异步追踪任务。 */
    auto SpawnTrackedBatch(const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Registry,
        Net::io_context& Io, std::atomic<std::uint32_t>& Completed)
        -> void
    {
        for (std::size_t Index = 0U; Index < 64U; ++Index)
        {
            Prism::Lifecycle::TaskRequest Request;
            auto Handle = Registry->SpawnTracked(std::move(Request), RunTrackedNoop(Io, Completed));
            EXPECT_TRUE(Handle.has_value());
        }
    }

    TEST(AuditCorePropertyTest, StorageExecutorNeverSelfJoinsWhenWorkHoldsOwner)
    {
        Net::io_context Io;
        auto Domain = std::make_shared<Prism::Resource::Storage::Executor>();
        const auto CallerThread = std::this_thread::get_id();
        std::thread::id WorkThread{};
        std::thread::id DestroyThread{};

        auto Result = RunCoro(Io, RunExecutorSelfJoinCheck(Domain, WorkThread, DestroyThread));
        ASSERT_TRUE(Result.has_value());
        EXPECT_EQ(*Result, 42);
        EXPECT_NE(WorkThread, CallerThread);
        EXPECT_EQ(DestroyThread, CallerThread);
    }

    TEST(AuditCorePropertyTest, StorageStoreRunEmptyStringBindingAndMaintain)
    {
        TempDirGuard Dir("prism-store-audit");
        Net::io_context Io;
        auto Opened = RunCoro(Io, Prism::Application::Storage::StoreRun::Open({Dir.Path(), "inc-1"}));
        ASSERT_TRUE(Opened.has_value());
        auto Store = std::move(*Opened);

        auto Bound = RunCoro(Io, Store->Domain()->Execute([Store]() { return ProbeEmptyTextBinding(Store); }));
        ASSERT_TRUE(Bound.has_value());
        EXPECT_EQ(*Bound, "text:0");

        const auto Maintained = RunCoro(Io, Store->Maintain(9999999999999LL, 64U));
        ASSERT_TRUE(Maintained.has_value());

        const auto Closed = RunCoro(Io, Store->Shutdown());
        ASSERT_TRUE(Closed.has_value());
        Store->Join();
    }

    TEST(AuditCorePropertyTest, AccountIdentityPreparationRollbackUnlocksImmediateRetry)
    {
        auto Registry = std::make_shared<Prism::Application::AccountIdRegistry>();
        auto First = Registry->BeginPreparation();
        ASSERT_TRUE(First.has_value());
        const auto FirstId = (*First)->Account("alice");
        ASSERT_TRUE(FirstId.has_value());
        const auto FirstScope = (*First)->Scope("protocol-socks5");
        ASSERT_TRUE(FirstScope.has_value());

        // 显式 Rollback 须在准备对象尚未析构前立即释放独占锁并回滚候选计数。
        (*First)->Rollback();
        (*First)->Rollback();

        auto Second = Registry->BeginPreparation();
        ASSERT_TRUE(Second.has_value());
        const auto SecondId = (*Second)->Account("alice");
        ASSERT_TRUE(SecondId.has_value());
        EXPECT_EQ(*SecondId, *FirstId);
        ASSERT_TRUE((*Second)->StageCommit().has_value());
        ASSERT_TRUE((*Second)->Commit().has_value());
    }

    TEST(AuditCorePropertyTest, IngressGuardNormalizesEntireIpv4LoopbackSlash8)
    {
        Prism::Foundation::IngressGuardConfig GuardConfig;
        GuardConfig.AuthFailureThreshold = 2U;
        GuardConfig.AuthBanDuration = std::chrono::seconds{60};
        const auto Guard = Prism::Foundation::IngressGuard::Create(GuardConfig);
        const auto LoopbackA = Net::ip::make_address("127.0.0.1");
        const auto LoopbackB = Net::ip::make_address("127.42.99.7");
        const auto MappedLoopback = Net::ip::make_address("::ffff:127.200.1.2");
        const auto PublicPeer = Net::ip::make_address("198.51.100.10");

        EXPECT_FALSE(Guard->RecordFailure(LoopbackA));
        EXPECT_TRUE(Guard->RecordFailure(LoopbackB));
        EXPECT_TRUE(Guard->IsBanned(LoopbackA));
        EXPECT_TRUE(Guard->IsBanned(LoopbackB));
        EXPECT_TRUE(Guard->IsBanned(MappedLoopback));
        EXPECT_FALSE(Guard->IsBanned(PublicPeer));
    }

    TEST(AuditCorePropertyTest, AdminSessionStoreLoginAsyncOffloadsScrypt)
    {
        const auto Verifier = Prism::Crypto::MakePasswordVerifier(
            "ValidAdminPass#2026!", Prism::Crypto::ScryptParams{16384ULL, 8ULL, 1ULL});
        ASSERT_TRUE(Verifier.has_value());
        Prism::Operations::SessionStore Store(Prism::Operations::SessionStore::Options{*Verifier});
        const auto PeerOk = Net::ip::make_address("127.0.0.1");
        const auto PeerFail = Net::ip::make_address("198.51.100.20");

        Net::io_context Io;
        const auto Right = RunCoro(Io, Store.LoginAsync("ValidAdminPass#2026!", PeerOk));
        EXPECT_EQ(Right.Status, Prism::Operations::LoginStatus::Ok);
        EXPECT_EQ(Right.SessionToken.size(), 64U);
        EXPECT_TRUE(Store.Authenticate(Right.SessionToken, PeerOk).has_value());

        const auto Wrong = RunCoro(Io, Store.LoginAsync("WrongAdminPass#2026!", PeerFail));
        EXPECT_EQ(Wrong.Status, Prism::Operations::LoginStatus::Unauthorized);
        const auto RateLimited = RunCoro(Io, Store.LoginAsync("ValidAdminPass#2026!", PeerFail));
        EXPECT_EQ(RateLimited.Status, Prism::Operations::LoginStatus::RateLimited);
    }

    TEST(AuditCorePropertyTest, CoarseTimeoutWheelServiceRaiiAndReentrantUnregister)
    {
        auto TargetA = std::make_shared<WheelTarget>();
        auto TargetB = std::make_shared<WheelTarget>();
        auto TargetC = std::make_shared<WheelTarget>();
        {
            Net::io_context Io;
            const auto Soon = std::chrono::steady_clock::now() + std::chrono::milliseconds{25};
            {
                auto GuardA = Prism::Executor::RegisterCoarseTimeout<WheelTarget, WheelPolicy, 20>(
                    Io.get_executor(), Soon, TargetA);
                EXPECT_TRUE(GuardA.Active());
            }
            TestWheelReg GuardB;
            TargetB->Action = [&GuardB]() { GuardB.Reset(); };
            GuardB = Prism::Executor::RegisterCoarseTimeout<WheelTarget, WheelPolicy, 20>(
                Io.get_executor(), Soon, TargetB);
            auto GuardC = Prism::Executor::RegisterCoarseTimeout<WheelTarget, WheelPolicy, 20>(
                Io.get_executor(), std::chrono::steady_clock::now() + std::chrono::seconds{30}, TargetC);

            Net::steady_timer Stopper(Io, std::chrono::milliseconds{90});
            Stopper.async_wait([&Io](const boost::system::error_code&) { Io.stop(); });
            Io.run();
            EXPECT_EQ(TargetA->Hits.load(), 0U);
            EXPECT_EQ(TargetB->Hits.load(), 1U);
            EXPECT_FALSE(GuardB.Active());
            EXPECT_TRUE(GuardC.Active());
            GuardC.Reset();
        }
        EXPECT_EQ(TargetC->Hits.load(), 0U);
    }

    TEST(AuditCorePropertyTest, TaskRegistryConcurrentSpawnAndDrainStress)
    {
        Net::io_context Io;
        auto Registry = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        std::atomic<std::uint32_t> Completed{0U};
        constexpr std::size_t TaskCount = 128U;

        std::thread ProducerA([&]() { SpawnTrackedBatch(Registry, Io, Completed); });
        std::thread ProducerB([&]() { SpawnTrackedBatch(Registry, Io, Completed); });
        ProducerA.join();
        ProducerB.join();

        const auto Drained = RunCoro(Io, Registry->Drain());
        EXPECT_TRUE(Drained.has_value());
        EXPECT_EQ(Completed.load(), TaskCount);
    }

    TEST(AuditCorePropertyTest, CancelTreeSynchronousSiblingDetachInsideEmit)
    {
        Net::io_context Io;
        auto Root = std::make_shared<Prism::Lifecycle::CancelTree>(Io.get_executor());
        auto Child1 = Root->CreateChild();
        auto Child2 = Root->CreateChild();
        auto Child3 = Root->CreateChild();
        std::atomic<std::uint32_t> Hits{0U};

        auto Observer1 = std::make_shared<DetachSiblingObserver>(Child2, Hits);
        auto Observer2 = std::make_shared<CountingObserver>(Hits);
        auto Observer3 = std::make_shared<CountingObserver>(Hits);
        Child1->Observe(Observer1);
        Child2->Observe(Observer2);
        Child3->Observe(Observer3);

        Io.run();
        Io.restart();
        EXPECT_TRUE(Root->Cancel());
        Io.run();
        EXPECT_GE(Hits.load(), 2U);
        EXPECT_TRUE(Child1->IsCancelled());
        EXPECT_TRUE(Child3->IsCancelled());
    }

    TEST(AuditCorePropertyTest, AddressPolicyAndDnsRulesBlockRfc6890TransitionAddresses)
    {
        const std::array<std::string_view, 10> Blocked = {
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "::ffff:0:127.0.0.1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "::ffff:127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
        };
        Prism::Network::Dns::RulesOptions RulesConfig;
        RulesConfig.BlockNonPublic = true;
        Prism::Network::Dns::RulesEngine Rules(std::move(RulesConfig));
        for (const auto Text : Blocked)
        {
            const auto Address = Net::ip::make_address(Text);
            EXPECT_FALSE(Prism::Network::IsPublicAddress(Address)) << Text;
            EXPECT_TRUE(Rules.IsBlacklisted(Address)) << Text;
        }
        const auto PublicV4 = Net::ip::make_address("1.1.1.1");
        const auto PublicV6 = Net::ip::make_address("2606:4700:4700::1111");
        EXPECT_TRUE(Prism::Network::IsPublicAddress(PublicV4));
        EXPECT_TRUE(Prism::Network::IsPublicAddress(PublicV6));
        EXPECT_FALSE(Rules.IsBlacklisted(PublicV4));
        EXPECT_FALSE(Rules.IsBlacklisted(PublicV6));
    }

    TEST(AuditCorePropertyTest, RedactionCoversExtendedHeadersAndAllAuthSchemes)
    {
        const std::string Sample =
            "Proxy-Authorization: Basic dXNlcjpwYXNz, Authorization: Digest secret_digest, "
            "X-Api-Key: sk_live_98765, Set-Cookie: session=topsecret, X-Auth-Token: tok_abc123";
        const auto Redacted = Prism::Text::RedactSensitiveText(Sample);
        EXPECT_EQ(Redacted.find("dXNlcjpwYXNz"), std::string::npos);
        EXPECT_EQ(Redacted.find("secret_digest"), std::string::npos);
        EXPECT_EQ(Redacted.find("sk_live_98765"), std::string::npos);
        EXPECT_EQ(Redacted.find("topsecret"), std::string::npos);
        EXPECT_EQ(Redacted.find("tok_abc123"), std::string::npos);
        EXPECT_NE(Redacted.find("Basic <redacted>"), std::string::npos);
        EXPECT_NE(Redacted.find("Digest <redacted>"), std::string::npos);
    }

    TEST(AuditCorePropertyTest, FileTxnAtomicReplaceRollbackAndCommit)
    {
        using Prism::Application::OperationsConfigurationPersistence::FileTxn;
        TempDirGuard Dir("prism-filetxn-audit");
        const auto ConfigPath = Dir.Path() / "Prism.json";
        {
            std::ofstream Output(ConfigPath, std::ios::binary);
            Output << "{\"v\":1}";
        }
        auto Txn = FileTxn::Replace(ConfigPath, "{\"v\":2}", 7U);
        ASSERT_TRUE(Txn.has_value());
        EXPECT_EQ(ReadAllText(ConfigPath), "{\"v\":2}");
        ASSERT_TRUE(Txn->Rollback().has_value());
        EXPECT_EQ(ReadAllText(ConfigPath), "{\"v\":1}");

        auto Committed = FileTxn::Replace(ConfigPath, "{\"v\":3}", 8U);
        ASSERT_TRUE(Committed.has_value());
        Committed->Commit();
        EXPECT_EQ(ReadAllText(ConfigPath), "{\"v\":3}");
    }

    TEST(AuditCorePropertyTest, RestartPolicyDnsValidationMatrixJsonAndTrustTunnelCatalog)
    {
        const auto MatrixPath = LocateRepoFile("Docs/Tutorial/Examples/Matrix.json");
        auto Prepared = Configuration::ConfigParser::PrepareFile(Configuration::LoadRequest{MatrixPath, {}});
        ASSERT_TRUE(Prepared.has_value()) << Prepared.error().Path << ": " << Prepared.error().Message;

        const auto Base = Prepared->Configuration();
        auto Modified = Base;
        Modified.Logging.Directory = "other-logs";
        Modified.Logging.FileName = "other.log";
        const auto RestartFields = Prism::Application::Reload::RestartPolicy::RestartRequiredFields(
            {Base, Modified});
        EXPECT_NE(std::find(RestartFields.begin(), RestartFields.end(), "Logging.Directory"),
            RestartFields.end());
        EXPECT_NE(std::find(RestartFields.begin(), RestartFields.end(), "Logging.FileName"),
            RestartFields.end());

        const std::array<std::string_view, 5> BadDns = {
            "1.1.1.1\r\n",
            "ftp://1.1.1.1",
            "[::1]:99999",
            "1.1.1.1:0",
            "udp://1.1.1.1/path",
        };
        for (const auto Entry : BadDns)
        {
            auto Candidate = Base;
            Candidate.Dns.Servers = {std::string(Entry)};
            const auto Validated = Configuration::ConfigValidator::Validate(
                Configuration::ValidationRequest{Candidate, {.CheckSecrets = false, .CheckCapabilities = false}});
            EXPECT_FALSE(Validated.has_value()) << Entry;
        }

        const auto TrustTunnel = Prism::Composition::Protocol::ProtocolCatalog::Find(
            Prism::Contract::ProtocolType::TrustTunnel);
        ASSERT_TRUE(TrustTunnel.has_value());
        EXPECT_FALSE(TrustTunnel->Provides.Contains(Prism::Composition::Builtin::Capability::Datagram));
    }

} // namespace
