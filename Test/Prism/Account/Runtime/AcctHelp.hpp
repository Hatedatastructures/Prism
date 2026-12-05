/** @file AcctHelp.hpp
 * @brief 账户模块既有场景的真实冷材料/发布/编译view夹具，不伪造运行账本。
 */
#pragma once
#include <gtest/gtest.h>
#include <Prism/Account/Account.hpp>
#include <Prism/Contract/Account/AdmitAuth.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <type_traits>
#include <utility>

namespace
{
    using Prism::Account::AccountStore;
    using Prism::Account::AccountDefinition;
    using Prism::Account::AcctBind;
    using Prism::Account::AcctMat;
    using Prism::Account::PolicyVer;
    using Prism::Account::PolicySnapshot;
    using Prism::Account::Credential;
    using Prism::Account::CredentialKind;
    using Prism::Account::CredentialView;
    using Prism::Account::RateGate;
    using Prism::Account::RatePolicy;
    using Prism::Account::RateRequest;
    using Prism::Account::StrictGlobalRatePolicy;
    using Prism::Account::WorkerShardedRatePolicy;
    /** @brief 测试材料与凭据视图使用的凭据域。 */
    constexpr Prism::Account::CredScope TestScope{1U};

    /** @brief 只隔离账户账本用例的显式 authority；运行时集成覆盖使用真实 Publication。 */
    class TestAccountAdmissionAuthority final
        : public Prism::Contract::AdmitAuth,
          public Prism::Contract::AccountAdmissionLeaseOwner,
          public std::enable_shared_from_this<TestAccountAdmissionAuthority>
    {
        /** @brief 账户测试使用的准入快照类型。 */
        using Snapshot = Prism::Contract::AccountAdmissionSnapshot;
        /** @brief 共享持有的只读准入快照类型。 */
        using SnapshotPin = Prism::Contract::AdmitAuth::SnapshotPin;
        /** @brief 测试准入状态操作的结果类型。 */
        using Result = std::expected<void, Prism::Fault::Failure>;

    public:
        /** @brief 创建成员和撤销列表均为空且未关闭的测试快照。 */
        TestAccountAdmissionAuthority()
            : State_(std::make_shared<const Snapshot>(std::vector<Prism::AccountId>{},
                                                      std::vector<Prism::AccountId>{}, false))
        {
        }

        /**
         * @brief 读取当前测试准入快照。
         * @return 共享持有的只读快照。
         */
        [[nodiscard]] auto Load() const noexcept
            -> SnapshotPin override
        {
            return State_.load(std::memory_order_acquire);
        }

        /**
         * @brief 为未撤销账户取得测试准入预约。
         * @param Id 待检查的账户标识。
         * @return 成功返回持有预约的许可；零标识或门不可用返回 WouldBlock，
         *         已撤销返回 Forbidden，获取共享 owner 失败返回 ResourceUnavailable。
         * @note 此局部夹具不检查成员集合；许可提交或销毁时归还预约。
         */
        [[nodiscard]] auto BeginAdmission(const Prism::AccountId Id) noexcept
            -> std::expected<Prism::Contract::AccountAdmissionPermit, Prism::Fault::Failure> override
        {
            if (!Id || !TryBeginReader())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            const auto SnapshotValue = Load();
            if (SnapshotValue->IsRevoked(Id))
            {
                ReleaseAccountAdmission();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
            }
            try
            {
                return Prism::Contract::AccountAdmissionPermit{
                    std::static_pointer_cast<Prism::Contract::AccountAdmissionLeaseOwner>(
                        shared_from_this())};
            }
            catch (...)
            {
                ReleaseAccountAdmission();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }

        /**
         * @brief 独占发布测试账户撤销列表。
         * @param Ids 调用期间借用的账户标识范围。
         * @return 成功表示已发布；门占用返回 WouldBlock，零标识返回 InvalidArgument，
         *         撤销数超限或创建快照异常返回 ResourceUnavailable。
         */
        [[nodiscard]] auto RevokeAccounts(const std::span<const Prism::AccountId> Ids) noexcept
            -> Result override
        {
            if (!TryBeginWriter())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            auto ResultValue = RevokeWhileExclusive(Ids);
            EndWriter();
            return ResultValue;
        }

        /**
         * @brief 保留局部夹具的空关闭操作。
         * @return 始终返回成功，不关闭账户准入。
         */
        [[nodiscard]] auto CloseAllAccounts() noexcept
            -> Result override
        {
            return {};
        }

        /** @brief 归还一个已取得的测试准入预约。 */
        auto ReleaseAccountAdmission() noexcept
            -> void override
        {
            Gate_.fetch_sub(1U, std::memory_order_release);
        }

    private:
        /**
         * @brief 尝试增加准入预约计数。
         * @return 没有写入者且计数未满并成功增加时返回 true，否则返回 false。
         */
        [[nodiscard]] auto TryBeginReader() noexcept
            -> bool
        {
            auto Current = Gate_.load(std::memory_order_acquire);
            while ((Current & WriterBit) == 0U && Current != WriterBit - 1U)
            {
                if (Gate_.compare_exchange_weak(Current, Current + 1U, std::memory_order_acq_rel,
                                                std::memory_order_acquire))
                {
                    return true;
                }
            }
            return false;
        }

        /**
         * @brief 在无预约且无写入者时尝试取得发布权。
         * @return 成功取得时返回 true，否则返回 false。
         */
        [[nodiscard]] auto TryBeginWriter() noexcept
            -> bool
        {
            std::uint64_t Expected = 0U;
            return Gate_.compare_exchange_strong(Expected, WriterBit, std::memory_order_acq_rel,
                                                 std::memory_order_acquire);
        }

        /** @brief 释放已取得的测试发布权。 */
        auto EndWriter() noexcept
            -> void
        {
            Gate_.store(0U, std::memory_order_release);
        }

        /**
         * @brief 在发布权保护下去重并发布撤销标识。
         * @param Ids 调用期间借用的账户标识范围。
         * @return 成功时返回成功；零标识、撤销数超限或异常时返回对应错误。
         * @note 调用者须先取得发布权，并在返回后释放。
         */
        [[nodiscard]] auto RevokeWhileExclusive(const std::span<const Prism::AccountId> Ids) noexcept
            -> Result
        {
            try
            {
                const auto Current = State_.load(std::memory_order_acquire);
                auto Revoked = Current->Revoked;
                for (const auto Id : Ids)
                {
                    if (!Id)
                    {
                        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                    }
                    Revoked.push_back(Id);
                }
                std::sort(Revoked.begin(), Revoked.end());
                Revoked.erase(std::unique(Revoked.begin(), Revoked.end()), Revoked.end());
                if (Revoked.size() > Snapshot::MaxRevocations)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
                State_.store(std::make_shared<const Snapshot>(Current->Members, std::move(Revoked), false),
                             std::memory_order_release);
                return {};
            }
            catch (...)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }

        /** @brief 测试门中表示发布者的最高位。 */
        inline static constexpr std::uint64_t WriterBit{std::uint64_t{1U} << 63U};
        /** @brief 最高位表示发布者，其余位记录准入预约数。 */
        std::atomic<std::uint64_t> Gate_{0U};
        /** @brief 当前发布的不可变测试快照。 */
        std::atomic<std::shared_ptr<const Snapshot>> State_;
    };

    /**
     * @brief 获取当前 GoogleTest 用例的独立测试 authority，避免跨用例共享撤销记录。
     * @return 用例身份变化或尚无实例时新建，否则返回已有共享对象。
     * @note 静态状态须串行访问；非测试上下文无法区分不同调用。
     */
    inline auto TestAuthorityForCase()
        -> std::shared_ptr<TestAccountAdmissionAuthority>
    {
        static const testing::TestInfo* Previous{};
        static std::shared_ptr<TestAccountAdmissionAuthority> Authority;
        const auto* Current = testing::UnitTest::GetInstance()->current_test_info();
        if (!Authority || Current != Previous)
        {
            Authority = std::make_shared<TestAccountAdmissionAuthority>();
            Previous = Current;
        }
        return Authority;
    }

    /**
     * @brief 为账户存储关联当前用例的测试准入 authority。
     * @param Store 调用期间借用的账户存储。
     * @throws std::runtime_error 注册表拒绝关联时抛出。
     */
    auto AttachTestAuthority(AccountStore& Store)
        -> void
    {
        const auto Attached = Store.RuntimeRegistry()->AttachAdmissionAuthority(TestAuthorityForCase());
        if (!Attached)
        {
            throw std::runtime_error("test account authority attachment failed");
        }
    }

    /** @brief 原单账户场景的冷输入；不创建runtime或第二份成功事实。 */
    struct AccountInput final
    {
        /** @brief 测试账户的非零标识。 */
        Prism::AccountId AccountId;
        /** @brief 按值持有的测试凭据。 */
        Credential CredentialValue;
        /** @brief 账户测试使用的额度配置。 */
        Prism::Account::QuotaCfg Quota{};
        /** @brief 账户测试使用的速率策略。 */
        RatePolicy Rate{};
    };

    /**
     * @brief 使用测试凭据域构造单账户定义。
     * @param Input 按值接收的标识、凭据及策略。
     * @return 拥有账户材料及策略的定义。
     * @throws std::invalid_argument 账户标识或凭据材料无效时抛出。
     */
    auto MakeDefinition(AccountInput Input)
        -> AccountDefinition
    {
        std::vector<Prism::Account::CredentialMaterial> Credentials;
        Credentials.push_back({TestScope, {}, std::move(Input.CredentialValue)});
        auto Materials = std::make_shared<const AcctMat>(AcctMat::CreateRequest{
            Input.AccountId, "test-account-" + std::to_string(Input.AccountId.Value()),
            std::move(Credentials)});
        return {std::move(Materials), {Input.Quota, Input.Rate}};
    }

    /**
     * @brief 检查失败是否为账户账本的暂时竞争。
     * @param Failure 待检查的领域与原生错误。
     * @return 同时匹配 ResourceUnavailable 和账户 Busy 时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsBusy(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Code == Prism::Fault::Code::ResourceUnavailable &&
            Failure.Native == Prism::Account::MakeFailure(Prism::Account::FailureReason::Busy).Native;
    }

    /**
     * @brief 准备并发布账户定义，只对瞬时 Busy 竞争重试，不改变原输入数量。
     * @param Store 调用期间借用并更新的账户存储。
     * @param Definition 调用期间借用的账户定义。
     * @return 提交成功时返回成功；额度、撤销、冲突或其他非 Busy 失败返回原错误。
     * @note Busy 时让出线程并无次数上限地重试；authority 关联失败会抛异常。
     */
    auto Publish(AccountStore& Store, const AccountDefinition& Definition)
        -> std::expected<void, Prism::Fault::Failure>
    {
        AttachTestAuthority(Store);
        for (;;)
        {
            auto Prepared = Store.PrepareUpsert(Definition);
            if (!Prepared)
            {
                if (IsBusy(Prepared.error()))
                {
                    std::this_thread::yield();
                    continue;
                }
                return std::unexpected(Prepared.error());
            }
            for (;;)
            {
                const auto Result = Store.Commit(*Prepared);
                if (Result || !IsBusy(Result.error()))
                {
                    return Result;
                }
                std::this_thread::yield();
            }
        }
    }

    /**
     * @brief 编译测试凭据域的认证视图。
     * @param Store 调用期间借用的账户存储。
     * @return 成功编译的凭据域视图。
     * @throws std::runtime_error 遇到非 Busy 的编译失败时抛出。
     * @note Busy 时让出线程并无次数上限地重试。
     */
    auto CompileView(AccountStore& Store)
        -> Prism::Account::CredentialIndexView
    {
        for (;;)
        {
            auto Result = Store.CompileScope(TestScope);
            if (Result)
            {
                return std::move(*Result);
            }
            if (!IsBusy(Result.error()))
            {
                throw std::runtime_error("fixture scope compile failed");
            }
            std::this_thread::yield();
        }
    }

    /**
     * @brief 借用账户定义中的首个凭据。
     * @param Definition 非空材料及凭据列表所属的账户定义。
     * @return 首个凭据的视图；使用期间须保持材料及其凭据有效。
     */
    auto CredentialOf(const AccountDefinition& Definition)
        -> CredentialView
    {
        return Definition.Materials->Credentials().front().Credential.View();
    }

    /**
     * @brief 借用账户绑定中的首个凭据。
     * @param Binding 非空绑定，材料及凭据列表须有效且非空。
     * @return 首个凭据的视图；使用期间须保持材料及其凭据有效。
     */
    auto CredentialOf(const std::shared_ptr<const AcctBind>& Binding)
        -> CredentialView
    {
        return Binding->Materials()->Credentials().front().Credential.View();
    }

    /**
     * @brief 枚举测试凭据域并查找匹配的账户绑定。
     * @param Store 调用期间借用的账户存储。
     * @param Credential 调用期间借用的待匹配凭据。
     * @return 最后一个匹配绑定；没有匹配或枚举失败时为空。
     * @note 枚举失败同时记录 GoogleTest 失败；视图编译的非 Busy 错误会抛异常。
     */
    auto FindCredentialAccount(AccountStore& Store, const CredentialView Credential)
        -> std::shared_ptr<const AcctBind>
    {
        const auto View = CompileView(Store);
        std::shared_ptr<const AcctBind> Found;
        const auto Read =
            View.ForEachCredential(Credential.Kind(),
                                   [&Found, Credential](const auto& Binding, const auto& Material)
                                   {
                                       if (Material.Credential.Matches(Credential))
                                       {
                                           Found = Binding;
                                       }
                                   });
        EXPECT_TRUE(Read.has_value());
        return Found;
    }

    /**
     * @brief 使用测试视图尝试认证并取得账户租约。
     * @param View 调用期间借用的凭据域视图。
     * @param Request 按值接收的认证输入；其中借用的身份和凭据须保持有效至返回。
     * @return 成功返回账户租约；非 Busy 的认证或预约失败返回原错误。
     * @note Busy 时让出线程并无次数上限地重试。
     */
    auto Acquire(const Prism::Account::CredentialIndexView& View, Prism::Account::AcquireRequest Request)
        -> Prism::AuthenticationResult
    {
        for (;;)
        {
            auto Result = View.TryAcquire(Request);
            if (Result || !IsBusy(Result.error()))
            {
                return Result;
            }
            std::this_thread::yield();
        }
    }

    /**
     * @brief 尝试消费测试速率额度。
     * @param Rate 调用期间借用的速率门。
     * @param Request 本次消费的速率输入。
     * @return 消费成功返回 true；遇到非 Busy 错误返回 false。
     * @note Busy 时让出线程并无次数上限地重试。
     */
    auto ConsumeRate(const RateGate& Rate, const RateRequest Request)
        -> bool
    {
        for (;;)
        {
            const auto Result = Rate.TryConsume(Request);
            if (Result)
            {
                return true;
            }
            if (!IsBusy(Result.error()))
            {
                return false;
            }
            std::this_thread::yield();
        }
    }

    /**
     * @brief 检查初始策略版本、替换后的版本和运行时租约。
     * @param Version 要用于初始发布的策略版本。
     * @param Id 测试账户的非零标识。
     */
    auto VerifyInitialPolicyGeneration(const PolicyVer Version, const Prism::AccountId Id)
        -> void
    {
        auto Directory =
            std::make_shared<AccountStore>(Prism::Account::StoreOptions{.InitialPolicyVersion = Version});
        auto Original = MakeDefinition(AccountInput{
            .AccountId = Id,
            .CredentialValue = Credential::Password("generation-floor-" + std::to_string(Version.Value())),
            .Quota = {.MaxConnections = 1}});
        ASSERT_TRUE(Publish(*Directory, Original));
        const auto Published = Directory->FindById(Id);
        ASSERT_TRUE(Published);
        EXPECT_EQ(Published->Policy()->Version(), Version);
        ASSERT_TRUE(Published->Runtime());
        EXPECT_EQ(Published->Runtime()->AccountId(), Id);
        ASSERT_TRUE(Published->Policy()->Rate());
        Prism::DirectoryAuthenticator Authenticator(CompileView(*Directory));
        auto Authentication = Authenticator.Authenticate({.Credential = CredentialOf(Published)});
        ASSERT_TRUE(Authentication);
        EXPECT_EQ(Published->Runtime()->ActiveConnections(), 1U);
        const auto Replacement = MakeDefinition(AccountInput{
            .AccountId = Id,
            .CredentialValue =
                Credential::Password("generation-floor-replacement-" + std::to_string(Version.Value())),
            .Quota = {.MaxConnections = 1}});
        ASSERT_TRUE(Publish(*Directory, Replacement));
        const auto Next = Directory->FindById(Id);
        ASSERT_TRUE(Next);
        EXPECT_EQ(Next->Policy()->Version(), PolicyVer{Version.Value() + 1U});
        EXPECT_EQ(Next->Runtime(), Published->Runtime());
        auto Busy = Authenticator.Authenticate({.Credential = CredentialOf(Next)});
        EXPECT_FALSE(Busy);
        ASSERT_FALSE(Busy);
        EXPECT_EQ(Busy.error().Native,
                  Prism::Account::MakeFailure(Prism::Account::FailureReason::ConnectionQuota).Native);
        EXPECT_EQ(Next->Runtime()->ActiveConnections(), 1U);
        Authentication->Release();
        EXPECT_EQ(Next->Runtime()->ActiveConnections(), 0U);
        auto Accepted = Authenticator.Authenticate({.Credential = CredentialOf(Next)});
        ASSERT_TRUE(Accepted);
        EXPECT_EQ(Next->Runtime()->ActiveConnections(), 1U);
        Accepted->Release();
        EXPECT_EQ(Next->Runtime()->ActiveConnections(), 0U);
    }

    /**
     * @brief 检查凭据匹配并记录检查接口失败。
     * @param Auth 调用期间借用的认证器。
     * @param Credential 调用期间借用的待检查凭据。
     * @return 匹配时返回 true；不匹配或检查失败时返回 false。
     */
    auto InspectMatch(const Prism::AuthPort& Auth, const CredentialView Credential)
        -> bool
    {
        const auto Result = Auth.InspectCredential(Credential);
        EXPECT_TRUE(Result.has_value());
        if (!Result)
        {
            return false;
        }
        return *Result;
    }

    /**
     * @brief 核对无效凭据场景的正式失败值。
     * @param Auth 调用期间借用的认证器。
     * @param CredentialValue 调用期间借用的无效凭据视图。
     */
    auto VerifyInvalidCredential(const Prism::AuthPort& Auth, const CredentialView CredentialValue)
        -> void
    {
        const auto Result = Auth.Authenticate(Prism::AuthenticationRequest{.AccountId = {},
                                                                           .Identity = {},
                                                                           .Credential = CredentialValue,
                                                                           .Rate = {}});
        EXPECT_FALSE(Result.has_value());
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Native,
                  Prism::Account::MakeFailure(Prism::Account::FailureReason::InvalidCredential).Native);
    }
}
