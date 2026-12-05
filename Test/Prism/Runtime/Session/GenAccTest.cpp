/**
 * @file GenAccTest.cpp
 * @brief generation publish、账户撤销与lease admission共用唯一CAS的回归。
 */
#include <Prism/Account/RuntimeReg.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Runtime/GenPublish.hpp>

#include <gtest/gtest.h>

#include <expected>
#include <memory>
#include <vector>

namespace
{

    /** @brief 提供带指定代次标识的测试代次对象。 */
    class TestGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 保存测试代次编号。
         * @param Value 代次编号。
         */
        explicit TestGeneration(const std::uint64_t Value) noexcept : Id_(Value)
        {
        }

        /**
         * @brief 查询测试代次标识。
         * @return 构造时保存的代次标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        /** @brief 构造时保存的代次标识。 */
        Prism::GenerationId Id_;
    };

    /**
     * @brief 创建指定编号的测试代次。
     * @param Id 代次编号。
     * @return 共享持有的代次对象。
     */
    [[nodiscard]] auto MakeGeneration(const std::uint64_t Id)
        -> std::shared_ptr<const Prism::Foundation::GenerationLifetime>
    {
        return std::make_shared<const TestGeneration>(Id);
    }

    /**
     * @brief 准备并发布首个测试代次。
     * @param Publisher 非空发布器。
     * @param Accounts 首个代次包含的账户。
     * @return 准备和发布均成功时为 true，否则为 false。
     */
    [[nodiscard]] auto PublishInitial(const std::shared_ptr<Prism::Runtime::GenPublish>& Publisher,
                                      const std::vector<Prism::AccountId>& Accounts)
        -> bool
    {
        auto Token = Publisher->Prepare({}, MakeGeneration(1U), Accounts);
        if (!Token)
        {
            return false;
        }
        return static_cast<bool>(Publisher->Publish(*Token));
    }

    TEST(GenerationPublicationAccountAdmission, PublishWaitsForLeaseAdmissionCommit)
    {
        const Prism::AccountId Account{901U};
        auto Publisher = std::make_shared<Prism::Runtime::GenPublish>();
        ASSERT_TRUE(PublishInitial(Publisher, {Account}));

        auto Admission = Publisher->BeginAdmission(Account);
        ASSERT_TRUE(Admission);
        const auto BeforePublish = Publisher->Load();
        auto Token = Publisher->Prepare(Publisher->Current(), MakeGeneration(2U), {});
        ASSERT_TRUE(Token);
        const auto EarlyPublish = Publisher->Publish(*Token);
        ASSERT_FALSE(EarlyPublish);
        EXPECT_EQ(EarlyPublish.error(), Prism::Runtime::GenPublish::PublishError::AdmissionBusy);
        EXPECT_EQ(Publisher->Load(), BeforePublish);
        EXPECT_TRUE(Publisher->Load()->IsAdmitted(Account));

        Admission->Commit();
        ASSERT_TRUE(Publisher->Publish(*Token));
        EXPECT_TRUE(Publisher->Load()->IsRevoked(Account));
    }

    TEST(GenerationPublicationAccountAdmission, ManualRevokeSharesPublicationGate)
    {
        const Prism::AccountId Account{902U};
        auto Publisher = std::make_shared<Prism::Runtime::GenPublish>();
        ASSERT_TRUE(PublishInitial(Publisher, {Account}));
        auto Registry = std::make_shared<Prism::Account::RuntimeReg>();
        ASSERT_TRUE(Registry->AttachAdmissionAuthority(Publisher));
        auto Admission = Publisher->BeginAdmission(Account);
        ASSERT_TRUE(Admission);

        const auto BusyRevoke = Registry->Revoke(Account);
        ASSERT_FALSE(BusyRevoke);
        EXPECT_EQ(BusyRevoke.error().Code, Prism::Fault::Code::WouldBlock);
        EXPECT_FALSE(Publisher->Load()->IsRevoked(Account));

        Admission->Commit();
        ASSERT_TRUE(Registry->Revoke(Account));
        EXPECT_TRUE(Publisher->Load()->IsRevoked(Account));
        const auto RevokedSnapshot = Publisher->Load();
        ASSERT_TRUE(Registry->Revoke(Account));
        EXPECT_EQ(Publisher->Load(), RevokedSnapshot);
        const auto Rejected = Publisher->BeginAdmission(Account);
        EXPECT_FALSE(Rejected);
    }

    TEST(GenerationPublicationAccountAdmission, FailedPublishCannotRestoreRevokedAccount)
    {
        const Prism::AccountId Account{903U};
        auto Publisher = std::make_shared<Prism::Runtime::GenPublish>();
        ASSERT_TRUE(PublishInitial(Publisher, {Account}));
        auto Registry = std::make_shared<Prism::Account::RuntimeReg>();
        ASSERT_TRUE(Registry->AttachAdmissionAuthority(Publisher));
        auto Token = Publisher->Prepare(Publisher->Current(), MakeGeneration(2U), {});
        ASSERT_TRUE(Token);

        ASSERT_TRUE(Registry->Revoke(Account));
        const auto RevokedSnapshot = Publisher->Load();
        const auto FailedPublish = Publisher->Publish(*Token);
        ASSERT_FALSE(FailedPublish);
        EXPECT_EQ(FailedPublish.error(), Prism::Runtime::GenPublish::PublishError::StaleBase);
        const auto Current = Publisher->Load();
        EXPECT_EQ(Current, RevokedSnapshot);
        EXPECT_TRUE(Current->IsMember(Account));
        EXPECT_TRUE(Current->IsRevoked(Account));
        EXPECT_FALSE(Current->IsAdmitted(Account));
        EXPECT_EQ(Publisher->Current()->Id(), Prism::GenerationId{1U});

        auto Readded = Publisher->Prepare(Publisher->Current(), MakeGeneration(2U), {Account});
        ASSERT_TRUE(Readded);
        ASSERT_TRUE(Publisher->Publish(*Readded));
        EXPECT_TRUE(Publisher->Load()->IsRevoked(Account));
        EXPECT_FALSE(Publisher->Load()->IsAdmitted(Account));
    }

} // namespace
