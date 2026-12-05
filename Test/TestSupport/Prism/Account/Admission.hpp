/**
 * @file Admission.hpp
 * @brief 账户局部测试的显式准入 authority，不代替真实 GenPublish 覆盖。
 */
#pragma once

#include <Prism/Account/RuntimeReg.hpp>
#include <Prism/Contract/Account/AdmitAuth.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Testing
{

    /** @brief 仅覆盖账户账本时使用的按用例撤销表；全应用发布由真实运行时测试负责。 */
    class AccountAdmissionTestAuthority final
        : public Prism::Contract::AdmitAuth,
          public Prism::Contract::AccountAdmissionLeaseOwner,
          public std::enable_shared_from_this<AccountAdmissionTestAuthority>
    {
        /** @brief 测试准入表使用的不可变快照类型。 */
        using Snapshot = Prism::Contract::AccountAdmissionSnapshot;
        /** @brief 共享持有的只读快照类型。 */
        using SnapshotPin = Prism::Contract::AdmitAuth::SnapshotPin;
        /** @brief 准入表状态操作的结果类型。 */
        using Result = std::expected<void, Prism::Fault::Failure>;

    public:
        /** @brief 创建成员和撤销列表均为空且未关闭的测试快照。 */
        AccountAdmissionTestAuthority()
            : State_(std::make_shared<const Snapshot>(std::vector<Prism::AccountId>{},
                                                      std::vector<Prism::AccountId>{}, false))
        {
        }

        /**
         * @brief 读取当前测试快照。
         * @return 共享持有的只读快照。
         */
        [[nodiscard]] auto Load() const noexcept
            -> SnapshotPin override
        {
            return State_.load(std::memory_order_acquire);
        }

        /**
         * @brief 为未撤销账户取得测试准入预约。
         * @param Id 待检查的非零账户标识。
         * @return 成功返回持有预约的许可；零标识返回 InvalidArgument，门占用或预约已满返回 WouldBlock；
         *         已撤销返回 Forbidden，获取共享 owner 失败返回 ResourceUnavailable。
         * @note 未检查成员集合；许可提交或销毁时归还预约。
         */
        [[nodiscard]] auto BeginAdmission(const Prism::AccountId Id) noexcept
            -> std::expected<Prism::Contract::AccountAdmissionPermit, Prism::Fault::Failure> override
        {
            if (!Id)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (!TryBeginReader())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            if (Load()->IsRevoked(Id))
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
         * @brief 独占发布测试用账户撤销列表。
         * @param Ids 调用期间借用的账户标识；零值无效。
         * @return 发布成功时返回成功；门占用返回 WouldBlock，零标识返回 InvalidArgument，
         *         撤销数超限或创建快照异常返回 ResourceUnavailable。
         */
        [[nodiscard]] auto RevokeAccounts(const std::span<const Prism::AccountId> Ids) noexcept
            -> Result override
        {
            if (!TryBeginWriter())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            auto RevokeResult = RevokeWhileExclusive(Ids);
            EndWriter();
            return RevokeResult;
        }

        /**
         * @brief 对局部夹具保留空操作；进程关闭行为由真实应用用例覆盖。
         * @return 始终返回成功，不关闭账户准入。
         * @note 各账户存储局部夹具相互独立。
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
         * @brief 尝试增加测试准入预约计数。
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
         * @brief 在持有发布权时去重并发布撤销标识。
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
     * @brief 获取当前 GoogleTest 用例使用的准入表。
     * @return 测试身份变化或尚无实例时新建，否则复用已有共享实例。
     * @note 静态状态须串行访问；非测试上下文的空身份不能区分不同调用。
     */
    [[nodiscard]] inline auto AccountAdmissionAuthorityForCurrentCase()
        -> std::shared_ptr<AccountAdmissionTestAuthority>
    {
        static const testing::TestInfo* Previous{};
        static std::shared_ptr<AccountAdmissionTestAuthority> Authority;
        const auto* Current = testing::UnitTest::GetInstance()->current_test_info();
        if (!Authority || Current != Previous)
        {
            Authority = std::make_shared<AccountAdmissionTestAuthority>();
            Previous = Current;
        }
        return Authority;
    }

    /**
     * @brief 将当前用例的测试 authority 关联到账户运行时注册表。
     * @param Registry 调用期间借用的注册表共享指针；空值无效。
     * @return 关联成功返回成功；空注册表或注册表拒绝关联时返回错误。
     * @note 新建用例 authority 时分配异常可向调用方传播。
     */
    [[nodiscard]] inline auto
    AttachAccountAdmissionAuthority(const std::shared_ptr<Prism::Account::RuntimeReg>& Registry)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Registry)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return Registry->AttachAdmissionAuthority(AccountAdmissionAuthorityForCurrentCase());
    }

} // namespace Prism::Testing
