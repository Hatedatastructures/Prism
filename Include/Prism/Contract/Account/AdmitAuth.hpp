/**
 * @file AdmitAuth.hpp
 * @brief 账户 admission 与撤销对同一不可变运行时状态的中立视图。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Contract
{

    /** @brief 一次发布的不可变账户成员与撤销事实。 */
    struct AccountAdmissionSnapshot final
    {
        /** @brief 发布时允许的成员数量上限。 */
        static constexpr std::size_t MaxMembers{4096U};
        /** @brief 发布时允许的撤销记录数量上限。 */
        static constexpr std::size_t MaxRevocations{4096U};

        /**
         * @brief 接收已经准备好的账户准入快照。
         * @param MemberValues 升序排列的成员标识，由调用方保证不超过成员上限。
         * @param RevokedValues 升序排列的撤销标识，由调用方保证不超过撤销上限。
         * @param ClosedValue 是否关闭全部账户准入。
         */
        AccountAdmissionSnapshot(std::vector<Prism::AccountId> MemberValues,
                                 std::vector<Prism::AccountId> RevokedValues, const bool ClosedValue) noexcept
            : Members(std::move(MemberValues)), Revoked(std::move(RevokedValues)), Closed(ClosedValue)
        {
        }

        /**
         * @brief 查询账户是否属于快照成员。
         * @param Id 待查询的账户标识。
         * @return 标识非零且在成员集合中时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsMember(const Prism::AccountId Id) const noexcept
            -> bool
        {
            return Id && std::binary_search(Members.begin(), Members.end(), Id);
        }

        /**
         * @brief 查询账户是否被撤销。
         * @param Id 待查询的账户标识。
         * @return 全部关闭、标识为零或标识在撤销集合中时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRevoked(const Prism::AccountId Id) const noexcept
            -> bool
        {
            return Closed || !Id || std::binary_search(Revoked.begin(), Revoked.end(), Id);
        }

        /**
         * @brief 查询账户是否允许准入。
         * @param Id 待查询的账户标识。
         * @return 属于成员且未被撤销时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsAdmitted(const Prism::AccountId Id) const noexcept
            -> bool
        {
            return IsMember(Id) && !IsRevoked(Id);
        }

        /** @brief 升序排列的账户成员标识。 */
        const std::vector<Prism::AccountId> Members;
        /** @brief 升序排列的已撤销账户标识。 */
        const std::vector<Prism::AccountId> Revoked;
        /** @brief 是否已关闭全部账户准入。 */
        const bool Closed;
    };

    /** @brief admission 读预约的生命周期由 publication owner 计数。 */
    class AccountAdmissionLeaseOwner
    {
    public:
        /** @brief 销毁预约所有者接口。 */
        virtual ~AccountAdmissionLeaseOwner() = default;

        /** @brief 释放一个已取得的账户准入预约。 */
        virtual auto ReleaseAccountAdmission() noexcept
            -> void = 0;
    };

    /** @brief 在准入预约和发布之间提供非阻塞的互斥门。 */
    class AccountAdmissionGate final : public AccountAdmissionLeaseOwner
    {
    public:
        /**
         * @brief 尝试取得一个准入预约。
         * @return 成功取得时返回 true；发布中或预约计数已满时返回 false。
         */
        [[nodiscard]] auto TryBeginAdmission() noexcept
            -> bool;

        /**
         * @brief 在没有准入预约或其他发布时尝试取得发布权。
         * @return 成功取得时返回 true，否则返回 false。
         */
        [[nodiscard]] auto TryBeginPublication() noexcept
            -> bool;

        /** @brief 释放此前成功取得的发布权。 */
        auto EndPublication() noexcept
            -> void;

        /** @brief 释放此前成功取得的一个准入预约。 */
        auto ReleaseAccountAdmission() noexcept
            -> void override;

    private:
        /** @brief 标记发布权已取得的最高位。 */
        inline static constexpr std::uint64_t PublicationBit{std::uint64_t{1U} << 63U};
        /** @brief 最高位表示发布，其余位记录准入预约数量。 */
        std::atomic<std::uint64_t> State_{0U};
    };

    /** @brief 持有一个准入预约，提交或析构时将其归还。 */
    class AccountAdmissionPermit final
    {
    public:
        /** @brief 创建没有预约的许可。 */
        AccountAdmissionPermit() = default;

        /**
         * @brief 接管一个已经取得的准入预约。
         * @param OwnerValue 共享持有的预约所有者；为空时许可未激活。
         */
        explicit AccountAdmissionPermit(std::shared_ptr<AccountAdmissionLeaseOwner> OwnerValue) noexcept;

        /**
         * @brief 禁止复制许可。
         * @param 1 被禁止复制的许可。
         */
        AccountAdmissionPermit(const AccountAdmissionPermit&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的许可。
         * @return 此操作已禁用。
         */
        auto operator=(const AccountAdmissionPermit&)
            -> AccountAdmissionPermit& = delete;

        /**
         * @brief 移交另一个许可的预约。
         * @param Other 被移交的许可。
         */
        AccountAdmissionPermit(AccountAdmissionPermit&& Other) noexcept;

        /**
         * @brief 归还原有预约并接收另一个许可的预约。
         * @param Other 被移交的许可。
         * @return 当前许可的引用。
         */
        auto operator=(AccountAdmissionPermit&& Other) noexcept
            -> AccountAdmissionPermit&;

        /** @brief 归还尚未释放的预约。 */
        ~AccountAdmissionPermit() noexcept;

        /**
         * @brief 查询许可是否持有预约。
         * @return 持有预约所有者时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Active() const noexcept
            -> bool
        {
            return static_cast<bool>(Owner_);
        }

        /** @brief 准入提交后归还预约；不执行账户准入操作本身。 */
        auto Commit() noexcept
            -> void;

    private:
        /** @brief 归还当前预约；没有预约时无操作。 */
        auto Reset() noexcept
            -> void;

        /** @brief 预约所有者；为空表示许可不再持有预约。 */
        std::shared_ptr<AccountAdmissionLeaseOwner> Owner_;
    };

    /** @brief 账户模块只依赖该 authority；运行时可投影同一 generation publication。 */
    class AdmitAuth
    {
    public:
        /** @brief 不可变的账户准入快照类型。 */
        using Snapshot = AccountAdmissionSnapshot;
        /** @brief 共享持有的只读准入快照。 */
        using SnapshotPin = std::shared_ptr<const Snapshot>;
        /** @brief 账户准入状态变更的结果。 */
        using Result = std::expected<void, Prism::Fault::Failure>;

        /** @brief 销毁准入权威接口。 */
        virtual ~AdmitAuth() = default;

        /**
         * @brief 读取当前账户准入快照。
         * @return 共享持有的快照；没有可用快照时为空。
         */
        [[nodiscard]] virtual auto Load() const noexcept
            -> SnapshotPin = 0;

        /**
         * @brief 检查账户准入并取得预约。
         * @param Id 待准入的账户标识。
         * @return 成功返回准入许可；账户不可准入或预约失败时返回错误。
         */
        [[nodiscard]] virtual auto BeginAdmission(Prism::AccountId Id) noexcept
            -> std::expected<AccountAdmissionPermit, Prism::Fault::Failure> = 0;

        /**
         * @brief 撤销指定账户的后续准入。
         * @param Ids 调用期间借用的账户标识范围。
         * @return 成功表示请求已处理；参数无效或发布失败时返回错误。
         */
        [[nodiscard]] virtual auto RevokeAccounts(std::span<const Prism::AccountId> Ids) noexcept
            -> Result = 0;

        /**
         * @brief 关闭所有账户的后续准入。
         * @return 成功表示关闭已生效；发布失败时返回错误。
         */
        [[nodiscard]] virtual auto CloseAllAccounts() noexcept
            -> Result = 0;
    };

} // namespace Prism::Contract
