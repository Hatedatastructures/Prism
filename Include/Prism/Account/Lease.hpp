/** @file Lease.hpp
 * @brief 根、子流和字节额度的唯一拥有型预约。
 */
#pragma once
#include <Prism/Account/AcctBind.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <string_view>

namespace Prism::Account
{
    namespace Detail
    {
        class LeasePool;
        struct RootLeaseSlot;
    }

    class AccountStore;
    class AccountLease;
    class StreamAdmission;

    /** @brief 仅可移动的字节额度租约；释放时归还额度，不负责关闭 I/O。 */
    class ByteLease final
    {
    public:
        /** @brief 构造不持有额度的租约。 */
        ByteLease() = default;

        /**
         * @brief 禁止复制字节额度租约。
         * @param 1 被禁止复制的租约。
         */
        ByteLease(const ByteLease&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const ByteLease&)
            -> ByteLease& = delete;

        /**
         * @brief 移交字节额度。
         * @param Other 移出额度的租约。
         */
        ByteLease(ByteLease&& Other) noexcept;

        /**
         * @brief 归还当前额度并接管另一租约的额度。
         * @param Other 移出额度的租约。
         * @return 当前租约。
         */
        auto operator=(ByteLease&& Other) noexcept
            -> ByteLease&;

        /** @brief 归还尚持有的额度。 */
        ~ByteLease();

        /** @brief 归还尚持有的额度；重复调用无操作。 */
        auto Release() noexcept
            -> void;

        /**
         * @brief 查询尚持有的额度。
         * @return 剩余额度，单位为字节。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::uint64_t;

        /**
         * @brief 归还本租约持有的部分额度。
         * @param Amount 要归还的字节数。
         * @return 成功无值；租约为空或归还量超过持有量时返回错误。
         */
        [[nodiscard]] auto Reduce(const std::uint64_t Amount) noexcept
            -> std::expected<void, Fault::Failure>;

    private:
        friend class AccountLease;
        friend class StreamLease;
        /**
         * @brief 接收已预约的账户字节额度。
         * @param Binding 持有额度所属的账户绑定。
         * @param Amount 已预约的字节数。
         */
        ByteLease(std::shared_ptr<const AcctBind> Binding, const std::uint64_t Amount) noexcept;

        /** @brief 额度所属的账户绑定。 */
        std::shared_ptr<const AcctBind> Binding_;
        /** @brief 尚未归还的字节数。 */
        std::uint64_t Amount_{0U};
    };

    /** @brief 已取得的子流额度；根租约释放后仍保留根连接额度至子流退出。 */
    class StreamLease final
    {
    public:
        /** @brief 构造不持有额度的租约。 */
        StreamLease() = default;

        /**
         * @brief 禁止复制子流额度租约。
         * @param 1 被禁止复制的租约。
         */
        StreamLease(const StreamLease&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const StreamLease&)
            -> StreamLease& = delete;

        /**
         * @brief 移交子流额度。
         * @param Other 移出额度的租约。
         */
        StreamLease(StreamLease&& Other) noexcept;

        /**
         * @brief 归还当前额度并接管另一租约的额度。
         * @param Other 移出额度的租约。
         * @return 当前租约。
         */
        auto operator=(StreamLease&& Other) noexcept
            -> StreamLease&;

        /** @brief 归还子流额度并解除根槽关联。 */
        ~StreamLease();

        /** @brief 归还子流额度并解除根槽关联；重复调用无操作。 */
        auto Release() noexcept
            -> void;

        /**
         * @brief 检查是否持有已关联的子流额度。
         * @return 持有时返回 true，否则返回 false。
         */
        explicit operator bool() const noexcept;

        /**
         * @brief 获取子流对应的账户绑定。
         * @return 持有的共享绑定；没有根槽时为空。
         */
        [[nodiscard]] auto Binding() const noexcept
            -> std::shared_ptr<const AcctBind>;

        /**
         * @brief 按账户额度预约字节。
         * @param Amount 要预约的字节数。
         * @return 成功时返回字节租约，子流无效或额度不足时返回错误。
         */
        [[nodiscard]] auto ReserveBytes(const std::uint64_t Amount) const noexcept
            -> std::expected<ByteLease, Fault::Failure>;

    private:
        friend class StreamAdmission;
        /**
         * @brief 保活子流所属的根槽。
         * @param Pool 根槽所属的共享池。
         * @param Slot 待保活的根槽。
         */
        StreamLease(std::shared_ptr<Detail::LeasePool> Pool, Detail::RootLeaseSlot* Slot) noexcept;

        /** @brief 根槽所属的共享池。 */
        std::shared_ptr<Detail::LeasePool> Pool_;
        /** @brief 已保活的根槽。 */
        Detail::RootLeaseSlot* Slot_{nullptr};
        /** @brief 是否已取得子流额度。 */
        bool Quota_{false};
        /** @brief 是否已关联到根槽。 */
        bool Attached_{false};
    };

    /** @brief 派生自根租约的子流准入能力；复制只保活根槽，不复制额度或认证能力。 */
    class StreamAdmission final
    {
    public:
        /** @brief 构造空的子流准入能力。 */
        StreamAdmission() = default;

        /**
         * @brief 复制准入能力并保活根槽。
         * @param Other 要复制的准入能力。
         */
        StreamAdmission(const StreamAdmission& Other) noexcept;

        /**
         * @brief 移交准入能力。
         * @param Other 移出能力的对象。
         */
        StreamAdmission(StreamAdmission&& Other) noexcept;

        /**
         * @brief 替换准入能力。
         * @param Other 按值接收的准入能力。
         * @return 当前对象。
         */
        auto operator=(StreamAdmission Other) noexcept
            -> StreamAdmission&;

        /** @brief 释放对根槽的引用。 */
        ~StreamAdmission();

        /**
         * @brief 通过账户和根槽准入门禁取得子流租约。
         * @return 成功时返回子流租约，拒绝或额度不足时返回错误。
         */
        [[nodiscard]] auto Acquire() const noexcept
            -> std::expected<StreamLease, Fault::Failure>;

        /**
         * @brief 获取准入能力对应的账户绑定。
         * @return 持有的共享绑定；没有根槽时为空。
         */
        [[nodiscard]] auto Binding() const noexcept
            -> std::shared_ptr<const AcctBind>;

        /**
         * @brief 检查根槽与账户是否仍允许准入。
         * @return 根槽开放且账户未撤销时返回 true，否则返回 false。
         * @details 成功取得额度仍需调用 Acquire。
         */
        explicit operator bool() const noexcept;

    private:
        friend class AccountLease;
        /**
         * @brief 保活可用于子流准入的根槽。
         * @param Pool 根槽所属的共享池。
         * @param Slot 待保活的根槽。
         */
        StreamAdmission(std::shared_ptr<Detail::LeasePool> Pool, Detail::RootLeaseSlot* Slot) noexcept;

        /** @brief 根槽所属的共享池。 */
        std::shared_ptr<Detail::LeasePool> Pool_;
        /** @brief 已保活的根槽。 */
        Detail::RootLeaseSlot* Slot_{nullptr};
    };

    /**
     * @brief 根连接租约，固定认证时的账户绑定和根槽。
     * @details 同一对象不支持并发移动或释放。
     */
    class AccountLease final
    {
    public:
        /** @brief 构造不持有根槽的租约。 */
        AccountLease() = default;

        /**
         * @brief 禁止复制根连接租约。
         * @param 1 被禁止复制的租约。
         */
        AccountLease(const AccountLease&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const AccountLease&)
            -> AccountLease& = delete;

        /**
         * @brief 移交根连接租约。
         * @param Other 移出根槽的租约。
         */
        AccountLease(AccountLease&& Other) noexcept;

        /**
         * @brief 释放当前根槽并接管另一租约。
         * @param Other 移出根槽的租约。
         * @return 当前租约。
         */
        auto operator=(AccountLease&& Other) noexcept
            -> AccountLease&;

        /** @brief 释放根连接租约。 */
        ~AccountLease();

        /**
         * @brief 封止新子流并释放根租约，不关闭 I/O。
         * @details 已关联子流全部退出后归还连接额度。
         */
        auto Release() noexcept
            -> void;

        /**
         * @brief 检查是否仍持有已连接的根槽。
         * @return 持有时返回 true，否则返回 false。
         */
        explicit operator bool() const noexcept;

        /**
         * @brief 获取固定的账户绑定。
         * @return 持有的共享绑定；租约为空时返回空指针。
         */
        [[nodiscard]] auto Binding() const noexcept
            -> std::shared_ptr<const AcctBind>;

        /**
         * @brief 获取账户标识。
         * @return 绑定的账户标识；租约为空时返回默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId;

        /**
         * @brief 获取认证时固定的策略版本。
         * @return 绑定的策略版本；租约为空时返回默认值。
         */
        [[nodiscard]] auto PolicyVersion() const noexcept
            -> Prism::Account::PolicyVer;

        /**
         * @brief 获取绑定的运行时身份。
         * @return 运行时唯一身份；租约为空时返回默认值。
         */
        [[nodiscard]] auto RuntimeIdentity() const noexcept
            -> AccountRuntimeIdentity;

        /**
         * @brief 获取本次认证使用的身份文本。
         * @return 借用视图，租约为空时为空；持有租约期间有效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view;

        /**
         * @brief 获取账户的展示身份文本。
         * @return 借用视图，租约为空时为空；持有租约期间有效。
         */
        [[nodiscard]] auto DisplayIdentity() const noexcept
            -> std::string_view;

        /**
         * @brief 获取可复制的子流准入能力。
         * @return 根租约有效时返回准入能力，否则返回空对象。
         */
        [[nodiscard]] auto Streams() const noexcept
            -> StreamAdmission;

        /**
         * @brief 尝试取得子流额度。
         * @return 成功时返回子流租约，拒绝或额度不足时返回错误。
         */
        [[nodiscard]] auto TryAcquireStream() const noexcept
            -> std::expected<StreamLease, Fault::Failure>;

        /**
         * @brief 按账户额度预约字节。
         * @param Amount 要预约的字节数。
         * @return 成功时返回字节租约，根租约无效或额度不足时返回错误。
         */
        [[nodiscard]] auto ReserveBytes(const std::uint64_t Amount) const noexcept
            -> std::expected<ByteLease, Fault::Failure>;

    private:
        friend class AccountStore;
        friend class CredentialIndexView;
        /**
         * @brief 接管已预约的根连接槽。
         * @param Pool 根槽所属的共享池。
         * @param Slot 已预约的根槽。
         */
        AccountLease(std::shared_ptr<Detail::LeasePool> Pool, Detail::RootLeaseSlot* Slot) noexcept;

        /** @brief 根槽所属的共享池。 */
        std::shared_ptr<Detail::LeasePool> Pool_;
        /** @brief 当前持有的根槽。 */
        Detail::RootLeaseSlot* Slot_{nullptr};
    };
}
