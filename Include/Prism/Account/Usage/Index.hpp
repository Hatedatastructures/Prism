/** @file Index.hpp
 * @brief 热认证的预编译凭据域视图与单次快照消费。
 */
#pragma once
#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Account/Failure.hpp>
#include <Prism/Infra/Executor/Strand.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

namespace Prism::Account
{
    class AccountStore;

    /** @brief 同步认证输入；凭据和身份文本只在调用期间借用。 */
    struct AcquireRequest final
    {
        /** @brief 非零时要求匹配的账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 可选的借用身份文本；双方均非空时参与匹配。 */
        std::string_view Identity;
        /** @brief 借用的待认证凭据。 */
        CredentialView Credential;
        /** @brief 本次认证的速率预约输入。 */
        RateRequest Rate;
        /** @brief 非零时要求匹配的账户策略版本，不是应用 generation。 */
        Prism::Account::PolicyVersion RequiredPolicyVersion{};
    };

    namespace Detail
    {
        /** @brief 凭据字节的 SHA-256 摘要。 */
        using CredentialDigest = std::array<std::uint8_t, 32U>;

        /** @brief 已编译凭据到绑定及材料位置的索引项。 */
        struct CredentialIndexEntry final
        {
            /** @brief 凭据字节的摘要。 */
            CredentialDigest Digest;
            /** @brief 凭据类型。 */
            CredentialKind Kind;
            /** @brief 匹配后使用的账户绑定。 */
            std::shared_ptr<const AccountBinding> Binding;
            /** @brief 凭据在账户材料列表中的位置。 */
            std::size_t MaterialIndex;
        };

        /** @brief 按凭据类型和摘要排序的索引。 */
        struct CredentialIndex final
        {
            /** @brief 已编译的凭据索引项。 */
            std::vector<CredentialIndexEntry> Entries;
        };

        /**
         * @brief 按凭据类型和摘要比较索引键。
         * @param Left 左侧索引项。
         * @param Right 右侧索引项。
         * @return 左侧键排在右侧之前时返回 true。
         */
        [[nodiscard]] auto CredentialKeyLess(const CredentialIndexEntry& Left,
            const CredentialIndexEntry& Right) noexcept
            -> bool;

        /**
         * @brief 查找与指定类型和摘要相同的索引范围。
         * @param Index 调用期间借用的凭据索引。
         * @param Key 待查找的类型和摘要。
         * @return 匹配范围；视图有效期不超过索引及其条目。
         */
        [[nodiscard]] auto CredentialRange(const CredentialIndex& Index,
            const CredentialIndexEntry& Key) noexcept
            -> std::span<const CredentialIndexEntry>;

        /** @brief 一次发布的账户绑定和各凭据域索引。 */
        struct AccountSnapshot final
        {
            /** @brief 此快照持有的账户绑定。 */
            std::vector<std::shared_ptr<const AccountBinding>> Bindings;
            /** @brief 按凭据域位置保存的只读索引。 */
            std::array<std::shared_ptr<const CredentialIndex>, 64U> Indexes;
        };

        /** @brief 凭据视图共享的存储状态。 */
        struct AccountStoreState final
        {
            /** @brief 是否仍接受认证请求。 */
            std::atomic<bool> Accepting{true};
            /** @brief 当前发布的账户与凭据索引快照（64 分片读者免跨核争用）。 */
            Prism::Executor::ShardedSharedPtr<const AccountSnapshot> Snapshot;
            /** @brief 认证时使用的租约池。 */
            const std::shared_ptr<LeasePool> Leases;
            /** @brief 凭据及身份输入允许的最大字节数。 */
            const std::size_t CredentialBytes;

            /**
             * @brief 创建共享存储状态及空索引快照。
             * @param Pool 认证时使用的租约池。
             * @param Maximum 凭据和身份输入的最大字节数。
             */
            AccountStoreState(std::shared_ptr<LeasePool> Pool, const std::size_t Maximum);
        };

        /**
         * @brief 计算凭据字节的摘要。
         * @param Value 调用期间借用的凭据。
         * @return 成功返回摘要；计算失败时返回原因。
         */
        [[nodiscard]] auto DigestCredential(const CredentialView Value) noexcept
            -> std::expected<CredentialDigest, Fault::Failure>;
    } // namespace Detail

    /**
     * @brief 持有账户存储状态及凭据域对应的固定索引位置。
     * @details 查找同步完成，不负责关闭 I/O。
     */
    class CredentialIndexView final
    {
        /** @brief 凭据索引使用的失败值。 */
        using Failure = Fault::Failure;

    public:
        /** @brief 构造未关联存储的空视图。 */
        CredentialIndexView() = default;

        /**
         * @brief 检查当前凭据域中是否存在匹配材料。
         * @param Credential 调用期间借用的候选凭据。
         * @return 匹配时为 true，无匹配时为 false；视图、凭据或摘要失败时返回错误。
         * @details 不预约连接额度或速率。
         */
        [[nodiscard]] auto InspectCredential(const CredentialView Credential) const noexcept
            -> std::expected<bool, Failure>;

        /**
         * @brief 同步枚举此凭据域中的指定材料类型。
         * @tparam Function 接收绑定与材料的回调类型。
         * @param Kind 要枚举的凭据类型。
         * @param Visitor 在每个匹配项上调用；参数在回调期间借用。
         * @return 完成枚举时成功无值；空视图返回错误。
         * @details 快照保留至全部回调返回。
         */
        template <typename Function>
            requires std::is_same_v<
                std::invoke_result_t<Function&, const std::shared_ptr<const AccountBinding>&,
                    const CredentialMaterial&>,
                void>
        [[nodiscard]] auto ForEachCredential(const CredentialKind Kind, Function&& Visitor) const
            -> std::expected<void, Failure>
        {
            if (!State_)
            {
                return std::unexpected(Failure{Fault::Code::ResourceUnavailable});
            }
            const auto Snapshot = State_->Snapshot.load(std::memory_order_acquire);
            const auto& Index = Snapshot->Indexes[Ordinal_];
            if (Index)
            {
                for (const auto& Entry : Index->Entries)
                {
                    if (Entry.Kind == Kind)
                    {
                        Visitor(Entry.Binding,
                            Entry.Binding->Materials()->Credentials()[Entry.MaterialIndex]);
                    }
                }
            }
            return {};
        }

        /**
         * @brief 匹配凭据并尝试取得账户连接租约。
         * @param Request 同步借用的认证和速率输入。
         * @return 成功时返回租约；匹配、准入或额度预约失败时返回错误。
         * @details 失败时未提交的预约由局部对象释放。
         */
        [[nodiscard]] auto TryAcquire(const AcquireRequest& Request) const noexcept
            -> std::expected<AccountLease, Failure>;

        /**
         * @brief 查询视图是否关联存储状态。
         * @return 已关联时返回 true，否则返回 false；不代表存储仍接受认证。
         */
        [[nodiscard]] explicit operator bool() const noexcept;

    private:
        friend class AccountStore;

        /**
         * @brief 创建指向固定凭据域位置的视图。
         * @param State 共享持有的存储状态。
         * @param Ordinal 凭据域在快照中的位置。
         */
        CredentialIndexView(std::shared_ptr<Detail::AccountStoreState> State,
            const std::size_t Ordinal) noexcept;

        /**
         * @brief 比较身份文本，不因首个不同字节提前退出。
         * @param Left 调用期间借用的左侧文本。
         * @param Right 调用期间借用的右侧文本。
         * @return 文本相同时返回 true，否则返回 false。
         * @note 循环次数取决于较长输入的长度。
         */
        [[nodiscard]] static auto EqualIdentity(const std::string_view Left,
            const std::string_view Right) noexcept
            -> bool;

        /**
         * @brief 在当前凭据域中查找与认证请求匹配的索引项。
         * @param Request 同步借用的认证请求。
         * @return 成功返回索引项；匹配或状态失败时返回原因。
         */
        [[nodiscard]] auto Find(const AcquireRequest& Request) const noexcept
            -> std::expected<Detail::CredentialIndexEntry, Failure>;

        /** @brief 共享持有的账户存储状态。 */
        std::shared_ptr<Detail::AccountStoreState> State_;
        /** @brief 凭据域在快照中的固定位置。 */
        std::size_t Ordinal_{0U};
    };
} // namespace Prism::Account
