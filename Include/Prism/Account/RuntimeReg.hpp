/**
 * @file RuntimeReg.hpp
 * @brief 稳定账户 runtime 登记，并将准入与撤销投影到运行时 publication。
 */
#pragma once

#include <Prism/Account/Failure.hpp>
#include <Prism/Account/PolicyVer.hpp>
#include <Prism/Account/RateTypes.hpp>
#include <Prism/Account/Runtime.hpp>
#include <Prism/Account/Policy.hpp>
#include <Prism/Contract/Account/AdmitAuth.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Account
{
    using Failure = Fault::Failure;

    /** @brief 多代 binding 共用的稳定 runtime 登记；撤销事实只由 publication 持有。 */
    class RuntimeReg final : public std::enable_shared_from_this<RuntimeReg>
    {
    public:
        /** @brief 为账户运行时准备稳定键和用量预算的绑定。 */
        struct RuntimeBindingRequest final
        {
            /** @brief 待绑定的账户运行时，由请求共享持有。 */
            std::shared_ptr<AccountRuntime> Runtime;
            /** @brief 用于持久化用量的稳定账户键。 */
            std::string StableKey;
        };

        /** @brief 用于准备并发布运行时绑定的事务。 */
        class RuntimeBindingTransaction;

        /**
         * @brief 先准备、后统一发布的 runtime 账本变更。
         * @details 发布后须在提交成功时调用 Finalize。
         */
        class RuntimeBindingTransaction final
        {
        public:
            /**
             * @brief 禁止复制绑定事务。
             * @param 1 被禁止复制的事务。
             */
            RuntimeBindingTransaction(const RuntimeBindingTransaction&) = delete;

            /**
             * @brief 禁止复制赋值。
             * @param 1 被禁止复制的事务。
             * @return 此操作已禁用。
             */
            auto operator=(const RuntimeBindingTransaction&)
                -> RuntimeBindingTransaction& = delete;

            /**
             * @brief 禁止移动绑定事务。
             * @param 1 被禁止移动的事务。
             */
            RuntimeBindingTransaction(RuntimeBindingTransaction&&) = delete;

            /**
             * @brief 禁止移动赋值。
             * @param 1 被禁止移动的事务。
             * @return 此操作已禁用。
             */
            auto operator=(RuntimeBindingTransaction&&)
                -> RuntimeBindingTransaction& = delete;

            /** @brief 尚未完成时尝试回滚并放弃事务。 */
            ~RuntimeBindingTransaction();

            /**
             * @brief 应用已准备的稳定键、预算和 runtime 映射。
             * @return 成功表示绑定已应用；事务状态、锁或应用失败时返回错误。
             * @details 应用失败时尝试恢复旧绑定。
             */
            [[nodiscard]] auto Publish() noexcept
                -> std::expected<void, Failure>;

            /** @brief 正式提交后释放恢复信息；未应用或已完成时无操作。 */
            auto Finalize() noexcept
                -> void;

            /** @brief 放弃事务；已应用时尝试恢复原绑定。 */
            auto Rollback() noexcept
                -> void;

        private:
            friend class RuntimeReg;

            /** @brief 一项待发布的运行时绑定及其恢复信息。 */
            struct Change final
            {
                /** @brief 本次修改的账户运行时。 */
                std::shared_ptr<AccountRuntime> Runtime;
                /** @brief 待应用的稳定账户键。 */
                std::string StableKey;
                /** @brief 待应用或复用的用量预算，可为空。 */
                std::shared_ptr<XferBudget> Transfer;
                /** @brief 应用前运行时持有的稳定键。 */
                std::string PreviousStableKey;
                /** @brief 应用前运行时持有的用量预算。 */
                std::shared_ptr<XferBudget> PreviousTransfer;
                /** @brief 原登记项指向的运行时，不延长其寿命。 */
                std::weak_ptr<AccountRuntime> PreviousRuntime;
                /** @brief 本次运行时是否已经是当前登记对象。 */
                bool WasRegistered{false};
            };

            /**
             * @brief 保存待应用的绑定与注册表所有者。
             * @param Owner 事务期间共享持有的注册表。
             * @param Changes 准备好的变更和恢复信息。
             */
            RuntimeBindingTransaction(std::shared_ptr<RuntimeReg> Owner,
                                      std::vector<Change> Changes);

            /** @brief 事务完成前共享持有的注册表。 */
            std::shared_ptr<RuntimeReg> Owner_;
            /** @brief 待应用的绑定及其恢复信息。 */
            std::vector<Change> Changes_;
            /** @brief 是否已成功应用绑定。 */
            bool Applied_{false};
            /** @brief 是否已提交并释放恢复信息。 */
            bool Finalized_{false};
            /** @brief 是否已执行回滚并放弃事务。 */
            bool RolledBack_{false};
        };

    private:
        using Code = Fault::Code;

        /** @brief 注册表最多保留的账户运行时记录数。 */
        static constexpr std::size_t MaxRuntimeRecords{4096U};

        /** @brief 尝试独占注册表变更权，并在析构时释放成功取得的权利。 */
        class Mutation final
        {
        public:
            /**
             * @brief 尝试取得变更权，不等待其他持有者。
             * @param Gate 借用的变更标志，须活到本对象析构。
             */
            explicit Mutation(std::atomic_flag& Gate) noexcept;

            /** @brief 释放已取得的变更权并通知等待者。 */
            ~Mutation();

            /**
             * @brief 查询是否取得变更权。
             * @return 已取得时返回 true，否则返回 false。
             */
            [[nodiscard]] auto Acquired() const noexcept
                -> bool;

        private:
            /** @brief 借用的注册表变更标志。 */
            std::atomic_flag& Gate_;
            /** @brief 本对象是否取得变更权。 */
            bool Acquired_{false};
        };

    public:
        /**
         * @brief 创建账户运行时注册表。
         * @param InitialVersion 首次分配的非零策略版本；为零时抛出异常。
         */
        explicit RuntimeReg(const PolicyVer InitialVersion = PolicyVer{1U});

        /**
         * @brief 禁止复制注册表。
         * @param 1 被禁止复制的注册表。
         */
        RuntimeReg(const RuntimeReg&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的注册表。
         * @return 此操作已禁用。
         */
        auto operator=(const RuntimeReg&)
            -> RuntimeReg& = delete;

        /**
         * @brief 在网络启动前安装策略读取端口，并接入现有运行时。
         * @param Source 要共享持有的策略来源，不能为空。
         * @return 成功表示已安装；来源无效、已安装或变更权繁忙时返回错误。
         */
        [[nodiscard]] auto AttachPolicySource(std::shared_ptr<PolicySource> Source)
            -> std::expected<void, Failure>;

        /**
         * @brief 在网络启动前安装用量持久化，并为现有运行时准备预算。
         * @param Persistence 要共享持有的持久化接口，不能为空。
         * @param Incarnation 本次运行的标识，不能为空。
         * @return 成功表示已安装；参数、状态、变更权或预算准备失败时返回错误。
         */
        [[nodiscard]] auto AttachUsagePersistence(std::shared_ptr<UsagePort> Persistence,
                                                  std::string Incarnation)
            -> std::expected<void, Failure>;

        /**
         * @brief 预热用量预算，或在会话退出后结清持久化信用。
         * @param Final 为 true 时结清；为 false 时读取并预热预算。
         * @return 等待逐项操作完成；成功返回空值，遇到首个错误时返回该错误。
         */
        [[nodiscard]] auto FlushUsage(const bool Final = false)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 接入准入权威，并为现有运行时补挂该权威。
         * @param Authority 准入权威；注册表只保留弱引用。
         * @return 成功表示已接入；权威无效、冲突、已关闭或变更权繁忙时返回错误。
         */
        [[nodiscard]] auto AttachAdmissionAuthority(
            const std::shared_ptr<Prism::Contract::AdmitAuth>& Authority)
            -> std::expected<void, Failure>;

        /**
         * @brief 查找账户运行时，不存在时创建并登记。
         * @param Id 非零账户标识。
         * @param WorkerCount 工作线程数量，新建运行时使用该值。
         * @return 成功返回共享持有的运行时；参数、容量、状态或分配失败时返回错误。
         */
        [[nodiscard]] auto FindOrCreate(const Prism::AccountId Id, const std::uint32_t WorkerCount)
            -> std::expected<std::shared_ptr<AccountRuntime>, Failure>;

        /**
         * @brief 通过准入权威撤销一个账户。
         * @param Id 待撤销的账户标识。
         * @return 成功表示撤销已由权威处理；权威不可用或撤销失败时返回错误。
         */
        [[nodiscard]] auto Revoke(const Prism::AccountId Id) noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 通过准入权威批量撤销账户。
         * @param Ids 调用期间借用的账户标识范围。
         * @return 成功表示撤销已由权威处理；权威不可用或撤销失败时返回错误。
         */
        [[nodiscard]] auto RevokeMany(const std::span<const Prism::AccountId> Ids) noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 请求准入权威关闭所有账户；会话和套接字仍由应用负责排空。
         * @return 成功表示权威已关闭或之前已关闭；权威不可用或关闭失败时返回错误。
         */
        [[nodiscard]] auto RevokeAll() noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 分配递增的账户策略版本。
         * @return 成功返回分配的版本；版本耗尽时返回错误。
         */
        [[nodiscard]] auto AllocatePolicyVersion() noexcept
            -> std::expected<PolicyVer, Failure>;

        /**
         * @brief 查询账户是否已被撤销。
         * @param Id 待查询的账户标识。
         * @return 已撤销或权威、快照不可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRevoked(const Prism::AccountId Id) const noexcept
            -> bool;

    private:
        friend class AccountStore;
        /**
         * @brief 在注册表临界区内验证并准备全部运行时键和预算绑定。
         * @param Bindings 调用期间借用的待绑定请求。
         * @return 成功返回待发布事务；参数、状态或准备失败时返回错误。
         */
        [[nodiscard]] auto PrepareRuntimeBindings(std::span<const RuntimeBindingRequest> Bindings)
            -> std::expected<std::shared_ptr<RuntimeBindingTransaction>, Failure>;

        /**
         * @brief 应用事务变更；调用时须持有注册表变更权。
         * @param Transaction 包含待应用绑定的事务。
         */
        auto ApplyRuntimeBindings(RuntimeBindingTransaction& Transaction)
            -> void;

        /**
         * @brief 尝试恢复事务覆盖的键、预算与登记；调用时须持有注册表变更权。
         * @param Transaction 包含恢复信息的事务。
         */
        auto RestoreRuntimeBindingsLocked(RuntimeBindingTransaction& Transaction) noexcept
            -> void;

        /**
         * @brief 复用可匹配的已登记运行时，或创建未登记候选。
         * @param Id 非零账户标识。
         * @param StableKey 用于匹配的非空稳定键。
         * @param WorkerCount 新建候选使用的工作线程数量。
         * @return 成功返回运行时；参数、状态或分配失败时返回错误。
         */
        [[nodiscard]] auto ResolveForPreparation(Prism::AccountId Id, std::string_view StableKey,
                                                 std::uint32_t WorkerCount)
            -> std::expected<std::shared_ptr<AccountRuntime>, Failure>;

        /** @brief 账户标识到运行时的弱引用登记。 */
        std::map<Prism::AccountId, std::weak_ptr<AccountRuntime>> Runtimes_;
        /** @brief 当前准入权威的弱引用。 */
        std::weak_ptr<Prism::Contract::AdmitAuth> Authority_;
        /** @brief 供运行时读取的共享策略来源。 */
        std::shared_ptr<PolicySource> PolicySource_;
        /** @brief 用量持久化接口；未安装时为空。 */
        std::shared_ptr<UsagePort> Persistence_;
        /** @brief 持久化用量时使用的本次运行标识。 */
        std::string Incarnation_;
        /** @brief 下一个可分配的策略版本。 */
        std::atomic<std::uint64_t> NextPolicyVersion_{1U};
        /** @brief 保护运行时登记和接入状态的变更标志。 */
        std::atomic_flag Mutation_ = ATOMIC_FLAG_INIT;
        /** @brief 准入权威关闭成功后置位，阻止新的登记和撤销。 */
        bool Closed_{false};
    };

} // namespace Prism::Account
