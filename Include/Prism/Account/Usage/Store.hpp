/** @file Store.hpp
 * @brief 在冷路径准备并发布账户绑定及凭据索引。
 */
#pragma once
#include <Prism/Account/Failure.hpp>
#include <Prism/Account/RuntimeRegistry.hpp>
#include <Prism/Account/Usage/Index.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Account
{
    /** @brief 默认根租约槽位数量。 */
    inline constexpr std::size_t DefaultRootLeaseSlots{16384U};
    /** @brief 根租约池允许的最大槽位数量。 */
    inline constexpr std::size_t MaxRootLeaseSlots{65536U};
    /** @brief 与双倍根租约裕量匹配的单进程最大连接数上限。 */
    inline constexpr std::uint32_t MaxSupportedConnections{
        static_cast<std::uint32_t>(MaxRootLeaseSlots / 2U)};

    /**
     * @brief 计算与进程连接上限一致的根租约槽位数量。
     * @param MaxConnections 配置的进程级最大连接数；0 表示使用默认根槽容量。
     * @return 处于默认下界与池上限之间的根租约槽位数。
     */
    [[nodiscard]] constexpr auto ComputeRootLeaseSlots(const std::uint32_t MaxConnections) noexcept
        -> std::size_t
    {
        const auto Scaled = static_cast<std::size_t>(MaxConnections) * 2U;
        if (Scaled <= DefaultRootLeaseSlots)
        {
            return DefaultRootLeaseSlots;
        }
        if (Scaled > MaxRootLeaseSlots)
        {
            return MaxRootLeaseSlots;
        }
        return Scaled;
    }

    /** @brief 配置账户存储的容量、运行时注册表和封存行为。 */
    struct StoreOptions final
    {
        /** @brief 允许保存的账户数量上限。 */
        std::size_t MaxAccounts{4096U};
        /** @brief 根租约池的槽位数量。 */
        std::size_t RootLeaseSlots{DefaultRootLeaseSlots};
        /** @brief 单条凭据或身份文本的字节数上限。 */
        std::size_t MaximumCredentialBytes{64U * 1024U};
        /** @brief 用于速率策略分片的工作线程数；应用装配时填写实际数量。 */
        std::uint32_t WorkerCount{WorkerShardedRatePolicy::MaxWorkerCount};
        /** @brief 新建运行时注册表使用的初始策略版本。 */
        Prism::Account::PolicyVersion InitialPolicyVersion{1U};
        /** @brief 可选的共享账户运行时注册表。 */
        std::shared_ptr<RuntimeReg> RuntimeRegistry;
        /** @brief 封存时是否撤销注册表内的账户运行时。 */
        bool RevokeRuntimesOnSeal{true};
    };

    /** @brief 供冷路径准备的账户材料与策略配置。 */
    struct AccountDefinition final
    {
        /** @brief 账户身份及凭据材料。 */
        std::shared_ptr<const AccountMaterial> Materials;
        /** @brief 账户额度、速率和流量策略。 */
        PolicySettings Policy;
    };
    /** @brief 账户绑定和认证快照的存储。 */
    class AccountStore;

    /** @brief 保留基础和候选快照，直至提交或放弃更新。 */
    class PreparedAccountUpdate final
    {
    public:
        /** @brief 构造不含候选快照的空更新。 */
        PreparedAccountUpdate() = default;

        /**
         * @brief 禁止复制候选更新。
         * @param 1 被禁止复制的更新。
         */
        PreparedAccountUpdate(const PreparedAccountUpdate&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的更新。
         * @return 此操作已禁用。
         */
        auto operator=(const PreparedAccountUpdate&) -> PreparedAccountUpdate& = delete;

        /**
         * @brief 转移候选更新的持有状态。
         * @param 1 待转移的更新。
         */
        PreparedAccountUpdate(PreparedAccountUpdate&&) noexcept = default;

        /**
         * @brief 移动赋值候选更新的持有状态。
         * @param 1 待转移的更新。
         * @return 当前更新对象的引用。
         */
        auto operator=(PreparedAccountUpdate&&) noexcept -> PreparedAccountUpdate& = default;

        /**
         * @brief 移出准备好的 runtime 事务。
         * @return 事务共享指针；尚未准备或已移出时为空。
         */
        [[nodiscard]] auto DetachRuntimeTransaction() noexcept
            -> std::shared_ptr<RuntimeReg::RuntimeBindingTransaction>;

    private:
        friend class AccountStore;
        /** @brief 创建此候选更新的存储状态。 */
        std::shared_ptr<Detail::AccountStoreState> Owner_;
        /** @brief 准备时读取的基础认证快照。 */
        std::shared_ptr<const Detail::AccountSnapshot> Base_;
        /** @brief 待发布的候选认证快照。 */
        std::shared_ptr<const Detail::AccountSnapshot> Next_;
        /** @brief 为候选快照准备的运行时绑定事务，可为空。 */
        std::shared_ptr<RuntimeReg::RuntimeBindingTransaction> RuntimeTransaction_;
    };

    /** @brief 管理账户绑定及各凭据域的认证快照。 */
    class AccountStore final
    {
        /** @brief 账户存储操作的失败值。 */
        using Failure = Fault::Failure;
        /** @brief 账户存储使用的错误码。 */
        using Code = Fault::Code;

        /** @brief 在账户存储更新期间持有并释放变更门。 */
        class Mutation final
        {
        public:
            /**
             * @brief 尝试取得变更门，不等待其他持有者。
             * @param Gate 借用的原子门，须活到本对象销毁。
             */
            explicit Mutation(std::atomic_flag& Gate) noexcept;

            /** @brief 已取得变更门时释放并通知等待者。 */
            ~Mutation();

            /**
             * @brief 查询是否取得变更门。
             * @return 已取得时返回 true，否则返回 false。
             */
            [[nodiscard]] auto Acquired() const noexcept
                -> bool;

        private:
            /** @brief 借用的账户存储变更门。 */
            std::atomic_flag& Gate_;
            /** @brief 本守卫是否取得变更门。 */
            bool Acquired_{false};
        };

    public:
        /**
         * @brief 按选项创建存储，复用或新建运行时注册表。
         * @param Options 按值接收的容量、工作线程数及注册表配置。
         * @throws std::invalid_argument 容量、线程数或初始版本无效时。
         */
        explicit AccountStore(StoreOptions Options = {});

        /**
         * @brief 禁止复制账户存储。
         * @param 1 被禁止复制的存储。
         */
        AccountStore(const AccountStore&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的存储。
         * @return 此操作已禁用。
         */
        auto operator=(const AccountStore&) -> AccountStore& = delete;

        /** @brief 销毁存储时封止认证并按配置请求撤销运行时。 */
        ~AccountStore();

        /**
         * @brief 封止新认证，并按配置请求封止 runtime 准入。
         * @details 本操作不关闭协议 I/O。
         * @note runtime 封止请求的错误被忽略。
         */
        auto Seal() noexcept
            -> void;

        /**
         * @brief 借用账户运行时注册表句柄。
         * @return 共享指针的只读引用，有效期不超过本存储对象。
         */
        [[nodiscard]] auto RuntimeRegistry() const noexcept
            -> const std::shared_ptr<RuntimeReg>&;

        /**
         * @brief 注册凭据域并返回对应固定位置的视图。
         * @param Scope 要注册或查询的非零凭据域。
         * @return 成功返回视图；域无效、容量不足、封存或并发变更时返回错误。
         */
        [[nodiscard]] auto CompileScope(const CredentialScope Scope)
            -> std::expected<CredentialIndexView, Failure>;

        /**
         * @brief 准备新增账户或替换该账户的完整材料。
         * @param Definition 按值接收的账户材料与策略。
         * @return 成功返回候选更新；配置、容量、封存或并发变更失败时返回错误。
         * @note 候选更新须提交后才发布认证快照。
         */
        [[nodiscard]] auto PrepareUpsert(AccountDefinition Definition)
            -> std::expected<PreparedAccountUpdate, Failure>;

        /**
         * @brief 准备替换完整账户集合及其凭据索引。
         * @param Definitions 调用期间借用的完整账户定义集合。
         * @return 成功返回候选更新；配置、容量、封存或并发变更失败时返回错误。
         * @note 准备不发布候选快照，已有租约保留旧绑定。
         */
        [[nodiscard]] auto PrepareReplacement(const std::span<const AccountDefinition> Definitions)
            -> std::expected<PreparedAccountUpdate, Failure>;

        /**
         * @brief 准备从候选快照移除账户。
         * @param Id 要移除的非零账户标识。
         * @return 成功返回候选更新；账户不存在、封存或并发变更时返回错误。
         */
        [[nodiscard]] auto PrepareRemove(const Prism::AccountId Id)
            -> std::expected<PreparedAccountUpdate, Failure>;

        /**
         * @brief 应用 runtime 变更并发布已准备的认证快照。
         * @param Update 待提交的候选更新；成功时消耗候选快照。
         * @return 成功无值；状态、竞争或 runtime 应用失败时返回错误。
         */
        [[nodiscard]] auto Commit(PreparedAccountUpdate& Update)
            -> std::expected<void, Failure>;

        /**
         * @brief 只发布已准备的认证快照。
         * @param Update 待提交的候选更新；成功时消耗候选快照。
         * @return 成功无值；状态或竞争失败时返回错误。
         * @details runtime 事务由调用者处理。
         */
        [[nodiscard]] auto CommitSnapshot(PreparedAccountUpdate& Update)
            -> std::expected<void, Failure>;

        /**
         * @brief 为候选快照准备可回滚的运行时绑定事务。
         * @param Update 尚未提交的候选更新；成功时保存事务句柄。
         * @return 成功返回事务；候选状态、资源或并发变更失败时返回错误。
         * @note 准备阶段不发布运行时绑定。
         */
        [[nodiscard]] auto PrepareRuntimeTransaction(PreparedAccountUpdate& Update)
            -> std::expected<std::shared_ptr<RuntimeReg::RuntimeBindingTransaction>, Failure>;

        /**
         * @brief 从当前快照查找账户绑定。
         * @param Id 要查找的账户标识。
         * @return 找到时返回共享持有的绑定，否则返回空指针。
         */
        [[nodiscard]] auto FindById(const Prism::AccountId Id) const noexcept
            -> std::shared_ptr<const AccountBinding>;

        /**
         * @brief 请求撤销账户准入。
         * @param Id 要撤销的账户标识。
         * @return 请求成功时无值；账户不存在或撤销失败时返回错误。
         * @details 不负责取消会话或关闭 I/O。
         */
        [[nodiscard]] auto Revoke(const Prism::AccountId Id) const noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 读取当前账户快照的大小。
         * @return 当前快照中的账户数量。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /**
         * @brief 复制当前快照中的全部账户标识。
         * @return 当前账户标识的向量，可为空。
         */
        [[nodiscard]] auto AccountIds() const
            -> std::vector<Prism::AccountId>;

        /**
         * @brief 同步遍历当前账户快照中的绑定。
         * @tparam Function 接收绑定的回调类型。
         * @param Visitor 每个绑定调用一次；快照保留至遍历结束。
         */
        template <typename Function>
        auto ForEach(Function&& Visitor) const
            -> void
        {
            const auto Snapshot = State_->Snapshot.load(std::memory_order_acquire);
            for (const auto& Binding : Snapshot->Bindings)
            {
                Visitor(Binding);
            }
        }

    private:
        /**
         * @brief 查找或登记凭据域的固定索引位置。
         * @param Scope 要查找或登记的非零凭据域。
         * @return 成功返回从零开始的位置；域无效或数量达到上限时返回错误。
         */
        [[nodiscard]] auto EnsureScope(const CredentialScope Scope)
            -> std::expected<std::size_t, Failure>;

        /**
         * @brief 按账户标识获取运行时的内部声明。
         * @param Id 目标账户标识。
         * @return 运行时句柄或错误；当前声明没有定义。
         */
        [[nodiscard]] auto RuntimeFor(const Prism::AccountId Id)
            -> std::expected<std::shared_ptr<AccountRuntime>, Failure>;

        /**
         * @brief 根据材料、策略和基础快照准备账户绑定。
         * @param Definition 按值接收的账户材料与策略。
         * @param Base 借用的基础快照，用于查找原账户速率状态。
         * @return 成功返回新绑定；材料、策略或运行时准备失败时返回错误。
         */
        [[nodiscard]] auto BuildBinding(AccountDefinition Definition,
            const std::shared_ptr<const Detail::AccountSnapshot>& Base)
            -> std::expected<std::shared_ptr<const AccountBinding>, Failure>;

        /**
         * @brief 整理候选绑定并构建各凭据域索引。
         * @param Base 借用的基础快照。
         * @param Next 待整理的候选快照。
         * @return 成功返回持有两个快照的更新；索引构建失败时返回错误。
         */
        [[nodiscard]] auto FinishPrepared(const std::shared_ptr<const Detail::AccountSnapshot>& Base,
            std::shared_ptr<Detail::AccountSnapshot> Next)
            -> std::expected<PreparedAccountUpdate, Failure>;

        /**
         * @brief 在调用者持有变更门时准备运行时绑定事务。
         * @param RuntimeRegistry 借用的运行时注册表句柄。
         * @param Update 尚未提交的候选更新；成功时保存事务。
         * @return 成功返回事务；输入、资源或注册表准备失败时返回错误。
         */
        [[nodiscard]] static auto PrepareRuntimeTransactionUnlocked(
            const std::shared_ptr<RuntimeReg>& RuntimeRegistry, PreparedAccountUpdate& Update)
            -> std::expected<std::shared_ptr<RuntimeReg::RuntimeBindingTransaction>, Failure>;

        /**
         * @brief 在调用者持有变更门并完成校验后发布候选快照。
         * @param Update 待发布的更新；发布后清除所属状态及基础快照。
         * @return 发布完成时成功无值。
         */
        [[nodiscard]] auto CommitSnapshotLocked(PreparedAccountUpdate& Update)
            -> std::expected<void, Failure>;
        /** @brief 创建存储时保存的配置。 */
        const StoreOptions Options_;
        /** @brief 共享持有的账户运行时注册表。 */
        std::shared_ptr<RuntimeReg> RuntimeRegistry_;
        /** @brief 供认证视图共享的快照和准入状态。 */
        std::shared_ptr<Detail::AccountStoreState> State_;
        /** @brief 保护冷路径变更的原子门。 */
        std::atomic_flag Mutation_ = ATOMIC_FLAG_INIT;
        /** @brief 按固定索引位置保存的凭据域。 */
        std::vector<CredentialScope> Scopes_;
    };
} // namespace Prism::Account
