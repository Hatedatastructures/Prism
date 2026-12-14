/**
 * @file Storage.hpp
 * @brief 管理 SessionRegistry 的快照、逻辑删除和 hook 投递。
 */

#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/Registry/Info.hpp>
#include <Prism/Runtime/Session/Registry/Retirement.hpp>

#include <boost/unordered/unordered_flat_map.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>

namespace Prism::Runtime::Detail
{

    /** @brief 用账户标识和运行时身份区分账户运行实例。 */
    struct AccountRuntimeKey final
    {
        /** @brief 账户标识的整数值。 */
        std::uint64_t Account{0};
        /** @brief 区分同一账户不同运行实例的身份。 */
        Prism::Account::AccountRuntimeIdentity Runtime{};

        /**
         * @brief 比较账户运行实例键的顺序。
         * @param Left 左侧账户运行实例键。
         * @param Right 右侧账户运行实例键。
         * @return 先按账户、再按运行时身份比较，左侧较小时返回 true，否则返回 false。
         */
        friend auto operator<(const AccountRuntimeKey& Left, const AccountRuntimeKey& Right) noexcept
            -> bool
        {
            if (Left.Account != Right.Account)
            {
                return Left.Account < Right.Account;
            }
            return Left.Runtime < Right.Runtime;
        }
    };

    /** @brief 被拒绝准入的账户运行实例集合。 */
    using DeniedAccountRuntimeSet = std::set<AccountRuntimeKey>;

    /** @brief 关联会话信息与注册表条目。 */
    struct SessionRegistryRecord final
    {
        /** @brief 快照中的会话信息值。 */
        SessionInfo Info;
        /** @brief 共享的注册及退休状态。 */
        std::shared_ptr<SessionRegistryEntry> Entry;
    };

    /** @brief 缓存行对齐的独立并发分片，消除全局 CoW 锁争用与整片深拷贝。 */
    struct alignas(64) RecordShard final
    {
        /** @brief 分片级轻量自旋锁，免去 64 份 OS 互斥体句柄分配。 */
        mutable Prism::Executor::SpinMutex Gate;
        /** @brief 分片内 O(1) 平坦哈希会话表。 */
        boost::unordered_flat_map<std::uint64_t, SessionRegistryRecord> Entries;
    };

    /** @brief 64 分片并发会话记录表。 */
    struct ShardedRecords final
    {
        /** @brief 分片总数（2 的幂，按位掩码寻址）。 */
        static constexpr std::size_t ShardCount{64U};
        /** @brief 独立缓存行对齐分片数组。 */
        std::array<RecordShard, ShardCount> Shards;

        /** @brief 按会话 ID 定位可变分片。 */
        [[nodiscard]] auto ShardFor(const std::uint64_t Id) noexcept
            -> RecordShard&
        {
            return Shards[static_cast<std::size_t>(Id & (ShardCount - 1U))];
        }

        /** @brief 按会话 ID 定位只读分片。 */
        [[nodiscard]] auto ShardFor(const std::uint64_t Id) const noexcept
            -> const RecordShard&
        {
            return Shards[static_cast<std::size_t>(Id & (ShardCount - 1U))];
        }

        /** @brief 共享锁查询并复制单条记录，O(1) 无全局争用。 */
        [[nodiscard]] auto FindCopy(const std::uint64_t Id) const
            -> std::optional<SessionRegistryRecord>
        {
            const auto& Shard = ShardFor(Id);
            std::scoped_lock Lock(Shard.Gate);
            const auto It = Shard.Entries.find(Id);
            if (It == Shard.Entries.end())
            {
                return std::nullopt;
            }
            return It->second;
        }

        /** @brief 逐片持共享锁遍历全部记录。 */
        template <class CallbackType>
        auto ForEach(CallbackType&& Callback) const
            -> void
        {
            for (const auto& Shard : Shards)
            {
                std::scoped_lock Lock(Shard.Gate);
                for (const auto& [Id, RecordValue] : Shard.Entries)
                {
                    Callback(Id, RecordValue);
                }
            }
        }
    };

    /** @brief 保存会话注册记录、拒绝集合及注册表状态。 */
    struct SessionRegistryState final
    {
        /** @brief 64 分片独立加锁的 O(1) 会话记录表。 */
        ShardedRecords Records;
        /** @brief 当前已发布且未逻辑删除的活动会话数，供 Size O(1) 读取。 */
        alignas(64) std::atomic<std::size_t> ActiveCount{0};
        /** @brief 原子发布的账户运行实例拒绝集合快照。 */
        alignas(64) std::atomic<std::shared_ptr<const DeniedAccountRuntimeSet>> DeniedAccountRuntimes{
            std::make_shared<const DeniedAccountRuntimeSet>()};
        /** @brief 拒绝集合中的条目计数；为零时跳过 atomic<shared_ptr> 锁开销。 */
        std::atomic<std::size_t> DeniedAccountRuntimeCount{0};
        /** @brief 注册表是否已进入拒绝新注册的停机阶段。 */
        std::atomic<bool> ShuttingDown{false};
        /** @brief 接收会话标识和失败值的注册表错误回调。 */
        std::function<void(std::uint64_t, Prism::Fault::Failure)> OnError;
        /** @brief 接收会话标识和指标的注册表回调。 */
        std::function<void(std::uint64_t, const SessionMetrics&)> OnMetrics;
    };

    /** @brief 为会话注册表回调保存弱引用及会话标识。 */
    struct SessionRegistryHookContext final
    {
        /** @brief 弱引用注册表状态，避免回调延长其生命周期。 */
        std::weak_ptr<SessionRegistryState> StateValue;
        /** @brief 弱引用注册条目，用于检查回调投递时的可见性。 */
        std::weak_ptr<SessionRegistryEntry> EntryValue;
        /** @brief 回调关联的会话标识。 */
        std::uint64_t Id{0};
    };

    /** @brief 提供会话注册记录的复制和更新操作。 */
    class Storage final
    {
    public:
        /** @brief 提供待更新的会话条目、标识和信息。 */
        struct UpdateRequest final
        {
            /** @brief 待更新记录对应的共享注册条目。 */
            std::shared_ptr<SessionRegistryEntry> EntryValue;
            /** @brief 待更新记录的会话标识。 */
            std::uint64_t Id{0};
            /** @brief 携带身份校验信息和待发布字段的会话信息。 */
            SessionInfo Info;
        };

        /**
         * @brief 检查注册条目的公开可见性。
         * @param Entry 同步借用的注册条目句柄，可以为空。
         * @return 条目非空、注册已提交且尚未逻辑删除时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsPublished(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> bool;

        /**
         * @brief 获取查询期间仍可见的注册条目所持控制器。
         * @param Entry 同步借用的注册条目句柄，可以为空。
         * @return 两次可见性检查均通过且控制器非空时返回共享句柄，否则返回空句柄。
         * @note 返回后条目仍可能并发退休。
         */
        [[nodiscard]] static auto GetActiveControl(const std::shared_ptr<SessionRegistryEntry>& Entry)
            -> std::shared_ptr<SessionControl>;

        /**
         * @brief 查询账户运行实例是否处于拒绝集合中。
         * @param StateValue 同步借用的非空注册表状态。
         * @param Account 账户标识的整数值。
         * @param Runtime 账户运行实例身份。
         * @return 集合包含该键时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsAccountRuntimeDenied(
            const std::shared_ptr<SessionRegistryState>& StateValue, const std::uint64_t Account,
            const Prism::Account::AccountRuntimeIdentity& Runtime)
            -> bool;

        /**
         * @brief 原子发布账户运行实例的准入拒绝标记。
         * @param StateValue 同步借用的非空注册表状态。
         * @param Account 非零账户标识的整数值。
         * @param Runtime 有效的账户运行实例身份。
         * @return 已加入或原本已存在时成功；身份无效或复制、发布失败时返回错误。
         */
        [[nodiscard]] static auto DenyAccountRuntime(const std::shared_ptr<SessionRegistryState>& StateValue,
            const std::uint64_t Account, const Prism::Account::AccountRuntimeIdentity& Runtime)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 原子移除账户运行实例的准入拒绝标记。
         * @param StateValue 同步借用的非空注册表状态。
         * @param Account 非零账户标识的整数值。
         * @param Runtime 有效的账户运行实例身份。
         * @return 已移除或原本不存在时成功；身份无效或复制、发布失败时返回错误。
         */
        [[nodiscard]] static auto RemoveAccountRuntimeDenial(
            const std::shared_ptr<SessionRegistryState>& StateValue, const std::uint64_t Account,
            const Prism::Account::AccountRuntimeIdentity& Runtime)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 为已发布且未删除条目计入活动会话数。
         * @param StateValue 同步借用的注册表状态。
         * @param Entry 同步借用的注册条目句柄。
         */
        static auto CountPublished(const std::shared_ptr<SessionRegistryState>& StateValue,
            const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> void;

        /**
         * @brief 逻辑删除条目并清空其控制器句柄，不请求取消或发布退休回执。
         * @param Entry 同步借用的注册条目句柄，可以为空。
         * @return 首次标记删除时返回 true；条目为空或已删除时返回 false。
         */
        static auto RetireRecord(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> bool;

        /**
         * @brief 逻辑删除条目、扣减活动会话计数并清空控制器句柄。
         * @param StateValue 同步借用的注册表状态；可为空。
         * @param Entry 同步借用的注册条目句柄，可以为空。
         * @return 首次标记删除时返回 true；条目为空或已删除时返回 false。
         */
        static auto RetireRecord(const std::shared_ptr<SessionRegistryState>& StateValue,
            const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> bool;

        /**
         * @brief 尝试压实匹配条目所在分片中已删除且收到退休回执的记录。
         * @param StateValue 同步借用的注册表状态；为空时不操作。
         * @param Id 用于核对条目和选择分片的会话标识。
         * @param Entry 同步借用的注册条目；为空或与当前记录不匹配时不操作。
         * @note 注入失败或异常时保留逻辑删除状态，可由后续压实处理。
         */
        static auto EraseRetired(const std::shared_ptr<SessionRegistryState>& StateValue, std::uint64_t Id,
            const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> void;

        /**
         * @brief 检查停机状态、账户身份配对及账户运行实例拒绝门。
         * @param StateValue 同步借用的非空注册表状态。
         * @param Info 同步借用的会话信息。
         * @return 停机、账户与运行时身份不配对或命中拒绝门时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto AccountRegistrationDenied(
            const std::shared_ptr<SessionRegistryState>& StateValue, const SessionInfo& Info)
            -> bool;

        /**
         * @brief 尝试压实已删除且收到退休回执的记录；故障注入时保留现有快照。
         * @param StateValue 同步借用的非空注册表状态；分配异常可能传播。
         */
        static auto TryCompact(const std::shared_ptr<SessionRegistryState>& StateValue)
            -> void;

        /**
         * @brief 逻辑删除当前记录并发布空映射，不请求取消或发布退休回执。
         * @param StateValue 同步借用的非空注册表状态；分配异常可能传播。
         */
        static auto ClearRecords(const std::shared_ptr<SessionRegistryState>& StateValue)
            -> void;

        /**
         * @brief 使用同一 registration entry 原子发布准入后的值更新。
         * @param StateValue 同步借用的非空注册表状态。
         * @param Request 按值接收的条目、身份和待更新会话信息；仅发布可变字段。
         * @return 更新成功返回 true；身份不匹配、记录不可见或账户准入被拒绝返回 false。
         * @details 发布前后均检查账户准入。
         * @note 发布后准入被拒绝时逻辑退休记录；无账户会话须同时没有账户和 Runtime 身份。
         *       分配异常可能传播。
         */
        [[nodiscard]] static auto Update(const std::shared_ptr<SessionRegistryState>& StateValue,
            UpdateRequest Request)
            -> bool;

        /**
         * @brief 为条目的控制器安装转发错误和指标的弱引用回调。
         * @param StateValue 同步借用的非空注册表状态。
         * @param Id 回调关联的会话标识。
         * @param Entry 同步借用的非空注册条目。
         * @return 两个回调均安装时成功；控制器为空或故障注入时返回错误。
         * @note 安装异常可能传播；指标回调安装失败时错误回调可能已安装。
         */
        static auto InstallHooks(const std::shared_ptr<SessionRegistryState>& StateValue, std::uint64_t Id,
            const std::shared_ptr<SessionRegistryEntry>& Entry)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 条目可见且状态和错误回调存在时同步转发错误。
         * @param Context 同步借用的弱引用上下文。
         * @param Failure 按值交付给回调的失败值。
         */
        static auto DispatchError(const SessionRegistryHookContext& Context, Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 条目可见且状态和指标回调存在时同步转发指标。
         * @param Context 同步借用的弱引用上下文。
         * @param Metrics 同步借用并交给回调的会话指标。
         */
        static auto DispatchMetrics(const SessionRegistryHookContext& Context, const SessionMetrics& Metrics)
            -> void;

    private:
        /** @brief 压实已删除且收到退休回执的记录。 */
        static auto CompactRemoved(const std::shared_ptr<SessionRegistryState>& StateValue)
            -> void;
    };

} // namespace Prism::Runtime::Detail
