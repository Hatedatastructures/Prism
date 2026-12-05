/**
 * @file FixedTable.hpp
 * @brief 提供调度器的固定容量账户与请求存储。
 * @details 请求槽位只保存一个状态。
 */
#pragma once

#include "../Core/Types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace Prism::Experiments::Scheduler::Detail
{

    /** @brief 表示未找到槽位或链表末尾。 */
    inline constexpr std::size_t NoIndex{static_cast<std::size_t>(-1)};

    /** @brief 请求槽位的当前状态。 */
    enum class EntryState : std::uint8_t
    {
        /** @brief 槽位空闲。 */
        Free,
        /** @brief 请求可参与调度。 */
        Ready,
        /** @brief 请求的调度机会在途。 */
        InFlight,
        /** @brief 请求受速率限制。 */
        RateBlocked,
    };

    /** @brief 保存一个请求及其账户内的调度状态。 */
    struct Entry final
    {
        /** @brief 当前请求值。 */
        Request Value{};
        /** @brief 槽位状态。 */
        EntryState State{EntryState::Free};
        /** @brief 所属账户槽位下标。 */
        std::size_t AccountIndex{NoIndex};
        /** @brief 同一账户的下一个请求槽位。 */
        std::size_t NextInAccount{NoIndex};
        /** @brief 公平调度使用的请求字节额度。 */
        std::uint64_t Deficit{0};
        /** @brief 连续获得调度机会的次数。 */
        std::uint32_t ConsecutiveTurns{0};
    };

    /** @brief 保存账户的请求链与调度状态。 */
    struct Account final
    {
        /** @brief 账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 当前账户槽位是否已使用。 */
        bool Used{false};
        /** @brief 请求链首槽位。 */
        std::size_t Head{NoIndex};
        /** @brief 请求链尾槽位。 */
        std::size_t Tail{NoIndex};
        /** @brief 选取请求时使用的游标槽位。 */
        std::size_t Cursor{NoIndex};
        /** @brief 账户持有的请求槽位数。 */
        std::size_t ActiveCount{0};
        /** @brief 账户内处于就绪状态的请求数。 */
        std::size_t ReadyCount{0};
        /** @brief 账户的调度权重。 */
        std::uint32_t Weight{1};
        /** @brief 公平调度使用的账户字节额度。 */
        std::uint64_t Deficit{0};
        /** @brief 账户连续获得调度机会的次数。 */
        std::uint32_t ConsecutiveTurns{0};
    };

    /** @brief 保存固定数量的账户和请求槽位。 */
    class FixedTable final
    {
    public:
        /** @brief 请求槽位容量。 */
        static constexpr std::size_t MaxEntries{1024};
        /** @brief 账户槽位容量。 */
        static constexpr std::size_t MaxAccounts{128};

        /** @brief 创建账户与请求槽位均为空的固定表。 */
        FixedTable() noexcept = default;

        /**
         * @brief 禁止复制固定槽位表。
         * @param 1 被拒绝复制的源表。
         */
        FixedTable(const FixedTable&) = delete;

        /**
         * @brief 禁止复制赋值固定槽位表。
         * @param 1 被拒绝赋值的源表。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(const FixedTable&)
            -> FixedTable& = delete;

        /**
         * @brief 禁止移动固定槽位表。
         * @param 1 被拒绝移动的源表。
         */
        FixedTable(FixedTable&&) = delete;

        /**
         * @brief 禁止移动赋值固定槽位表。
         * @param 1 被拒绝赋值的源表。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(FixedTable&&)
            -> FixedTable& = delete;

        /**
         * @brief 按请求标识查找已使用的槽位。
         * @param RequestIdValue 待查找的请求标识。
         * @return 首个匹配槽位的下标；未找到返回 NoIndex。
         */
        [[nodiscard]] auto Find(Prism::RequestId RequestIdValue) const noexcept
            -> std::size_t
        {
            for (std::size_t Index = 0; Index < Entries_.size(); ++Index)
            {
                if (Entries_[Index].State != EntryState::Free &&
                    Entries_[Index].Value.RequestId == RequestIdValue)
                {
                    return Index;
                }
            }
            return NoIndex;
        }

        /**
         * @brief 按账户标识查找已使用的槽位。
         * @param AccountIdValue 待查找的账户标识。
         * @return 首个匹配槽位的下标；未找到返回 NoIndex。
         */
        [[nodiscard]] auto FindAccount(Prism::AccountId AccountIdValue) const noexcept
            -> std::size_t
        {
            for (std::size_t Index = 0; Index < Accounts_.size(); ++Index)
            {
                if (Accounts_[Index].Used && Accounts_[Index].AccountId == AccountIdValue)
                {
                    return Index;
                }
            }
            return NoIndex;
        }

        /**
         * @brief 查找空闲请求槽位。
         * @return 首个空闲槽位的下标；没有空位返回 NoIndex。
         */
        [[nodiscard]] auto FindFreeEntry() const noexcept
            -> std::size_t
        {
            for (std::size_t Index = 0; Index < Entries_.size(); ++Index)
            {
                if (Entries_[Index].State == EntryState::Free)
                {
                    return Index;
                }
            }
            return NoIndex;
        }

        /**
         * @brief 查找空闲账户槽位。
         * @return 首个空闲槽位的下标；没有空位返回 NoIndex。
         */
        [[nodiscard]] auto FindFreeAccount() const noexcept
            -> std::size_t
        {
            for (std::size_t Index = 0; Index < Accounts_.size(); ++Index)
            {
                if (!Accounts_[Index].Used)
                {
                    return Index;
                }
            }
            return NoIndex;
        }

        /**
         * @brief 分配账户槽位，不检查标识是否重复。
         * @param AccountIdValue 要保存的账户标识。
         * @param WeightValue 调度权重；零按一保存。
         * @return 新账户槽位的下标；没有空位返回 NoIndex。
         */
        auto CreateAccount(Prism::AccountId AccountIdValue, std::uint32_t WeightValue) noexcept
            -> std::size_t
        {
            const auto Index = FindFreeAccount();
            if (Index == NoIndex)
            {
                return NoIndex;
            }
            auto& AccountValue = Accounts_[Index];
            AccountValue = Account{};
            AccountValue.AccountId = AccountIdValue;
            AccountValue.Used = true;
            if (WeightValue == 0)
            {
                AccountValue.Weight = 1U;
            }
            else
            {
                AccountValue.Weight = WeightValue;
            }
            ++AccountCount_;
            return Index;
        }

        /**
         * @brief 将请求加入指定账户的链尾。
         * @param RequestValue 要保存的请求。
         * @param AccountIndex 已使用的账户槽位下标。
         * @return 新请求槽位的下标；无空位或账户无效时返回 NoIndex。
         */
        auto Add(Request RequestValue, std::size_t AccountIndex) noexcept
            -> std::size_t
        {
            const auto Index = FindFreeEntry();
            if (Index == NoIndex || AccountIndex >= Accounts_.size() || !Accounts_[AccountIndex].Used)
            {
                return NoIndex;
            }

            auto& EntryValue = Entries_[Index];
            EntryValue = Entry{};
            EntryValue.Value = RequestValue;
            EntryValue.AccountIndex = AccountIndex;
            if (RequestValue.RateBlocked)
            {
                EntryValue.State = EntryState::RateBlocked;
            }
            else
            {
                EntryValue.State = EntryState::Ready;
            }
            auto& AccountValue = Accounts_[AccountIndex];
            if (AccountValue.Tail == NoIndex)
            {
                AccountValue.Head = Index;
            }
            else
            {
                Entries_[AccountValue.Tail].NextInAccount = Index;
            }
            AccountValue.Tail = Index;
            ++AccountValue.ActiveCount;
            if (EntryValue.State == EntryState::Ready)
            {
                ++AccountValue.ReadyCount;
                ++ReadyCount_;
            }
            else
            {
                ++BlockedCount_;
            }
            ++EntryCount_;
            return Index;
        }

        /**
         * @brief 更新请求状态及相应计数。
         * @param EntryIndex 请求槽位下标；越界或空闲时不操作。
         * @param StateValue 调用方选择的新状态；状态相同时不操作。
         */
        auto SetState(std::size_t EntryIndex, EntryState StateValue) noexcept
            -> void
        {
            if (EntryIndex >= Entries_.size())
            {
                return;
            }
            auto& EntryValue = Entries_[EntryIndex];
            if (EntryValue.State == EntryState::Free || EntryValue.State == StateValue)
            {
                return;
            }
            auto& AccountValue = Accounts_[EntryValue.AccountIndex];
            RemoveStateCount(EntryValue.State, AccountValue);
            EntryValue.State = StateValue;
            AddStateCount(StateValue, AccountValue);
        }

        /**
         * @brief 移除请求，并在账户无请求时释放账户槽位。
         * @param EntryIndex 请求槽位下标；越界或空闲时不操作。
         */
        auto Remove(std::size_t EntryIndex) noexcept
            -> void
        {
            if (EntryIndex >= Entries_.size())
            {
                return;
            }
            auto& EntryValue = Entries_[EntryIndex];
            if (EntryValue.State == EntryState::Free)
            {
                return;
            }

            const auto AccountIndex = EntryValue.AccountIndex;
            auto& AccountValue = Accounts_[AccountIndex];
            RemoveStateCount(EntryValue.State, AccountValue);
            std::size_t Previous = NoIndex;
            auto Current = AccountValue.Head;
            while (Current != NoIndex)
            {
                if (Current == EntryIndex)
                {
                    if (Previous == NoIndex)
                    {
                        AccountValue.Head = Entries_[Current].NextInAccount;
                    }
                    else
                    {
                        Entries_[Previous].NextInAccount = Entries_[Current].NextInAccount;
                    }
                    if (AccountValue.Tail == Current)
                    {
                        AccountValue.Tail = Previous;
                    }
                    break;
                }
                Previous = Current;
                Current = Entries_[Current].NextInAccount;
            }
            if (AccountValue.Cursor == EntryIndex)
            {
                AccountValue.Cursor = Previous;
            }
            if (AccountValue.ActiveCount > 0)
            {
                --AccountValue.ActiveCount;
            }
            if (EntryCount_ > 0)
            {
                --EntryCount_;
            }
            EntryValue = Entry{};
            if (AccountValue.ActiveCount == 0)
            {
                AccountValue = Account{};
                if (AccountCount_ > 0)
                {
                    --AccountCount_;
                }
            }
        }

        /**
         * @brief 借用指定请求槽位。
         * @param EntryIndex 有效范围内的请求槽位下标。
         * @return 借用的槽位引用，在表存活期间有效；槽位内容可能被重置。
         */
        [[nodiscard]] auto EntryAt(std::size_t EntryIndex) noexcept
            -> Entry&
        {
            return Entries_[EntryIndex];
        }

        /**
         * @brief 只读借用指定请求槽位。
         * @param EntryIndex 有效范围内的请求槽位下标。
         * @return 借用的槽位引用，在表存活期间有效；槽位内容可能被重置。
         */
        [[nodiscard]] auto EntryAt(std::size_t EntryIndex) const noexcept
            -> const Entry&
        {
            return Entries_[EntryIndex];
        }

        /**
         * @brief 借用指定账户槽位。
         * @param AccountIndex 有效范围内的账户槽位下标。
         * @return 借用的槽位引用，在表存活期间有效；槽位内容可能被重置。
         */
        [[nodiscard]] auto AccountAt(std::size_t AccountIndex) noexcept
            -> Account&
        {
            return Accounts_[AccountIndex];
        }

        /**
         * @brief 只读借用指定账户槽位。
         * @param AccountIndex 有效范围内的账户槽位下标。
         * @return 借用的槽位引用，在表存活期间有效；槽位内容可能被重置。
         */
        [[nodiscard]] auto AccountAt(std::size_t AccountIndex) const noexcept
            -> const Account&
        {
            return Accounts_[AccountIndex];
        }

        /**
         * @brief 获取请求计数。
         * @return 请求槽位数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return EntryCount_;
        }

        /**
         * @brief 获取已使用的账户槽位数。
         * @return 账户槽位数。
         */
        [[nodiscard]] auto AccountCount() const noexcept
            -> std::size_t
        {
            return AccountCount_;
        }

        /**
         * @brief 获取就绪请求数。
         * @return 处于就绪状态的请求数。
         */
        [[nodiscard]] auto ReadyCount() const noexcept
            -> std::size_t
        {
            return ReadyCount_;
        }

        /**
         * @brief 获取受速率限制的请求数。
         * @return 处于受限状态的请求数。
         */
        [[nodiscard]] auto BlockedCount() const noexcept
            -> std::size_t
        {
            return BlockedCount_;
        }

    private:
        /**
         * @brief 从计数中移除槽位旧状态。
         * @param StateValue 槽位原来的请求状态。
         * @param AccountValue 借用并更新的所属账户。
         */
        auto RemoveStateCount(EntryState StateValue, Account& AccountValue) noexcept
            -> void
        {
            if (StateValue == EntryState::Ready)
            {
                if (ReadyCount_ > 0)
                {
                    --ReadyCount_;
                }
            }
            else if (StateValue == EntryState::RateBlocked)
            {
                if (BlockedCount_ > 0)
                {
                    --BlockedCount_;
                }
            }
            if (StateValue == EntryState::Ready && AccountValue.ReadyCount > 0)
            {
                --AccountValue.ReadyCount;
            }
        }

        /**
         * @brief 把槽位新状态加入计数。
         * @param StateValue 槽位的新请求状态。
         * @param AccountValue 借用并更新的所属账户。
         */
        auto AddStateCount(EntryState StateValue, Account& AccountValue) noexcept
            -> void
        {
            if (StateValue == EntryState::Ready)
            {
                ++ReadyCount_;
                ++AccountValue.ReadyCount;
            }
            else if (StateValue == EntryState::RateBlocked)
            {
                ++BlockedCount_;
            }
        }

        /** @brief 固定容量的请求槽位数组。 */
        std::array<Entry, MaxEntries> Entries_{};
        /** @brief 固定容量的账户槽位数组。 */
        std::array<Account, MaxAccounts> Accounts_{};
        /** @brief 当前已使用的请求槽位数。 */
        std::size_t EntryCount_{0};
        /** @brief 当前已使用的账户槽位数。 */
        std::size_t AccountCount_{0};
        /** @brief 全局处于就绪状态的请求数。 */
        std::size_t ReadyCount_{0};
        /** @brief 全局处于限速阻塞状态的请求数。 */
        std::size_t BlockedCount_{0};
    };

} // namespace Prism::Experiments::Scheduler::Detail
