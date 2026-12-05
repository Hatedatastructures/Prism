/**
 * @file FairSched.hpp
 * @brief worker 亲和的账户加权、流分层 DRR 调度器。
 * @details 限速阻塞请求保留槽位，不进入就绪集合。
 */
#pragma once

#include "../Detail/FixedTable.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace Prism::Experiments::Scheduler
{

    /** @brief 按账户权重和流配额分配服务字节数。 */
    class FairSched final
    {
    public:
        /** @brief 使用默认预算构造调度器。 */
        FairSched() noexcept = default;

        /**
         * @brief 使用指定预算构造调度器。
         * @param BudgetValue 按值保存的容量和服务参数。
         */
        explicit FairSched(Budget BudgetValue) noexcept : Budget_(BudgetValue)
        {
        }

        /**
         * @brief 禁止复制调度器状态。
         * @param 1 被拒绝复制的调度器。
         */
        FairSched(const FairSched&) = delete;

        /**
         * @brief 禁止复制赋值调度器状态。
         * @param 1 被拒绝赋值的调度器。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(const FairSched&)
            -> FairSched& = delete;

        /**
         * @brief 禁止移动调度器状态。
         * @param 1 被拒绝移动的调度器。
         */
        FairSched(FairSched&&) = delete;

        /**
         * @brief 禁止移动赋值调度器状态。
         * @param 1 被拒绝赋值的调度器。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(FairSched&&)
            -> FairSched& = delete;

        /**
         * @brief 提交或更新一个请求。
         * @param RequestValue 按值接收的请求。
         * @return 新增返回 Accepted 或 RateBlocked，更新返回 Updated 或 RateBlocked，在途重复返回 Duplicate；
         *         取消、无效、worker 不匹配和容量不足分别返回 Cancelled、InvalidRequest、WorkerMismatch 和 QueueFull。
         */
        [[nodiscard]] auto Submit(Request RequestValue) noexcept
            -> Result
        {
            if (RequestValue.Cancelled)
            {
                return MakeResult(RequestValue, ResultStatus::Cancelled);
            }
            if (!PrepareRequest(RequestValue))
            {
                return MakeResult(RequestValue, ResultStatus::InvalidRequest);
            }
            if (!WorkerMatches(RequestValue))
            {
                return MakeResult(RequestValue, ResultStatus::WorkerMismatch);
            }

            const auto Existing = Table_.Find(RequestValue.RequestId);
            if (Existing != Detail::NoIndex)
            {
                return UpdateExisting(RequestValue, Existing);
            }
            if (Table_.Size() >= EffectiveQueueSize())
            {
                return MakeResult(RequestValue, ResultStatus::QueueFull);
            }

            auto AccountIndex = Table_.FindAccount(RequestValue.AccountId);
            if (AccountIndex == Detail::NoIndex)
            {
                if (Table_.AccountCount() >= EffectiveAccountSize())
                {
                    return MakeResult(RequestValue, ResultStatus::QueueFull);
                }
                AccountIndex = Table_.CreateAccount(RequestValue.AccountId, RequestValue.Weight);
            }
            else if (Table_.AccountAt(AccountIndex).ActiveCount >= EffectiveStreamSize())
            {
                return MakeResult(RequestValue, ResultStatus::QueueFull);
            }
            if (AccountIndex == Detail::NoIndex)
            {
                return MakeResult(RequestValue, ResultStatus::QueueFull);
            }

            Table_.AccountAt(AccountIndex).Weight =
                (std::max)(Table_.AccountAt(AccountIndex).Weight, RequestValue.Weight);

            const auto EntryIndex = Table_.Add(RequestValue, AccountIndex);
            if (EntryIndex == Detail::NoIndex)
            {
                return MakeResult(RequestValue, ResultStatus::QueueFull);
            }
            if (RequestValue.RateBlocked)
            {
                return MakeResult(RequestValue, ResultStatus::RateBlocked);
            }
            return MakeResult(RequestValue, ResultStatus::Accepted);
        }

        /**
         * @brief 取得一轮服务。
         * @param Now 为统一调用接口保留，本调度器不使用。
         * @return 可授予服务时返回 Ready 和服务字节数，否则返回 Empty。
         */
        [[nodiscard]] auto Next(std::uint64_t Now = 0) noexcept
            -> Result
        {
            (void)Now;
            const auto AccountIndex = SelectAccount();
            if (AccountIndex == Detail::NoIndex)
            {
                return MakeEmpty(ResultStatus::Empty);
            }
            const auto EntryIndex = SelectEntry(AccountIndex);
            if (EntryIndex == Detail::NoIndex)
            {
                return MakeEmpty(ResultStatus::Empty);
            }

            auto& AccountValue = Table_.AccountAt(AccountIndex);
            auto& EntryValue = Table_.EntryAt(EntryIndex);
            const auto Previous = AccountValue.Cursor;
            if (Previous != EntryIndex)
            {
                EntryValue.ConsecutiveTurns = 0;
            }
            AddDeficit(AccountValue, EntryValue);
            const auto Grant = CalculateGrant(AccountValue, EntryValue);
            if (Grant == 0)
            {
                return MakeEmpty(ResultStatus::Empty);
            }

            AccountValue.Deficit -= Grant;
            if (Grant >= EntryValue.Deficit)
            {
                EntryValue.Deficit = 0;
            }
            else
            {
                EntryValue.Deficit -= Grant;
            }

            AccountValue.Cursor = EntryIndex;
            ++AccountValue.ConsecutiveTurns;
            ++EntryValue.ConsecutiveTurns;
            Table_.SetState(EntryIndex, Detail::EntryState::InFlight);
            EntryValue.Value.RateBlocked = false;
            EntryValue.Value.RemainingBytes -= Grant;

            auto ResultValue = MakeResult(EntryValue.Value, ResultStatus::Ready);
            ResultValue.GrantedBytes = Grant;
            ResultValue.RemainingBytes = EntryValue.Value.RemainingBytes;
            return ResultValue;
        }

        /**
         * @brief 回收上一轮服务结果。
         * @param ResultValue 按值接收的服务结果。
         * @return 剩余请求返回 Accepted，限速返回 RateBlocked，完成或取消返回 Completed 或 Cancelled；
         *         请求不存在返回 NotFound，未处于在途状态返回 Duplicate。
         */
        [[nodiscard]] auto Requeue(Result ResultValue) noexcept
            -> Result
        {
            const auto EntryIndex = Table_.Find(ResultValue.RequestId);
            if (EntryIndex == Detail::NoIndex)
            {
                return MakeResult(ResultValue, ResultStatus::NotFound);
            }
            auto& EntryValue = Table_.EntryAt(EntryIndex);
            if (EntryValue.State != Detail::EntryState::InFlight)
            {
                return MakeResult(EntryValue.Value, ResultStatus::Duplicate);
            }
            if (ResultValue.Cancelled)
            {
                const auto RequestValue = EntryValue.Value;
                Table_.Remove(EntryIndex);
                return MakeResult(RequestValue, ResultStatus::Cancelled);
            }
            if (ResultValue.RateBlocked)
            {
                if (ResultValue.RemainingBytes != 0)
                {
                    EntryValue.Value.RemainingBytes = ResultValue.RemainingBytes;
                }
                EntryValue.Value.RateBlocked = true;
                Table_.SetState(EntryIndex, Detail::EntryState::RateBlocked);
                return MakeResult(EntryValue.Value, ResultStatus::RateBlocked);
            }

            EntryValue.Value.RemainingBytes = ResultValue.RemainingBytes;
            EntryValue.Value.RateBlocked = false;
            if (EntryValue.Value.RemainingBytes == 0)
            {
                const auto RequestValue = EntryValue.Value;
                Table_.Remove(EntryIndex);
                return MakeResult(RequestValue, ResultStatus::Completed);
            }
            Table_.SetState(EntryIndex, Detail::EntryState::Ready);
            return MakeResult(EntryValue.Value, ResultStatus::Accepted);
        }

        /**
         * @brief 以队列接口提交请求。
         * @param RequestValue 按值接收的请求。
         * @return 与 Submit 的结果相同。
         */
        [[nodiscard]] auto Enqueue(Request RequestValue) noexcept
            -> Result
        {
            return Submit(RequestValue);
        }

        /**
         * @brief 以队列接口取得下一轮服务。
         * @param Now 为统一调用接口保留，本调度器不使用。
         * @return 与 Next 的结果相同。
         */
        [[nodiscard]] auto Dequeue(std::uint64_t Now = 0) noexcept
            -> Result
        {
            return Next(Now);
        }

        /**
         * @brief 以队列接口回收服务结果。
         * @param ResultValue 按值接收的服务结果。
         * @return 与 Requeue 的结果相同。
         */
        [[nodiscard]] auto Complete(Result ResultValue) noexcept
            -> Result
        {
            return Requeue(ResultValue);
        }

        /**
         * @brief 取消并移除请求。
         * @param RequestIdValue 请求标识。
         * @return 找到请求时返回 Cancelled，否则返回 NotFound。
         */
        [[nodiscard]] auto Cancel(Prism::RequestId RequestIdValue) noexcept
            -> Result
        {
            const auto EntryIndex = Table_.Find(RequestIdValue);
            if (EntryIndex == Detail::NoIndex)
            {
                return MakeEmpty(ResultStatus::NotFound);
            }
            const auto RequestValue = Table_.EntryAt(EntryIndex).Value;
            Table_.Remove(EntryIndex);
            return MakeResult(RequestValue, ResultStatus::Cancelled);
        }

        /**
         * @brief 将限速阻塞请求重新放回就绪集合。
         * @param RequestIdValue 请求标识。
         * @return 原为阻塞返回 Accepted，已就绪返回 Updated，其他在途状态返回 Duplicate；
         *         未找到请求返回 NotFound。
         */
        [[nodiscard]] auto Unblock(Prism::RequestId RequestIdValue) noexcept
            -> Result
        {
            const auto EntryIndex = Table_.Find(RequestIdValue);
            if (EntryIndex == Detail::NoIndex)
            {
                return MakeEmpty(ResultStatus::NotFound);
            }
            auto& EntryValue = Table_.EntryAt(EntryIndex);
            if (EntryValue.State == Detail::EntryState::Ready)
            {
                return MakeResult(EntryValue.Value, ResultStatus::Updated);
            }
            if (EntryValue.State != Detail::EntryState::RateBlocked)
            {
                return MakeResult(EntryValue.Value, ResultStatus::Duplicate);
            }
            EntryValue.Value.RateBlocked = false;
            Table_.SetState(EntryIndex, Detail::EntryState::Ready);
            return MakeResult(EntryValue.Value, ResultStatus::Accepted);
        }

        /** @brief 预热边界；固定槽位实现无需在热路径分配。 */
        auto Warmup() noexcept
            -> void
        {
        }

        /**
         * @brief 查询登记的请求数。
         * @return 各状态请求的总数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Table_.Size();
        }

        /**
         * @brief 查询就绪请求数。
         * @return 当前处于就绪状态的请求数。
         */
        [[nodiscard]] auto ReadyCount() const noexcept
            -> std::size_t
        {
            return Table_.ReadyCount();
        }

        /**
         * @brief 查询限速阻塞请求数。
         * @return 当前处于限速阻塞状态的请求数。
         */
        [[nodiscard]] auto BlockedCount() const noexcept
            -> std::size_t
        {
            return Table_.BlockedCount();
        }

        /**
         * @brief 查询请求槽位容量。
         * @return 预算值按固定表上下界约束后的容量。
         */
        [[nodiscard]] auto Capacity() const noexcept
            -> std::size_t
        {
            return EffectiveQueueSize();
        }

    private:
        /**
         * @brief 补全请求的字节字段并检查身份。
         * @param RequestValue 借用并在字段为零时补全的请求。
         * @return 身份有效且剩余字节非零时返回 true，否则返回 false。
         */
        static auto PrepareRequest(Request& RequestValue) noexcept
            -> bool
        {
            if (RequestValue.RemainingBytes == 0)
            {
                RequestValue.RemainingBytes = RequestValue.Bytes;
            }
            if (RequestValue.Bytes == 0)
            {
                RequestValue.Bytes = RequestValue.RemainingBytes;
            }
            return static_cast<bool>(RequestValue.RequestId) && static_cast<bool>(RequestValue.AccountId) &&
                static_cast<bool>(RequestValue.StreamId) && RequestValue.RemainingBytes != 0;
        }

        /**
         * @brief 检查请求是否属于本调度器 worker。
         * @param RequestValue 借用的待检查请求。
         * @return 预算未限定 worker 或 worker 匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WorkerMatches(const Request& RequestValue) const noexcept
            -> bool
        {
            return !Budget_.WorkerId || Budget_.WorkerId == RequestValue.WorkerId;
        }

        /**
         * @brief 计算受限的请求槽位容量。
         * @return 位于一和固定表上限之间的容量。
         */
        [[nodiscard]] auto EffectiveQueueSize() const noexcept
            -> std::size_t
        {
            return std::clamp(Budget_.MaxQueueSize, std::size_t{1}, Detail::FixedTable::MaxEntries);
        }

        /**
         * @brief 计算受限的账户容量。
         * @return 位于一和固定表账户上限之间的容量。
         */
        [[nodiscard]] auto EffectiveAccountSize() const noexcept
            -> std::size_t
        {
            return std::clamp(Budget_.MaxAccounts, std::size_t{1}, Detail::FixedTable::MaxAccounts);
        }

        /**
         * @brief 计算受限的单账户流容量。
         * @return 位于一和固定表槽位上限之间的容量。
         */
        [[nodiscard]] auto EffectiveStreamSize() const noexcept
            -> std::size_t
        {
            return std::clamp(Budget_.MaxStreamsPerAccount, std::size_t{1}, Detail::FixedTable::MaxEntries);
        }

        /**
         * @brief 选择请求或预算提供的连续服务轮数。
         * @param RequestValue 借用的请求配置。
         * @return 非零请求上限；请求未指定时返回预算上限。
         */
        [[nodiscard]] auto MaxTurns(const Request& RequestValue) const noexcept
            -> std::uint32_t
        {
            if (RequestValue.MaxConsecutiveTurns == 0)
            {
                return Budget_.MaxConsecutiveTurns;
            }
            return RequestValue.MaxConsecutiveTurns;
        }

        /**
         * @brief 选择账户级 DRR 字节配额。
         * @param RequestValue 借用的请求配置。
         * @return 按预算账户配额、请求配额、默认配额顺序取得的非零字节数。
         */
        [[nodiscard]] auto AccountQuantum(const Request& RequestValue) const noexcept
            -> std::uint64_t
        {
            if (Budget_.AccountQuantumBytes != 0)
            {
                return Budget_.AccountQuantumBytes;
            }
            if (RequestValue.QuantumBytes != 0)
            {
                return RequestValue.QuantumBytes;
            }
            if (Budget_.QuantumBytes != 0)
            {
                return Budget_.QuantumBytes;
            }
            return 1;
        }

        /**
         * @brief 选择流级 DRR 字节配额。
         * @param RequestValue 借用的请求配置。
         * @return 请求或预算配额中的非零字节数，均未设置时返回一。
         */
        [[nodiscard]] auto StreamQuantum(const Request& RequestValue) const noexcept
            -> std::uint64_t
        {
            if (RequestValue.QuantumBytes != 0)
            {
                return RequestValue.QuantumBytes;
            }
            if (Budget_.QuantumBytes != 0)
            {
                return Budget_.QuantumBytes;
            }
            return 1;
        }

        /**
         * @brief 选择本轮可用突发字节上限。
         * @param RequestValue 借用的请求配置。
         * @param Available 无显式上限时采用的可用字节数。
         * @return 请求与预算上限的较小非零值，或回退到 Available。
         */
        [[nodiscard]] auto MaxBurst(const Request& RequestValue, const std::uint64_t Available) const noexcept
            -> std::uint64_t
        {
            if (RequestValue.MaxBurstBytes != 0 && Budget_.MaxBurstBytes != 0)
            {
                return (std::min)(static_cast<std::uint64_t>(RequestValue.MaxBurstBytes),
                                  static_cast<std::uint64_t>(Budget_.MaxBurstBytes));
            }
            if (RequestValue.MaxBurstBytes != 0)
            {
                return RequestValue.MaxBurstBytes;
            }
            if (Budget_.MaxBurstBytes != 0)
            {
                return Budget_.MaxBurstBytes;
            }
            return Available;
        }

        /**
         * @brief 饱和相加两个无符号整数。
         * @param Left 左操作数。
         * @param Right 右操作数。
         * @return 不溢出时返回和，否则返回无符号整数上限。
         */
        static auto SaturatingAdd(std::uint64_t Left, std::uint64_t Right) noexcept
            -> std::uint64_t
        {
            if (Right > std::numeric_limits<std::uint64_t>::max() - Left)
            {
                return std::numeric_limits<std::uint64_t>::max();
            }
            return Left + Right;
        }

        /**
         * @brief 饱和相乘两个无符号整数。
         * @param Left 左操作数。
         * @param Right 右操作数。
         * @return 不溢出时返回积，否则返回无符号整数上限。
         */
        static auto SaturatingMultiply(std::uint64_t Left, std::uint64_t Right) noexcept
            -> std::uint64_t
        {
            if (Left != 0 && Right > std::numeric_limits<std::uint64_t>::max() / Left)
            {
                return std::numeric_limits<std::uint64_t>::max();
            }
            return Left * Right;
        }

        /**
         * @brief 为本轮账户和流增加 DRR 赤字。
         * @param AccountValue 借用并更新的账户状态。
         * @param EntryValue 借用并更新的请求槽位。
         */
        auto AddDeficit(Detail::Account& AccountValue, Detail::Entry& EntryValue) const noexcept
            -> void
        {
            auto AccountWeight = AccountValue.Weight;
            if (AccountWeight == 0)
            {
                AccountWeight = 1U;
            }
            const auto AccountValueBytes =
                SaturatingMultiply(AccountQuantum(EntryValue.Value), AccountWeight);
            AccountValue.Deficit = SaturatingAdd(AccountValue.Deficit, AccountValueBytes);
            EntryValue.Deficit = SaturatingAdd(EntryValue.Deficit, StreamQuantum(EntryValue.Value));
        }

        /**
         * @brief 计算本轮可授予字节数。
         * @param AccountValue 借用的账户状态。
         * @param EntryValue 借用的请求槽位。
         * @return 剩余量、账户赤字、流信用和突发上限中的最小值。
         */
        [[nodiscard]] auto CalculateGrant(const Detail::Account& AccountValue,
                                          const Detail::Entry& EntryValue) const noexcept
            -> std::uint64_t
        {
            auto Weight = AccountValue.Weight;
            if (Weight == 0)
            {
                Weight = 1U;
            }
            const auto WeightedQuantum = SaturatingMultiply(AccountQuantum(EntryValue.Value), Weight);
            const auto StreamCredit = (std::max)(EntryValue.Deficit, WeightedQuantum);
            const auto Burst = MaxBurst(EntryValue.Value, StreamCredit);
            return (std::min)({EntryValue.Value.RemainingBytes, AccountValue.Deficit, StreamCredit, Burst});
        }

        /**
         * @brief 轮转选择存在就绪流的账户。
         * @return 选中的账户槽位；没有可用账户时返回 NoIndex。
         */
        [[nodiscard]] auto SelectAccount() noexcept
            -> std::size_t
        {
            const auto Limit = EffectiveAccountSize();
            for (std::size_t Offset = 0; Offset < Limit; ++Offset)
            {
                const auto Index = (AccountCursor_ + Offset) % Limit;
                const auto& AccountValue = Table_.AccountAt(Index);
                if (AccountValue.Used && AccountValue.ReadyCount != 0)
                {
                    AccountCursor_ = (Index + 1) % Limit;
                    return Index;
                }
            }
            return Detail::NoIndex;
        }

        /**
         * @brief 选择账户下一轮就绪流。
         * @param AccountIndex 要轮转的账户槽位。
         * @return 选中槽位；无匹配流时返回 NoIndex。
         */
        [[nodiscard]] auto SelectEntry(std::size_t AccountIndex) const noexcept
            -> std::size_t
        {
            const auto& AccountValue = Table_.AccountAt(AccountIndex);
            std::size_t Start = 0;
            if (AccountValue.Cursor != Detail::NoIndex)
            {
                Start = (AccountValue.Cursor + 1) % Detail::FixedTable::MaxEntries;
            }
            std::size_t Fallback = Detail::NoIndex;
            for (std::size_t Offset = 0; Offset < Detail::FixedTable::MaxEntries; ++Offset)
            {
                const auto Index = (Start + Offset) % Detail::FixedTable::MaxEntries;
                const auto& EntryValue = Table_.EntryAt(Index);
                if (EntryValue.State != Detail::EntryState::Ready || EntryValue.AccountIndex != AccountIndex)
                {
                    continue;
                }
                if (Fallback == Detail::NoIndex)
                {
                    Fallback = Index;
                }
                const auto Turns = MaxTurns(EntryValue.Value);
                if (AccountValue.ReadyCount > 1 && Turns != 0 && EntryValue.ConsecutiveTurns >= Turns)
                {
                    continue;
                }
                return Index;
            }
            return Fallback;
        }

        /**
         * @brief 更新非在途请求的槽位和状态。
         * @param RequestValue 按值接收的新请求状态。
         * @param EntryIndex 要更新的请求槽位。
         * @return 在途时为 Duplicate，否则为 Updated 或 RateBlocked。
         */
        [[nodiscard]] auto UpdateExisting(Request RequestValue, std::size_t EntryIndex) noexcept
            -> Result
        {
            auto& EntryValue = Table_.EntryAt(EntryIndex);
            if (EntryValue.State == Detail::EntryState::InFlight)
            {
                return MakeResult(EntryValue.Value, ResultStatus::Duplicate);
            }
            EntryValue.Value = RequestValue;
            auto& AccountValue = Table_.AccountAt(EntryValue.AccountIndex);
            AccountValue.Weight = (std::max)(AccountValue.Weight, RequestValue.Weight);
            if (RequestValue.RateBlocked)
            {
                Table_.SetState(EntryIndex, Detail::EntryState::RateBlocked);
                return MakeResult(RequestValue, ResultStatus::RateBlocked);
            }
            Table_.SetState(EntryIndex, Detail::EntryState::Ready);
            return MakeResult(RequestValue, ResultStatus::Updated);
        }

        /**
         * @brief 创建仅含状态的结果。
         * @param StatusValue 要保存的结果状态。
         * @return 未含请求身份的调度结果。
         */
        static auto MakeEmpty(ResultStatus StatusValue) noexcept
            -> Result
        {
            Result ResultValue;
            ResultValue.Status = StatusValue;
            return ResultValue;
        }

        /**
         * @brief 从请求复制身份状态并覆盖结果状态。
         * @param RequestValue 借用的来源请求。
         * @param StatusValue 要保存的结果状态。
         * @return 包含请求身份和指定状态的结果。
         */
        static auto MakeResult(const Request& RequestValue, ResultStatus StatusValue) noexcept
            -> Result
        {
            Result ResultValue;
            ResultValue.Status = StatusValue;
            ResultValue.RequestId = RequestValue.RequestId;
            ResultValue.AccountId = RequestValue.AccountId;
            ResultValue.StreamId = RequestValue.StreamId;
            ResultValue.WorkerId = RequestValue.WorkerId;
            ResultValue.Priority = RequestValue.Priority;
            ResultValue.RemainingBytes = RequestValue.RemainingBytes;
            ResultValue.RateBlocked = RequestValue.RateBlocked;
            ResultValue.Cancelled = RequestValue.Cancelled;
            return ResultValue;
        }

        /**
         * @brief 从现有结果复制并覆盖状态。
         * @param ResultValue 借用的来源结果。
         * @param StatusValue 要覆盖的结果状态。
         * @return 修改状态后的结果副本。
         */
        static auto MakeResult(const Result& ResultValue, ResultStatus StatusValue) noexcept
            -> Result
        {
            auto FinalValue = ResultValue;
            FinalValue.Status = StatusValue;
            return FinalValue;
        }

        /** @brief 本调度器的容量和服务参数。 */
        Budget Budget_{};
        /** @brief 保存请求与账户状态的固定槽位表。 */
        Detail::FixedTable Table_{};
        /** @brief 下次账户轮转的起始槽位。 */
        std::size_t AccountCursor_{0};
    };

} // namespace Prism::Experiments::Scheduler
