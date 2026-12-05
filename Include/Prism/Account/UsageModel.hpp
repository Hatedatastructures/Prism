/** @file UsageModel.hpp
 * @brief 持久流量账本的领域请求、预约和余额；字节均为逻辑有效载荷。
 */
#pragma once
#include <Prism/Account/PolicyCfg.hpp>
#include <cstdint>
#include <optional>
#include <string>

namespace Prism::Account
{
    /** @brief 固定偏移的自然周期；所有边界为 UTC Unix 毫秒，结束边界不包含。 */
    struct UsageCycle final
    {
        /** @brief 包含的起点，单位为 UTC Unix 毫秒。 */
        std::int64_t Start{0};
        /** @brief 不包含的终点，单位为 UTC Unix 毫秒；空值表示无终点。 */
        std::optional<std::int64_t> End;
        /**
         * @brief 比较两个结算周期。
         * @param 1 第一个周期。
         * @param 2 第二个周期。
         * @return 起点和终点均相同时返回 true，否则返回 false。
         */
        friend auto operator==(const UsageCycle&, const UsageCycle&)
            -> bool = default;
    };

    /** @brief 周期选择由持久调度所有；当前未结束周期不因配置变更或时钟回拨重建。 */
    struct UsageCycleRequest final
    {
        /** @brief 持久账本使用的账户键。 */
        std::string AccountKey;
        /** @brief 期望采用的周期配置。 */
        CycleConfiguration Desired;
        /** @brief 计算周期时使用的 UTC Unix 毫秒。 */
        std::int64_t Now{0};
    };

    /** @brief 记录当前周期、当前配置和待生效配置。 */
    struct UsageSchedule final
    {
        /** @brief 当前账本使用的周期边界。 */
        UsageCycle Current;
        /** @brief 当前周期采用的配置。 */
        CycleConfiguration Active;
        /** @brief 在后续边界采用的期望配置。 */
        CycleConfiguration Pending;
    };

    /** @brief 周期账本唯一快照；异常占额独立于已经结清的实际使用量。 */
    struct UsageSnapshot final
    {
        /** @brief 账户键。 */
        std::string AccountKey;
        /** @brief 快照所属周期。 */
        UsageCycle Cycle;
        /** @brief 账本修订号。 */
        std::uint64_t Revision{0};
        /** @brief 该次有效流量上限；空值表示不限。 */
        std::optional<std::uint64_t> LimitBytes;
        /** @brief 已结算的有效载荷字节数。 */
        std::uint64_t SettledBytes{0};
        /** @brief 尚未结算或归还的预约字节数。 */
        std::uint64_t ReservedBytes{0};
        /** @brief 异常退出后保留占额的字节数。 */
        std::uint64_t UncertainBytes{0};
        /** @brief 人工增加的额外额度字节数。 */
        std::uint64_t AdditionalBytes{0};
        /** @brief 剩余额度字节数；不限额时为零。 */
        std::uint64_t RemainingBytes{0};
        /** @brief 超过当前额度的字节数；不限额时为零。 */
        std::uint64_t OverageBytes{0};
    };

    /** @brief 读取不会创建额度或重置账本；LimitBytes 是该次已发布有效策略。 */
    struct UsageReadRequest final
    {
        /** @brief 要读取的账户键。 */
        std::string AccountKey;
        /** @brief 要读取的周期。 */
        UsageCycle Cycle;
        /** @brief 本次读取使用的有效流量上限，空值表示不限。 */
        std::optional<std::uint64_t> LimitBytes;
    };

    /** @brief 同一 RequestKey 重试只能返回同一持久预约，不得重新发放信用。 */
    struct UsageReservationRequest final
    {
        /** @brief 目标账户、周期及有效上限。 */
        UsageReadRequest Usage;
        /** @brief 用于识别重复请求的键。 */
        std::string RequestKey;
        /** @brief 本次请求的额度字节数。 */
        std::uint64_t Bytes{1024U * 1024U};
        /** @brief 账户未完成预约的总字节上限。 */
        std::uint64_t OutstandingLimit{2U * 1024U * 1024U};
    };

    /** @brief 只有持久事务提交成功才能交给数据面消费。 */
    struct UsageReservation final
    {
        /** @brief 已提交预约的标识。 */
        std::string ReservationId;
        /** @brief 创建预约的请求键。 */
        std::string RequestKey;
        /** @brief 获得预约的账户键。 */
        std::string AccountKey;
        /** @brief 预约所属的结算周期。 */
        UsageCycle Cycle;
        /** @brief 实际授予的字节数，可能小于请求量。 */
        std::uint64_t Bytes{0};
        /** @brief 提交预约后的账本修订号。 */
        std::uint64_t Revision{0};
    };

    /**
     * @brief 累计成功量结算；同一预约的 ConsumedBytes 只增不减。
     * @details 消费量不能减少。
     */
    struct UsageSettlementRequest final
    {
        /** @brief 要结算的预约标识。 */
        std::string ReservationId;
        /** @brief 该预约累计消耗的字节数；封止后不能改变。 */
        std::uint64_t ConsumedBytes{0};
        /** @brief 为 true 时归还未消耗部分并封止预约；相同最终结算可重复提交。 */
        bool Final{false};
    };

    /** @brief 人工调整账本的方式。 */
    enum class UsageAdjustmentKind : std::uint8_t
    {
        /** @brief 增加周期额外额度。 */
        AddAllowance,
        /** @brief 释放异常情况下保留的占额。 */
        ReleaseUncertain,
    };

    /** @brief 有原因、有修订、有幂等键的人工调整，不能改写已经传输的用量。 */
    struct UsageAdjustmentRequest final
    {
        /** @brief 目标账户、周期及有效上限。 */
        UsageReadRequest Usage;
        /** @brief 要执行的调整方式。 */
        UsageAdjustmentKind Kind{UsageAdjustmentKind::AddAllowance};
        /** @brief 调整的字节数。 */
        std::uint64_t Bytes{0};
        /** @brief 执行调整时要求的账本修订号。 */
        std::uint64_t ExpectedRevision{0};
        /** @brief 用于识别重复调整的键。 */
        std::string RequestKey;
        /** @brief 调整原因。 */
        std::string Reason;
    };
} // namespace Prism::Account
