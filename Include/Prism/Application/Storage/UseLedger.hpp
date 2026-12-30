/**
 * @file UseLedger.hpp
 * @brief 仅存储线程调用的账户预约、累计结算、异常恢复后的人工调整。
 */
#pragma once
#include <Prism/Account/Policy/Calendar.hpp>
#include <Prism/Account/Usage/Model.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Sqlite.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>

namespace Prism::Application::Storage
{
    /**
     * @brief 在存储执行域内同步读写账户用量账本。
     * @note 数据库异常向调用方传播；数据库须在本对象使用期间保持存活。
     */
    class UseLedger final
    {
    public:
        /**
         * @brief 借用账本数据库创建同步适配器。
         * @param Database 存储执行域持有的数据库。
         */
        explicit UseLedger(Prism::Storage::Database& Database) : Database_(Database)
        {
        }

        /**
         * @brief 推进并保存账户的用量周期。
         * @param Request 账户、周期策略和当前时间。
         * @return 成功返回当前周期；失败返回原因。
         */
        [[nodiscard]] auto ResolveCycle(const Account::UsageCycleRequest& Request)
            -> std::expected<Account::UsageCycle, Fault::Failure>;

        /**
         * @brief 读取账户在指定周期的用量。
         * @param Request 账户、周期和额度。
         * @return 成功返回用量快照；请求无效时返回错误。
         */
        [[nodiscard]] auto Read(const Account::UsageReadRequest& Request)
            -> std::expected<Account::UsageSnapshot, Fault::Failure>;

        /**
         * @brief 按可用额度预约账户用量。
         * @param Request 账户用量、请求标识和预约额度。
         * @return 成功返回预约，授予量可能小于请求量；请求无效、冲突或无可用额度时返回错误。
         * @note 相同请求标识和内容的未结束预约返回既有结果。
         */
        [[nodiscard]] auto Reserve(const Account::UsageReservationRequest& Request)
            -> std::expected<Account::UsageReservation, Fault::Failure>;

        /**
         * @brief 按累计消耗结算预约，结束时释放未消耗额度。
         * @param Request 预约标识、累计消耗和结束标记。
         * @return 成功返回更新后的用量快照；请求无效或冲突时返回错误。
         * @note 相同累计消耗的重复结算可返回现有快照。
         */
        [[nodiscard]] auto Settle(const Account::UsageSettlementRequest& Request)
            -> std::expected<Account::UsageSnapshot, Fault::Failure>;

        /**
         * @brief 按预期版本调整账户额度或未确认用量。
         * @param Request 调整种类、数量、原因和请求标识。
         * @return 成功返回用量快照；请求无效或冲突时返回错误。
         * @note 相同请求标识和内容的重复调整返回保存的结果。
         */
        [[nodiscard]] auto Adjust(const Account::UsageAdjustmentRequest& Request)
            -> std::expected<Account::UsageSnapshot, Fault::Failure>;

        /**
         * @brief 按周期结束边界有界清理已终结的历史预约记录。
         * @param BeforeCycleEnd 仅清理 cycle_end 严格早于该 Unix 毫秒时刻的已终结记录。
         * @param Limit 单次事务最多删除的行数；零表示不执行删除。
         * @return 实际删除的历史预约行数。
         * @note 绝不删除活动预约（state=0）或永久周期记录（cycle_end 为空）。
         */
        [[nodiscard]] auto PruneClosedReservations(std::int64_t BeforeCycleEnd, std::size_t Limit)
            -> std::uint64_t;

    private:
        /**
         * @brief 保存账户当前和待生效的周期计划。
         * @param AccountKey 账户标识。
         * @param Value 要保存的周期计划。
         */
        auto StoreSchedule(std::string_view AccountKey, const Account::UsageSchedule& Value)
            -> void;

        /**
         * @brief 更新账本及预约记录中的周期结束时间。
         * @param AccountKey 账户标识。
         * @param Cycle 已更新的周期。
         */
        auto UpdateCycleEnd(std::string_view AccountKey, const Account::UsageCycle& Cycle)
            -> void;

        /**
         * @brief 构造无效参数错误。
         * @return 无效参数的失败结果。
         */
        [[nodiscard]] static auto Invalid()
            -> std::unexpected<Fault::Failure>;

        /**
         * @brief 检查用量读取请求的账户和周期。
         * @param Request 待读取的账户和周期。
         * @return 请求有效时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto Valid(const Account::UsageReadRequest& Request)
            -> bool;

        /**
         * @brief 从相邻数据库列读取周期。
         * @param Row 当前查询行。
         * @param Column 周期起点所在列。
         * @return 读取到的周期。
         */
        [[nodiscard]] static auto Cycle(const Prism::Storage::Statement& Row, int Column)
            -> Account::UsageCycle;

        /**
         * @brief 读取可为空的无符号整数字段。
         * @param Row 当前查询行。
         * @param Column 待读取的列。
         * @return 列的值；数据库字段为空时返回空值。
         */
        [[nodiscard]] static auto OptionalUint(const Prism::Storage::Statement& Row, int Column)
            -> std::optional<std::uint64_t>;

        /**
         * @brief 绑定可为空的无符号整数。
         * @param Row 要绑定的语句。
         * @param Column 参数位置。
         * @param Value 要绑定的值，空值绑定为数据库空值。
         */
        static auto BindOptional(Prism::Storage::Statement& Row, int Column,
            std::optional<std::uint64_t> Value)
            -> void;

        /**
         * @brief 绑定周期的可选结束时间。
         * @param Row 要绑定的语句。
         * @param Column 参数位置。
         * @param Value 包含结束时间的周期。
         */
        static auto BindEnd(Prism::Storage::Statement& Row, int Column, const Account::UsageCycle& Value)
            -> void;

        /**
         * @brief 根据额度和用量更新剩余量及超额量。
         * @param[in,out] Value 待更新的用量快照。
         */
        static auto Balances(Account::UsageSnapshot& Value)
            -> void;

        /**
         * @brief 递增快照版本并重新计算余额。
         * @param[in,out] Snapshot 待更新的用量快照。
         */
        static auto Advance(Account::UsageSnapshot& Snapshot)
            -> void;

        /**
         * @brief 从数据库加载账户周期用量。
         * @param Request 账户、周期和额度。
         * @return 用量快照；无记录时返回初始快照。
         */
        [[nodiscard]] auto Load(const Account::UsageReadRequest& Request)
            -> Account::UsageSnapshot;

        /**
         * @brief 保存账户周期用量快照。
         * @param Value 要保存的用量快照。
         */
        auto Store(const Account::UsageSnapshot& Value)
            -> void;

        /**
         * @brief 汇总账户尚未结束的预约额度。
         * @param AccountKey 账户标识。
         * @return 尚未结束的预约原始额度之和，单位为字节。
         */
        [[nodiscard]] auto OutstandingBytes(std::string_view AccountKey)
            -> std::uint64_t;

        /**
         * @brief 按请求标识读取并核对已有预约。
         * @param Request 待核对的预约请求。
         * @return 匹配且有效的预约；不存在或冲突时返回错误。
         */
        [[nodiscard]] auto ExistingReservation(const Account::UsageReservationRequest& Request)
            -> std::expected<Account::UsageReservation, Fault::Failure>;

        /**
         * @brief 保存新的预约记录。
         * @param Request 原始预约请求。
         * @param Value 已授予的预约。
         */
        auto InsertReservation(const Account::UsageReservationRequest& Request,
            const Account::UsageReservation& Value)
            -> void;

        /**
         * @brief 按请求标识读取并核对已有调整。
         * @param Request 待核对的调整请求。
         * @return 匹配的调整结果；不存在或冲突时返回错误。
         */
        [[nodiscard]] auto ExistingAdjustment(const Account::UsageAdjustmentRequest& Request)
            -> std::expected<Account::UsageSnapshot, Fault::Failure>;

        /**
         * @brief 保存新的调整记录及其结果。
         * @param Request 原始调整请求。
         * @param Value 调整后的用量快照。
         */
        auto InsertAdjustment(const Account::UsageAdjustmentRequest& Request,
            const Account::UsageSnapshot& Value)
            -> void;

        /** @brief 借用的存储数据库。 */
        Prism::Storage::Database& Database_;
    };
} // namespace Prism::Application::Storage
