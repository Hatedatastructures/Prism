/**
 * @file Readings.hpp
 * @brief 运行历史、账户用量和目录查询的管理值类型。
 */
#pragma once

#include <Prism/Telemetry/Statistics/Analysis/HistogramModels.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace Prism::Operations
{
    /** @brief 同一时间范围的一条或多条资源序列。 */
    struct HistoryRead final
    {
        /** @brief 依请求顺序排列。批量请求每个资源依次为流量和准入延迟。 */
        std::vector<Prism::Statistics::HistoryQuery> Queries;
    };

    /** @brief 同一控制线程时刻取得的不可变历史结果，避免响应脱敏时复制直方图。 */
    struct HistoryWindows final
    {
        /** @brief 顺序和请求一致，序列化只输出时间、统计数值与固定覆盖说明。 */
        std::shared_ptr<const std::vector<Prism::Statistics::HistoryResult>> Values;
    };

    /** @brief 查询当前周期的账户账本。 */
    struct UsageRead final
    {
        /** @brief 当前代次中已配置的账户标识。 */
        std::string Key;
    };

    /** @brief 余额由持久化所有者计算，未设总额时不提供余额。 */
    struct UsageView final
    {
        /** @brief 稳定的账户标识。 */
        std::string Key;
        /** @brief 周期开始的 UTC 毫秒。 */
        std::uint64_t Start{0};
        /** @brief 周期结束的 UTC 毫秒，永久周期为空。 */
        std::optional<std::uint64_t> End;
        /** @brief 当前周期的账本修订号。 */
        std::uint64_t Revision{0};
        /** @brief 本周期当前总额，包含额外授权。 */
        std::optional<std::uint64_t> Limit;
        /** @brief 已结算字节数。 */
        std::uint64_t Settled{0};
        /** @brief 已预约且尚未结算的字节数。 */
        std::uint64_t Reserved{0};
        /** @brief 上次进程未结清的字节数。 */
        std::uint64_t Uncertain{0};
        /** @brief 可继续申请的字节数。 */
        std::optional<std::uint64_t> Remaining;
        /** @brief 已超过当前限制的字节数。 */
        std::uint64_t Overage{0};
        /** @brief 本周期追加的额度。 */
        std::uint64_t Additional{0};
    };

    /** @brief 对公开目录按关键字查找。 */
    struct SearchRead final
    {
        /** @brief 已解码的查询文本。 */
        std::string Text;
        /** @brief 返回记录数上限。 */
        std::size_t Limit{20U};
    };

    /** @brief 仅含公开配置身份或运行编号的目录检索结果。 */
    struct SearchHit final
    {
        /** @brief 命中条目的公开资源种类。 */
        std::string Kind;
        /** @brief 命中条目的公开资源标识。 */
        std::string Id;
        /** @brief 资源显示名称。 */
        std::string Label;
        /** @brief 当前资源的补充信息。 */
        std::string Detail;
        /** @brief 仅精确命中活动会话时提供的父身份。 */
        std::uint64_t Process{0};
        /** @brief 会话归属代次。 */
        std::uint64_t Generation{0};
        /** @brief 会话归属工作线程。 */
        std::uint64_t Worker{0};
        /** @brief 关联账户编号，尚未完成认证时为零。 */
        std::uint64_t Account{0};
    };

    /** @brief 受请求条数约束的搜索结果。 */
    struct SearchResults final
    {
        /** @brief 按目录顺序排列的公开资源。 */
        std::vector<SearchHit> Items;
    };
} // namespace Prism::Operations
