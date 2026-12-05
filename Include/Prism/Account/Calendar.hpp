/** @file Calendar.hpp
 * @brief 固定 UTC 偏移的自然日、周、月与不重置周期边界。
 */
#pragma once
#include <Prism/Account/PolicyCfg.hpp>
#include <Prism/Account/UsageModel.hpp>

#include <cstdint>
#include <expected>
#include <optional>

namespace Prism::Account
{
    /**
     * @brief 计算指定时间所属的自然结算周期。
     * @param Policy 周期类型和相对 UTC 的分钟偏移；周起点为本地周一。
     * @param UnixMilliseconds UTC Unix 毫秒，支持 1970 至 9999 年。
     * @return 成功返回周期边界；时间、偏移或周期类型无效时返回 InvalidArgument。
     * @details 不重置周期返回零起点和空终点。
     */
    [[nodiscard]] auto ResolveUsageCycle(const CycleConfiguration& Policy,
                                         const std::int64_t UnixMilliseconds)
        -> std::expected<UsageCycle, Fault::Failure>;

    /**
     * @brief 根据当前调度和期望配置计算下一调度。
     * @param Previous 已保存的调度；空值表示首次创建。
     * @param Request 期望周期和当前时间；账户键不参与计算。
     * @return 返回新的调度；期望周期或时间无效时返回错误。
     * @details 不重置周期改为自然周期时保留旧起点。
     * @note 首次创建立即采用期望配置；现有周期未结束时记录待生效配置。
     * @note 不重置周期切换到自然周期时先设置终点，到边界后才更新生效配置。
     * @note 存储实现须在同一事务中保存结果和周期终点的修订。
     */
    [[nodiscard]] auto AdvanceUsageSchedule(const std::optional<UsageSchedule>& Previous,
                                            const UsageCycleRequest& Request)
        -> std::expected<UsageSchedule, Fault::Failure>;
} // namespace Prism::Account
