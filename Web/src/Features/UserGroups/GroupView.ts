/** @brief 已载入记录的指标汇总及完整性状态。 */
export type LoadedMetricSummary = Readonly<{
    /** @brief 记录为空、均不可用、部分可用或全部可用。 */
    State: 'empty' | 'unavailable' | 'partial' | 'complete';
    /** @brief 全部值可用时的十进制总和；其他状态为空。 */
    Total: string | null;
    /** @brief 已提供指标值的记录数。 */
    Known: number;
    /** @brief 已载入的记录总数。 */
    Count: number;
}>;

/**
 * @brief 汇总已载入记录的整数指标，缺值时不把部分和当作完整总量。
 * @param Values 逐条记录的指标值；空值表示未提供。
 * @return 汇总状态、可用数量和完整时的总和。
 * @throws 全部值可用但包含无法转换为整数的值时抛出错误。
 */
export function SummarizeLoadedMetric(Values: readonly (string | number | null)[]): LoadedMetricSummary {
    const KnownValues = Values.filter((Value): Value is string | number => Value !== null);
    if (Values.length === 0) return { State: 'empty', Total: null, Known: 0, Count: 0 };
    if (KnownValues.length === 0)
        return { State: 'unavailable', Total: null, Known: 0, Count: Values.length };
    if (KnownValues.length < Values.length) {
        return { State: 'partial', Total: null, Known: KnownValues.length, Count: Values.length };
    }
    const Total = KnownValues.reduce<bigint>((Sum, Value) => Sum + BigInt(Value), 0n).toString();
    return { State: 'complete', Total, Known: KnownValues.length, Count: Values.length };
}

/** @brief 当前选中的用户组目标及其载入状态。 */
export type GroupTarget = Readonly<{
    /** @brief 目标用户组标识或未分组标识。 */
    Id: string;
    /** @brief 是否选择未分组。 */
    Unassigned: boolean;
    /** @brief 非未分组目标是否不在已载入用户组中。 */
    MissingFromLoadedGroups: boolean;
}>;

/**
 * @brief 根据显式选择、默认目标和已载入列表确定用户组目标。
 * @param AvailableIds 已载入的用户组标识。
 * @param RequestedId 显式选择的标识；空白或空值使用默认值。
 * @param DefaultId 没有显式选择时使用的标识；空值选择未分组。
 * @return 目标身份、未分组标志及是否缺少已载入记录。
 */
export function ResolveGroupTarget(
    AvailableIds: readonly string[],
    RequestedId: string | null,
    DefaultId: string | null,
): GroupTarget {
    const TargetId = RequestedId?.trim() ? RequestedId : (DefaultId ?? '__unassigned__');
    const Unassigned = TargetId === '__unassigned__';
    return {
        Id: TargetId,
        Unassigned,
        MissingFromLoadedGroups: !Unassigned && !AvailableIds.includes(TargetId),
    };
}

/** @brief 账户读取界面使用的数据和请求状态。 */
export type AccountReadStatus = 'loading' | 'error' | 'stale' | 'ready' | 'unknown';

/**
 * @brief 综合已有数据、请求中和失败标志确定账户读取状态。
 * @param Input 当前数据及请求状态。
 * @return 有旧数据且失败时为 stale，否则按数据、请求和失败情况返回对应状态。
 */
export function ResolveAccountReadStatus(
    Input: Readonly<{
        HasData: boolean;
        Pending: boolean;
        Failed: boolean;
    }>,
): AccountReadStatus {
    if (Input.HasData) return Input.Failed ? 'stale' : 'ready';
    if (Input.Pending) return 'loading';
    if (Input.Failed) return 'error';
    return 'unknown';
}
