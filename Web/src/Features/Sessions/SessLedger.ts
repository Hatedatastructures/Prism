import type { SessionRecord } from '../../Services/DataSource';

/** @brief 最近一次从当前列表消失的会话及记录时间，不推断会话已关闭。 */
export type RecentSessionObservation = Readonly<{ Session: SessionRecord; LastObservedAt: number }>;

/** @brief 同一数据来源和筛选范围下的当前及近期会话快照。 */
export type SessionSnapshotLedger = Readonly<{
    /** @brief 数据来源身份范围。 */
    SourceScope: string;
    /** @brief 列表筛选条件范围。 */
    FilterScope: string;
    /** @brief 本次读取的会话列表。 */
    Current: readonly SessionRecord[];
    /** @brief 从当前列表消失但仍在保留期内的会话。 */
    Recent: readonly RecentSessionObservation[];
}>;

/** @brief 合并本次会话快照及近期观察记录所需的输入。 */
type ReconcileSessionSnapshotInput = Readonly<{
    Previous: SessionSnapshotLedger | null;
    Current: readonly SessionRecord[];
    SourceScope: string;
    FilterScope: string;
    SampledAt: number;
    RetentionMs: number;
    Limit: number;
}>;

/**
 * @brief 拼接会话及其所属资源身份，供快照内去重。
 * @param Value 会话记录。
 * @return 包含进程、代次、工作线程、账户和会话标识的键。
 */
function SessionKey(Value: SessionRecord): string {
    return [Value.ProcessId, Value.GenerationId, Value.WorkerId, Value.AccountId, Value.Id].join('\u001f');
}

/**
 * @brief 合并当前和近期会话；来源或筛选范围变化时丢弃旧观察。
 * @param Input 前次快照、本次列表、范围、采样时间与保留限制。
 * @return 包含当前列表和按时间倒序截取的近期观察，不代表会话关闭状态。
 */
export function ReconcileSessionSnapshot(Input: ReconcileSessionSnapshotInput): SessionSnapshotLedger {
    const Previous = Input.Previous;
    if (!Previous || Previous.SourceScope !== Input.SourceScope || Previous.FilterScope !== Input.FilterScope)
        return {
            SourceScope: Input.SourceScope,
            FilterScope: Input.FilterScope,
            Current: Input.Current,
            Recent: [],
        };

    const CurrentKeys = new Set(Input.Current.map(SessionKey));
    const Recent = new Map<string, RecentSessionObservation>();
    const RetentionMs = Math.max(0, Input.RetentionMs);
    for (const Observation of Previous.Recent) {
        const Age = Input.SampledAt - Observation.LastObservedAt;
        const Key = SessionKey(Observation.Session);
        if (!CurrentKeys.has(Key) && Age <= RetentionMs) Recent.set(Key, Observation);
    }

    for (const Session of Previous.Current) {
        const Key = SessionKey(Session);
        if (!CurrentKeys.has(Key)) Recent.set(Key, { Session, LastObservedAt: Input.SampledAt });
    }

    return {
        SourceScope: Input.SourceScope,
        FilterScope: Input.FilterScope,
        Current: Input.Current,
        Recent: [...Recent.values()]
            .sort((Left, Right) => Right.LastObservedAt - Left.LastObservedAt)
            .slice(0, Math.max(0, Input.Limit)),
    };
}
