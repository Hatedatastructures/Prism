/** @file 账户比较只使用目录中同一代次的计数，不读取明细会话。 */
import type { AccountRecord, EffectivePolicy } from '../../Services/DataSource.ts';

export function AccountPortion(Accounts: readonly AccountRecord[], Selected: AccountRecord) {
    const Rows = Accounts.filter(Row => Row.GenerationId === Selected.GenerationId);
    if (Rows.length < 2 || !Rows.some(Row => Row.Id === Selected.Id) ||
        new Set(Rows.map(Row => Row.Id)).size !== Rows.length) return null;
    const Roots = Rows.reduce((Sum, Row) => Sum + BigInt(Row.ActiveSessions), 0n);
    const Totals = Rows.every(Row => Row.Traffic) ? {
        Up: Rows.reduce((Sum, Row) => Sum + BigInt(Row.Traffic!.Up), 0n),
        Down: Rows.reduce((Sum, Row) => Sum + BigInt(Row.Traffic!.Down), 0n),
    } : null;
    return { Count: Rows.length, Roots, Totals };
}

/** 快照的策略值是开放字段，只有精确的非负整数字段才可换算为限速和数量。 */
export function AccountLimits(Policy: EffectivePolicy | null | undefined) {
    if (!Policy) return [];
    return ([
        ['max_connections', '连接上限', 'count'],
        ['max_streams', '子流上限', 'count'],
        ['upload_bytes_per_second', '上行限速', 'rate'],
        ['download_bytes_per_second', '下行限速', 'rate'],
    ] as const).flatMap(([Field, Label, Kind]) => {
        const Raw = Policy[Field];
        const Known = Raw === null || (typeof Raw === 'number' && Number.isSafeInteger(Raw) && Raw >= 0) ||
            (typeof Raw === 'string' && /^(0|[1-9]\d*)$/.test(Raw) && Raw.length <= 20);
        if (!Known || (Raw !== null && BigInt(String(Raw)) > 18446744073709551615n)) return [];
        return [{ Field, Label, Kind, Value: Raw === null ? null : String(Raw) }];
    });
}
