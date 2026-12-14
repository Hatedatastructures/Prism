import type { ProtocolRecord } from '../../Services/DataSource';

/** 汇总、分布和配置筛选使用同一类型标识，不能按名称子串推断归属。 */
export function ProtocolKey(Row: ProtocolRecord) {
    return (Row.TypeKey ?? Row.Name).toLowerCase();
}

/** 同类型的配置共享计数。保留真实零值，缺测和冲突时不选用任意一条。 */
export function ProtocolActivity(Rows: readonly ProtocolRecord[]) {
    const HasExplicitKinds = Rows.some(Row => Row.Kind !== undefined);
    const Candidates = HasExplicitKinds ? Rows.filter(Row => Row.Kind === 'type') : Rows;
    const Types = new Map<string, { Key: string; Name: string; Count: bigint | null; Conflict: boolean }>();
    for (const Row of Candidates) {
        const Key = ProtocolKey(Row);
        const Count = Row.ActiveSessions === null ? null : BigInt(Row.ActiveSessions);
        const Seen = Types.get(Key);
        if (!Seen) Types.set(Key, { Key, Name: Row.Name, Count, Conflict: false });
        else if (Seen.Count !== Count) Seen.Conflict = true;
    }
    return [...Types.values()];
}

/** @brief 按类型去重后汇总当前可用计数；冲突和缺测不能伪装成完整值。 */
export function SummarizeProtocols(
    Rows: readonly ProtocolRecord[],
    HasMore: boolean,
): Readonly<{ Types: number; Active: string | null; Partial: boolean }> {
    const Types = ProtocolActivity(Rows);
    const Conflict = Types.some(Value => Value.Conflict);
    const Values = Types.map(Value => Value.Count);
    const Partial =
        Conflict || HasMore ||
        Values.some(Value => Value === null) ||
        (Types.length === 0 && Rows.length > 0);
    return {
        Types: Types.length,
        Active:
            Conflict || Values.length === 0 || Values.every(Value => Value === null)
                ? null
                : Values.reduce<bigint>((Sum, Value) => Sum + (Value ?? 0n), 0n).toString(),
        Partial,
    };
}

function ProtocolBytes(Rows: readonly ProtocolRecord[]) {
    const Explicit = Rows.some(Row => Row.Kind !== undefined);
    const Types = new Map<string, { Name: string; Up: bigint; Down: bigint; Known: boolean }>();
    for (const Row of Rows) {
        if (Explicit && Row.Kind !== 'type') continue;
        const Key = ProtocolKey(Row);
        const Up = BigInt(Row.Traffic?.Up ?? 0);
        const Down = BigInt(Row.Traffic?.Down ?? 0);
        const Old = Types.get(Key);
        if (Old) {
            if (!Row.Traffic || Up !== Old.Up || Down !== Old.Down) Old.Known = false;
        } else Types.set(Key, { Name: Row.Name, Up, Down, Known: !!Row.Traffic });
    }
    return Types;
}

/** 入口只报告协议名。不同类型键对应同名记录时不能按名称任取一条。 */
export function ProtocolReadings(Rows: readonly ProtocolRecord[]) {
    const Traffic = ProtocolBytes(Rows);
    type Reading = { Active: bigint | null; Up: bigint | null; Down: bigint | null };
    const Values = new Map<string, Reading | null>();
    for (const { Key, Name, Count, Conflict } of ProtocolActivity(Rows)) {
        const Label = Name.toLowerCase();
        const Total = Traffic.get(Key);
        Values.set(Label, Values.has(Label) ? null : {
            Active: Conflict ? null : Count,
            Up: Total?.Known ? Total.Up : null,
            Down: Total?.Known ? Total.Down : null,
        });
    }
    return Values;
}

/** 配置有各自的绑定，同类型共享的计数只能进入一次分布。缺失或冲突时省略该类型并提示。 */
export function ProtocolVolumes(Rows: readonly ProtocolRecord[], HasMore: boolean) {
    const Types = ProtocolBytes(Rows);
    const Parts = [...Types.entries()].flatMap(([Key, Row]) => Row.Known
        ? [{ Key, Keys: [Key], Name: Row.Name, Bytes: Row.Up + Row.Down }] : []);
    const Total = Parts.length ? Parts.reduce((Sum, Part) => Sum + Part.Bytes, 0n) : null;
    const Partial = HasMore || Parts.length !== Types.size || (!Types.size && Rows.length > 0);
    Parts.sort((A, B) => A.Bytes === B.Bytes ? A.Name.localeCompare(B.Name) : A.Bytes > B.Bytes ? -1 : 1);
    const Visible = Parts.slice(0, 4);
    const Rest = Parts.slice(Visible.length);
    if (Rest.length) Visible.push({
        Key: 'other-types', Keys: Rest.map(Part => Part.Key).sort(), Name: '其他',
        Bytes: Rest.reduce((Sum, Part) => Sum + Part.Bytes, 0n),
    });
    return { Total, Partial, Visible };
}
