import type { HistoryPoint, ProtocolRecord, UInt64Value } from '../Services/DataSource.ts';

/**
 * @brief 用两个累计计数计算每秒速率。
 * @param Current 当前累计计数；空值表示不可用。
 * @param Previous 上一次累计计数；空值表示不可用。
 * @param ElapsedMs 两次采样间隔，以毫秒计。
 * @return 每秒速率；缺值、间隔无效或计数回退时返回 null。
 * @throws 非整数或无法转换为整数的计数会使 BigInt 转换失败。
 */
export function CounterDelta(
    Current: UInt64Value | null,
    Previous: UInt64Value | null,
    ElapsedMs: number,
): number | null {
    if (Current === null || Previous === null || ElapsedMs <= 0 || !Number.isFinite(ElapsedMs)) return null;
    const Delta = BigInt(Current) - BigInt(Previous);
    return Delta < 0n ? null : (Number(Delta) * 1000) / ElapsedMs;
}
/**
 * @brief 计算两个计数的百分比。
 * @param Numerator 分子计数。
 * @param Denominator 分母计数。
 * @return 截断到百分比小数点后两位的结果；缺值或分母不大于零时返回 null。
 * @throws 非整数或无法转换为整数的计数会使 BigInt 转换失败。
 */
export function Fraction(Numerator: UInt64Value | null, Denominator: UInt64Value | null): number | null {
    if (Numerator === null || Denominator === null || BigInt(Denominator) <= 0n) return null;
    return Number((BigInt(Numerator) * 10000n) / BigInt(Denominator)) / 100;
}
/**
 * @brief 根据标识选择资源；明确指定的目标未命中时不替换为其他资源。
 * @tparam Value 带资源标识的记录类型。
 * @param Rows 候选资源。
 * @param Id 要选择的标识；空字符串选择首项。
 * @return 匹配资源或首项；未命中或列表为空时返回 null。
 */
export function SelectResource<Value extends Readonly<{ Id: string }>>(
    Rows: readonly Value[],
    Id: string,
): Value | null {
    return Id ? (Rows.find(Row => Row.Id === Id) ?? null) : (Rows[0] ?? null);
}
/**
 * @brief 汇总各协议类型的活动会话，并标记未归属和重复类型。
 * @param Protocols 协议实例或类型记录。
 * @param Total 总活动会话数。
 * @return 按会话数降序排列的分布及可用性、完整性和重复类型状态。
 * @throws 非整数或无法转换为整数的计数会使 BigInt 转换失败。
 */
export function ProtocolDistribution(Protocols: readonly ProtocolRecord[], Total: UInt64Value) {
    const HasKind = Protocols.some(Protocol => Protocol.Kind !== undefined);
    const Candidates = HasKind ? Protocols.filter(Protocol => Protocol.Kind === 'type') : Protocols;
    const Names = new Set<string>();
    const Rows: { Id: string; Name: string; Count: string; Percent: number | null }[] = [];
    for (const Protocol of Candidates) {
        const Key = Protocol.TypeKey ?? Protocol.Name.toLowerCase();
        if (Names.has(Key) || Protocol.ActiveSessions === null) continue;
        Names.add(Key);
        Rows.push({
            Id: Protocol.Id,
            Name: Protocol.Name,
            Count: String(Protocol.ActiveSessions),
            Percent: Fraction(Protocol.ActiveSessions, Total),
        });
    }
    const Known = Rows.reduce((Sum, Row) => Sum + BigInt(Row.Count), 0n);
    const Unknown = BigInt(Total) - Known;
    if (Unknown > 0n)
        Rows.push({
            Id: 'unattributed',
            Name: '未识别 / 未归属',
            Count: Unknown.toString(),
            Percent: Fraction(Unknown.toString(), Total),
        });
    return {
        Rows: Rows.sort((A, B) =>
            BigInt(A.Count) > BigInt(B.Count) ? -1 : BigInt(A.Count) < BigInt(B.Count) ? 1 : 0,
        ),
        Available: !HasKind || Candidates.length > 0,
        Complete: Known <= BigInt(Total),
        DuplicateTypes: Candidates.filter(Protocol => Protocol.ActiveSessions !== null).length > Names.size,
    };
}
/**
 * @brief 将历史样本转换为图表点，并在缺失区间插入空点。
 * @param Items 历史指标样本。
 * @param ResolutionMs 样本区间长度的毫秒文本。
 * @param Gaps 记录缺失的时间区间。
 * @return 按时间排序的图表点；流量以每秒字节数、延迟以毫秒表示。
 * @throws 非整数或无法转换为整数的样本计数会使 BigInt 转换失败。
 */
export function HistoryChartPoints(
    Items: readonly HistoryPoint[],
    ResolutionMs: string,
    Gaps: readonly Readonly<{ From: string; To: string; Reason: string }>[] = [],
) {
    const Points = Items.map(Item => {
        const Seconds = Number(Item.ObservedMs ?? ResolutionMs) / 1000;
        return {
            Time: Date.parse(Item.Time),
            Up: Item.UpBytes === null || Seconds <= 0 ? null : Number(BigInt(Item.UpBytes)) / Seconds,
            Down: Item.DownBytes === null || Seconds <= 0 ? null : Number(BigInt(Item.DownBytes)) / Seconds,
            P50: Item.P50Us === null ? null : Number(BigInt(Item.P50Us)) / 1000,
            P95: Item.P95Us === null ? null : Number(BigInt(Item.P95Us)) / 1000,
            P99: Item.P99Us === null ? null : Number(BigInt(Item.P99Us)) / 1000,
            Samples: Item.SampleCount,
            Active: Item.Active === null ? null : Number(BigInt(Item.Active)),
        };
    }).sort((Left, Right) => Left.Time - Right.Time);
    const Width = Number(ResolutionMs);
    const Intervals = Gaps.map(Gap => ({ From: Date.parse(Gap.From), To: Date.parse(Gap.To) }))
        .filter(Gap => Gap.To > Gap.From).sort((Left, Right) => Left.From - Right.From);
    let Cursor = 0;
    const EmptyPoint = (Time: number): (typeof Points)[number] => ({
        Time,
        Up: null,
        Down: null,
        P50: null,
        P95: null,
        P99: null,
        Active: null,
        Samples: '0',
    });
    const Result: typeof Points = [];
    for (const Point of Points) {
        const Previous = Result[Result.length - 1];
        if (Previous && Point.Time > Previous.Time) {
            while (Cursor < Intervals.length && Intervals[Cursor]!.To <= Previous.Time) Cursor++;
            const Gap = Intervals[Cursor];
            if (Gap && Gap.From < Point.Time) {
                const Start = Math.max(Previous.Time, Gap.From),
                    End = Math.min(Point.Time, Gap.To);
                Result.push(EmptyPoint(Start + (End - Start) / 2));
            } else if (Width > 0 && Point.Time - Previous.Time > Width) {
                Result.push(EmptyPoint(Previous.Time + Width));
            }
        }
        while (Cursor < Intervals.length && Intervals[Cursor]!.To <= Point.Time) Cursor++;
        const Gap = Intervals[Cursor];
        Result.push(Gap && Gap.From <= Point.Time ? EmptyPoint(Point.Time) : Point);
    }
    return Result;
}
