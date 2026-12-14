import type { OverviewSnapshot, TrafficSample, UInt64Value } from '../../Services/DataSource.ts';

/** @brief 相邻快照采样的速率点：时间取后一采样，上下行以字节每秒计，null 表示无法计算或跨长缺口。 */
export type SamplePoint = Readonly<{ Time: string; Up: number | null; Down: number | null }>;

/**
 * @brief 用相邻累计字节和时间差计算单方向速率。
 * @param Previous 上一次累计字节数。
 * @param Current 本次累计字节数。
 * @param Seconds 两次采样的时间差，单位为秒。
 * @return 字节每秒；时间差无效或非正、计数解析失败或回退时返回 null。
 */
function CounterRate(Previous: string | number, Current: string | number, Seconds: number): number | null {
    if (!Number.isFinite(Seconds) || Seconds <= 0) return null;
    try {
        const Difference = BigInt(Current) - BigInt(Previous);
        return Difference < 0n ? null : Number(Difference) / Seconds;
    } catch {
        return null;
    }
}

/**
 * @brief 按输入顺序将相邻累计字节采样换算为上下行速率；超过 MaxGapMs 时保留 null 断点。
 * @param History 按原顺序使用的快照采样。
 * @param MaxGapMs 可选的最大连续采样间隔（毫秒）；超过该跨度时不跨缺口连线。
 * @return 以后一个采样时间表示的速率点；不足两个采样时为空数组。
 */
export function BuildSnapshotTrafficSeries(
    History: readonly TrafficSample[],
    MaxGapMs?: number,
): SamplePoint[] {
    const EnforceGap = MaxGapMs !== undefined && Number.isFinite(MaxGapMs) && MaxGapMs > 0;
    return History.slice(1).map((Sample, Index) => {
        const Previous = History[Index];
        if (!Previous) return { Time: Sample.Time, Up: null, Down: null };
        const DeltaMs = Date.parse(Sample.Time) - Date.parse(Previous.Time);
        if (!Number.isFinite(DeltaMs) || DeltaMs <= 0 || (EnforceGap && DeltaMs > MaxGapMs)) {
            return { Time: Sample.Time, Up: null, Down: null };
        }
        const Seconds = DeltaMs / 1000;
        return {
            Time: Sample.Time,
            Up: CounterRate(Previous.Traffic.Up, Sample.Traffic.Up, Seconds),
            Down: CounterRate(Previous.Traffic.Down, Sample.Traffic.Down, Seconds),
        };
    });
}

/** 同一次进程快照中，最近连续采样段的完成计数和耗时。 */
export type ActivityWindow = Readonly<{
    DurationMs: number;
    End: number;
    Completed: bigint;
    Errors: bigint;
}>;

/** 先按整数求差，避免大计数转浮点后吞掉小增量。 */
export function Increase(Before: UInt64Value, After: UInt64Value): bigint | null {
    if (typeof Before === 'number' && !Number.isSafeInteger(Before)) return null;
    if (typeof After === 'number' && !Number.isSafeInteger(After)) return null;
    if (!/^\d+$/.test(String(Before)) || !/^\d+$/.test(String(After))) return null;
    const Delta = BigInt(After) - BigInt(Before);
    return Delta >= 0n ? Delta : null;
}

/**
 * @brief 只取进程历史末端连续的至多 60 秒。首个采样点没有增量。
 * @note 计数回退、时间倒序、异常间隔和错误数大于完成数均截断窗口。
 * @note 完成事件可能来自复用流等多种对象，不能据此计算 TCP 建连数。
 */
export function RecentActivity(
    Snapshot: Pick<OverviewSnapshot, 'Traffic' | 'History' | 'SampledAt' | 'SampleIntervalMs'>,
): ActivityWindow | null {
    const { History, Traffic } = Snapshot;
    const Last = History.at(-1);
    if (!Traffic.Available || !Last || History.length < 2) return null;
    const End = Date.parse(Last.Time);
    const Age = Date.parse(Snapshot.SampledAt) - End;
    const Interval = Number(Snapshot.SampleIntervalMs);
    if (!Number.isFinite(Age) || Age < 0 || !Number.isFinite(Interval) || Interval <= 0 || Age > Interval * 2)
        return null;

    let Start = End;
    let Completed = 0n;
    let Errors = 0n;
    for (let Index = History.length - 1; Index > 0; --Index) {
        const Current = History[Index]!;
        const Previous = History[Index - 1]!;
        const Time = Date.parse(Previous.Time);
        if (!Number.isFinite(Time) || Time >= Start || Start - Time > Interval * 2 || End - Time > 60_000)
            break;
        const Count = Increase(Previous.Traffic.Events, Current.Traffic.Events);
        const Failed = Increase(Previous.Traffic.Errors, Current.Traffic.Errors);
        if (Count === null || Failed === null || Failed > Count) break;
        Completed += Count;
        Errors += Failed;
        Start = Time;
    }
    return End > Start ? { DurationMs: End - Start, End, Completed, Errors } : null;
}

const Decimal = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });

/** 保留小于显示精度的正数，零分母不生成比例。 */
export function Proportion(Part: bigint, Total: bigint): string {
    if (Total === 0n || Part > Total || Part < 0n) return '—';
    if (Part > 0n && Part * 10_000n < Total) return '<0.01%';
    if (Part < Total && (Total - Part) * 10_000n < Total) return '>99.99%';
    return Decimal.format(Number(Part) / Number(Total) * 100) + '%';
}

export function PerSecond(Count: bigint, DurationMs: number): string {
    const Rate = Number(Count) * 1000 / DurationMs;
    return Rate > 0 && Rate < 0.01 ? '<0.01' : Decimal.format(Rate);
}

export function Seconds(DurationMs: number): string {
    return Decimal.format(DurationMs / 1000) + ' 秒';
}
