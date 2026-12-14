/** @file 仅保留当前诊断对象最近一分钟收到的线程 CPU 快照。 */
export type ThreadSample = Readonly<{ Time: number; Cpu: number | null }>;
export type ThreadSamples = Readonly<{ Scope: string; Points: readonly ThreadSample[] }>;

/** 同一响应不重复入列。超过两轮轮询、时间倒退或实例变化时重新开始。 */
export function AppendThreadSample(Previous: ThreadSamples | null, Scope: string, Sample: ThreadSample): ThreadSamples {
    const Points = Previous?.Scope === Scope ? Previous.Points : [];
    const Last = Points.at(-1);
    if (Previous && Last?.Time === Sample.Time) return Previous;
    if (!Last || Sample.Time < Last.Time || Sample.Time - Last.Time > 10_000) return { Scope, Points: [Sample] };
    return { Scope, Points: [...Points.filter(Point => Sample.Time - Point.Time <= 60_000).slice(-119), Sample] };
}
