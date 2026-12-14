import type {
    AdminDataSource,
    BootstrapSnapshot,
    OverviewSnapshot,
    UInt64Value,
} from '../../Services/DataSource.ts';

/** @brief 资源趋势图的单个采样点；不可用指标为空。 */
export type ResourcePoint = Readonly<{
    /** @brief 采样时间戳，以毫秒计。 */
    Time: number;
    /** @brief 进程级 PMR 分配器的当前请求字节数。 */
    ProcessPmrBytes: number | null;
    /** @brief 工作线程 PMR 分配器的当前请求字节数合计。 */
    WorkerPmrBytes: number | null;
    /** @brief PMR 当前占用字节数。 */
    PmrBytes: number | null;
    /** @brief 字节池当前占用字节数。 */
    PoolBytes: number | null;
    /** @brief 进程驻留内存字节数。 */
    RssBytes: number | null;
    /** @brief 进程级分配器的每秒分配和释放次数。 */
    ProcessAllocateRate: number | null;
    ProcessReleaseRate: number | null;
    /** @brief 同一组工作线程合计的每秒分配和释放次数。 */
    WorkerAllocateRate: number | null;
    WorkerReleaseRate: number | null;
    /** @brief PMR 每秒分配次数。 */
    PmrAllocateRate: number | null;
    /** @brief PMR 每秒释放次数。 */
    PmrReleaseRate: number | null;
    /** @brief 字节池每秒分配次数。 */
    PoolAllocateRate: number | null;
    /** @brief 字节池每秒释放次数。 */
    PoolReleaseRate: number | null;
    /** @brief 识别接纳耗时 P50，以毫秒计。 */
    P50Ms: number | null;
    /** @brief 识别接纳耗时 P95，以毫秒计。 */
    P95Ms: number | null;
    /** @brief 识别接纳耗时 P99，以毫秒计。 */
    P99Ms: number | null;
}>;
/** @brief 同一来源范围内保留的资源快照和图表采样点。 */
export type ResourceHistory = Readonly<{
    /** @brief 调用方提供的实例及代次范围键。 */
    Scope: string;
    /** @brief 最近保留的成功概览快照。 */
    Samples: readonly OverviewSnapshot[];
    /** @brief 最近保留的图表点，包含中断时的空点。 */
    Points: readonly ResourcePoint[];
}>;

/**
 * @brief 在概览采样前后核对实例身份。
 * @param Source 提供实例身份和概览读取的数据源。
 * @return 概览快照及采样后的身份；实例变化、读取或解析失败时拒绝。
 */
export async function ReadResourceSample(
    Source: Pick<AdminDataSource, 'GetBootstrap' | 'GetOverview'>,
): Promise<Readonly<{ Snapshot: OverviewSnapshot; Identity: BootstrapSnapshot }>> {
    const Before = await Source.GetBootstrap({ Fresh: true });
    const Snapshot = await Source.GetOverview();
    const After = await Source.GetBootstrap({ Fresh: true });
    if (
        Before.InstanceKey !== After.InstanceKey ||
        Before.ProcessId !== After.ProcessId ||
        Before.Incarnation !== After.Incarnation ||
        Snapshot.Process.Id !== After.ProcessId
    )
        throw new Error('资源快照采样期间实例已变化，请重新读取');
    return { Snapshot, Identity: After };
}

/**
 * @brief 将可用的非负指标转换为图表数值。
 * @param Available 数据源是否提供该指标。
 * @param Value 原始指标值。
 * @return 有限非负数；不可用、缺失或无效时返回 null。
 */
function Numeric(Available: boolean, Value: UInt64Value | null): number | null {
    if (!Available || Value === null) return null;
    const NumberValue = Number(Value);
    return Number.isFinite(NumberValue) && NumberValue >= 0 ? NumberValue : null;
}

/**
 * @brief 根据累计计数差和采样间隔计算每秒速率。
 * @param Current 当前累计计数。
 * @param Previous 上一次累计计数。
 * @param Milliseconds 采样间隔，以毫秒计。
 * @return 每秒速率；缺值、间隔非正、计数回退或结果非有限时返回 null。
 * @throws 非整数或无法转换为整数的计数会使 BigInt 转换失败。
 */
function Rate(
    Current: UInt64Value | null,
    Previous: UInt64Value | null,
    Milliseconds: number,
): number | null {
    if (Current === null || Previous === null || Milliseconds <= 0) return null;
    const Difference = BigInt(Current) - BigInt(Previous);
    if (Difference < 0n) return null;
    const Result = (Number(Difference) * 1000) / Milliseconds;
    return Number.isFinite(Result) ? Result : null;
}

/** 每条工作线程先独立差分。缺少任一线程、重复编号或计数回退时，不报告全体线程速率。 */
function PmrRates(Current: OverviewSnapshot['Memory'], Before: OverviewSnapshot['Memory'] | undefined, Elapsed: number) {
    const Workers = Current.WorkerAllocations;
    const Earlier = new Map(Before?.WorkerAllocations.map(Row => [Row.WorkerId, Row.Allocation]));
    const Comparable = Workers.length && Earlier.size === Workers.length &&
        Earlier.size === Before?.WorkerAllocations.length && new Set(Workers.map(Row => Row.WorkerId)).size === Workers.length;
    function Rates(Key: 'AllocationCount' | 'ReleaseCount') {
        const Process = Current.Allocations.Available && Before?.Allocations.Available
            ? Rate(Current.Allocations[Key], Before.Allocations[Key], Elapsed) : null;
        const Threads = Comparable ? Workers.reduce<number | null>((Sum, Row) => {
            const Previous = Earlier.get(Row.WorkerId);
            if (Sum === null || !Row.Allocation.Available || !Previous?.Available) return null;
            const Value = Rate(Row.Allocation[Key], Previous[Key], Elapsed);
            return Value === null ? null : Sum + Value;
        }, 0) : null;
        const ProcessOnly = !Workers.length && Before?.WorkerAllocations.length === 0;
        const Total = ProcessOnly ? Process : Process !== null && Threads !== null ? Process + Threads : null;
        return { Process, Threads, Total };
    }
    const Allocate = Rates('AllocationCount');
    const Release = Rates('ReleaseCount');
    return {
        ProcessAllocateRate: Allocate.Process, ProcessReleaseRate: Release.Process,
        WorkerAllocateRate: Allocate.Threads, WorkerReleaseRate: Release.Threads,
        PmrAllocateRate: Allocate.Total, PmrReleaseRate: Release.Total,
    };
}

/**
 * @brief 构造表示资源采样缺口的空图表点。
 * @param Time 缺口位置的毫秒时间戳。
 * @return 指标均为空的图表点。
 */
function Blank(Time: number): ResourcePoint {
    return {
        Time,
        ProcessPmrBytes: null,
        WorkerPmrBytes: null,
        PmrBytes: null,
        PoolBytes: null,
        RssBytes: null,
        ProcessAllocateRate: null,
        ProcessReleaseRate: null,
        WorkerAllocateRate: null,
        WorkerReleaseRate: null,
        PmrAllocateRate: null,
        PmrReleaseRate: null,
        PoolAllocateRate: null,
        PoolReleaseRate: null,
        P50Ms: null,
        P95Ms: null,
        P99Ms: null,
    };
}

/**
 * @brief 汇总 Process 与所有可用 Worker 的 PMR 分配快照。
 * @param Memory 概览快照中的内存段。
 * @return Process 可用时返回汇总后的当前字节、峰值、累计分配和释放计数，否则返回 null。
 */
export function SumTrackedPmr(Memory: OverviewSnapshot['Memory']): Readonly<{
    CurrentBytes: bigint;
    PeakBytes: bigint;
    AllocationCount: bigint;
    ReleaseCount: bigint;
    WorkerBytes: bigint;
    WorkerCount: number;
}> | null {
    const Base = Memory.Allocations;
    if (!Base.Available) return null;
    let CurrentBytes = BigInt(Base.CurrentBytes ?? '0');
    let PeakBytes = BigInt(Base.PeakBytes ?? '0');
    let AllocationCount = BigInt(Base.AllocationCount ?? '0');
    let ReleaseCount = BigInt(Base.ReleaseCount ?? '0');
    let WorkerBytes = 0n;
    let WorkerCount = 0;
    for (const Row of Memory.WorkerAllocations) {
        if (!Row.Allocation.Available) continue;
        const Cur = BigInt(Row.Allocation.CurrentBytes ?? '0');
        CurrentBytes += Cur;
        WorkerBytes += Cur;
        PeakBytes += BigInt(Row.Allocation.PeakBytes ?? '0');
        AllocationCount += BigInt(Row.Allocation.AllocationCount ?? '0');
        ReleaseCount += BigInt(Row.Allocation.ReleaseCount ?? '0');
        WorkerCount += 1;
    }
    return { CurrentBytes, PeakBytes, AllocationCount, ReleaseCount, WorkerBytes, WorkerCount };
}

/**
 * @brief 将成功快照追加到同一范围的资源历史。
 * @param Previous 已有历史；空值表示首次采样。
 * @param Scope 调用方提供的实例及代次范围键。
 * @param Snapshot 本次成功的概览快照。
 * @param Gap 采样前是否发生中断。
 * @return 更新后的有限历史；无效或重复时间保留原历史，范围或时间回退时重新开始。
 */
export function AppendResourceSample(
    Previous: ResourceHistory | null,
    Scope: string,
    Snapshot: OverviewSnapshot,
    Gap: boolean,
): ResourceHistory | null {
    const Time = Date.parse(Snapshot.SampledAt);
    if (!Number.isFinite(Time)) return Previous;
    const SameScope = Previous?.Scope === Scope;
    const PreviousSample = SameScope ? Previous.Samples.at(-1) : undefined;
    const PreviousTime = PreviousSample ? Date.parse(PreviousSample.SampledAt) : 0;
    if (PreviousSample && Time === PreviousTime) return Previous;
    const Reset = !SameScope || (PreviousSample !== undefined && Time < PreviousTime);
    const Before = Reset ? undefined : PreviousSample;
    const Elapsed = Before ? Time - PreviousTime : 0;
    const { Allocations, WorkerAllocations } = Snapshot.Memory;
    const ProcessBytes = Allocations.Available && Allocations.CurrentBytes !== null ? BigInt(Allocations.CurrentBytes) : null;
    const WorkerBytes = new Set(WorkerAllocations.map(Row => Row.WorkerId)).size === WorkerAllocations.length
        ? WorkerAllocations.reduce<bigint | null>((Sum, { Allocation }) =>
            Sum !== null && Allocation.Available && Allocation.CurrentBytes !== null ? Sum + BigInt(Allocation.CurrentBytes) : null, 0n)
        : null;
    const Pool = Snapshot.Memory.BytePool,
        Latency = Snapshot.Latency.RecognitionAdmission;
    const PreviousPool = Before?.Memory.BytePool;
    const Interrupted = Gap || Elapsed > 15_000;
    const Point: ResourcePoint = {
        Time,
        ProcessPmrBytes: ProcessBytes === null ? null : Number(ProcessBytes),
        WorkerPmrBytes: !WorkerAllocations.length || WorkerBytes === null ? null : Number(WorkerBytes),
        PmrBytes: ProcessBytes === null || WorkerBytes === null ? null : Number(ProcessBytes + WorkerBytes),
        PoolBytes: Numeric(Pool.Available, Pool.UsedBytes),
        RssBytes: Numeric(Snapshot.Memory.ProcessAvailable, Snapshot.Memory.ProcessRssBytes),
        ...PmrRates(Snapshot.Memory, Interrupted ? undefined : Before?.Memory, Elapsed),
        PoolAllocateRate:
            !Interrupted && Pool.Available && PreviousPool?.Available
                ? Rate(Pool.AllocationCount, PreviousPool.AllocationCount, Elapsed)
                : null,
        PoolReleaseRate:
            !Interrupted && Pool.Available && PreviousPool?.Available
                ? Rate(Pool.ReleaseCount, PreviousPool.ReleaseCount, Elapsed)
                : null,
        P50Ms: Numeric(Latency.Available, Latency.P50Ms),
        P95Ms: Numeric(Latency.Available, Latency.P95Ms),
        P99Ms: Numeric(Latency.Available, Latency.P99Ms),
    };
    const Points = Reset ? [] : [...(Previous?.Points ?? [])];
    if (Interrupted && Before && Time > PreviousTime)
        Points.push(Blank(PreviousTime + (Time - PreviousTime) / 2));
    Points.push(Point);
    return {
        Scope,
        Samples: [...(Reset ? [] : (Previous?.Samples ?? [])), Snapshot].slice(-60),
        Points: Points.slice(-120),
    };
}
