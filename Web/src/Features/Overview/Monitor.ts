import type {
    AdminDataSource, BootstrapSnapshot, CursorPage, OverviewSnapshot, WorkerRecord,
} from '../../Services/DataSource.ts';
import { Increase } from './Activity.ts';

/** Workers 响应没有服务端时间，速率使用本页收到两次响应的实际间隔。 */
export type WorkerFrame = Readonly<{
    Page: CursorPage<WorkerRecord>;
    ReceivedAt: number;
    Identity: BootstrapSnapshot;
}>;

type SampleResult<T> = { Data: T; Error: null } | { Data: null; Error: Error };

function Result<T>(Value: PromiseSettledResult<T>): SampleResult<T> {
    if (Value.status === 'fulfilled') return { Data: Value.value, Error: null };
    const ErrorValue = Value.reason instanceof Error ? Value.reason : new Error('采样请求失败');
    return { Data: null, Error: ErrorValue };
}

/**
 * @brief 线程与资源共用同一轮采样前后的身份核对，两个读请求可以分别失败。
 * @note 只取一页，保留 HasMore，禁止用部分线程冒充全机分布。
 */
export async function ReadMonitorSample(
    Source: Pick<AdminDataSource, 'GetBootstrap' | 'GetOverview' | 'GetWorkers'>,
) {
    const Before = await Source.GetBootstrap({ Fresh: true });
    const [Resources, Workers] = await Promise.allSettled([
        Source.GetOverview(),
        Source.GetWorkers({ Cursor: '0', Limit: 200 }).then(Page => ({ Page, ReceivedAt: Date.now() })),
    ]);
    const Identity = await Source.GetBootstrap({ Fresh: true });
    if (Before.InstanceKey !== Identity.InstanceKey || Before.Incarnation !== Identity.Incarnation ||
        Before.ProcessId !== Identity.ProcessId)
        throw new Error('采样期间实例已变化，等待重新读取');

    const Resource = Result(Resources);
    const Worker = Result(Workers);
    if (Resource.Data && Resource.Data.Process.Id !== Identity.ProcessId)
        throw new Error('资源快照与当前进程不一致，等待重新读取');
    if (Worker.Data && Worker.Data.Page.Items.some(Row => Row.ProcessId !== Identity.ProcessId))
        return { Identity, Resource, Frame: null, WorkerError: new Error('线程清单与当前进程不一致') };
    return {
        Identity, Resource, Frame: Worker.Data ? { ...Worker.Data, Identity } : null, WorkerError: Worker.Error,
    };
}

export type MonitorSample = Awaited<ReturnType<typeof ReadMonitorSample>>;

export type WorkerReading = Readonly<{
    Worker: WorkerRecord;
    Bytes: bigint | null;
    Accepted: bigint | null;
    Full: bigint | null;
    Failed: bigint | null;
    Rejected: bigint | null;
    Lost: bigint | null;
}>;

/** 当前命令邮箱使用率最高的已知线程。容量为零时不参与比值比较。 */
export function HighestQueue(Workers: readonly WorkerRecord[]): WorkerRecord | null {
    let Highest: WorkerRecord | null = null;
    for (const Row of Workers) {
        if (BigInt(Row.QueueCapacity) <= 0n) continue;
        if (!Highest || BigInt(Row.QueueDepth) * BigInt(Highest.QueueCapacity) >
            BigInt(Highest.QueueDepth) * BigInt(Row.QueueCapacity)) Highest = Row;
    }
    return Highest;
}

function ReadCounters(Row: WorkerRecord, Previous: WorkerRecord | null): WorkerReading {
    const Up = Row.Traffic && (!Previous || Previous.Traffic)
        ? Increase(Previous?.Traffic?.Up ?? 0, Row.Traffic.Up) : null;
    const Down = Row.Traffic && (!Previous || Previous.Traffic)
        ? Increase(Previous?.Traffic?.Down ?? 0, Row.Traffic.Down) : null;
    const Closed = Increase(Previous?.DispatchClosed ?? 0, Row.DispatchClosed);
    const Unavailable = Increase(Previous?.DispatchUnavailable ?? 0, Row.DispatchUnavailable);
    const Rejected = Increase(Previous?.DispatchGenerationRejected ?? 0, Row.DispatchGenerationRejected);
    return {
        Worker: Row,
        Bytes: Up === null || Down === null ? null : Up + Down,
        Accepted: Increase(Previous?.DispatchAccepted ?? 0, Row.DispatchAccepted),
        Full: Increase(Previous?.DispatchFull ?? 0, Row.DispatchFull),
        Failed: Increase(Previous?.CommandsFailed ?? 0, Row.CommandsFailed),
        Rejected: Closed === null || Unavailable === null || Rejected === null
            ? null : Closed + Unavailable + Rejected,
        Lost: Increase(Previous?.DroppedEvents ?? 0, Row.DroppedEvents),
    };
}

export function MatchesProcess(Frame: WorkerFrame, Process: OverviewSnapshot['Process']): boolean {
    const { Identity, Page: { Items } } = Frame;
    return Identity.ProcessId === Process.Id && new Set(Items.map(Row => Row.Id)).size === Items.length &&
        Items.every(Row => Row.ProcessId === Process.Id && Row.GenerationId === Process.GenerationId);
}

/** 仅比较同一实例、同一代次及同一组线程。过快刷新及长时间后台挂起后重建基线。 */
export function WorkerReadings(
    Current: WorkerFrame, Previous: WorkerFrame | null, Snapshot: Pick<OverviewSnapshot, 'Process' | 'Counts'>,
) {
    const { Page, Identity, ReceivedAt } = Current;
    const { Process, Counts } = Snapshot;
    if (!MatchesProcess(Current, Process)) return null;

    const Elapsed = Previous ? ReceivedAt - Previous.ReceivedAt : 0;
    const Prior = new Map(Previous?.Page.Items.map(Row => [Row.Id, Row]));
    const Comparable = Previous &&
        Previous.Identity.InstanceKey === Identity.InstanceKey &&
        Previous.Identity.Incarnation === Identity.Incarnation &&
        Previous.Identity.ProcessId === Identity.ProcessId &&
        Elapsed >= 1_000 && Elapsed <= 15_000 &&
        Previous.Page.Items.length === Page.Items.length &&
        Page.Items.every(Row => {
            const Old = Prior.get(Row.Id);
            return Old?.ProcessId === Row.ProcessId && Old.GenerationId === Row.GenerationId;
        });
    const Complete = !Page.HasMore && BigInt(Page.Items.length) === BigInt(Counts.WorkersTotal);
    return Summarize(Page.Items, Comparable ? Prior : null, Complete, Comparable ? Elapsed : null);
}

function Summarize(
    Items: readonly WorkerRecord[], Prior: ReadonlyMap<string, WorkerRecord> | null,
    Complete: boolean, Elapsed: number | null,
) {
    const Rows = Items.map(Row => ReadCounters(Row, Prior ? Prior.get(Row.Id)! : null));
    const Total = Complete && Rows.every(Row => Row.Bytes !== null)
        ? Rows.reduce((Sum, Row) => Sum + Row.Bytes!, 0n) : null;
    return { Rows, Complete, Total, Elapsed };
}

type Readings = NonNullable<ReturnType<typeof WorkerReadings>>;

/** 只保留同一组线程的连续响应。任一计数回退都从当前帧重新开始。 */
export function AppendWorkerFrame(
    Frames: readonly WorkerFrame[], Frame: WorkerFrame | null,
    Snapshot: Pick<OverviewSnapshot, 'Process' | 'Counts'> | undefined,
): readonly WorkerFrame[] {
    if (!Frame || !Snapshot || !MatchesProcess(Frame, Snapshot.Process)) return [];
    const Last = Frames.at(-1);
    if (Frame === Last) return Frames;
    if (!Last) return [Frame];
    const Changes = WorkerReadings(Frame, Last, Snapshot);
    if (!Changes?.Elapsed || Changes.Rows.some(Row =>
        Row.Accepted === null || Row.Full === null || Row.Rejected === null || Row.Failed === null ||
        Row.Lost === null || (Row.Worker.Traffic && Row.Bytes === null))) return [Frame];
    return [...Frames.filter(Item => Frame.ReceivedAt - Item.ReceivedAt <= 60_000), Frame];
}

/** 首尾相减只适用于已经逐帧核对身份、时间和计数的连续窗口。 */
export function WindowReadings(Frames: readonly WorkerFrame[], Snapshot: Pick<OverviewSnapshot, 'Process' | 'Counts'>) {
    const First = Frames[0];
    const Last = Frames.at(-1);
    if (!First || !Last || First === Last) return null;
    const Prior = new Map(First.Page.Items.map(Row => [Row.Id, Row]));
    const Complete = Frames.every(Frame =>
        !Frame.Page.HasMore && BigInt(Frame.Page.Items.length) === BigInt(Snapshot.Counts.WorkersTotal));
    return Summarize(Last.Page.Items, Prior, Complete, Last.ReceivedAt - First.ReceivedAt);
}

/** 队列满、派发拒绝和已执行命令失败互相独立。 */
export function DispatchIssues(Sample: Readings | null) {
    if (!Sample?.Elapsed || !Sample.Complete || Sample.Rows.length === 0) return null;
    let Full = 0n, Rejected = 0n, Failed = 0n;
    for (const Row of Sample.Rows) {
        if (Row.Full === null || Row.Rejected === null || Row.Failed === null) return null;
        Full += Row.Full;
        Rejected += Row.Rejected;
        Failed += Row.Failed;
    }
    return { Full, Rejected, Failed, Elapsed: Sample.Elapsed };
}

/** 线程多时优先纳入队列占用最高、出现派发问题和流量较大的线程，保留原编号顺序。 */
export function PreviewWorkers(Rows: readonly WorkerReading[], Limit: number, Focused: string | null) {
    if (Rows.length <= Limit) return Rows;
    const Chosen = new Set<string>();
    if (Focused && Rows.some(Row => Row.Worker.Id === Focused)) Chosen.add(Focused);
    const Highest = HighestQueue(Rows.map(Row => Row.Worker));
    if (Highest && BigInt(Highest.QueueDepth) > 0n) Chosen.add(Highest.Id);
    const Volume = Rows.toSorted((A, B) => Number((B.Bytes ?? -1n) - (A.Bytes ?? -1n)));
    if (Volume[0]?.Bytes) Chosen.add(Volume[0].Worker.Id);
    const WithIssues = Rows.filter(Row => Row.Full || Row.Rejected || Row.Failed || Row.Lost);
    for (const Row of [...WithIssues, ...Volume]) {
        if (Chosen.size >= Limit) break;
        Chosen.add(Row.Worker.Id);
    }
    return Rows.filter(Row => Chosen.has(Row.Worker.Id));
}
