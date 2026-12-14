/** @file 同一轮对比共用时间边界和标尺，按资源去重，单项缺测独立显示。 */
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { HistoryChartPoints } from '../Api/Analysis';
import type { AdminDataSource, BootstrapSnapshot, HistorySnapshot } from '../Services/DataSource';
import { useTimeRange } from './TimeRange';
import { useAdminServices } from './UseOps';
import type { HistoryReading } from './HistPanel';

const Metrics = ['traffic', 'recognition_admission'] as const;
type Metric = typeof Metrics[number];
type Result = { Value?: HistorySnapshot; Error?: Error };
type Snapshot = Record<Metric, Result>;

export type WindowTarget = Readonly<{
    Scope: 'ingress' | 'protocol_type' | 'protocol_instance';
    Key: string;
}>;

export function WindowId(Target: WindowTarget): string {
    return Target.Scope === 'ingress' ? Target.Key : JSON.stringify([Target.Scope, Target.Key]);
}

/** 每批最多六项，长标识按请求行预算提前拆分。 */
export function HistoryGroups(Targets: readonly WindowTarget[]) {
    const Groups: WindowTarget[][] = [];
    let Size = 0;
    for (const Target of Targets) {
        const Cost = new URLSearchParams({ key0: Target.Key }).toString().length + 1;
        const Last = Groups.at(-1);
        if (!Last || Last.length >= 6 || Last[0]?.Scope !== Target.Scope || Size + Cost > 1650) {
            Groups.push([Target]);
            Size = Cost;
        } else {
            Last.push(Target);
            Size += Cost;
        }
    }
    return Groups;
}

async function ReadBatch(Source: AdminDataSource, Targets: readonly WindowTarget[], From: string,
    To: string, Signal: AbortSignal, Batch: boolean) {
    const Items = new Map<string, Snapshot>();
    for (const Target of Targets) Items.set(WindowId(Target), { traffic: {}, recognition_admission: {} });
    if (Batch && Source.GetHistoryBatch) {
        const Groups = HistoryGroups(Targets);
        let Index = 0;
        let SharedGeneration: string | undefined;
        const Read = async () => {
            while (Index < Groups.length) {
                Signal.throwIfAborted();
                const Group = Groups[Index++]!;
                try {
                    const Rows = await Source.GetHistoryBatch!({
                        Scope: Group[0]!.Scope, Keys: Group.map(Item => Item.Key), From, To, MaxPoints: 180,
                    }, Signal);
                    const GroupGeneration = Rows[0]?.Traffic.Generation ?? Rows[0]?.Delay.Generation;
                    if (GroupGeneration !== undefined) {
                        if (SharedGeneration === undefined) SharedGeneration = GroupGeneration;
                        else if (SharedGeneration !== GroupGeneration) {
                            throw new Error('历史窗口代次在批量查询期间已变化。');
                        }
                    }
                    Group.forEach((Target, Position) => {
                        const Pair = Rows[Position]!;
                        Items.set(WindowId(Target), {
                            traffic: { Value: Pair.Traffic }, recognition_admission: { Value: Pair.Delay },
                        });
                    });
                } catch (Failure) {
                    Signal.throwIfAborted();
                    const ErrorValue = Failure instanceof Error ? Failure : new Error('窗口历史读取失败。');
                    for (const Target of Group) Items.set(WindowId(Target), {
                        traffic: { Error: ErrorValue }, recognition_admission: { Error: ErrorValue },
                    });
                }
            }
        };
        await Promise.all(Array.from({ length: Math.min(2, Groups.length) }, Read));
        return Items;
    }
    const Tasks = Targets.flatMap(Target => Metrics.map(Metric => ({ Target, Metric })));
    let Next = 0;
    const Load = async () => {
        while (Next < Tasks.length) {
            Signal.throwIfAborted();
            const { Target, Metric } = Tasks[Next++]!;
            const Entry = Items.get(WindowId(Target))![Metric];
            try {
                if (!Source.GetHistory) throw new Error('当前实例未开放历史。');
                Entry.Value = await Source.GetHistory({
                    ...Target, From, To, Metric, MaxPoints: 180,
                }, Signal);
            } catch (ErrorValue) {
                Signal.throwIfAborted();
                Entry.Error = ErrorValue instanceof Error ? ErrorValue : new Error('窗口历史读取失败。');
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(4, Tasks.length) }, Load));
    return Items;
}

function Reading(Result?: Result): HistoryReading {
    const Value = Result?.Value;
    const Data = Value ? HistoryChartPoints(Value.Items, Value.ResolutionMs, Value.Gaps)
        .filter(Point => Number.isFinite(Point.Time)) : [];
    return { Value, Data, Error: Result?.Error };
}

/** 只对同一批次的有效样本取公共标尺，空值、零值和读取错误保持独立。 */
function Compare(Items?: Map<string, Snapshot>) {
    const Rows = new Map<string, { Traffic: HistoryReading; Delay: HistoryReading }>();
    const Scale = { Up: 0, Down: 0, P50: 0, P95: 0, P99: 0 };
    let Start = Infinity;
    let End = -Infinity;
    for (const [Id, Item] of Items ?? []) {
        const Traffic = Reading(Item.traffic);
        const Delay = Reading(Item.recognition_admission);
        Rows.set(Id, { Traffic, Delay });
        for (const { Data } of [Traffic, Delay]) {
            Start = Math.min(Start, Data[0]?.Time ?? Infinity);
            End = Math.max(End, Data.at(-1)?.Time ?? -Infinity);
        }
        for (const Point of Traffic.Data) {
            Scale.Up = Math.max(Scale.Up, Point.Up ?? 0);
            Scale.Down = Math.max(Scale.Down, Point.Down ?? 0);
        }
        for (const Point of Delay.Data) {
            Scale.P50 = Math.max(Scale.P50, Point.P50 ?? 0);
            Scale.P95 = Math.max(Scale.P95, Point.P95 ?? 0);
            Scale.P99 = Math.max(Scale.P99, Point.P99 ?? 0);
        }
    }
    return { Rows, Scale, Domain: [Start, End] as const };
}

export function useWindowBatch(Rows: readonly WindowTarget[], Enabled: boolean, Instance: BootstrapSnapshot | undefined,
    GenerationId?: string) {
    const { Data, Mode } = useAdminServices();
    const Range = useTimeRange();
    const Targets = useMemo(() => {
        const Unique = new Map<string, WindowTarget>();
        for (const Row of Rows) if (Row.Key) Unique.set(WindowId(Row), Row);
        return [...Unique.values()].sort((A, B) => WindowId(A).localeCompare(WindowId(B)));
    }, [Rows]);
    const Active = Enabled && Range.Valid && Targets.length > 0;
    const Scope = Mode === 'demo' ? Mode : [Instance?.InstanceKey, Instance?.ProcessId, Instance?.Incarnation, GenerationId ?? ''];
    const Batch = Instance?.Capabilities.includes('history.batch') === true;
    const Query = useQuery({
        queryKey: ['operations', 'comparison', Scope, Targets, Range.Key, Batch],
        enabled: Active,
        retry: false,
        refetchInterval: Mode === 'live' && !Range.Fixed ? 15_000 : false,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: !Range.Fixed,
        queryFn: ({ signal }) => {
            const End = Range.Fixed ? Date.parse(Range.To) : Date.now();
            const Start = End - (Date.parse(Range.To) - Date.parse(Range.From));
            return ReadBatch(Data, Targets, new Date(Start).toISOString(), new Date(End).toISOString(), signal, Batch);
        },
    });
    const Stats = useMemo(() => Compare(Query.data), [Query.data]);
    return {
        ...Stats, RangeKey: JSON.stringify([Scope, Range.Key]), Pending: Active && Query.isPending, Busy: Query.isFetching,
        Error: Query.error, Invalid: Range.InvalidReason,
        Refresh: () => Active ? Query.refetch({ cancelRefetch: false }) : Promise.resolve(),
    };
}

export type WindowBatch = ReturnType<typeof useWindowBatch>;
