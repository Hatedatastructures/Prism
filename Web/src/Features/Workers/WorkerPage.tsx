/** @file 逐线程对照运行状态、CPU 占用、命令队列及累计流量。 */
import { useMemo, useRef, useState } from 'react';
import { useIsFetching, useQueryClient } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { ArrowDown, ArrowRight, ArrowUp, ChevronRight, CircleAlert, Cpu, Grid2X2, Info, RefreshCw, Search as SearchIcon, ShieldCheck, TableProperties } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
    DialogTrigger,
} from '@/Components/ui/dialog';
import { Input } from '@/Components/ui/input';
import { Popover, PopoverContent, PopoverTrigger } from '@/Components/ui/popover';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/Components/ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import {
    EmptyState,
    FormatBytes,
    FormatCount,
    LoadMoreButton,
    WorkspacePage,
    QueryState,
    StatusBadge,
    ToneForState,
} from '../../Components/Ui';
import type { HistoryMetric, SessionRecord, WorkerRecord } from '../../Services/DataSource';
import { HistPanel } from '../HistPanel';
import { Inspector } from '../Inspector';
import { useSortMotion } from '../UseSortMotion';
import { WithTime } from '../TimeRange';
import {
    useAdminInfiniteQuery,
    useAdminMutation,
    useAdminQuery,
    useAdminServices,
    useBootstrapIdentity,
} from '../UseOps';
import { WorkerCpu, WorkerGauge, WorkerStatus, ThreadInfo, type WorkerFilter } from './WorkerGauge';
import { Proportion } from '../Overview/Activity';
import { CheckWorkerIdentity } from './WorkerId';
import type { ExpectedWorkerIdentity } from './WorkerId';
import { useWorkerActivityTrend, WorkerPlot } from './WorkerPlot';
import { ThreadPlot, useThreadSamples } from './ThreadPlot';

/** @brief Worker 历史图表可选的非流量延迟指标。 */
type DelayMetric = Exclude<HistoryMetric, 'traffic'>;

export default function WorkerPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const SelectedId = Params.get('worker') ?? '';
    const [Compare, SetCompare] = useState(false);
    const Directory = useRef<HTMLElement>(null);
    const CaptureOrder = useSortMotion(Directory);
    const Folded = Params.get('worker_view') === 'list';
    const [Sort, SetSort] = useState<WorkerOrder>('id');
    const Client = useQueryClient();
    const SessionQuery = { queryKey: ['operations', 'worker-sessions'] };
    const ReadingSessions = useIsFetching(SessionQuery) > 0;
    const [DrainTarget, SetDrainTarget] = useState<WorkerRecord | null>(null);
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    // 状态筛选在已载入的搜索结果内切换，保留其他状态的计数与分页游标。
    const ListParams = new URLSearchParams(Params);
    ListParams.delete('state');
    const Query = useAdminInfiniteQuery('workers', (Source, Page) => Source.GetWorkers(Page), [], {
        FilterParams: ListParams,
    });
    const Pages = Query.data?.pages;
    const Workers = useMemo(() => Pages?.flatMap(Page => Page.Items) ?? [], [Pages]);
    const Search = Params.get('q') ?? '';
    const CandidateFilter = Params.get('state') ?? 'all';
    const Filter: WorkerFilter =
        CandidateFilter === 'accepting' || CandidateFilter === 'draining' || CandidateFilter === 'stopped'
            ? CandidateFilter
            : 'all';
    const Filtered = useMemo(
        () =>
            Workers.filter(Worker => {
                const MatchesText =
                    !Search || `${Worker.Id} ${Worker.Name}`.toLowerCase().includes(Search.toLowerCase());
                return MatchesText && (Filter === 'all' || WorkerStatus(Worker) === Filter);
            }),
        [Workers, Search, Filter],
    );

    const Expected: ExpectedWorkerIdentity = {
        Id: SelectedId,
        ProcessId: Params.get('process'),
        GenerationId: Params.get('generation'),
    };
    const Exact = useAdminQuery(
        'worker-target',
        Source => Source.GetWorkers({ Cursor: '0', Limit: 1, Id: SelectedId }),
        {
            Enabled: !!SelectedId && !Folded,
            Scope: [SelectedId, Expected.ProcessId ?? '', Expected.GenerationId ?? ''],
        },
    );
    const ExactWorker = Exact.data?.Items.find(Worker => Worker.Id === SelectedId) ?? null;
    const Identity = SelectedId ? CheckWorkerIdentity(Expected, ExactWorker) : 'verified';
    const Selected = SelectedId && Identity === 'verified' && !Exact.isError ? ExactWorker : null;
    const Sorted = useMemo(() => SortWorkers(Filtered, Sort), [Filtered, Sort]);
    const Index = SelectedId ? Sorted.findIndex(Row => CheckWorkerIdentity(Expected, Row) === 'verified') : -1;
    const Marked = Sorted[Index] ?? null;
    const FilterSupported =
        Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('sessions.filter') === true;

    const Drain = useAdminMutation(
        (Source, Worker: Pick<WorkerRecord, 'Id' | 'ProcessId' | 'GenerationId'>) =>
            Source.DrainWorker(Worker),
    );
    const RequestedMetric = Params.get('worker_latency');
    const DelayMetricValue: DelayMetric =
        RequestedMetric === 'dns_resolution' || RequestedMetric === 'tcp_connect'
            ? RequestedMetric
            : 'recognition_admission';
    const Update = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value && Value !== 'all') Next.set(Key, Value);
        else Next.delete(Key);
        if ((Key === 'q' || Key === 'state') && SelectedId) {
            const Matches = Marked && (Key === 'q'
                ? `${Marked.Id} ${Marked.Name}`.toLowerCase().includes(Value.toLowerCase())
                : Value === 'all' || WorkerStatus(Marked) === Value);
            if (!Matches) {
                for (const Param of ['worker', 'process', 'generation', 'worker_view']) Next.delete(Param);
            }
        }
        SetParams(Next, { replace: Key === 'q' });
    };
    const SelectWorker = (Worker: WorkerRecord): void => {
        const Next = new URLSearchParams(Params);
        Next.set('worker', Worker.Id);
        Next.set('process', Worker.ProcessId);
        Next.set('generation', Worker.GenerationId);
        Next.delete('worker_view');
        Next.delete('mobile_view');
        SetParams(Next, { replace: !!SelectedId && !Folded });
    };
    const CloseWorker = (): void => {
        const Next = new URLSearchParams(Params);
        Next.set('worker_view', 'list');
        SetParams(Next, { replace: true });
    };
    const Refresh = async (): Promise<void> => {
        await Promise.all([Query.refetch(), Client.refetchQueries({ ...SessionQuery, type: 'active' }),
            ...(SelectedId && !Folded ? [Exact.refetch()] : [])]);
    };
    const TargetMatches = !!Selected && IsSelectedWorker(DrainTarget, Selected);
    const ShowResult = !!Drain.variables && IsSelectedWorker(Selected, Drain.variables);
    const Ready = Query.isSuccess && !Query.isFetching && Exact.isSuccess && !Exact.isFetching &&
        Bootstrap.isSuccess && Bootstrap.data.ProcessId === Selected?.ProcessId;
    const ExecuteDrain = async (): Promise<void> => {
        if (!TargetMatches || !Selected || !Ready || !Selected.Running || !Selected.Accepting ||
            Bootstrap.data?.ReadOnly || !Bootstrap.data?.Capabilities.includes('workers.drain') || Drain.isPending) return;
        try {
            await Drain.mutateAsync(Selected);
        } catch {
            // 下方的反馈使用本次请求的完整身份和错误。
        } finally {
            SetDrainTarget(null);
        }
    };
    const HasHistory = Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('history.read') === true;
    const Detail = !!SelectedId && !Folded && (Exact.isPending || !!Selected) && (
        <Inspector Title="线程诊断" Label="Worker 详情" Directory={Directory} Id={RecordKey(Expected)}
            Description="核对工作线程的状态、趋势、派发、活动连接和管理操作。"
            ReturnLabel="定位当前线程" OnClose={CloseWorker}
            OnPrev={Index > 0 ? () => SelectWorker(Sorted[Index - 1]!) : undefined}
            OnNext={Index >= 0 && Index + 1 < Sorted.length ? () => SelectWorker(Sorted[Index + 1]!) : undefined}>
            {Selected ? <WorkerWorkspace
                Worker={Selected}
                SampleScope={Bootstrap.isSuccess && Bootstrap.data.ProcessId === Selected.ProcessId
                    ? JSON.stringify([Services.Mode, Bootstrap.data.InstanceKey, Bootstrap.data.Incarnation, RecordKey(Selected)])
                    : null}
                Received={Exact.isFetchedAfterMount ? Exact.dataUpdatedAt : 0}
                Identity={Identity}
                DemoMode={Services.Mode === 'demo'}
                HasHistory={HasHistory}
                Refresh={Refresh} Refreshing={Query.isFetching || ReadingSessions}
                SessionFilterSupported={FilterSupported}
                DelayMetric={DelayMetricValue}
                OnDelayMetric={Value => Update('worker_latency', Value)}
                Params={Params}
                CanDrainCapability={!Bootstrap.data?.ReadOnly && Bootstrap.data?.Capabilities.includes('workers.drain') === true}
                DrainBusy={Drain.isPending}
                DialogOpen={TargetMatches}
                SetDialogOpen={Open => SetDrainTarget(Open ? Selected : null)}
                OnDrain={ExecuteDrain}
                ResultError={ShowResult ? Drain.error?.message : undefined}
                ResultMessage={ShowResult ? Drain.data?.Message ?? null : null}
                QueryReady={Ready}
                BootstrapError={Bootstrap.error}
            /> : <p role="status">正在核验所选线程…</p>}
        </Inspector>
    );
    return (
        <WorkspacePage
            ClassName="service-workspace worker-workspace"
            Title="工作线程"
            Actions={
                <>
                    <ThreadInfo />
                    <Button type="button" variant="outline" onClick={() => void Refresh()}
                        disabled={Query.isFetching || ReadingSessions}>
                        <RefreshCw aria-hidden="true" className={Query.isFetching || ReadingSessions
                            ? 'animate-spin motion-reduce:animate-none' : ''} />
                        刷新快照
                    </Button>
                </>
            }>
            <div className="prism-spread service-board worker-board">
                <section ref={Directory} aria-label="Worker 清单" className="worker-directory" tabIndex={-1}>
                    <header className="worker-roster-head">
                        <h2 className="sr-only">线程分布</h2>
                        <WorkerGauge Workers={Query.data ? Workers : null} Partial={Query.hasNextPage}
                            Filter={Filter} OnFilter={Value => Update('state', Value)} />
                        <div className="worker-search service-search">
                            <SearchIcon aria-hidden="true" />
                            <Input aria-label="搜索 Worker" value={Search} onChange={Event => Update('q', Event.target.value)}
                                placeholder="搜索线程" />
                        </div>
                        <Select value={Sort} onValueChange={Value => {
                            CaptureOrder();
                            SetSort(Value as WorkerOrder);
                        }}>
                            <SelectTrigger aria-label="线程排序" className="worker-order"><SelectValue /></SelectTrigger>
                            <SelectContent>
                                <SelectItem value="id">默认顺序</SelectItem>
                                <SelectItem value="queue">队列占用优先</SelectItem>
                                <SelectItem value="cpu">CPU 占用优先</SelectItem>
                                <SelectItem value="tasks">活动任务优先</SelectItem>
                                <SelectItem value="bytes">累计流量优先</SelectItem>
                                <SelectItem value="failures">命令失败优先</SelectItem>
                            </SelectContent>
                        </Select>
                        <div role="group" aria-label="线程排列" className="prism-options worker-view">
                            <Button type="button" variant="ghost" size="sm" aria-label="方块视图" title="方块视图"
                                aria-pressed={!Compare} onClick={() => SetCompare(false)}><Grid2X2 aria-hidden="true" /></Button>
                            <Button type="button" variant="ghost" size="sm" aria-label="表格视图" title="表格视图"
                                aria-pressed={Compare} onClick={() => SetCompare(true)}><TableProperties aria-hidden="true" /></Button>
                        </div>
                    </header>
                    <div className="service-records-body">
                        {SelectedId && !Folded && !Exact.isPending && !Selected && (
                            <section aria-label="Worker 详情" className="worker-lookup">
                                <Alert variant="destructive">
                                    <AlertTitle>线程身份暂时无法核验</AlertTitle>
                                    <AlertDescription>{Exact.isError ? '读取所选线程失败，请刷新快照。'
                                        : '深链目标未通过身份核验，不会用同号槽位代替原目标。'}</AlertDescription>
                                </Alert>
                            </section>
                        )}
                        <QueryState
                            Pending={Query.isPending}
                            Error={Query.error}
                            Label="Worker 列表"
                            HasData={Query.data !== undefined}
                            Retry={() => void Query.refetch()}
                            Retrying={Query.isFetching}
                            Children={
                                Filtered.length === 0 ? (
                                    <EmptyState
                                        Title="没有匹配的 Worker"
                                        Detail="更换搜索词、状态筛选或载入更多记录。"
                                    />
                                ) : (
                                    <div className="worker-views" data-compare={Compare}>
                                        {Compare && <WorkerTable Rows={Sorted} Selected={Marked} OnSelect={SelectWorker} />}
                                        <WorkerRecords Rows={Sorted} Selected={Marked} OnSelect={SelectWorker}
                                            Total={TransferTotal(Workers, Query.hasNextPage || !!Search)} />
                                    </div>
                                )
                            }
                        />
                        {Query.hasNextPage && (
                            <div className="service-data-footer">
                                <LoadMoreButton HasMore Busy={Query.isFetchingNextPage} OnLoad={() => void Query.fetchNextPage()} />
                            </div>
                        )}
                    </div>
                </section>
                {Detail}
            </div>
        </WorkspacePage>
    );
}

type WorkerOrder = 'id' | 'cpu' | 'queue' | 'tasks' | 'bytes' | 'failures';

function TrafficSize(Worker: WorkerRecord) {
    return Worker.Traffic ? BigInt(Worker.Traffic.Up) + BigInt(Worker.Traffic.Down) : null;
}

function TransferTotal(Workers: readonly WorkerRecord[], Partial: boolean) {
    if (Partial || !Workers.length || Workers.some(Row => Row.ProcessId !== Workers[0]!.ProcessId ||
        Row.GenerationId !== Workers[0]!.GenerationId || !Row.Traffic) ||
        new Set(Workers.map(Row => Row.Id)).size !== Workers.length) return null;
    return Workers.reduce((Sum, Row) => Sum + TrafficSize(Row)!, 0n);
}

function SortWorkers(Workers: WorkerRecord[], Order: WorkerOrder) {
    if (Order === 'id') return Workers;
    const Value = (Worker: WorkerRecord) => {
        if (Order === 'bytes') return TrafficSize(Worker);
        if (Order === 'cpu') return Worker.LoadPercent;
        if (Order === 'tasks') return BigInt(Worker.ActiveTasks);
        if (Order === 'failures') return BigInt(Worker.CommandsFailed);
        const Capacity = BigInt(Worker.QueueCapacity);
        return Capacity > 0n ? Number(Worker.QueueDepth) / Number(Capacity) : null;
    };
    return [...Workers].sort((A, B) => {
        const Left = Value(A);
        const Right = Value(B);
        if (Left === null || Right === null) return Number(Left === null) - Number(Right === null);
        return Left > Right ? -1 : Left < Right ? 1 : 0;
    });
}

function RecordKey(Worker: ExpectedWorkerIdentity): string {
    return JSON.stringify([Worker.ProcessId, Worker.GenerationId, Worker.Id]);
}

function WorkerIdentityLabel(Worker: WorkerRecord): string {
    const Id = Worker.Name === Worker.Id || Worker.Name === `Worker ${Worker.Id}` ? '' : `Worker ${Worker.Id} · `;
    return `${Id}Gen ${Worker.GenerationId}`;
}

function ThreadState({ Worker }: Readonly<{ Worker: WorkerRecord }>) {
    const State = WorkerStatus(Worker);
    if (State === 'stopped') return <StatusBadge Label="已停止" Tone={ToneForState('offline')} />;
    if (State === 'draining') return <StatusBadge Label="排空中" Tone={ToneForState('draining')} />;
    return <StatusBadge Label="接收中" Tone="good" />;
}

function WorkerTable(
    Input: Readonly<{
        Rows: readonly WorkerRecord[];
        Selected: WorkerRecord | null;
        OnSelect: (Worker: WorkerRecord) => void;
    }>,
): ReactNode {
    return (
        <Table
            aria-label="Worker 列表"
            ScrollLabel="Worker 比较清单，可横向滚动查看累计计数"
            className="service-table worker-roster">
            <TableHeader>
                <TableRow>
                    <TableHead>工作线程</TableHead>
                    <TableHead className="service-number">线程 CPU</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className="service-number service-column-start">活动任务</TableHead>
                    <TableHead className="service-number">命令邮箱</TableHead>
                    <TableHead className="service-number service-column-start">累计上行</TableHead>
                    <TableHead className="service-number">累计下行</TableHead>
                    <TableHead className="service-number service-column-start">遇满 / 拒绝</TableHead>
                    <TableHead className="service-number">命令失败</TableHead>
                    <TableHead className="service-number">事件丢弃</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {Input.Rows.map(Worker => (
                    <TableRow
                        key={RecordKey(Worker)} data-sort-item
                        data-state={IsSelectedWorker(Input.Selected, Worker) ? 'selected' : undefined}
                        className="cursor-pointer"
                        onClick={() => Input.OnSelect(Worker)}>
                        <TableCell>
                            <button
                                type="button"
                                className="service-row-title" aria-haspopup="dialog"
                                data-record-id={RecordKey(Worker)}
                                aria-pressed={IsSelectedWorker(Input.Selected, Worker)}
                                onClick={Event => {
                                    Event.stopPropagation();
                                    Input.OnSelect(Worker);
                                }}>
                                {Worker.Name}
                                <span className="service-row-id">
                                    {WorkerIdentityLabel(Worker)}
                                </span>
                            </button>
                        </TableCell>
                        <TableCell className="service-number">{WorkerCpu(Worker)}</TableCell>
                        <TableCell>
                            <ThreadState Worker={Worker} />
                        </TableCell>
                        <TableCell className="service-number service-column-start">
                            {FormatCount(Worker.ActiveTasks)}
                        </TableCell>
                        <TableCell className="service-number">
                            <div className="worker-queue-cell">
                                {FormatCount(Worker.QueueDepth)} / {FormatCount(Worker.QueueCapacity)}
                                {BigInt(Worker.QueueCapacity) > 0n && (
                                    <progress aria-hidden="true" max={Number(Worker.QueueCapacity)}
                                        value={Number(Worker.QueueDepth)} />
                                )}
                            </div>
                        </TableCell>
                        <TableCell className="service-number service-column-start">
                            {Worker.Traffic ? FormatBytes(Worker.Traffic.Up) : '未提供'}
                        </TableCell>
                        <TableCell className="service-number">
                            {Worker.Traffic ? FormatBytes(Worker.Traffic.Down) : '未提供'}
                        </TableCell>
                        <TableCell className="service-number service-column-start">
                            {FormatCount(Worker.DispatchFull)} / {FormatCount(Rejections(Worker))}
                        </TableCell>
                        <TableCell className="service-number">{FormatCount(Worker.CommandsFailed)}</TableCell>
                        <TableCell className="service-number">{FormatCount(Worker.DroppedEvents)}</TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    );
}

function WorkerRecords(
    Input: Readonly<{
        Total: bigint | null;
        Rows: readonly WorkerRecord[];
        Selected: WorkerRecord | null;
        OnSelect: (Worker: WorkerRecord) => void;
    }>,
): ReactNode {
    return (
        <ul className="worker-grid" aria-label="Worker 列表" data-dense={Input.Rows.length > 6}>
            {Input.Rows.map(Worker => {
                const Selected = IsSelectedWorker(Input.Selected, Worker);
                const Bytes = TrafficSize(Worker);
                const Share = Input.Total !== null && Input.Total > 0n && Bytes !== null ? Number(Bytes) / Number(Input.Total) : null;
                const Capacity = BigInt(Worker.QueueCapacity);
                const Depth = BigInt(Worker.QueueDepth);
                const Full = Capacity > 0n && Depth >= Capacity;
                const Occupancy = Capacity === 0n ? '容量为 0' : Depth > Capacity ? '超出容量' : Proportion(Depth, Capacity);
                const Rejected = Rejections(Worker);
                return (
                    <li key={RecordKey(Worker)} data-sort-item>
                        <button type="button" className="worker-tile" data-state={Worker.State} data-record-id={RecordKey(Worker)}
                            aria-pressed={Selected} aria-haspopup="dialog" onClick={() => Input.OnSelect(Worker)}>
                            <span className="worker-tile-heading">
                                <strong><span className="worker-tile-icon"><Cpu size={17} aria-hidden="true" /></span>{Worker.Name}</strong>
                                <span className="sr-only">{WorkerIdentityLabel(Worker)} · Process {Worker.ProcessId}</span>
                                <ThreadState Worker={Worker} />
                                <ChevronRight className="worker-chevron" size={16} aria-hidden="true" />
                            </span>
                            <span className="worker-cpu" title="线程 CPU 占用，以一个逻辑核为 100%">
                                <span>线程 CPU</span>
                                <b>{WorkerCpu(Worker)}</b>
                                <span className="thread-load-bar" data-missing={Worker.LoadPercent === null} aria-hidden="true">
                                    {Worker.LoadPercent !== null && <i style={{ width: `${Worker.LoadPercent}%` }} />}
                                </span>
                            </span>
                            <span className="worker-metrics">
                                <span className="worker-tile-load">
                                    <span>活动任务 <b>{FormatCount(Worker.ActiveTasks)}</b></span>
                                    <span data-issue={Full}>命令队列 <span><b>{FormatCount(Worker.QueueDepth)}</b> / {FormatCount(Worker.QueueCapacity)}</span>
                                        <span className="worker-percent"> {Occupancy}</span>
                                    </span>
                                </span>
                                <span className="worker-tile-meter" data-full={Full} data-available={Capacity > 0n} aria-hidden="true">
                                    {Capacity > 0n && <span style={{ width: `${Math.min(100, Number(Depth) / Number(Capacity) * 100)}%` }} />}
                                </span>
                            </span>
                            <span className="worker-tile-traffic" title="累计上行与下行">
                                <span><ArrowUp size={14} aria-hidden="true" /><span className="worker-traffic-key">累计上行</span>
                                    {Worker.Traffic ? FormatBytes(Worker.Traffic.Up) : '未提供'}</span>
                                <span><ArrowDown size={14} aria-hidden="true" /><span className="worker-traffic-key">累计下行</span>
                                    {Worker.Traffic ? FormatBytes(Worker.Traffic.Down) : '未提供'}</span>
                            </span>
                            {Share !== null && <span className="worker-share" title="当前进程同代线程已归属的累计上下行字节占比">
                                <svg aria-hidden="true" viewBox="0 0 92 92">
                                    <circle cx="46" cy="46" r="40" fill="none" pathLength="100" />
                                    {Share > 0 && <circle cx="46" cy="46" r="40" fill="none" pathLength="100"
                                        strokeDasharray={`${Share * 100} 100`} transform="rotate(-90 46 46)" />}
                                </svg>
                                <span><span className="worker-share-scope">累计</span>流量占比</span>
                                <b>{(Share * 100).toFixed(1)}<small>%</small></b>
                            </span>}
                            <span className="worker-throughput" title="当前线程累计计数">
                                <span>任务启动<b>{FormatCount(Worker.StartedTasks)}</b></span>
                                <span>任务完成<b>{FormatCount(Worker.CompletedTasks)}</b></span>
                                <span>任务取消<b>{FormatCount(Worker.CancelledTasks)}</b></span>
                                <span>派发受理<b>{FormatCount(Worker.DispatchAccepted)}</b></span>
                                <span>命令执行<b>{FormatCount(Worker.CommandsExecuted)}</b></span>
                            </span>
                            <span className="worker-tile-signals" title="累计派发与命令计数">
                                <span data-issue={BigInt(Worker.DispatchFull) > 0n}><span>遇满</span> {FormatCount(Worker.DispatchFull)}</span>
                                <span data-issue={BigInt(Rejected) > 0n}><span>拒绝</span> {FormatCount(Rejected)}</span>
                                <span data-issue={BigInt(Worker.CommandsFailed) > 0n}><span>命令失败</span> {FormatCount(Worker.CommandsFailed)}</span>
                                <span className="worker-dropped" data-issue={BigInt(Worker.DroppedEvents) > 0n}>
                                    事件丢弃 {FormatCount(Worker.DroppedEvents)}
                                    {Worker.AggregationFailures != null && BigInt(Worker.AggregationFailures) > 0n &&
                                        <span data-issue="true"> · 聚合失败 {FormatCount(Worker.AggregationFailures)}</span>}
                                </span>
                            </span>
                        </button>
                    </li>
                );
            })}
        </ul>
    );
}

function IsSelectedWorker(
    Selected: WorkerRecord | null,
    Worker: Pick<WorkerRecord, 'Id' | 'ProcessId' | 'GenerationId'>,
): boolean {
    return (
        Selected?.ProcessId === Worker.ProcessId &&
        Selected.GenerationId === Worker.GenerationId &&
        Selected.Id === Worker.Id
    );
}

function WorkerWorkspace(
    Input: Readonly<{
        Worker: WorkerRecord;
        SampleScope: string | null;
        Received: number;
        Identity: ReturnType<typeof CheckWorkerIdentity>;
        DemoMode: boolean;
        HasHistory: boolean;
        Refresh: () => Promise<void>;
        Refreshing: boolean;
        SessionFilterSupported: boolean;
        DelayMetric: DelayMetric;
        OnDelayMetric: (Value: DelayMetric) => void;
        Params: URLSearchParams;
        CanDrainCapability: boolean;
        DrainBusy: boolean;
        DialogOpen: boolean;
        SetDialogOpen: (Open: boolean) => void;
        OnDrain: () => Promise<void>;
        ResultError: string | undefined;
        ResultMessage: string | null;
        QueryReady: boolean;
        BootstrapError: Error | null;
    }>,
): ReactNode {
    const Worker = Input.Worker;
    const Capacity = BigInt(Worker.QueueCapacity);
    const QueueRatio = Capacity > 0n
        ? Number((BigInt(Worker.QueueDepth) * 10_000n + Capacity / 2n) / Capacity) / 100
        : null;
    const [TabChoice, SetTab] = useState<string | null>(null);
    const Tab = TabChoice ?? (Input.HasHistory ? 'trends' : 'diagnostics');
    const [TrendView, SetTrendView] = useState<'traffic' | 'latency' | 'cpu' | 'activity'>(Input.HasHistory ? 'traffic' : 'cpu');
    const CpuPoints = useThreadSamples(Input.SampleScope, Input.Received, Worker.LoadPercent);
    const Activity = Tab === 'trends' && TrendView === 'activity';
    const ReadSessions = Input.Identity === 'verified' && (Tab === 'sessions' || Activity);
    const Sessions = useAdminInfiniteQuery(
        'worker-sessions',
        (Source, Page) => Source.GetSessions({
            ...Page,
            ProcessId: Worker.ProcessId,
            GenerationId: Worker.GenerationId,
            WorkerId: Worker.Id,
        }),
        [Worker.ProcessId, Worker.GenerationId, Worker.Id],
        { Enabled: ReadSessions, Refresh: Activity },
    );
    const SessionPartial = !Input.SessionFilterSupported || Sessions.hasNextPage === true;
    const Related = useMemo(() => Sessions.data?.pages.flatMap(Page => Page.Items).filter(Session =>
        Session.WorkerId === Worker.Id && Session.ProcessId === Worker.ProcessId &&
        Session.GenerationId === Worker.GenerationId) ?? [], [Sessions.data, Worker.Id, Worker.ProcessId, Worker.GenerationId]);
    const Active = Related.filter(Session => Session.Active || Session.Draining);
    const Accounts = new Set(Active.map(Session => Session.AccountId)).size;
    const CountPrefix = SessionPartial ? '≥ ' : '';
    const CanDrain =
        Worker.Running &&
        Worker.Accepting &&
        Input.QueryReady &&
        Input.Identity === 'verified' &&
        Input.CanDrainCapability;
    const HistoryIdentity = `${Worker.ProcessId}:${Worker.GenerationId}:${Worker.Id}:${SessionPartial ? 'partial' : 'complete'}`;
    const ActivityTrend = useWorkerActivityTrend({
        Scope: HistoryIdentity,
        Sessions: Related,
        DataUpdatedAt: Activity && Sessions.isSuccess ? Sessions.dataUpdatedAt : 0,
        Partial: SessionPartial,
        DemoMode: Input.DemoMode,
    });
    const DetailLink = WithTime(
        `/sessions?worker=${encodeURIComponent(Worker.Id)}&process=${encodeURIComponent(Worker.ProcessId)}&generation=${encodeURIComponent(Worker.GenerationId)}`,
        Input.Params,
    );

    const TrendSelector = (
        <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Select
                value={TrendView}
                onValueChange={Value => {
                    if (Value === 'traffic' || Value === 'latency' || Value === 'activity' || Value === 'cpu')
                        SetTrendView(Value);
                }}>
                <SelectTrigger aria-label="Worker 趋势类型" className="h-8 w-auto">
                    <SelectValue>
                        {TrendView === 'traffic' ? '上下行速率' : TrendView === 'latency' ? '阶段延迟'
                            : TrendView === 'cpu' ? '线程 CPU' : '连接与账户'}
                    </SelectValue>
                </SelectTrigger>
                <SelectContent>
                    <SelectItem value="cpu">线程 CPU</SelectItem>
                    <SelectItem value="traffic">流量</SelectItem>
                    <SelectItem value="latency">延迟</SelectItem>
                    <SelectItem value="activity">连接与账户</SelectItem>
                </SelectContent>
            </Select>
            {TrendView === 'latency' && (
                <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs text-muted-foreground">阶段</span>
                    <Select
                        value={Input.DelayMetric}
                        onValueChange={Value => Input.OnDelayMetric(Value as DelayMetric)}>
                        <SelectTrigger aria-label="Worker 延迟指标" className="h-8 w-auto">
                            <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                            <SelectItem value="recognition_admission">识别准入</SelectItem>
                            <SelectItem value="dns_resolution">DNS 解析</SelectItem>
                            <SelectItem value="tcp_connect">TCP 建连</SelectItem>
                        </SelectContent>
                    </Select>
                </div>
            )}
        </div>
    );
    if (Input.Identity !== 'verified')
        return (
            <Alert variant="destructive" className="worker-result">
                <CircleAlert aria-hidden="true" />
                <AlertTitle>Worker 身份未核验</AlertTitle>
                <AlertDescription>
                    深链目标与当前运行快照不一致，未加载它的会话或发送排空操作。
                </AlertDescription>
            </Alert>
        );
    return (
        <section
            className="min-w-0"
            aria-label={`${Worker.Name} 详细信息`}>
            <Tabs value={Tab} onValueChange={SetTab} className="worker-detail-tabs gap-0">
                <header className="worker-detail-heading">
                    <div className="worker-detail-title">
                        <span className="worker-tile-icon"><Cpu size={18} aria-hidden="true" /></span>
                        <h2>{Worker.Name}</h2>
                        <ThreadState Worker={Worker} />
                        <Popover>
                            <PopoverTrigger asChild>
                                <button type="button" className="worker-identity-link" aria-label="查看 Worker 实例身份">
                                    <Info size={15} aria-hidden="true" />
                                    <span>实例身份</span>
                                </button>
                            </PopoverTrigger>
                            <PopoverContent align="start" className="max-w-[calc(100vw-32px)]">
                                <p className="font-medium">工作线程</p>
                                <p className="mb-2 text-sm">每个 Worker 独占一条线程执行事件循环。下方为 Prism 记录的进程、代次和线程编号。</p>
                                <p className="break-all font-mono text-xs">
                                    Process {Worker.ProcessId} · Generation {Worker.GenerationId}{' · Worker '}{Worker.Id}
                                </p>
                            </PopoverContent>
                        </Popover>
                    </div>
                    <TabsList className="service-tabs" aria-label="Worker 诊断视图">
                        <TabsTrigger value="trends">趋势</TabsTrigger>
                        <TabsTrigger value="sessions">关联连接
                            {ReadSessions && Sessions.isSuccess && <span>{CountPrefix}{FormatCount(Active.length)}</span>}
                        </TabsTrigger>
                        <TabsTrigger value="diagnostics">任务与派发</TabsTrigger>
                    </TabsList>
                    <div className="worker-actions">
                        <NavLink className="service-session-link" aria-label="查看该线程的连接，进入连接排查" to={DetailLink}>
                            连接排查 <ArrowRight size={15} aria-hidden="true" />
                        </NavLink>
                        <Button type="button" size="sm" variant="outline" disabled={Input.Refreshing}
                            onClick={() => void Input.Refresh()}>
                            <RefreshCw aria-hidden="true" />刷新快照
                        </Button>
                    </div>
                </header>

                <dl className="drawer-measures">
                    <div><dt>活动任务</dt><dd>{FormatCount(Worker.ActiveTasks)}</dd></div>
                    <div><dt>线程 CPU 占用</dt><dd>
                        <button className="thread-cpu-link" type="button" aria-label="查看线程 CPU 趋势"
                            onClick={() => { SetTab('trends'); SetTrendView('cpu'); }}>
                            {WorkerCpu(Worker)} <ArrowRight size={14} aria-hidden="true" />
                        </button>
                    </dd></div>
                    <div><dt>队列深度 / 容量</dt><dd>{FormatCount(Worker.QueueDepth)} / {FormatCount(Worker.QueueCapacity)}</dd></div>
                    <div><dt>累计命令失败</dt><dd>{FormatCount(Worker.CommandsFailed)}</dd></div>
                    <div><dt>累计上行</dt><dd>{FormatBytes(Worker.Traffic?.Up)}</dd></div>
                    <div><dt>累计下行</dt><dd>{FormatBytes(Worker.Traffic?.Down)}</dd></div>
                </dl>
                {(!Worker.Running || Worker.State === 'draining') && (
                    <p className="service-selected-note">
                        {Worker.Running ? '正在排空，已停止接收新任务。' : '线程已停止。'}
                    </p>
                )}
                {Input.ResultError && (
                    <Alert variant="destructive" className="worker-result">
                        <CircleAlert aria-hidden="true" />
                        <AlertTitle>排空结果尚未确认</AlertTitle>
                        <AlertDescription>{Input.ResultError}</AlertDescription>
                    </Alert>
                )}
                {Input.ResultMessage && (
                    <Alert className="worker-result">
                        <ShieldCheck aria-hidden="true" />
                        <AlertTitle>排空请求已提交</AlertTitle>
                        <AlertDescription>{Input.ResultMessage} 请刷新快照确认最终状态。</AlertDescription>
                    </Alert>
                )}

                <TabsContent value="trends">
                    <div className="worker-insight">
                        <div className="worker-timeline">
                            {(Activity || TrendView === 'cpu') && TrendSelector}
                            {Input.BootstrapError && (
                                <Alert className="mb-3" variant="destructive">
                                    <CircleAlert aria-hidden="true" />
                                    <AlertTitle>历史范围无法核验</AlertTitle>
                                    <AlertDescription>
                                        当前实例能力读取失败，不显示可能来自旧实例的趋势。
                                    </AlertDescription>
                                </Alert>
                            )}
                            {TrendView === 'cpu' && !Input.BootstrapError && <ThreadPlot Points={CpuPoints} Demo={Input.DemoMode} />}
                            {(TrendView === 'traffic' || TrendView === 'latency') && (
                                <HistPanel
                                    Scope="worker"
                                    ResourceKey={Worker.Id}
                                    Identity={RecordKey(Worker)}
                                    Title={TrendView === 'traffic' ? '上下行速率' : '阶段延迟'}
                                    Kind={TrendView}
                                    {...(TrendView === 'latency' ? { Metric: Input.DelayMetric } : {})}
                                    Controls={TrendSelector}
                                />
                            )}
                            {TrendView === 'activity' && (
                                <QueryState Pending={Sessions.isPending} Error={Sessions.error} Label="连接与账户"
                                    HasData={!!Sessions.data} Retry={() => void Sessions.refetch()} Retrying={Sessions.isFetching}
                                    Children={<WorkerPlot Trend={ActivityTrend} />} />
                            )}
                        </div>
                        <dl className="worker-runtime">
                            <div className="worker-mailbox">
                                <dt>命令邮箱</dt>
                                <dd>{QueueRatio === null ? '容量为 0，无法计算使用率。' : `${QueueRatio}% 占用`}</dd>
                            </div>
                            <div><dt>累计派发受理</dt><dd>{FormatCount(Worker.DispatchAccepted)}</dd></div>
                            <div><dt>命令执行</dt><dd>{FormatCount(Worker.CommandsExecuted)}</dd></div>
                            <div><dt>事件丢弃</dt><dd>{FormatCount(Worker.DroppedEvents)}</dd></div>
                            {Worker.AggregationFailures != null && <div><dt>聚合失败</dt><dd>{FormatCount(Worker.AggregationFailures)}</dd></div>}
                        </dl>
                    </div>
                </TabsContent>
                <TabsContent value="sessions" className="space-y-3">
                    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
                        <div>
                            <h3 className="text-sm font-semibold">当前关联连接</h3>
                            <p className="mt-1 text-xs text-muted-foreground">
                                {Sessions.isSuccess && <>
                                    {SessionPartial ? '已载入活动连接' : '活动连接'} {CountPrefix}{FormatCount(Active.length)}
                                    {' · '}{SessionPartial ? '已载入唯一账户' : '唯一活动账户'} {CountPrefix}{FormatCount(Accounts)}
                                </>}
                            </p>
                        </div>
                        <span className="text-xs text-muted-foreground">
                            {Sessions.isPending ? '读取中' : Sessions.error && !Sessions.data ? '读取失败'
                                : `已载入 ${Related.length}${Sessions.hasNextPage ? '+' : ''}`}
                        </span>
                    </div>
                    {!Input.SessionFilterSupported && (
                        <Alert>
                            <Info aria-hidden="true" />
                            <AlertTitle>当前接口未开放 Worker 会话筛选</AlertTitle>
                            <AlertDescription>
                                连接和账户数只覆盖已经载入的全局会话页；请载入更多后再判断范围。
                            </AlertDescription>
                        </Alert>
                    )}
                    {SessionPartial && (
                        <p className="text-xs text-muted-foreground">
                            当前只统计已载入的 Worker 会话；载入更多后会更新表格与连接趋势。
                        </p>
                    )}
                    <QueryState
                        Pending={Sessions.isPending}
                        Error={Sessions.error}
                        Retry={() => void Sessions.refetch()}
                        Retrying={Sessions.isFetching}
                        Label="关联连接"
                        HasData={!!Sessions.data}
                        Children={
                            Active.length === 0 ? (
                                <EmptyState
                                    Title="当前没有已载入的活动连接"
                                    Detail="可能没有活跃 Session，或当前分页还未覆盖到这个 Worker。"
                                />
                            ) : (
                                <SessionRecords Rows={Active} Params={Input.Params} />
                            )
                        }
                    />
                    <LoadMoreButton
                        HasMore={Sessions.hasNextPage}
                        Busy={Sessions.isFetchingNextPage}
                        OnLoad={() => void Sessions.fetchNextPage()}
                    />
                </TabsContent>
                <TabsContent value="diagnostics" className="space-y-3">
                    <div>
                        <h3 className="text-sm font-semibold">任务与派发</h3>
                        <p className="mt-1 text-xs text-muted-foreground">
                            执行量、派发、命令和观测按实例累计。队列满后可以重试，同一次连接可能多次遇满。事件丢弃与聚合失败分别统计。
                        </p>
                    </div>
                    {QueueRatio === null && <p className="service-meta">容量为 0，无法计算使用率。</p>}
                    <div className="worker-diagnostic-grid">
                        <DetailGroup
                            Title="任务"
                            Items={[
                                ['活动任务', FormatCount(Worker.ActiveTasks)],
                                ['已启动', FormatCount(Worker.StartedTasks)],
                                ['已完成', FormatCount(Worker.CompletedTasks)],
                                ['已取消', FormatCount(Worker.CancelledTasks)],
                            ]}
                        />
                        <DetailGroup
                            Title="派发"
                            Items={[
                                ['已接收', FormatCount(Worker.DispatchAccepted)],
                                ['队列满', FormatCount(Worker.DispatchFull)],
                                ['已关闭', FormatCount(Worker.DispatchClosed)],
                                ['Worker 不可用', FormatCount(Worker.DispatchUnavailable)],
                                ['代次不匹配', FormatCount(Worker.DispatchGenerationRejected)],
                            ]}
                        />
                        <DetailGroup
                            Title="命令"
                            Items={[
                                ['命令邮箱', `${FormatCount(Worker.QueueDepth)} / ${FormatCount(Worker.QueueCapacity)}`],
                                ['已执行', FormatCount(Worker.CommandsExecuted)],
                                ['失败', FormatCount(Worker.CommandsFailed)],
                            ]}
                        />
                        <DetailGroup
                            Title="传输与观测"
                            Items={[
                                ['累计传输终态', FormatCount(Worker.Traffic?.Events)],
                                ['累计传输失败', FormatCount(Worker.Traffic?.Errors)],
                                ['累计事件丢弃', FormatCount(Worker.DroppedEvents)],
                            ]}
                        />
                    </div>
                </TabsContent>
            </Tabs>
            {Worker.Running && Worker.Accepting && (
                <footer className="worker-maintenance">
                    <span>排空后该线程将停止接收新任务。</span>
                    <Dialog open={Input.DialogOpen} onOpenChange={Input.SetDialogOpen}>
                        <DialogTrigger asChild>
                            <Button type="button" variant="outline" aria-label="排空 Worker" size="sm" disabled={!CanDrain || Input.DrainBusy}>
                                排空 Worker
                            </Button>
                        </DialogTrigger>
                        <DialogContent>
                            <DialogHeader>
                                <DialogTitle>排空 {Worker.Name}？</DialogTitle>
                                <DialogDescription>
                                    将停止新增派发并请求任务取消。目标是 Process {Worker.ProcessId} ·
                                    Generation {Worker.GenerationId} · Worker {Worker.Id}。
                                </DialogDescription>
                            </DialogHeader>
                            <DialogFooter>
                                <Button variant="outline" onClick={() => Input.SetDialogOpen(false)}>
                                    取消
                                </Button>
                                <Button
                                    variant="destructive"
                                    disabled={Input.DrainBusy || !CanDrain}
                                    onClick={() => void Input.OnDrain()}>
                                    {Input.DrainBusy ? '正在提交…' : '确认排空'}
                                </Button>
                            </DialogFooter>
                        </DialogContent>
                    </Dialog>
                </footer>
            )}
        </section>
    );
}

function SessionRecords(
    Input: Readonly<{ Rows: readonly SessionRecord[]; Params: URLSearchParams }>,
): ReactNode {
    return (
        <ul className="divide-y" aria-label="Worker 关联连接记录">
            {Input.Rows.map(Session => {
                const Params = new URLSearchParams(Input.Params);
                Params.set('session', Session.Id);
                Params.set('process', Session.ProcessId);
                Params.set('identity_worker', Session.WorkerId);
                Params.set('identity_account', Session.AccountId);
                Params.set('generation', Session.GenerationId);
                return (
                    <li
                        key={`${Session.ProcessId}:${Session.GenerationId}:${Session.WorkerId}:${Session.AccountId}:${Session.Id}`}
                        className="py-3 text-[15px]">
                        <div className="flex items-center justify-between gap-3">
                            <NavLink
                                className="break-all font-mono font-semibold text-primary underline-offset-4 hover:underline"
                                to={WithTime(`/sessions?${Params}`, Input.Params)}>
                                {Session.Id}
                            </NavLink>
                            <StatusBadge
                                Label={Session.Draining ? '排空中' : '活动中'}
                                Tone={Session.Draining ? 'warning' : 'good'}
                            />
                        </div>
                        <p className="mt-1 text-sm text-muted-foreground">
                            {Session.Transport.toUpperCase()} / {Session.Protocol} · 账户 {Session.AccountId}
                        </p>
                        <p className="mt-2 break-all font-mono">→ {Session.Target || '目标未提供'}</p>
                        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
                            <span>↑ {FormatBytes(Session.Traffic?.Up)}</span>
                            <span>↓ {FormatBytes(Session.Traffic?.Down)}</span>
                        </div>
                        <details className="mt-2">
                            <summary className="cursor-pointer py-1 text-sm font-medium text-muted-foreground">
                                连接来源与活动任务
                            </summary>
                            <dl className="mt-2 grid grid-cols-2 gap-3">
                                <RecordFact Label="来源" Value={Session.SourceAddress || '未提供'} />
                                <RecordFact Label="活动任务" Value={FormatCount(Session.ActiveTasks)} />
                            </dl>
                        </details>
                    </li>
                );
            })}
        </ul>
    );
}

function RecordFact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{Input.Label}</dt>
            <dd className="mt-1 break-all font-medium tabular-nums">{Input.Value}</dd>
        </div>
    );
}

function Rejections(Worker: WorkerRecord): string {
    return (
        BigInt(Worker.DispatchClosed) +
        BigInt(Worker.DispatchUnavailable) +
        BigInt(Worker.DispatchGenerationRejected)
    ).toString();
}

function DetailGroup(
    Input: Readonly<{ Title: string; Items: readonly (readonly [string, string])[] }>,
): ReactNode {
    return (
        <section className="worker-diagnostic-group">
            <h3>{Input.Title}</h3>
            <dl>
                {Input.Items.map(([Label, Value]) => (
                    <div key={Label}>
                        <dt className="text-muted-foreground">{Label}</dt>
                        <dd className="text-right font-medium tabular-nums">{Value}</dd>
                    </div>
                ))}
            </dl>
        </section>
    );
}
