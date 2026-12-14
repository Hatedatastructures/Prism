/** @file Session 目录与完整身份核验后的连接详情。 */
import { Children, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import {
    ArrowLeft,
    ArrowRight,
    ChartNoAxesCombined,
    List,
    ArrowDownLeft,
    ArrowUpRight,
    Ban,
    CircleAlert,
    Cpu,
    Globe2,
    Laptop,
    Pause,
    Play,
    RefreshCw,
    RotateCcw,
    ShieldCheck,
} from 'lucide-react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import {
    Dialog,
    DialogClose,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
    DialogTrigger,
} from '@/Components/ui/dialog';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import {
    EmptyState,
    FormatBytes,
    FormatCount,
    FormatTime,
    LoadMoreButton,
    MeasureValue,
    ShareRing,
    WorkspacePage,
    QueryState,
    StatusBadge,
    ToneForState,
} from '../../Components/Ui';
import type {
    AdminActionResult,
    CursorPage,
    EventPage,
    EventRecord,
    SessionIdentity,
    SessionRecord,
    SessionTraceSpan,
    StreamRecord,
    TaskRecord,
    TracePage,
} from '../../Services/DataSource';
import { ReconcileSessionSnapshot, type SessionSnapshotLedger } from './SessLedger';
import { SessionTools, type TrafficOrder } from './SessTools';
import { SessionSummary } from './SessionSummary';
import { TimeLink } from '../TimeLink';
import {
    useAdminInfiniteQuery,
    useAdminMutation,
    useAdminQuery,
    useAdminServices,
    useBootstrapIdentity,
} from '../UseOps';

/** @brief 会话列表的状态筛选值。 */
type FilterState = 'all' | 'active' | 'draining' | 'closed';
/** @brief 会话操作确认弹窗使用的文案与待执行异步操作。 */
type PendingAction = Readonly<{
    Title: string;
    Description: string;
    Confirm: string;
    Run: () => Promise<unknown>;
}>;
/** @brief 会话追踪 span 分页和可选追踪信息。 */
type TraceResult = CursorPage<SessionTraceSpan> &
    Partial<Omit<TracePage, keyof CursorPage<SessionTraceSpan>>>;
/** @brief 会话详情关联数据的查询、分页和重试状态。 */
type RelationState = Readonly<{
    Pending: boolean;
    Error: Error | null;
    HasData: boolean;
    HasMore: boolean;
    Fetching: boolean;
    FetchingMore: boolean;
    Retry: () => void;
    LoadMore: () => void;
}>;

function RelationStatus(
    Query: Readonly<{
        isPending: boolean;
        error: Error | null;
        data: unknown;
        hasNextPage: boolean;
        isFetching: boolean;
        isFetchingNextPage: boolean;
        refetch: () => Promise<unknown>;
        fetchNextPage: () => Promise<unknown>;
    }>,
): RelationState {
    return {
        Pending: Query.isPending,
        Error: Query.error,
        HasData: Query.data !== undefined,
        HasMore: Query.hasNextPage,
        Fetching: Query.isFetching,
        FetchingMore: Query.isFetchingNextPage,
        Retry: () => void Query.refetch(),
        LoadMore: () => void Query.fetchNextPage(),
    };
}

export default function SessPage(): ReactNode {
    const [Params] = useSearchParams();
    const View = Params.get('view');
    const Targeted = ['session', 'worker', 'account', 'protocol', 'q', 'state', 'snapshot', 'traffic_order']
        .some(Key => Params.has(Key));
    const WantsSummary = View === 'summary' || (!View && !Targeted);
    return WantsSummary ? <SessionSummary /> : <SessionDirectory />;
}

/** 只有显式打开清单、筛选或会话深链接时才挂载逐条查询。 */
function SessionDirectory(): ReactNode {
    const Services = useAdminServices(),
        Bootstrap = useBootstrapIdentity();
    const [RouteParams, SetParams] = useSearchParams();
    const Location = useLocation();
    const Navigate = useNavigate();
    const NavigationState = Location.state as { SessionDirectorySearch?: string; FocusSessionDirectory?: boolean } | null;
    const [LocalParams, SetLocalParams] = useState<URLSearchParams | null>(null);
    const Params = LocalParams ?? RouteParams;
    const PreviousLocation = useRef(`${Location.pathname}${Location.search}`);
    const DirectoryRef = useRef<HTMLDivElement>(null);
    const BackRef = useRef<HTMLButtonElement>(null);
    const PreviousTarget = useRef(NavigationState?.FocusSessionDirectory ? 'open' : '');
    const [Paused, SetPaused] = useState(false);
    const ShowAnalysis = Params.get('view') === 'analysis' ||
        (!Params.has('view') && !Params.has('worker') && !Params.has('account'));
    const [Ledger, SetLedger] = useState<SessionSnapshotLedger | null>(null);
    const [Action, SetAction] = useState<PendingAction | null>(null);
    useEffect(() => {
        const CurrentLocation = `${Location.pathname}${Location.search}`;
        if (PreviousLocation.current === CurrentLocation) return;
        PreviousLocation.current = CurrentLocation;
        SetLocalParams(null);
    }, [Location.pathname, Location.search]);
    const RequestedId = RouteParams.get('session') ?? '';
    const Identity = ReadIdentity(RouteParams);
    const DirectoryParams = RequestedId
        ? NavigationState?.SessionDirectorySearch !== undefined
            ? new URLSearchParams(NavigationState.SessionDirectorySearch)
            : ClearSelection(RouteParams)
        : Params;
    const Search = Params.get('q') ?? '',
        Protocol = Params.get('protocol') ?? 'all',
        Account = Params.get('account') ?? '',
        Worker = Params.get('worker') ?? '';
    const RequestedState = Params.get('state') ?? 'all';
    const State: FilterState =
        RequestedState === 'active' || RequestedState === 'draining' || RequestedState === 'closed'
            ? RequestedState
            : 'all';
    const WorkerProcess = Worker ? (DirectoryParams.get('process') ?? '') : '',
        WorkerGeneration = Worker ? (DirectoryParams.get('generation') ?? '') : '';
    const Query = useAdminInfiniteQuery(
        'sessions',
        (Source, Page) => Source.GetSessions(Page),
        [WorkerProcess, WorkerGeneration],
        { Refresh: !Paused, FilterParams: DirectoryParams },
    );
    const Sessions = useMemo(() => Query.data?.pages.flatMap(Page => Page.Items) ?? [], [Query.data?.pages]);
    const Filtered = useMemo(
        () =>
            Sessions.filter(Value =>
                Matches(Value, { Search, Protocol, Account, Worker, WorkerProcess, WorkerGeneration, State }),
            ),
        [Sessions, Search, Protocol, Account, Worker, WorkerProcess, WorkerGeneration, State],
    );
    const TargetKey = Identity ? IdentityKey(Identity) : RequestedId;
    useEffect(() => {
        const Previous = PreviousTarget.current;
        if (Previous === TargetKey) return;
        PreviousTarget.current = TargetKey;
        if (TargetKey) {
            window.scrollTo({ top: 0, behavior: 'instant' });
            BackRef.current?.focus({ preventScroll: true });
        } else {
            DirectoryRef.current?.focus({ preventScroll: Previous === 'open' });
        }
    }, [TargetKey]);
    const Exact = useAdminQuery(
        'session-target',
        Source => Source.GetSessions({ Cursor: '0', Limit: 1, Id: RequestedId }),
        {
            Enabled: !!Identity,
            Scope: [
                RequestedId,
                Identity?.ProcessId ?? '',
                Identity?.WorkerId ?? '',
                Identity?.GenerationId ?? '',
            ],
            StaleTime: 0,
        },
    );
    const ExactMatch = (Identity && Exact.data?.Items.find(Value => IsSameIdentity(Value, Identity))) ?? null;
    const Selected = RequestedId ? ExactMatch : null;
    const IdentityMismatch =
        !!Identity &&
        !!Exact.data?.Items.some(Value => Value.Id === RequestedId && !IsSameIdentity(Value, Identity));
    const RelationsEnabled = Selected !== null && !Exact.isFetching && !Exact.error;
    const RelationScope = Selected
        ? [Selected.ProcessId, Selected.Id, Selected.WorkerId, Selected.GenerationId]
        : ['unselected'];
    const TraceQuery = useAdminInfiniteQuery<TraceResult>(
        'session-trace',
        (Source, Page) =>
            Selected && RelationsEnabled
                ? Source.GetSessionTrace(Selected, Page)
                : Promise.resolve(EmptyCursorPage<SessionTraceSpan>()),
        RelationScope,
        { Refresh: RelationsEnabled },
    );
    const StreamsQuery = useAdminInfiniteQuery<CursorPage<StreamRecord>>(
        'session-streams',
        (Source, Page) =>
            Selected && RelationsEnabled
                ? Source.GetStreams(Selected, Page)
                : Promise.resolve(EmptyCursorPage<StreamRecord>()),
        RelationScope,
        { Enabled: RelationsEnabled && Selected?.StreamsAvailable !== false, Refresh: RelationsEnabled },
    );
    const TasksQuery = useAdminInfiniteQuery<CursorPage<TaskRecord>>(
        'session-tasks',
        (Source, Page) =>
            Selected && RelationsEnabled
                ? Source.GetTasks(Selected, Page)
                : Promise.resolve(EmptyCursorPage<TaskRecord>()),
        RelationScope,
        { Refresh: RelationsEnabled },
    );
    const EventsQuery = useAdminInfiniteQuery<EventPage>(
        'session-events',
        (Source, Page) =>
            Selected && RelationsEnabled
                ? Source.GetEvents(Page, {
                      SessionId: Selected.Id,
                      ProcessId: Selected.ProcessId,
                      GenerationId: Selected.GenerationId,
                  })
                : Promise.resolve(EmptyEventPage()),
        RelationScope,
        { Refresh: RelationsEnabled },
    );
    const Cancel = useAdminMutation((Source, Value: SessionIdentity) => Source.CancelSession(Value));
    const ResetStream = useAdminMutation((Source, Value: StreamRecord) => Source.ResetStream(Value));
    const CancelTask = useAdminMutation((Source, Value: TaskRecord) => Source.CancelTask(Value));
    const FilterScope = JSON.stringify([
        Search,
        Protocol,
        Account,
        Worker,
        WorkerProcess,
        WorkerGeneration,
        State,
    ]);
    const SourceScope =
        Services.Mode === 'live'
            ? `${Services.Mode}:${Bootstrap.data?.ProcessId ?? 'unverified'}:${Bootstrap.data?.Incarnation ?? 'unverified'}`
            : Services.Mode;
    useEffect(() => {
        if (RequestedId || Services.Mode !== 'live' || !Query.isSuccess || Query.error || !Query.data) return;
        SetLedger(Previous =>
            ReconcileSessionSnapshot({
                Previous,
                Current: Sessions,
                SourceScope,
                FilterScope,
                SampledAt: Query.dataUpdatedAt || Date.now(),
                RetentionMs: 300_000,
                Limit: 20,
            }),
        );
    }, [
        RequestedId,
        Services.Mode,
        Query.isSuccess,
        Query.error,
        Query.data,
        Query.dataUpdatedAt,
        Sessions,
        SourceScope,
        FilterScope,
    ]);
    const Recent =
        Ledger?.SourceScope === SourceScope && Ledger.FilterScope === FilterScope ? Ledger.Recent : [];
    const Snapshot = Services.Mode === 'live' && Params.get('snapshot') === 'recent' ? 'recent' : 'current';
    const DisplayRows = Snapshot === 'recent' ? Recent.map(Value => Value.Session) : Filtered;
    // 单协议的小结果集直接与清单合并，省去全圆图和重复的前几名。
    const Compact = ShowAnalysis && DisplayRows.length > 0 && DisplayRows.length <= 3 &&
        DisplayRows.every(Row => Row.Protocol === DisplayRows[0]?.Protocol);
    const RequestedOrder = Params.get('traffic_order');
    const Order: TrafficOrder = RequestedOrder === 'up' || RequestedOrder === 'down' ? RequestedOrder : 'loaded';
    const OrderedRows = OrderedSessions(DisplayRows, Order);
    const InCurrentList =
        Selected && Query.data && !Query.error
            ? DisplayRows.some(Value => IsSameIdentity(Value, Selected))
            : undefined;
    const Protocols = [...new Set(Sessions.map(Value => Value.Protocol))];
    const SelectedProtocol = Protocols.find(Value => Value.toLocaleLowerCase() === Protocol.toLocaleLowerCase()) ?? Protocol;
    if (SelectedProtocol !== 'all' && !Protocols.includes(SelectedProtocol)) Protocols.push(SelectedProtocol);
    Protocols.sort();
    const CommitParams = (Next: URLSearchParams, Replace = false): void => {
        if (!Next.has('view')) Next.set('view', ShowAnalysis ? 'analysis' : 'list');
        SetLocalParams(new URLSearchParams(Next));
        SetParams(Next, Replace ? { replace: true } : undefined);
    };
    const ClearWorker = (Next: URLSearchParams): void => {
        Next.delete('worker');
        Next.delete('process');
        Next.delete('generation');
    };
    const Update = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Key === 'worker' && !Value) ClearWorker(Next);
        if (Value && Value !== 'all') Next.set(Key, Value);
        else Next.delete(Key);
        CommitParams(Next, Key === 'q');
    };
    const ClearSessionSelection = (): void => {
        if (NavigationState?.SessionDirectorySearch !== undefined) Navigate(-1);
        else CommitParams(ClearSelection(RouteParams), true);
    };
    const SelectSession = (Value: SessionRecord): void =>
        SetParams(IdentityParameters(Value, Params), { state: { SessionDirectorySearch: Params.toString() } });
    const CurrentActionResult = Cancel.data ?? ResetStream.data ?? CancelTask.data;
    const CurrentActionError = Cancel.error ?? ResetStream.error ?? CancelTask.error;
    const Busy = Cancel.isPending || ResetStream.isPending || CancelTask.isPending;
    return (
        <WorkspacePage
            ClassName="traffic-page traffic-sessions-page"
            Title="连接"
            Actions={
                <div className="flex flex-wrap gap-2">
                    {!RequestedId && (
                        <Button type="button" variant="ghost" asChild>
                            <TimeLink to="/sessions" state={{ FocusSessionSummary: true }}>
                                <ArrowLeft aria-hidden="true" />
                                返回摘要
                            </TimeLink>
                        </Button>
                    )}
                    {!RequestedId && (
                        <Button
                            type="button"
                            variant="outline"
                            aria-controls="connection-analysis"
                            aria-expanded={ShowAnalysis}
                            onClick={() => {
                                const Next = new URLSearchParams(Params);
                                Next.set('view', ShowAnalysis ? 'list' : 'analysis');
                                CommitParams(Next, true);
                                if (ShowAnalysis) DirectoryRef.current?.focus({ preventScroll: true });
                                window.scrollTo({ top: 0, behavior: 'instant' });
                            }}>
                            {ShowAnalysis ? <List aria-hidden="true" /> : <ChartNoAxesCombined aria-hidden="true" />}
                            {ShowAnalysis ? '查看清单' : '显示统计'}
                        </Button>
                    )}
                    {Services.Mode === 'live' && !RequestedId && (
                        <Button
                            type="button"
                            variant="outline"
                            aria-pressed={Paused}
                            onClick={() => SetPaused(Value => !Value)}>
                            {Paused ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
                            {Paused ? '继续刷新' : '暂停刷新'}
                        </Button>
                    )}
                    <Button
                        type="button"
                        variant="outline"
                        disabled={Query.isFetching}
                        onClick={async () => {
                            await Query.refetch();
                            if (Selected) await Exact.refetch();
                        }}>
                        <RefreshCw
                            className={Query.isFetching ? 'animate-spin motion-reduce:animate-none' : ''}
                            aria-hidden="true"
                        />
                        刷新列表
                    </Button>
                </div>
            }>
            {Paused && !RequestedId && (
                <Alert>
                    <Pause aria-hidden="true" />
                    <AlertTitle>自动刷新已暂停</AlertTitle>
                    <AlertDescription>当前清单保持最后一次成功快照；恢复后才会查询新状态。</AlertDescription>
                </Alert>
            )}
            {RequestedId ? (
                <div className="traffic-detail-sheet prism-sheet">
                    <div className="traffic-inspector-back">
                        <Button
                            ref={BackRef}
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={ClearSessionSelection}>
                            <ArrowLeft aria-hidden="true" />
                            返回连接列表
                        </Button>
                    </div>
                    <div
                        role="region"
                        aria-label={`Session ${Selected?.Id ?? RequestedId} 详情`}
                        className="traffic-inspector"
                        data-mobile-detail>
                        <SessionInspector
                            Session={Selected}
                            Identity={Identity}
                            IdentityMismatch={IdentityMismatch}
                            ExactPending={!!Identity && Exact.isPending}
                            ExactFetching={!!Identity && Exact.isFetching && Exact.data !== undefined}
                            ExactError={Exact.error}
                            InCurrentList={InCurrentList}
                            OnRecheck={() => void Exact.refetch()}
                            RelationsEnabled={RelationsEnabled}
                            Trace={TraceQuery.data?.pages.flatMap(Page => Page.Items) ?? []}
                            Streams={StreamsQuery.data?.pages.flatMap(Page => Page.Items) ?? []}
                            Tasks={TasksQuery.data?.pages.flatMap(Page => Page.Items) ?? []}
                            Events={(
                                EventsQuery.data?.pages.flatMap(Page => Page.Items) ?? []
                            ).filter(
                                Event =>
                                    Selected &&
                                    Event.ProcessId === Selected.ProcessId &&
                                    Event.GenerationId === Selected.GenerationId &&
                                    Event.SessionId === Selected.Id,
                            )}
                            TraceState={RelationStatus(TraceQuery)}
                            StreamState={RelationStatus(StreamsQuery)}
                            TaskState={RelationStatus(TasksQuery)}
                            EventState={RelationStatus(EventsQuery)}
                            TracePages={TraceQuery.data?.pages ?? []}
                            EventPages={EventsQuery.data?.pages ?? []}
                            Capabilities={
                                Bootstrap.error || Bootstrap.data?.ReadOnly || !RelationsEnabled
                                    ? []
                                    : (Bootstrap.data?.Capabilities ?? [])
                            }
                            OnRequestAction={SetAction}
                            OnCancel={Value => Cancel.mutateAsync(Value)}
                            OnReset={Value => ResetStream.mutateAsync(Value)}
                            OnCancelTask={Value => CancelTask.mutateAsync(Value)}
                        />
                    </div>
                </div>
            ) : (
                <>
                    <SessionTools
                        Search={Search}
                        Protocol={SelectedProtocol}
                        Worker={Worker}
                        Account={Account}
                        Protocols={Protocols}
                        State={State}
                        Order={Order}
                        Demo={Services.Mode === 'demo'}
                        OnChange={Update}
                        OnReset={() => {
                            const Next = new URLSearchParams(Params);
                            Next.delete('protocol');
                            Next.delete('state');
                            Next.delete('account');
                            if (Worker) ClearWorker(Next);
                            CommitParams(Next);
                        }}
                    />
                    <Tabs
                        value={Snapshot}
                        onValueChange={Value => {
                            const Next = new URLSearchParams(Params);
                            if (Value === 'recent') Next.set('snapshot', 'recent');
                            else Next.delete('snapshot');
                            CommitParams(Next);
                        }}>
                        <div className="traffic-snapshot-tools" hidden={Services.Mode === 'demo'}>
                            <TabsList aria-label="连接快照">
                                <TabsTrigger value="current">当前活动 {FormatCount(Filtered.length)}</TabsTrigger>
                                {Services.Mode === 'live' && (
                                    <TabsTrigger value="recent">最近离开 {FormatCount(Recent.length)}</TabsTrigger>
                                )}
                            </TabsList>
                            {Snapshot === 'recent' && (
                                <RecentSnapshotControls
                                    HasRecent={Recent.length > 0}
                                    OnClear={() =>
                                        SetLedger(Previous =>
                                            Previous ? { ...Previous, Current: [], Recent: [] } : Previous,
                                        )
                                    }
                                />
                            )}
                        </div>
                        <TabsContent value={Snapshot} className="traffic-session-workspace" data-compact={Compact}>
                            <aside id="connection-analysis" className="traffic-session-overview"
                                aria-label="连接快照分析" hidden={!ShowAnalysis}>
                                {ShowAnalysis && (
                                    <div className="traffic-session-analysis prism-spread">
                                        <SessionOverview
                                            Sessions={DisplayRows}
                                            Recent={Snapshot === 'recent'}
                                            Filtered={!!(Search || Account || Worker || Protocol !== 'all' || State !== 'all')}
                                            Available={!!Query.data}
                                            HasMore={!!Query.hasNextPage}
                                            Demo={Services.Mode === 'demo'}
                                            Stale={!!Query.error}
                                        />
                                        {!Compact && (
                                            <SessionTrafficRanking
                                                Rows={DisplayRows}
                                                OnSelect={SelectSession}
                                                Stale={!!Query.error}
                                            />
                                        )}
                                        {DisplayRows.length > 0 && (
                                            <SessionProtocolDistribution
                                                Sessions={DisplayRows}
                                                Selected={SelectedProtocol}
                                                Stale={!!Query.error}
                                                OnSelect={Value => Update('protocol', Value === SelectedProtocol ? 'all' : Value)}
                                            />
                                        )}
                                    </div>
                                )}
                            </aside>
                            <div className="prism-sheet">
                                <div
                                    ref={DirectoryRef}
                                    role="region"
                                    aria-label="Session 连接列表"
                                    className="traffic-directory"
                                    data-mobile-master-list
                                    tabIndex={-1}>
                                    <header className="traffic-directory-header">
                                        <h2>连接清单</h2>
                                        <p>
                                            {Query.data
                                                ? `${FormatCount(DisplayRows.length)} 条匹配 · 已载入 ${FormatCount(Snapshot === 'recent' ? Recent.length : Sessions.length)} 条`
                                                : '筛选已载入的连接'}
                                        </p>
                                    </header>
                                    {Services.Mode === 'live' && Snapshot === 'current' && (
                                        <p className="traffic-directory-scope" role="note">
                                            当前接口按 ID 从早到晚分页；已结束的短连接不在活动清单中，较新的活动连接需继续载入。
                                        </p>
                                    )}
                                    <div className="traffic-directory-content">
                                        <QueryState
                                            Pending={Query.isPending}
                                            Error={Query.error}
                                            Label="Session 列表"
                                            HasData={Query.data !== undefined}
                                            Retry={() => void Query.refetch()}
                                            Retrying={Query.isFetching}
                                            Children={
                                                DisplayRows.length === 0 ? (
                                                    <EmptyState
                                                        Title={
                                                            Snapshot === 'recent'
                                                                ? '本页暂无最近离开的连接'
                                                                : '当前范围没有 Session'
                                                        }
                                                        Detail="调整筛选条件或载入更多分页记录。"
                                                    />
                                                ) : (
                                                    <SessionTable
                                                        Rows={OrderedRows}
                                                        Order={Order}
                                                        OnSelect={SelectSession}
                                                        Recent={Snapshot === 'recent'}
                                                    />
                                                )
                                            }
                                        />
                                        {Snapshot === 'current' && Query.hasNextPage && (
                                            <div className="traffic-list-footer">
                                                <Button
                                                    variant="outline"
                                                    disabled={Query.isFetchingNextPage}
                                                    onClick={() => void Query.fetchNextPage()}>
                                                    {Query.isFetchingNextPage ? '正在载入…' : '载入更多 Session'}
                                                </Button>
                                            </div>
                                        )}
                                    </div>
                                </div>
                            </div>
                        </TabsContent>
                    </Tabs>
                </>
            )}
            {CurrentActionError && (
                <Alert variant="destructive">
                    <CircleAlert aria-hidden="true" />
                    <AlertTitle>管理操作尚未确认</AlertTitle>
                    <AlertDescription>{CurrentActionError.message}</AlertDescription>
                </Alert>
            )}
            {CurrentActionResult && <ActionResult Value={CurrentActionResult} />}
            <Dialog open={Action !== null} onOpenChange={Open => !Open && SetAction(null)}>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>{Action?.Title}</DialogTitle>
                        <DialogDescription>{Action?.Description}</DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => SetAction(null)}>
                            取消
                        </Button>
                        <Button
                            variant="destructive"
                            disabled={Busy}
                            onClick={() =>
                                void Action?.Run()
                                    .then(() => SetAction(null))
                                    .catch(() => undefined)
                            }>
                            {Busy ? '正在提交…' : Action?.Confirm}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
        </WorkspacePage>
    );
}

function RecentSnapshotControls(Input: Readonly<{ HasRecent: boolean; OnClear: () => void }>): ReactNode {
    return (
        <div className="flex flex-wrap justify-end gap-2">
            <Dialog>
                <DialogTrigger asChild>
                    <Button type="button" variant="outline">
                        留存范围
                    </Button>
                </DialogTrigger>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>留存范围</DialogTitle>
                        <DialogDescription>
                            留存只覆盖本页当前筛选范围。两次采样之间建立并结束的连接没有出现在任何快照中；未见于最新快照不代表已确认关闭。
                        </DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <DialogClose asChild>
                            <Button type="button" variant="outline">
                                关闭
                            </Button>
                        </DialogClose>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
            <Button type="button" variant="outline" disabled={!Input.HasRecent} onClick={Input.OnClear}>
                清空本页留存
            </Button>
        </div>
    );
}
function SessionTable(
    Input: Readonly<{
        Rows: readonly SessionRecord[];
        Order: TrafficOrder;
        OnSelect: (Value: SessionRecord) => void;
        Recent: boolean;
    }>,
): ReactNode {
    return (
        <>
            <div className="hidden md:block">
                <Table aria-label="Session 列表" className="traffic-session-table">
                    <TableHeader>
                        <TableRow>
                            <TableHead>连接 / 协议</TableHead>
                            <TableHead>来源</TableHead>
                            <TableHead>目标</TableHead>
                            <TableHead>账户 / Worker</TableHead>
                            <TableHead aria-sort={Input.Order === 'up' ? 'descending' : undefined} className="traffic-session-number">
                                累计上行
                            </TableHead>
                            <TableHead aria-sort={Input.Order === 'down' ? 'descending' : undefined} className="traffic-session-number">
                                累计下行
                            </TableHead>
                            <TableHead>状态</TableHead>
                        </TableRow>
                    </TableHeader>
                    <TableBody>
                        {Input.Rows.map(Value => (
                            <TableRow
                                key={IdentityKey(Value)}
                                className="cursor-pointer"
                                onClick={() => Input.OnSelect(Value)}>
                                <TableCell>
                                    <button
                                        type="button"
                                        className="traffic-session-id text-left font-mono font-semibold underline-offset-4 hover:underline focus-visible:outline focus-visible:outline-2"
                                        onClick={Event => {
                                            Event.stopPropagation();
                                            Input.OnSelect(Value);
                                        }}>
                                        {Value.Id}
                                    </button>
                                    <span className="block text-xs text-muted-foreground">
                                        {Value.Transport.toUpperCase()} / {Value.Protocol}
                                    </span>
                                </TableCell>
                                <TableCell className="traffic-session-endpoint traffic-session-source font-mono">
                                    {Value.SourceAddress || '未提供'}
                                </TableCell>
                                <TableCell className="traffic-session-endpoint traffic-session-target font-mono">
                                    {Value.Target || '未提供'}
                                </TableCell>
                                <TableCell className="traffic-session-owner font-mono">
                                    {Value.AccountId}
                                    <span className="traffic-session-owner-worker">{Value.WorkerId}</span>
                                </TableCell>
                                <TableCell className="traffic-session-number">
                                    {FormatBytes(Value.Traffic?.Up)}
                                </TableCell>
                                <TableCell className="traffic-session-number">
                                    {FormatBytes(Value.Traffic?.Down)}
                                </TableCell>
                                <TableCell>
                                    <div className="traffic-session-status">
                                        <StatusBadge
                                            Label={
                                                Input.Recent
                                                    ? '未见于最新快照'
                                                    : Value.Draining
                                                      ? '排空中'
                                                      : Value.Active
                                                        ? '活动中'
                                                        : '已结束'
                                            }
                                            Tone={
                                                Input.Recent
                                                    ? 'neutral'
                                                    : Value.Draining
                                                      ? 'warning'
                                                      : Value.Active
                                                        ? 'good'
                                                        : 'neutral'
                                            }
                                        />
                                    </div>
                                </TableCell>
                            </TableRow>
                        ))}
                    </TableBody>
                </Table>
            </div>
            <SessionRecords {...Input} />
        </>
    );
}

function SessionRecords(
    Input: Readonly<{
        Rows: readonly SessionRecord[];
        OnSelect: (Value: SessionRecord) => void;
        Recent: boolean;
    }>,
): ReactNode {
    return (
        <ul className="traffic-session-records md:hidden" aria-label="Session 列表">
            {Input.Rows.map(Value => (
                <li key={IdentityKey(Value)} className="traffic-session-record">
                    <button
                        type="button"
                        aria-label={Value.Id}
                        aria-description={`${Value.Transport.toUpperCase()} / ${Value.Protocol} · 账户 ${Value.AccountId} · Worker ${Value.WorkerId}`}
                        className="block w-full rounded-md text-left focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
                        onClick={() => Input.OnSelect(Value)}>
                        <span className="flex items-start justify-between gap-3">
                            <span className="min-w-0">
                                <span className="traffic-session-id block font-mono font-semibold">
                                    {Value.Id}
                                </span>
                                <span className="mt-1 block text-sm text-muted-foreground">
                                    {Value.Transport.toUpperCase()} / {Value.Protocol}
                                </span>
                            </span>
                            <StatusBadge
                                Label={
                                    Input.Recent
                                        ? '未见于最新快照'
                                        : Value.Draining
                                          ? '排空中'
                                          : Value.Active
                                            ? '活动中'
                                            : '已结束'
                                }
                                Tone={
                                    Input.Recent
                                        ? 'neutral'
                                        : Value.Draining
                                          ? 'warning'
                                          : Value.Active
                                            ? 'good'
                                            : 'neutral'
                                }
                            />
                        </span>
                        <span className="traffic-session-record-path">
                            {Value.SourceAddress || '来源未提供'}
                            <span className="block text-muted-foreground">
                                → {Value.Target || '目标未提供'}
                            </span>
                        </span>
                        <span className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[15px] tabular-nums">
                            <span>↑ {FormatBytes(Value.Traffic?.Up)}</span>
                            <span>↓ {FormatBytes(Value.Traffic?.Down)}</span>
                        </span>
                        <span className="mt-1.5 block break-words text-sm text-muted-foreground">
                            账户 {Value.AccountId} · Worker {Value.WorkerId}
                        </span>
                    </button>
                    <details className="mt-1 text-sm">
                        <summary className="cursor-pointer py-1 font-medium text-muted-foreground">
                            身份与连接信息
                        </summary>
                        <dl className="grid grid-cols-2 gap-x-4">
                            <Fact Label="Process" Value={Value.ProcessId} />
                            <Fact Label="Generation" Value={Value.GenerationId} />
                            <Fact Label="认证身份" Value={Value.Identity || '未提供'} />
                            <Fact Label="开始时间" Value={FormatTime(Value.StartedAt, true)} />
                            <Fact Label="活动任务" Value={FormatCount(Value.ActiveTasks)} />
                            <Fact
                                Label="传输终态 / 失败"
                                Value={`${FormatCount(Value.Traffic?.Events)} / ${FormatCount(Value.Traffic?.Errors)}`}
                            />
                        </dl>
                    </details>
                </li>
            ))}
        </ul>
    );
}

function SessionInspector(
    Input: Readonly<{
        Session: SessionRecord | null;
        Identity: SessionIdentity | null;
        IdentityMismatch: boolean;
        ExactPending: boolean;
        ExactFetching: boolean;
        ExactError: Error | null;
        InCurrentList: boolean | undefined;
        OnRecheck: () => void;
        RelationsEnabled: boolean;
        Trace: readonly SessionTraceSpan[];
        Streams: readonly StreamRecord[];
        Tasks: readonly TaskRecord[];
        Events: readonly EventRecord[];
        TraceState: RelationState;
        StreamState: RelationState;
        TaskState: RelationState;
        EventState: RelationState;
        TracePages: readonly TraceResult[];
        EventPages: readonly EventPage[];
        Capabilities: readonly string[];
        OnRequestAction: (Value: PendingAction) => void;
        OnCancel: (Value: SessionIdentity) => Promise<unknown>;
        OnReset: (Value: StreamRecord) => Promise<unknown>;
        OnCancelTask: (Value: TaskRecord) => Promise<unknown>;
    }>,
): ReactNode {
    if (Input.ExactPending)
        return (
            <p className="traffic-inspector-placeholder" role="status">
                正在根据完整身份核验指定 Session…
            </p>
        );
    if (!Input.Session)
        return (
            <div className="traffic-inspector-placeholder space-y-4">
                <Alert role="note">
                    <AlertTitle>
                        {!Input.Identity
                            ? 'Session 身份字段不足'
                            : Input.IdentityMismatch
                              ? '当前清单中的同 ID 记录身份不同'
                              : Input.ExactError
                                ? 'Session 状态暂不可核验'
                                : 'Session 已退出当前活动清单'}
                    </AlertTitle>
                    <AlertDescription>
                        {Input.ExactError?.message ??
                            '没有精确身份匹配的活动 Session；未选择同 ID 的其他记录，也未读取其子资源。'}
                    </AlertDescription>
                </Alert>
                {Input.Identity && (
                    <>
                        <dl aria-label="指定 Session 身份" className="grid grid-cols-2 gap-2 text-sm">
                            <Fact Label="Session" Value={Input.Identity.Id} />
                            <Fact Label="Process" Value={Input.Identity.ProcessId} />
                            <Fact Label="Worker" Value={Input.Identity.WorkerId} />
                            <Fact Label="账户" Value={Input.Identity.AccountId} />
                            <Fact Label="Generation" Value={Input.Identity.GenerationId} />
                        </dl>
                        <Button type="button" variant="outline" onClick={Input.OnRecheck}>
                            重新核对此 Session
                        </Button>
                    </>
                )}
            </div>
        );
    const Session = Input.Session;
    const Transport = Session.Transport.toUpperCase();
    return (
        <>
            <header>
                <div className="traffic-inspector-identity">
                    <div className="min-w-0">
                        <h2>{Session.Id}</h2>
                        <p>
                            Process {Session.ProcessId} · Generation {Session.GenerationId}
                        </p>
                    </div>
                    <StatusBadge
                        Label={Session.Draining ? '排空中' : Session.Active ? '活动中' : '已结束'}
                        Tone={Session.Draining ? 'warning' : Session.Active ? 'good' : 'neutral'}
                    />
                </div>
                <div className="traffic-session-detail-band">
                    <section aria-label="连接路径" className="traffic-connection-path">
                        <div className="traffic-path-heading">
                            <h3>连接路径</h3>
                            <span>{Transport} / {Session.Protocol}</span>
                        </div>
                        <dl className="traffic-connection-endpoints">
                            <div>
                                <dt><Laptop aria-hidden="true" />来源</dt>
                                <dd>{Session.SourceAddress || '来源未提供'}</dd>
                            </div>
                            <div>
                                <dt><Cpu aria-hidden="true" />处理 Worker</dt>
                                <dd>{Session.WorkerId || '未提供'}</dd>
                            </div>
                            <div>
                                <dt><Globe2 aria-hidden="true" />目标</dt>
                                <dd>{Session.Target || '目标未提供'}</dd>
                            </div>
                        </dl>
                    </section>
                    <dl className="traffic-session-detail-volume" aria-label="累计传输量">
                        <div data-direction="up">
                            <dt><ArrowUpRight aria-hidden="true" />累计上行</dt>
                            <dd>{FormatBytes(Session.Traffic?.Up)}</dd>
                        </div>
                        <div data-direction="down">
                            <dt><ArrowDownLeft aria-hidden="true" />累计下行</dt>
                            <dd>{FormatBytes(Session.Traffic?.Down)}</dd>
                        </div>
                    </dl>
                </div>
            </header>
            <Tabs defaultValue="summary" className="traffic-inspector-tabs">
                <TabsList aria-label="Session 详情视图" className="traffic-inspector-tablist">
                    <TabsTrigger value="summary">概览</TabsTrigger>
                    <TabsTrigger value="trace">
                        阶段 {RelationCount(Input.TraceState, Input.Trace.length)}
                    </TabsTrigger>
                    <TabsTrigger value="streams">
                        Streams {Session.StreamsAvailable === false ? '不适用' : RelationCount(Input.StreamState, Input.Streams.length)}
                    </TabsTrigger>
                    <TabsTrigger value="tasks">
                        Tasks {RelationCount(Input.TaskState, Input.Tasks.length)}
                    </TabsTrigger>
                    <TabsTrigger value="events">
                        事件 {RelationCount(Input.EventState, Input.Events.length)}
                    </TabsTrigger>
                </TabsList>
                {Input.ExactFetching && (
                    <Alert role="status">
                        <AlertTitle>正在复核 Session</AlertTitle>
                        <AlertDescription>
                            保留最后一次成功快照；本次核验完成前暂停依赖当前状态的管理操作。
                        </AlertDescription>
                    </Alert>
                )}
                {Input.ExactError && (
                    <Alert variant="destructive">
                        <AlertTitle>当前 Session 状态无法确认</AlertTitle>
                        <AlertDescription>
                            精确查询失败：{Input.ExactError.message}。最后观察到的状态：
                            {Session.Draining ? '排空中' : Session.Active ? '活动中' : '已结束'}{'；读取时间 '}{FormatTime(new Date().toISOString(), true)}。Streams 待核实；Tasks 待核实。
                        </AlertDescription>
                    </Alert>
                )}
                {!Session.Active && (
                    <p role="note" className="session-selection-context text-sm text-muted-foreground">
                        Session 已退出当前活动清单。
                    </p>
                )}
                {Session.Active && Input.InCurrentList === false && (
                    <p role="note" className="session-selection-context text-sm text-muted-foreground">
                        所选 Session 不在当前列表结果中。
                    </p>
                )}
                <TabsContent value="summary" className="space-y-4">
                    <div className="traffic-inspector-overview">
                        <section>
                            <h3>身份与活动</h3>
                            <dl className="traffic-inspector-facts">
                                <Fact Label="账户" Value={Session.AccountId} />
                                <Fact Label="认证身份" Value={Session.Identity || '未提供'} />
                                <Fact Label="开始时间" Value={FormatTime(Session.StartedAt, true)} />
                                <Fact Label="活动任务" Value={FormatCount(Session.ActiveTasks)} />
                            </dl>
                        </section>
                        <section>
                            <h3>传输结果</h3>
                            <dl className="traffic-inspector-facts tabular-nums">
                                <Fact Label="传输终态" Value={FormatCount(Session.Traffic?.Events)} />
                                <Fact Label="传输失败" Value={FormatCount(Session.Traffic?.Errors)} />
                            </dl>
                        </section>
                    </div>
                    {Input.RelationsEnabled ? (
                        <Button
                            variant="destructive"
                            type="button"
                            disabled={
                                !Session.Active ||
                                Session.Draining ||
                                !Input.Capabilities.includes('sessions.cancel')
                            }
                            title={
                                !Input.Capabilities.includes('sessions.cancel')
                                    ? '当前实例未提供 Session 取消能力'
                                    : undefined
                            }
                            onClick={() =>
                                Input.OnRequestAction({
                                    Title: `取消 ${Session.Id}？`,
                                    Description:
                                        '请求会进入 Prism 的实际关闭链路；受理不等于资源已经释放。',
                                    Confirm: '确认取消 Session',
                                    Run: () => Input.OnCancel(Session),
                                })
                            }>
                            <Ban aria-hidden="true" />
                            取消 Session
                        </Button>
                    ) : (
                        <Alert>
                            <CircleAlert aria-hidden="true" />
                            <AlertTitle>身份尚未核验</AlertTitle>
                            <AlertDescription>
                                当前深链没有通过完整身份核验，不读取子资源也不显示可操作按钮。
                            </AlertDescription>
                        </Alert>
                    )}
                </TabsContent>
                <TabsContent value="trace">
                    <RelationView State={Input.TraceState} Label="阶段记录">
                        {Input.TracePages.some(Page => Page.Lost) && (
                            <Alert variant="destructive" className="mb-3">
                                <CircleAlert aria-hidden="true" />
                                <AlertTitle>阶段记录存在缺口</AlertTitle>
                                <AlertDescription>
                                    后端报告了缓冲覆盖或并发读取跳过；已载入记录不代表完整链路。
                                </AlertDescription>
                            </Alert>
                        )}
                        <TraceTable Rows={Input.Trace} />
                    </RelationView>
                </TabsContent>
                <TabsContent value="streams">
                    {Session.StreamsAvailable === false ? (
                        <p role="note" className="py-3 text-sm text-muted-foreground">当前会话没有独立的子流目录。</p>
                    ) : <RelationView State={Input.StreamState} Label="Stream">
                        <ResourceList Title="Streams" Empty="当前已载入范围没有 Stream。">
                            {Input.Streams.map(Value => (
                                <div
                                    key={Value.Id}
                                    className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
                                    <div>
                                        <p className="font-mono text-sm">{Value.Id}</p>
                                        <p className="text-xs text-muted-foreground">
                                            {Value.Protocol} · Task {Value.TaskId}{' · 父 Task '}{Value.ParentTaskId ?? '未提供'} · {Value.State}
                                        </p>
                                    </div>
                                    <div className="text-right text-xs text-muted-foreground">
                                        ↑ {FormatBytes(Value.Traffic?.Up)}
                                        <br />↓ {FormatBytes(Value.Traffic?.Down)}
                                    </div>
                                    {Value.State === 'active' && (
                                        <Button
                                            variant="outline"
                                            size="sm"
                                            disabled={
                                                !Input.Capabilities.includes('streams.reset') ||
                                                !Value.ParentTaskId
                                            }
                                            title={
                                                !Input.Capabilities.includes('streams.reset')
                                                    ? '当前实例未提供 Stream 重置能力'
                                                    : !Value.ParentTaskId
                                                      ? '缺少父任务身份'
                                                      : undefined
                                            }
                                            onClick={() =>
                                                Input.OnRequestAction({
                                                    Title: `重置 Stream ${Value.Id}？`,
                                                    Description: '该 Stream 将进入关闭流程。',
                                                    Confirm: '确认重置',
                                                    Run: () => Input.OnReset(Value),
                                                })
                                            }>
                                            <RotateCcw aria-hidden="true" />
                                            重置
                                        </Button>
                                    )}
                                </div>
                            ))}
                        </ResourceList>
                    </RelationView>}
                </TabsContent>
                <TabsContent value="tasks">
                    <RelationView State={Input.TaskState} Label="Task">
                        <ResourceList Title="Tasks" Empty="当前已载入范围没有 Task。">
                            {Input.Tasks.map(Value => (
                                <div
                                    key={Value.Id}
                                    className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
                                    <div>
                                        <p className="font-mono text-sm">{Value.Id}</p>
                                        <p className="text-xs text-muted-foreground">
                                            {Value.Status} · Stream {Value.StreamId}{' · 父 Task '}{Value.ParentTaskId ?? '未提供'}
                                            {Value.Failure ? ` · ${Value.Failure}` : ''}
                                        </p>
                                        <p className="text-xs text-muted-foreground">
                                            取消请求 {Value.CancelRequested ? '是' : '否'}{' · 排空受阻 '}{Value.DrainBlocked ? '是' : '否'}
                                            {Value.DrainFailure ? ` · ${Value.DrainFailure}` : ''}
                                        </p>
                                    </div>
                                    {Value.Cancellable && !Value.CancelRequested && (
                                        <Button
                                            variant="outline"
                                            size="sm"
                                            disabled={!Input.Capabilities.includes('tasks.cancel')}
                                            title={
                                                !Input.Capabilities.includes('tasks.cancel')
                                                    ? '当前实例未提供 Task 取消能力'
                                                    : undefined
                                            }
                                            onClick={() =>
                                                Input.OnRequestAction({
                                                    Title: `取消 Task ${Value.Id}？`,
                                                    Description:
                                                        '请求已受理不代表 Task 已退出，需要随后核验状态。',
                                                    Confirm: '确认取消',
                                                    Run: () => Input.OnCancelTask(Value),
                                                })
                                            }>
                                            取消 Task
                                        </Button>
                                    )}
                                </div>
                            ))}
                        </ResourceList>
                    </RelationView>
                </TabsContent>
                <TabsContent value="events">
                    <RelationView State={Input.EventState} Label="关联事件">
                        {Input.EventPages.some(Page => Page.Lost) && (
                            <Alert variant="destructive" className="mb-3">
                                <CircleAlert aria-hidden="true" />
                                <AlertTitle>事件窗口存在缺口</AlertTitle>
                                <AlertDescription>
                                    服务端报告记录已覆盖；当前已载入事件不能代表完整历史。
                                </AlertDescription>
                            </Alert>
                        )}
                        <ResourceList Title="关联事件" Empty="当前已载入范围没有关联事件。">
                            {Input.Events.map(Value => (
                                <div key={`${Value.ProcessId}:${Value.Id}`} className="px-3 py-2">
                                    <div className="flex items-center justify-between gap-3">
                                        <StatusBadge
                                            Label={SeverityLabel(Value.Severity)}
                                            Tone={ToneForState(Value.Severity)}
                                        />
                                        <time className="text-xs text-muted-foreground">
                                            {FormatTime(Value.Time, true)}
                                        </time>
                                    </div>
                                    <p className="mt-1 text-sm font-medium">{Value.Message}</p>
                                    <p className="text-xs text-muted-foreground">
                                        {Value.Detail || Value.Kind}
                                    </p>
                                </div>
                            ))}
                        </ResourceList>
                    </RelationView>
                </TabsContent>
            </Tabs>
        </>
    );
}

function RelationCount(State: RelationState, Count: number): string {
    return State.HasData ? `${Count}${State.HasMore ? '+' : ''}` : '—';
}
function RelationView(
    Input: Readonly<{ State: RelationState; Label: string; children: ReactNode }>,
): ReactNode {
    return (
        <>
            <QueryState
                Pending={Input.State.Pending}
                Error={Input.State.Error}
                Label={Input.Label}
                HasData={Input.State.HasData}
                Retry={Input.State.Retry}
                Retrying={Input.State.Fetching}
                Children={Input.children}
            />
            {Input.State.HasData && (
                <LoadMoreButton
                    HasMore={Input.State.HasMore}
                    Busy={Input.State.FetchingMore}
                    OnLoad={Input.State.LoadMore}
                />
            )}
        </>
    );
}
function TraceTable(Input: Readonly<{ Rows: readonly SessionTraceSpan[] }>): ReactNode {
    if (!Input.Rows.length)
        return <EmptyState Title="没有留存阶段" Detail="阶段记录可能尚未写入，或已经被有限缓冲覆盖。" />;
    return (
        <Table aria-label="Session 阶段记录">
            <TableHeader>
                <TableRow>
                    <TableHead>时间</TableHead>
                    <TableHead>阶段 / Span</TableHead>
                    <TableHead>状态 / 错误</TableHead>
                    <TableHead>耗时</TableHead>
                    <TableHead>关联资源</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {Input.Rows.map(Value => (
                    <TableRow key={Value.SpanId}>
                        <TableCell>{FormatTime(Value.StartTime, true)}</TableCell>
                        <TableCell className="font-mono">
                            {Value.Name}
                            <p className="mt-1 text-muted-foreground">{Value.SpanId}</p>
                        </TableCell>
                        <TableCell>
                            <StatusBadge Label={Value.Status} Tone={ToneForState(Value.Status)} />
                            {Value.Attributes.failure_code && (
                                <p className="mt-1 text-xs text-muted-foreground">
                                    {String(Value.Attributes.failure_code)}
                                </p>
                            )}
                        </TableCell>
                        <TableCell>
                            {Value.DurationMs === null ? '未提供' : `${FormatCount(Value.DurationMs)} ms`}
                        </TableCell>
                        <TableCell className="text-muted-foreground">
                            Task {Value.TaskId ?? '—'}
                            <br />
                            Stream {Value.StreamId ?? '—'}
                        </TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    );
}
function ResourceList(Input: Readonly<{ Title: string; Empty: string; children: ReactNode }>): ReactNode {
    return (
        <section>
            <h3 className="mb-2 text-sm font-medium">{Input.Title}</h3>
            <div className="traffic-relation-list">
                {Children.count(Input.children) > 0 ? (
                    Input.children
                ) : (
                    <p className="p-4 text-sm text-muted-foreground">{Input.Empty}</p>
                )}
            </div>
        </section>
    );
}
function ActionResult(Input: Readonly<{ Value: AdminActionResult }>): ReactNode {
    return (
        <Alert>
            <ShieldCheck aria-hidden="true" />
            <AlertTitle>
                {Input.Value.Status === 'accepted'
                    ? '操作请求已受理'
                    : Input.Value.Ok
                      ? '操作已完成'
                      : '操作结果待核验'}
            </AlertTitle>
            <AlertDescription>{Input.Value.Message}</AlertDescription>
        </Alert>
    );
}
function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="traffic-session-fact">
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}
/** @brief 仅重排已读的记录，保持未知流量在已知值之后。 */
function OrderedSessions(Rows: readonly SessionRecord[], Order: TrafficOrder): readonly SessionRecord[] {
    if (Order === 'loaded') return Rows;
    const Field = Order === 'up' ? 'Up' : 'Down';
    const Ranked = Rows.map(Session => {
        const Value = Session.Traffic?.[Field];
        const Bytes = typeof Value === 'number' ? BigInt(Math.round(Value)) : BigInt(Value ?? '-1');
        return { Session, Bytes };
    });
    return Ranked.sort((Left, Right) => Number(Right.Bytes - Left.Bytes)).map(Value => Value.Session);
}

function SessionOverview(
    Input: Readonly<{
        Recent: boolean;
        Filtered: boolean;
        Sessions: readonly SessionRecord[];
        Available: boolean;
        HasMore: boolean;
        Demo: boolean;
        Stale: boolean;
    }>,
): ReactNode {
    const { Sessions, Available } = Input;
    const Summary = useMemo(() => {
        let Active = 0, Draining = 0, Reported = 0, Up = 0n, Down = 0n;
        for (const Session of Sessions) {
            Active += Number(Session.Active && !Session.Draining);
            Draining += Number(Session.Draining);
            if (Session.Traffic) {
                Up += BigInt(Session.Traffic.Up);
                Down += BigInt(Session.Traffic.Down);
                Reported += 1;
            }
        }
        return { Active, Draining, Reported, Up, Down };
    }, [Sessions]);
    const TrafficScope = !Available ? undefined
        : Summary.Reported === 0 ? '未提供计数'
        : `${FormatCount(Summary.Reported)}/${FormatCount(Sessions.length)} 有计数`;
    return (
        <section className="traffic-session-summary prism-panel">
            <header className="traffic-session-overview-header">
                <h2>{Input.Recent ? '离开前快照' : '连接快照'}</h2>
                <span>
                    {Input.Stale && Available ? '上次快照' : Input.Recent ? '本页留存' : Input.Filtered ? '已载入且匹配' : '已载入范围'}
                    {!Input.Recent && Input.HasMore && ' · 还有分页'}
                </span>
            </header>
            <dl className="traffic-session-readings" aria-label="连接快照汇总">
                <Reading Label={Input.Recent ? '最近离开' : Input.Filtered ? '匹配连接' : '已载入连接'} Value={Available ? FormatCount(Sessions.length) : '—'}
                    Detail={Available && Input.Demo
                        ? `已结束 ${FormatCount(Sessions.length - Summary.Active - Summary.Draining)}` : undefined} />
                <Reading Label={Input.Recent ? '末次活动中' : '活动中'} Value={Available ? FormatCount(Summary.Active) : '—'}
                    Detail={Available ? `排空中 ${FormatCount(Summary.Draining)}` : undefined} />
                <Reading Label="累计下行" Value={FormatBytes(Summary.Reported ? Summary.Down.toString() : null)}
                    Detail={TrafficScope} Direction="down" />
                <Reading Label="累计上行" Value={FormatBytes(Summary.Reported ? Summary.Up.toString() : null)}
                    Detail={TrafficScope} Direction="up" />
            </dl>
        </section>
    );
}

function SessionTrafficRanking(Input: Readonly<{
    Rows: readonly SessionRecord[];
    OnSelect: (Value: SessionRecord) => void;
    Stale: boolean;
}>): ReactNode {
    const Counts = useMemo(() => Input.Rows.flatMap(Session => {
        if (!Session.Traffic) return [];
        const Up = BigInt(Session.Traffic.Up);
        const Down = BigInt(Session.Traffic.Down);
        return [{ Session, Up, Down, Total: Up + Down }];
    }).sort((Left, Right) => Number(Right.Total - Left.Total)), [Input.Rows]);
    const Max = Counts[0]?.Total ?? 0n;
    if (!Counts.length) return null;
    const Limit = 5;
    return (
        <section className="traffic-ranking prism-panel" aria-label="连接传输量排行">
            <header className="traffic-ranking-header">
                <div className="traffic-ranking-title">
                    <h2>传输量排行</h2>
                    <p>
                        {Input.Stale ? '上次快照 · ' : ''}{FormatCount(Counts.length)} 条匹配且有计数
                        {Counts.length > Limit && ` · 前 ${Limit} 条`}
                    </p>
                </div>
                <div className="traffic-ranking-legend">
                    <span data-direction="down"><i aria-hidden="true" />下行</span>
                    <span data-direction="up"><i aria-hidden="true" />上行</span>
                </div>
            </header>
            <ol aria-label="按累计传输量排序">
                {Counts.slice(0, Limit).map(({ Session, Up, Down, Total }) => (
                    <li key={IdentityKey(Session)}>
                        <button type="button" onClick={() => Input.OnSelect(Session)}
                            aria-label={`查看 ${Session.Id}，下行 ${FormatBytes(Down.toString())}，上行 ${FormatBytes(Up.toString())}`}>
                            <span className="traffic-ranking-name" title={Session.Id}>{Session.Id}</span>
                            <span className="traffic-ranking-meter" aria-hidden="true">
                                <i data-direction="down" style={{ width: Share(Down, Max) }} />
                                <i data-direction="up" style={{ width: Share(Up, Max) }} />
                            </span>
                            <span className="traffic-ranking-value">{FormatBytes(Total.toString())}</span>
                            <ArrowRight aria-hidden="true" />
                        </button>
                    </li>
                ))}
            </ol>
        </section>
    );
}

function Share(Value: bigint, Max: bigint): string {
    return Max === 0n ? '0%' : `${(Number(Value) / Number(Max)) * 100}%`;
}

function SessionProtocolDistribution(
    Input: Readonly<{
        Sessions: readonly SessionRecord[];
        Selected: string;
        Stale: boolean;
        OnSelect: (Value: string) => void;
    }>,
): ReactNode {
    const Counts = new Map<string, number>();
    for (const Session of Input.Sessions)
        Counts.set(Session.Protocol, (Counts.get(Session.Protocol) ?? 0) + 1);
    const Ranked = [...Counts].sort(([Left, A], [Right, B]) => B - A || Left.localeCompare(Right));
    const Main = Ranked.slice(0, 4);
    const OtherCount = Ranked.slice(4).reduce((Total, [, Count]) => Total + Count, 0);
    const Segments = Main.map(([Label, Count], Index) => ({
        Key: `p-${Label}`,
        Label,
        Count,
        Ratio: Count / Input.Sessions.length,
        Color: ['var(--data-blue)', 'var(--data-teal)', 'var(--data-violet)', 'var(--data-amber)'][Index]!,
        Interactive: true,
    }));
    if (OtherCount > 0) Segments.push({
        Key: 'other', Label: '其他', Count: OtherCount, Ratio: OtherCount / Input.Sessions.length,
        Color: 'var(--plot-line-faint)', Interactive: false,
    });
    return (
        <section className="traffic-protocol-distribution prism-panel" aria-label="协议分布">
            <header>
                <h2>协议分布</h2>
                <span>{Input.Stale ? '上次快照' : '当前匹配'}</span>
            </header>
            <div className="traffic-protocol-visual">
                {Segments.length > 1 && (
                    <ShareRing Shares={Segments}>
                        <strong>{FormatCount(Input.Sessions.length)}</strong>
                        <span>连接</span>
                    </ShareRing>
                )}
                <ul className="traffic-protocol-keys">
                    {Segments.map(({ Key, Label, Count, Color, Interactive }) => {
                        const Content = (
                            <>
                                <i aria-hidden="true" style={{ background: Color }} />
                                <span>{Label}</span>
                                <span>{FormatCount(Count)}</span>
                            </>
                        );
                        return (
                            <li key={Key}>
                                {Interactive ? (
                                    <button
                                        type="button"
                                        aria-pressed={Input.Selected === Label}
                                        onClick={() => Input.OnSelect(Label)}>
                                        {Content}
                                    </button>
                                ) : <span>{Content}</span>}
                            </li>
                        );
                    })}
                </ul>
            </div>
        </section>
    );
}

function Reading(Input: Readonly<{
    Label: string;
    Value: string;
    Detail?: string | undefined;
    Direction?: 'up' | 'down';
}>): ReactNode {
    return (
        <div data-direction={Input.Direction}>
            <dt>
                {Input.Direction === 'up' && <ArrowUpRight aria-hidden="true" />}
                {Input.Direction === 'down' && <ArrowDownLeft aria-hidden="true" />}
                {Input.Label}
            </dt>
            <dd className="traffic-reading-value"><MeasureValue Value={Input.Value} /></dd>
            {Input.Detail && <dd className="traffic-reading-detail">{Input.Detail}</dd>}
        </div>
    );
}
function Matches(
    Value: SessionRecord,
    Filter: Readonly<{
        Search: string;
        Protocol: string;
        Account: string;
        Worker: string;
        WorkerProcess: string;
        WorkerGeneration: string;
        State: FilterState;
    }>,
): boolean {
    const Text =
        `${Value.Id} ${Value.Identity} ${Value.SourceAddress} ${Value.Target} ${Value.Protocol} ${Value.AccountId} ${Value.WorkerId}`.toLocaleLowerCase();
    return (
        (!Filter.Search || Text.includes(Filter.Search.toLocaleLowerCase())) &&
        (Filter.Protocol === 'all' ||
            Value.Protocol.toLocaleLowerCase() === Filter.Protocol.toLocaleLowerCase()) &&
        (!Filter.Account || Value.AccountId === Filter.Account) &&
        (!Filter.Worker || Value.WorkerId === Filter.Worker) &&
        (!Filter.WorkerProcess || Value.ProcessId === Filter.WorkerProcess) &&
        (!Filter.WorkerGeneration || Value.GenerationId === Filter.WorkerGeneration) &&
        (Filter.State === 'all' ||
            (Filter.State === 'active' && Value.Active && !Value.Draining) ||
            (Filter.State === 'draining' && Value.Draining) ||
            (Filter.State === 'closed' && !Value.Active && !Value.Draining))
    );
}
function ReadIdentity(Params: URLSearchParams): SessionIdentity | null {
    const Id = Params.get('session') ?? '',
        ProcessId = Params.get('process') ?? '',
        WorkerId = Params.get('identity_worker') ?? '',
        AccountId = Params.get('identity_account') ?? '',
        GenerationId = Params.get('generation') ?? '';
    return Id && ProcessId && WorkerId && AccountId && GenerationId
        ? { Id, ProcessId, WorkerId, AccountId, GenerationId }
        : null;
}
function IsSameIdentity(Value: SessionRecord | null, Identity: SessionIdentity | null): boolean {
    return (
        !!Value &&
        !!Identity &&
        Value.Id === Identity.Id &&
        Value.ProcessId === Identity.ProcessId &&
        Value.WorkerId === Identity.WorkerId &&
        Value.AccountId === Identity.AccountId &&
        Value.GenerationId === Identity.GenerationId
    );
}
function IdentityParameters(Value: SessionRecord, Current: URLSearchParams): URLSearchParams {
    const Next = new URLSearchParams(Current);
    Next.set('session', Value.Id);
    Next.set('process', Value.ProcessId);
    Next.set('identity_worker', Value.WorkerId);
    Next.set('identity_account', Value.AccountId);
    Next.set('generation', Value.GenerationId);
    return Next;
}
function ClearSelection(Current: URLSearchParams): URLSearchParams {
    const Next = new URLSearchParams(Current);
    for (const Key of ['session', 'identity_worker', 'identity_account']) Next.delete(Key);
    if (!Next.get('worker')) {
        Next.delete('process');
        Next.delete('generation');
    }
    return Next;
}
function IdentityKey(Value: SessionIdentity): string {
    return [Value.ProcessId, Value.GenerationId, Value.WorkerId, Value.AccountId, Value.Id].join(':');
}
function EmptyCursorPage<Value>(): CursorPage<Value> {
    return { Items: [], NextCursor: '0', HasMore: false };
}
function EmptyEventPage(): EventPage {
    return {
        ...EmptyCursorPage<EventRecord>(),
        EarliestCursor: '0',
        Lost: false,
        LostRanges: [],
        Dropped: '0',
        TerminalDropped: '0',
        Overwritten: '0',
        SeverityFilterSupported: false,
    };
}
function SeverityLabel(Value: EventRecord['Severity']): string {
    return Value === 'error' ? '错误' : Value === 'warning' ? '警告' : Value === 'debug' ? '调试' : '信息';
}
