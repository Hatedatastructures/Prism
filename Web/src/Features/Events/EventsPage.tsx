/** @file 事件记录检索、窗口覆盖与投递状态。 */
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import {
    AlertTriangle,
    CircleAlert,
    Info,
    Bug,
    ChevronDown,
    ChevronRight,
    ListFilter,
    Copy,
    Pause,
    Play,
    RefreshCw,
    Search as SearchIcon,
    X,
} from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import { Input } from '@/Components/ui/input';
import { Popover, PopoverContent, PopoverTrigger } from '@/Components/ui/popover';
import { Badge, EmptyState, FormatCount, FormatTime, WorkspacePage, QueryState } from '../../Components/Ui';
import { EventSessionPath } from '../../Components/ResPaths';
import type { EventPage, EventRecord, EventSeverity } from '../../Services/DataSource';
import { useAdminInfiniteQuery, useAdminServices } from '../UseOps';

/** @brief 事件列表的严重级别筛选值，包含全部级别。 */
type SeverityFilter = 'all' | EventSeverity;
const Severities = [
    { Value: 'all', Label: '全部' },
    { Value: 'error', Label: '错误' },
    { Value: 'warning', Label: '警告' },
    { Value: 'info', Label: '信息' },
    { Value: 'debug', Label: '调试' },
] as const;

const VolumeLevels = ['info', 'debug', 'warning', 'error', 'unknown'] as const;
/** @brief 事件分布图采用的严重级别分组，包含未知级别。 */
type VolumeLevel = (typeof VolumeLevels)[number];
const BucketSteps = [1, 5, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 43200, 86400] as const;
const EmptyPages: readonly EventPage[] = [];

export default function EventsPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const { Mode } = useAdminServices();
    const [Expanded, SetExpanded] = useState('');
    const Located = useRef('');
    const [Frozen, SetFrozen] = useState<Readonly<{ Pages: readonly EventPage[]; ScopeKey: string }> | null>(
        null,
    );
    const SessionId = Params.get('session') ?? '',
        WorkerId = Params.get('worker') ?? '',
        AccountId = Params.get('account') ?? '';
    const ProcessId = Params.get('process') ?? '',
        GenerationId = Params.get('generation') ?? '',
        Search = Params.get('q') ?? '';
    const CandidateSeverity = Params.get('severity') ?? 'all';
    const Severity: SeverityFilter =
        CandidateSeverity === 'error' ||
        CandidateSeverity === 'warning' ||
        CandidateSeverity === 'info' ||
        CandidateSeverity === 'debug'
            ? CandidateSeverity
            : 'all';
    const Filter = {
        ...(SessionId ? { SessionId } : {}),
        ...(WorkerId ? { WorkerId } : {}),
        ...(AccountId ? { AccountId } : {}),
        ...(ProcessId ? { ProcessId } : {}),
        ...(GenerationId ? { GenerationId } : {}),
        ...(Severity === 'all' ? {} : { Severity }),
    };
    const Scope = [SessionId, WorkerId, AccountId, ProcessId, GenerationId, Severity];
    const ScopeKey = JSON.stringify([...Scope, Search, Params.get('source') ?? '']);
    const PreviousScope = useRef(ScopeKey);
    useEffect(() => {
        if (PreviousScope.current !== ScopeKey) {
            PreviousScope.current = ScopeKey;
            SetFrozen(null);
        }
    }, [ScopeKey]);
    const Paused = Frozen?.ScopeKey === ScopeKey;
    const Query = useAdminInfiniteQuery('events', (Source, Page) => Source.GetEvents(Page, Filter), Scope, {
        Refresh: !Paused,
    });
    const Pages = Paused && Frozen ? Frozen.Pages : (Query.data?.pages ?? EmptyPages);
    const Rows = useMemo(
        () =>
            Pages.flatMap(Page => Page.Items).sort((Left, Right) => {
                const Difference = BigInt(Right.Sequence) - BigInt(Left.Sequence);
                return Difference > 0n ? 1 : Difference < 0n ? -1 : 0;
            }),
        [Pages],
    );
    const Summary = Pages.at(-1);
    const HasMore = Summary?.HasMore ?? false;
    const Lost = Pages.some(Page => Page.Lost);
    const LostRanges = useMemo(() => {
        const Seen = new Set<string>();
        const Unique: Array<(typeof Pages)[number]['LostRanges'][number]> = [];
        for (const Page of Pages) {
            for (const Range of Page.LostRanges) {
                const Key = `${Range.First}:${Range.Last}`;
                if (Seen.has(Key)) continue;
                Seen.add(Key);
                Unique.push(Range);
            }
        }
        return Unique;
    }, [Pages]);
    const Visible = useMemo(
        () =>
            Rows.filter(
                Event =>
                    !Search ||
                    [
                        Event.Message,
                        Event.Detail,
                        Event.Kind,
                        Event.Scope,
                        Event.CorrelationId,
                        Event.WorkerId,
                        Event.SessionId,
                        Event.AccountId,
                    ]
                        .join(' ')
                        .toLocaleLowerCase()
                        .includes(Search.toLocaleLowerCase()),
            ),
        [Rows, Search],
    );
    const EventId = Params.get('event');
    const Sequence = Params.get('sequence');
    const Target = EventId && Sequence && ProcessId && GenerationId
        ? Visible.find(Item => Item.Id === EventId && String(Item.Sequence) === Sequence &&
              Item.ProcessId === ProcessId && Item.GenerationId === GenerationId)
        : undefined;
    const TargetKey = Target ? EventKey(Target) : '';
    useEffect(() => {
        if (!EventId) Located.current = '';
        if (!TargetKey || Located.current === TargetKey) return;
        Located.current = TargetKey;
        SetExpanded(TargetKey);
        const Trigger = document.querySelector<HTMLButtonElement>('[data-event-target="true"]');
        Trigger?.focus({ preventScroll: true });
        window.requestAnimationFrame(() => {
            if (!Trigger?.isConnected || document.activeElement !== Trigger) return;
            Trigger.closest('li')?.scrollIntoView({ block: 'center', behavior: 'instant' });
        });
    }, [EventId, TargetKey]);
    const Update = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        Next.delete('event');
        Next.delete('sequence');
        if (Value && (Key !== 'severity' || Value !== 'all')) Next.set(Key, Value);
        else Next.delete(Key);
        SetFrozen(null);
        SetParams(Next, { replace: Key === 'q' });
    };
    const Clear = (): void => {
        const Next = new URLSearchParams(Params);
        for (const Key of ['q', 'severity', 'session', 'worker', 'account', 'process', 'generation', 'event', 'sequence'])
            Next.delete(Key);
        SetFrozen(null);
        SetParams(Next);
    };
    const TogglePause = (): void =>
        SetFrozen(Paused ? null : Query.data ? { Pages: Query.data.pages, ScopeKey } : null);
    const WindowAvailable = Summary !== undefined;
    const HasFilters =
        Search || EventId || Severity !== 'all' || SessionId || WorkerId || AccountId || ProcessId || GenerationId;
    const ReadState = Paused ? '已暂停'
        : Query.error ? '读取失败'
        : Query.isPending ? '读取中'
        : Mode === 'live' ? '追随中' : '演示窗口';
    const Volume = useMemo(() => BuildEventVolume(Rows, Visible), [Rows, Visible]);
    const ResourceFilters = [
        { Key: 'session', Label: 'Session', InputLabel: '按 Session ID 过滤', Value: SessionId },
        { Key: 'worker', Label: 'Worker', InputLabel: '按 Worker ID 过滤', Value: WorkerId },
        { Key: 'account', Label: '账户', InputLabel: '按账户 ID 过滤', Value: AccountId },
    ];
    const ResourceScope = [
        ...ResourceFilters,
        { Key: 'process', Label: 'Process', Value: ProcessId },
        { Key: 'generation', Label: 'Generation', Value: GenerationId },
    ].filter(Item => Item.Value);
    return (
        <WorkspacePage
            ClassName="event-explorer prism-spread"
            Title="事件流"
            Actions={
                <>
                    <Button
                        type="button"
                        variant="outline"
                        aria-pressed={Paused}
                        disabled={!Paused && (!Query.data || Query.isFetchingNextPage)}
                        onClick={TogglePause}>
                        {Paused ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
                        {Paused ? '继续追随' : '暂停追随'}
                    </Button>
                    <Button
                        type="button"
                        variant="outline"
                        disabled={Query.isFetching || Paused}
                        onClick={() => void Query.refetch()}>
                        <RefreshCw
                            className={Query.isFetching ? 'animate-spin motion-reduce:animate-none' : ''}
                            aria-hidden="true"
                        />
                        刷新事件
                    </Button>
                </>
            }>
            <div className="event-explorer-command prism-panel" role="group" aria-label="事件检索">
                <div className="event-explorer-controls">
                    <div className="event-explorer-search">
                        <SearchIcon size={16} aria-hidden="true" />
                        <Input
                            aria-label="搜索事件内容"
                            value={Search}
                            onChange={Event => Update('q', Event.target.value)}
                            placeholder="搜索已载入的消息或关联 ID"
                        />
                    </div>
                    <div className="prism-options" role="group" aria-label="按严重级别筛选">
                        {Severities.map(Item => (
                            <Button
                                key={Item.Value}
                                type="button"
                                size="sm"
                                variant="ghost"
                                aria-pressed={Severity === Item.Value}
                                onClick={() => Update('severity', Item.Value)}>
                                {Item.Label}
                            </Button>
                        ))}
                    </div>
                    <Popover>
                        <PopoverTrigger asChild>
                            <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="event-explorer-resource-toggle"
                                data-active={ResourceScope.length > 0}>
                                <ListFilter size={14} aria-hidden="true" />
                                资源筛选
                            </Button>
                        </PopoverTrigger>
                        <PopoverContent
                            align="end"
                            sideOffset={6}
                            collisionPadding={12}
                            aria-label="资源筛选"
                            className="event-explorer-resource-popover motion-reduce:animate-none">
                            {ResourceFilters.map(Item => (
                                <label key={Item.Key} className="event-explorer-resource-field">
                                    <span>{Item.Label} ID</span>
                                    <Input
                                        aria-label={Item.InputLabel}
                                        value={Item.Value}
                                        onChange={Event => Update(Item.Key, Event.target.value)}
                                    />
                                </label>
                            ))}
                        </PopoverContent>
                    </Popover>
                    {HasFilters && (
                        <Button type="button" variant="ghost" size="sm" onClick={Clear}>
                            清除筛选
                        </Button>
                    )}
                </div>
                {ResourceScope.length > 0 && (
                    <dl className="event-explorer-scope" aria-label="URL 资源范围">
                        {ResourceScope.map(Item => (
                            <div key={Item.Key}>
                                <dt>{Item.Label}</dt>
                                <dd>
                                    <button type="button" aria-label={`清除 ${Item.Label} 筛选 ${Item.Value}`}
                                        onClick={() => Update(Item.Key, '')}>
                                        <span>{Item.Value}</span><X size={13} aria-hidden="true" />
                                    </button>
                                </dd>
                            </div>
                        ))}
                    </dl>
                )}
            </div>

            <EventVolume
                Volume={Volume}
                Count={Visible.length}
                Available={WindowAvailable}
                Failed={!!Query.error}
            />

            <section className="event-explorer-reader prism-panel" aria-labelledby="event-record-heading">
                <header className="event-explorer-reader-heading">
                    <div>
                        <h2 id="event-record-heading">运行事件</h2>
                        <p>
                            {WindowAvailable
                                ? `匹配 ${FormatCount(Visible.length)} / 已载入 ${FormatCount(Rows.length)} 条 · 按序号倒序`
                                : '按序号倒序'}
                        </p>
                    </div>
                    <Badge Tone={Paused ? 'warning' : Query.error ? 'danger' : 'neutral'}>
                        {ReadState}
                    </Badge>
                </header>
                <WindowCoverage Summary={Summary} Rows={Rows} />
                {Lost && (
                    <Alert variant="destructive" className="event-explorer-notice" data-kind="gap">
                        <AlertTriangle aria-hidden="true" />
                        <AlertTitle>事件窗口报告缺口</AlertTitle>
                        <AlertDescription>
                            不可恢复范围：
                            {LostRanges.map(Range => `${Range.First}–${Range.Last}`).join('、') || '未提供'}
                            。筛选结果不等于完整事件历史。
                        </AlertDescription>
                    </Alert>
                )}
                {Paused && (
                    <Alert className="event-explorer-notice" data-kind="pause">
                        <Pause aria-hidden="true" />
                        <AlertTitle>事件追随已暂停</AlertTitle>
                        <AlertDescription>
                            固定显示暂停时已载入的 {FormatCount(Rows.length)}
                            {' 条记录；恢复后才会读取新的服务端窗口。'}
                        </AlertDescription>
                    </Alert>
                )}
                {EventId && WindowAvailable && !Target && (
                    <p className="event-missing-target" role="status">
                        当前窗口未找到指定告警。{HasMore ? '可继续载入之前的事件。' : '可清除筛选查看其他事件。'}
                    </p>
                )}
                <div className="event-explorer-reader-body">
                    <QueryState
                        Pending={Query.isPending}
                        Error={Query.error}
                        Label="事件记录"
                        HasData={WindowAvailable}
                        {...(!Paused ? { Retry: () => void Query.refetch() } : {})}
                        Retrying={Query.isFetching}
                        Children={
                            Visible.length === 0 ? (
                                <EmptyState
                                    Title={HasFilters ? '当前范围无匹配事件' : '当前窗口无事件'}
                                    Detail={
                                        HasMore
                                            ? Paused ? '继续追随后可载入下一页。' : '继续载入可扩大检查范围。'
                                            : Search ? '可调整搜索内容，重新检索已载入的记录。' : '当前读取范围内未返回事件。'
                                    }
                                />
                            ) : (
                                <EventRecords Rows={Visible} Target={TargetKey} Expanded={Expanded} SetExpanded={SetExpanded} />
                            )
                        }
                    />
                </div>
                {HasMore && !Paused && (
                    <div className="event-explorer-page-footer">
                        <span>还有未载入的事件页</span>
                        <Button
                            type="button"
                            variant="outline"
                            disabled={Query.isFetching}
                            onClick={() => void Query.fetchNextPage()}>
                            {Query.isFetchingNextPage ? '正在载入…' : '载入更多事件'}
                        </Button>
                    </div>
                )}
            </section>
        </WorkspacePage>
    );
}

/** @brief 事件分布图使用的时间分桶和数量统计。 */
type EventVolumeData = ReturnType<typeof BuildEventVolume>;

function BuildEventVolume(Rows: readonly EventRecord[], Visible: readonly EventRecord[]) {
    let Start = Infinity;
    let End = -Infinity;
    for (const Event of Rows) {
        const Time = Date.parse(Event.Time);
        if (!Number.isFinite(Time)) continue;
        Start = Math.min(Start, Time);
        End = Math.max(End, Time);
    }
    const Span = End - Start;
    if (!Number.isFinite(Span)) {
        return { Start: null, End: null, Step: 0, Buckets: [], Peak: 0, Untimed: Visible.length };
    }

    const Step = (BucketSteps.find(Seconds => Seconds * 1000 * 11 >= Span)
        ?? Math.ceil(Span / (11 * 86_400_000)) * 86_400) * 1000;
    const Buckets = Array.from({ length: Math.floor(Span / Step) + 1 }, () => ({
        info: 0, debug: 0, warning: 0, error: 0, unknown: 0, Total: 0,
    }));
    let Peak = 0;
    let Untimed = 0;
    for (const Event of Visible) {
        const Time = Date.parse(Event.Time);
        if (!Number.isFinite(Time)) {
            Untimed += 1;
            continue;
        }
        const Bucket = Buckets[Math.floor((Time - Start) / Step)];
        if (!Bucket) continue;
        Bucket[VolumeLevelOf(Event.Severity)] += 1;
        Bucket.Total += 1;
        Peak = Math.max(Peak, Bucket.Total);
    }
    return { Start, End, Step, Buckets, Peak, Untimed };
}

function VolumeLevelOf(Value: EventSeverity): VolumeLevel {
    return VolumeLevels.find(Level => Level === Value) ?? 'unknown';
}

function SeverityLabel(Value: VolumeLevel): string {
    return Severities.find(Item => Item.Value === Value)?.Label ?? '级别未知';
}

function EventVolume(
    Input: Readonly<{ Volume: EventVolumeData; Count: number; Available: boolean; Failed: boolean }>,
): ReactNode {
    const { Volume, Count, Available, Failed } = Input;
    const PlotId = useId();
    const [Expanded, SetExpanded] = useState(false);
    const { Start, End, Step, Buckets, Peak, Untimed } = Volume;
    const PlotEnd = Start === null ? null : Start + Step * Buckets.length;
    const Totals = VolumeLevels.map(Level => ({
        Level,
        Total: Buckets.reduce((Total, Bucket) => Total + Bucket[Level], 0),
    }));
    const PlottedLevels = Totals.filter(Item => Item.Total > 0);
    const BucketMinutes = Step / 60_000;
    const Interval = BucketMinutes >= 60 ? `${BucketMinutes / 60} 小时`
        : BucketMinutes >= 1 ? `${BucketMinutes} 分钟` : `${Step / 1000} 秒`;
    return (
        <section className="event-explorer-volume prism-panel" aria-labelledby="event-volume-heading">
            <header className="event-explorer-volume-heading">
                <div>
                    <h2 id="event-volume-heading">事件量</h2>
                    <p>仅统计已载入且匹配的事件</p>
                </div>
                <strong className="event-explorer-count">{Available ? FormatCount(Count) : '—'}</strong>
                <button type="button" className="event-volume-toggle" aria-controls={PlotId}
                    aria-expanded={Expanded} onClick={() => SetExpanded(Value => !Value)}>
                    {Expanded ? '收起分布' : '查看分布'}
                    <ChevronDown size={15} aria-hidden="true" />
                </button>
            </header>
            <div id={PlotId} className="event-volume-body" data-expanded={Expanded}>
                <div className="event-explorer-time-context">
                    <span>已载入时段</span>
                    <span className="event-explorer-numeric">
                        {Start === null || End === null ? (
                            Available ? '无可用时间' : '—'
                        ) : (
                            <>
                                <time dateTime={new Date(Start).toISOString()}>
                                    {FormatTime(new Date(Start).toISOString(), true)}
                                </time>
                                {Start !== End && (
                                    <>
                                        {' – '}
                                        <time dateTime={new Date(End).toISOString()}>
                                            {FormatTime(
                                                new Date(End).toISOString(),
                                                new Date(Start).toDateString() !== new Date(End).toDateString(),
                                            )}
                                        </time>
                                    </>
                                )}
                            </>
                        )}
                    </span>
                </div>
                {Start !== null && PlotEnd !== null && Peak > 0 ? (
                    <>
                        <div className="event-explorer-distribution">
                            <div className="event-explorer-plot" aria-hidden="true">
                                <div className="event-explorer-axis event-explorer-numeric">
                                    <span>{FormatCount(Peak)}</span>
                                    <span>0</span>
                                </div>
                                <div className="event-explorer-bins" style={{ '--event-bin-count': Buckets.length } as CSSProperties}>
                                    {Buckets.map((Bucket, Index) => (
                                        <div
                                            className="event-explorer-bin"
                                            key={Index}
                                            title={Bucket.Total ? BucketLabel(Bucket, Start + Index * Step, Step) : undefined}>
                                            {VolumeLevels.map(Level => Bucket[Level] > 0 && (
                                                <div
                                                    key={Level}
                                                    data-level={Level}
                                                    className="event-explorer-segment"
                                                    style={{ blockSize: `${(Bucket[Level] / Peak) * 100}%` }}
                                                />
                                            ))}
                                        </div>
                                    ))}
                                </div>
                                <div className="event-explorer-ticks event-explorer-numeric">
                                    <span>{FormatTime(new Date(Start).toISOString())}</span>
                                    {Buckets.length > 5 && (
                                        <span>{FormatTime(new Date((Start + PlotEnd) / 2).toISOString())}</span>
                                    )}
                                    <span>{FormatTime(new Date(PlotEnd).toISOString())}</span>
                                </div>
                            </div>
                            {PlottedLevels.length > 0 && (
                                <div className="event-explorer-breakdown">
                                    <p>级别分布</p>
                                    <ul className="event-explorer-legend" aria-label="已绘制事件的级别计数">
                                        {PlottedLevels.map(Item => (
                                            <li key={Item.Level} data-level={Item.Level}>
                                                <span className="event-explorer-level-mark" aria-hidden="true" />
                                                <span>{SeverityLabel(Item.Level)}</span>
                                                <strong className="event-explorer-numeric">{FormatCount(Item.Total)}</strong>
                                                <span aria-hidden="true" className="event-explorer-share">
                                                    <i style={{ width: `${(Item.Total / (Count - Untimed)) * 100}%` }} />
                                                </span>
                                            </li>
                                        ))}
                                    </ul>
                                </div>
                            )}
                        </div>
                        <details className="event-explorer-bucket-details">
                            <summary>
                                <span>本地时间 · 每 {Interval} 一列{Untimed > 0 && ` · ${FormatCount(Untimed)} 条时间不可用，未绘制`}</span>
                                <span>分桶明细 <ChevronDown size={13} aria-hidden="true" /></span>
                            </summary>
                            <ul role="list" aria-label="事件量分桶明细">
                                {Buckets.map((Bucket, Index) => Bucket.Total > 0 && (
                                    <li key={Index}>{BucketLabel(Bucket, Start + Index * Step, Step)}</li>
                                ))}
                            </ul>
                        </details>
                    </>
                ) : (
                    <p className="event-explorer-volume-empty">
                        {!Available ? Failed ? '事件量暂不可用。' : '正在等待读取事件…'
                            : Count === 0 ? '当前没有匹配事件可绘制。' : '匹配事件的时间不可用。'}
                    </p>
                )}
            </div>
        </section>
    );
}

function BucketLabel(Bucket: EventVolumeData['Buckets'][number], Time: number, Step: number): string {
    const Range = [Time, Time + Step].map(Value => FormatTime(new Date(Value).toISOString(), true)).join(' – ');
    const Breakdown = VolumeLevels.filter(Level => Bucket[Level] > 0)
        .map(Level => `${SeverityLabel(Level)} ${FormatCount(Bucket[Level])}`).join('、');
    return `${Range}，${FormatCount(Bucket.Total)} 条（${Breakdown}）`;
}

function WindowCoverage(Input: Readonly<{ Summary: EventPage | undefined; Rows: readonly EventRecord[] }>): ReactNode {
    const { Summary, Rows } = Input;
    const Newest = Rows[0]?.Sequence;
    const Oldest = Rows.at(-1)?.Sequence;
    const LoadedRange = Oldest === undefined ? Summary ? '无事件' : '—'
        : Newest === Oldest ? `#${FormatCount(Oldest)}`
            : `#${FormatCount(Oldest)} – #${FormatCount(Newest)}`;
    const Cursor = Summary?.EarliestCursor || '未提供';
    return (
        <details className="event-explorer-coverage">
            <summary>
                <ChevronDown size={15} aria-hidden="true" />
                <span>窗口状态</span>
                <span className="event-explorer-coverage-inline">
                    已载入序号 <strong className="event-explorer-numeric">{LoadedRange}</strong>
                </span>
                {Summary && (
                    <span className="event-explorer-coverage-inline">
                        {Summary.HasMore ? '仍有未载入页' : '已到当前游标页末尾'}
                    </span>
                )}
            </summary>
            <div className="event-explorer-coverage-body">
                <div>
                    <h3>游标与已载入窗口</h3>
                    <dl>
                        <Fact Label="最早游标" Value={Cursor} />
                        <Fact Label="续读游标" Value={Summary?.NextCursor || '未提供'} />
                        <Fact Label="窗口错误" Value={Summary ? FormatCount(Rows.filter(Event => Event.Severity === 'error').length) : '—'} />
                        <Fact Label="窗口警告" Value={Summary ? FormatCount(Rows.filter(Event => Event.Severity === 'warning').length) : '—'} />
                    </dl>
                </div>
                <div>
                    <h3>服务端累计</h3>
                    <dl>
                        <Fact Label="累计覆盖" Value={FormatCount(Summary?.Overwritten)} />
                        <Fact Label="事件丢弃" Value={FormatCount(Summary?.Dropped)} />
                        <Fact Label="终态事件丢弃" Value={FormatCount(Summary?.TerminalDropped)} />
                    </dl>
                </div>
            </div>
        </details>
    );
}

function EventKey(Event: EventRecord): string {
    return [Event.ProcessId, Event.GenerationId, Event.Id, Event.Sequence].map(encodeURIComponent).join(':');
}

function EventRecords(
    Input: Readonly<{
        Rows: readonly EventRecord[];
        Target: string;
        Expanded: string;
        SetExpanded: (Value: string) => void;
    }>,
): ReactNode {
    const ListId = useId();
    return (
        <ul role="list" aria-label="事件记录" className="event-explorer-records">
            {Input.Rows.map(Event => {
                const Key = EventKey(Event);
                const Open = Input.Expanded === Key;
                const DetailId = `${ListId}-detail-${Key}`;
                const MessageId = `${ListId}-message-${Key}`;
                const Level = VolumeLevelOf(Event.Severity);
                const Icon = Level === 'warning' ? AlertTriangle : Level === 'error' ? CircleAlert :
                    Level === 'debug' ? Bug : Info;
                return (
                    <li key={Key} data-expanded={Open} data-level={Level}>
                        <span className="event-explorer-symbol" aria-hidden="true"><Icon size={17} /></span>
                        <div className="event-explorer-record-grid">
                            <div className="event-explorer-stamp event-explorer-numeric">
                                <strong className="event-explorer-severity">{SeverityLabel(Level)}</strong>
                                <time dateTime={Event.Time}>{FormatTime(Event.Time, true)}</time>
                                <span>#{FormatCount(Event.Sequence)}</span>
                            </div>
                            <div className="event-explorer-message">
                                <div className="event-explorer-message-head">
                                    <button
                                        type="button"
                                        id={MessageId}
                                        data-event-target={Input.Target === Key}
                                        className="event-explorer-message-toggle"
                                        aria-expanded={Open}
                                        aria-controls={DetailId}
                                        onClick={() => Input.SetExpanded(Open ? '' : Key)}>
                                        <span>{Event.Message.trim() ? Event.Message : '未提供消息'}</span>
                                        <ChevronRight className="event-explorer-message-state" size={13} aria-hidden="true" />
                                    </button>
                                    <p className="event-explorer-identity">
                                        {Event.Kind} · {Event.Scope}{Event.Truncated ? ' · 已截断' : ''}
                                    </p>
                                </div>
                                {!Open && Event.Detail && <p className="event-explorer-preview">{Event.Detail}</p>}
                            </div>
                            <ResourceLinks Event={Event} />
                        </div>
                        <div id={DetailId} role="group" aria-labelledby={MessageId} hidden={!Open}>
                            {Open && <EventDetail Event={Event} />}
                        </div>
                    </li>
                );
            })}
        </ul>
    );
}

function ResourceLinks(Input: Readonly<{ Event: EventRecord }>): ReactNode {
    const Event = Input.Event;
    return (
        <div className="event-explorer-links">
            {Event.WorkerId && (
                <NavLink
                    to={`/workers?${new URLSearchParams({ worker: Event.WorkerId, process: Event.ProcessId, generation: Event.GenerationId })}`}>
                    {Event.WorkerId}
                </NavLink>
            )}
            {Event.SessionId && (
                <NavLink to={EventSessionPath(Event)}>
                    {Event.SessionId}
                </NavLink>
            )}
            {!Event.WorkerId && !Event.SessionId && Event.AccountId && (
                <NavLink to={`/accounts?account=${encodeURIComponent(Event.AccountId)}`}>
                    {Event.AccountId}
                </NavLink>
            )}
            {!Event.WorkerId && !Event.SessionId && !Event.AccountId && (
                <span>Process · G{Event.GenerationId}</span>
            )}
        </div>
    );
}

function EventDetail(Input: Readonly<{ Event: EventRecord }>): ReactNode {
    const [CopyState, SetCopyState] = useState<'ready' | 'copied' | 'failed'>('ready');
    const Event = Input.Event;
    const CopyCorrelation = async (): Promise<void> => {
        try {
            await navigator.clipboard.writeText(Event.CorrelationId);
            SetCopyState('copied');
        } catch {
            SetCopyState('failed');
        }
    };
    return (
        <div className="event-explorer-detail">
            <div className="event-explorer-detail-text">
                <h3>事件详情</h3>
                <p>{Event.Detail || '没有额外描述。'}</p>
                {!Event.OperationId && (
                    <NavLink
                        className="inline-flex min-h-9 items-center font-medium underline underline-offset-4"
                        to="/operations">
                        到操作中心核对
                    </NavLink>
                )}
            </div>
            <div className="event-explorer-detail-context">
                <h3>关联字段</h3>
                <dl className="event-explorer-detail-facts">
                    <Fact
                        Label="关联 ID"
                        Value={Event.CorrelationId}
                        Action={
                            <>
                                <Button type="button" size="sm" variant="ghost" onClick={() => void CopyCorrelation()}>
                                    <Copy aria-hidden="true" />
                                    {CopyState === 'copied' ? '已复制' : '复制'}
                                </Button>
                                {CopyState === 'failed' && <span role="status">复制失败</span>}
                            </>
                        }
                    />
                    {Event.SessionId && <Fact Label="Session ID" Value={Event.SessionId} />}
                    {Event.WorkerId && <Fact Label="Worker ID" Value={Event.WorkerId} />}
                    {Event.AccountId && <Fact Label="账户 ID" Value={Event.AccountId} />}
                    <Fact Label="Process / Generation" Value={`${Event.ProcessId} / ${Event.GenerationId}`} />
                    <Fact Label="类型 / 范围" Value={`${Event.Kind} / ${Event.Scope}`} />
                    <Fact Label="终止状态" Value={Event.Terminal ? '终止事件' : '非终止事件'} />
                    <Fact Label="Stream / Task" Value={`${Event.StreamId ?? '—'} / ${Event.TaskId ?? '—'}`} />
                    <Fact
                        Label="父 Task / 操作"
                        Value={`${Event.ParentTaskId ?? '—'} / ${Event.OperationId ?? '—'}`}
                    />
                </dl>
            </div>
        </div>
    );
}
function Fact(Input: Readonly<{ Label: string; Value: string; Action?: ReactNode }>): ReactNode {
    return (
        <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{Input.Label}</dt>
            <dd className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
                <span>{Input.Value}</span>
                {Input.Action}
            </dd>
        </div>
    );
}
