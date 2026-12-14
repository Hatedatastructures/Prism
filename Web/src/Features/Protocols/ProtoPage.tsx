/** @file 在同一页对照协议和配置统计，核验历史范围。 */
import { useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDown, ArrowDownUp, ArrowRight, ArrowUp, ArrowUpRight, Cable, Globe, Grid2X2, Info, Layers, List,
    LockKeyhole, Network, Orbit, RefreshCw, Route, ScanLine, Waves,
    Search as SearchIcon, Send, ShieldCheck, Waypoints, X } from 'lucide-react';
import { Link, NavLink, useSearchParams } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Input } from '@/Components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/Components/ui/select';
import { Popover, PopoverContent, PopoverTrigger } from '@/Components/ui/popover';
import {
    EmptyState,
    FormatBytes,
    FormatCount,
    MeasureValue,
    QueryState,
    WorkspacePage,
} from '../../Components/Ui';
import type { ProtocolRecord } from '../../Services/DataSource';
import { ProtocolHistoryTypeKey } from '../../Api/ProtoId';
import { useServiceHistory } from '../ServiceTrends';
import { Inspector } from '../Inspector';
import { useSortMotion } from '../UseSortMotion';
import { HistoryTracks, ShortRate, type HistoryComparison } from '../HistPanel';
import { ProtocolChart } from './ProtocolChart';
import { useWindowBatch, WindowId, type WindowTarget, type WindowBatch } from '../WindowBatch';
import { TimeRangeControl, WithTime } from '../TimeRange';
import { useAdminInfiniteQuery, useAdminServices } from '../UseOps';
import { DecideIngressRowPresentation, ListenersByType, PortNumber, type IngressRuntimeRow } from '../Ingresses/IngressFmt';
import { TimeLink } from '../TimeLink';
import { ProtocolKey, ProtocolVolumes, SummarizeProtocols } from './ProtoInfo';
import { DisplayName, ProtocolDistribution, ProtocolTints } from './ProtocolDistribution';
import { useProtocolCursor, type ProtocolCursor } from './ProtocolCursor';

/** @brief 协议页面的全部、类型和实例视图。 */
type ProtocolView = 'all' | 'types' | 'instances';

export default function ProtoPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const { Bootstrap, Notice } = useServiceHistory();
    const { Mode } = useAdminServices();
    const CanList = Mode === 'demo' || (Bootstrap.isSuccess && Bootstrap.data.Capabilities.includes('ingresses.read'));
    const Listeners = useAdminInfiniteQuery('ingresses', (Source, Page) => Source.GetIngresses(Page), [], {
        Enabled: CanList, FilterParams: new URLSearchParams(),
    });
    const ListenerPages = CanList && Listeners.isSuccess ? Listeners.data.pages : undefined;
    const ByType = useMemo(() => ListenersByType(ListenerPages?.flatMap(Page => Page.Items) ?? []), [ListenerPages]);
    const Query = useAdminInfiniteQuery('protocols', (Source, Page) =>
        Source.GetProtocols
            ? Source.GetProtocols(Page)
            : Source.GetOverview().then(Value => ({
                  Items: Value.Protocols,
                  NextCursor: '0',
                  HasMore: false,
              })),
    );
    const Pages = Query.data?.pages;
    const Rows = useMemo(() => Pages?.flatMap(Page => Page.Items) ?? [], [Pages]);
    const Search = Params.get('protocol_q') ?? '';
    const Types = useMemo(() => new Set(Params.getAll('protocol_type')), [Params]);
    const Compact = Params.get('protocol_layout') === 'list';
    const SelectedId = Params.get('protocol') ?? '';
    const RequestedView = Params.get('protocol_view');
    const HasKinds = Rows.some(Row => Row.Kind !== undefined);
    const View: ProtocolView = HasKinds && (RequestedView === 'types' || RequestedView === 'instances')
        ? RequestedView : 'all';
    const Filtered = useMemo(() => {
        const Needle = Search.trim().toLocaleLowerCase();
        return Rows.filter(Row => {
            const KindMatches =
                View === 'all' ||
                (View === 'instances' && Row.Kind === 'instance') ||
                (View === 'types' && Row.Kind !== 'instance');
            const SearchMatches =
                !Needle ||
                `${Row.Name} ${Row.Id} ${Row.TypeKey ?? ''} ${Row.Coverage}`
                    .toLocaleLowerCase()
                    .includes(Needle);
            return KindMatches && SearchMatches && (!Types.size || Types.has(ProtocolKey(Row)));
        });
    }, [Rows, Search, View, Types]);
    const Directory = useRef<HTMLElement>(null);
    const CaptureOrder = useSortMotion(Directory);
    const [Order, SetOrder] = useState<SortKey | null>(null);
    const [Reverse, SetReverse] = useState(false);
    const Selected = Filtered.find(Row => Row.Id === SelectedId);
    const Targets = useMemo(() => Rows.flatMap(Row => {
        const Target = Resource(Row);
        return Target ? [Target] : [];
    }), [Rows]);
    const History = useWindowBatch(Targets, !Notice && (!SelectedId || !!Selected), Bootstrap.data);
    const Cursor = useProtocolCursor(History);
    const Sorted = useMemo(() => {
        if (!Order) return Filtered;
        return [...Filtered].sort((A, B) => {
            const Left = SortValue(A, Order, Cursor.Ranking);
            const Right = SortValue(B, Order, Cursor.Ranking);
            if (Left === null || Right === null) return Number(Left === null) - Number(Right === null);
            if (Left === Right) return 0;
            return (Left > Right ? -1 : 1) * (Reverse ? -1 : 1);
        });
    }, [Filtered, Order, Reverse, Cursor.Ranking]);
    const Index = Selected ? Sorted.indexOf(Selected) : -1;
    const Peak = useMemo(() => Filtered.reduce((Max, Row) => {
        const Size = Bytes(Row);
        return Size !== null && Size > Max ? Size : Max;
    }, 0n), [Filtered]);
    const Shared = useMemo(() => {
        const Counts = new Map<string, number>();
        for (const Row of Rows) if (!Row.Kind) {
            const Key = ProtocolKey(Row);
            Counts.set(Key, (Counts.get(Key) ?? 0) + 1);
        }
        return Counts;
    }, [Rows]);
    const Summary = useMemo(() => SummarizeProtocols(Rows, !!Query.hasNextPage), [Rows, Query.hasNextPage]);
    const Volume = useMemo(() => ProtocolVolumes(Rows, !!Query.hasNextPage), [Rows, Query.hasNextPage]);
    const Tints = useMemo(() => ProtocolTints(Volume.Visible), [Volume.Visible]);
    const TypeLabel = Rows.find(Row => Types.has(ProtocolKey(Row)))?.Name;
    const FilterLink = (Keys: readonly string[]) => {
        const Next = new URLSearchParams(Params);
        Next.delete('protocol');
        Next.delete('protocol_type');
        for (const Key of Keys) Next.append('protocol_type', Key);
        return `?${Next}`;
    };
    const More = Query.hasNextPage ? '+' : '';
    function SetParam(Key: string, Value: string) {
        const Next = new URLSearchParams(Params);
        Next.delete('protocol');
        if (Value) Next.set(Key, Value);
        else Next.delete(Key);
        SetParams(Next, { replace: Key === 'protocol_q' || !!Selected });
    }
    const Refresh = async () => {
        await Promise.all([Query.refetch(), Bootstrap.refetch(), History.Refresh(),
            ...(CanList ? [Listeners.refetch()] : [])]);
    };
    const ShowWindow = !Notice;
    const Busy = Query.isFetching || History.Busy || (CanList && Listeners.isFetching);
    const HasQuic = Rows.some(Row => Row.ActiveSessions !== null && /^(tuic|hysteria2)$/i.test(Row.Name));
    const ShowCumulative = Rows.some(Row => Row.Latency?.Available && BigInt(Row.Latency.SampleCount) > 0n);
    const SortBy = (Key: SortKey) => (
        <button type="button" aria-label={`按${Key === 'errors' ? '错误数' : SortNames[Key]}排序`} aria-pressed={Order === Key}
            aria-description={Order === Key ? (Reverse ? '当前从低到高，再按恢复原顺序' : '当前从高到低，再按从低到高') : '从高到低'}
            title={Order !== Key ? '从高到低' : Reverse ? '恢复原顺序' : '从低到高'}
            onClick={() => {
                CaptureOrder();
                SetOrder(Order === Key && Reverse ? null : Key);
                SetReverse(Order === Key && !Reverse);
            }}>
            {SortNames[Key]}
            {Order !== Key ? <ArrowDownUp /> : Reverse ? <ArrowUp /> : <ArrowDown />}
        </button>
    );
    return (
        <WorkspacePage ClassName="service-workspace" Title="协议" Actions={<>
            {ShowWindow && <TimeRangeControl />}
            <Button type="button" variant="outline" disabled={Busy} onClick={() => void Refresh()}>
                <RefreshCw className={Busy ? 'animate-spin motion-reduce:animate-none' : ''} aria-hidden="true" />
                刷新快照
            </Button>
        </>}>
            <div className="prism-spread service-board protocol-board" data-layout={Compact ? 'list' : 'grid'}>
                <section aria-label="协议汇总" role="group" className="protocol-overview">
                    <div className="protocol-total">
                        <div className="protocol-kicker">
                            {Volume.Partial ? '已观测累计流量' : '累计流量'}
                            <Popover>
                                <PopoverTrigger asChild>
                                    <button type="button" className="history-info" aria-label="查看协议统计口径">
                                        <Info size={15} aria-hidden="true" />
                                    </button>
                                </PopoverTrigger>
                                <PopoverContent align="start" aria-label="协议统计口径" className="max-h-[70vh] max-w-[calc(100vw-32px)] space-y-2 overflow-y-auto text-sm">
                                    <strong>统计范围</strong>
                                    <p>汇总覆盖全部已载入协议。绑定数按配置统计，端口按协议类型关联。活动数和流量按类型去重，流量计数冲突的类型不进入合计。
                                        {HasQuic && '活跃连接包含 TCP 会话和按绑定观测的 QUIC 连接。'}</p>
                                    <p>时间范围只影响速率和准入延迟。默认显示最后一个返回窗口。移过曲线预览同一时刻的速率与延迟，拖动滑块固定读数，按 Esc 回到最新窗口。缩略图使用共同刻度，实线表示下行，虚线表示上行。累计流量条按当前列表最大合计缩放。</p>
                                    {Rows.map(Row => <p key={Row.Id} className="break-words">
                                        <b>{Row.Name} · {Row.Id}</b><br />{Row.Coverage || '未提供统计范围'}
                                    </p>)}
                                </PopoverContent>
                            </Popover>
                        </div>
                        <strong>{Volume.Total === null ? (Query.data ? '未提供' : '—') :
                            <MeasureValue Value={FormatBytes(Volume.Total.toString())} />}</strong>
                        <div className="protocol-stats">
                            <span>协议类型 <b>{Query.data ? FormatCount(Summary.Types) + More : '—'}</b></span>
                            <span>配置项 <b>{Query.data ? FormatCount(Rows.filter(Row => Row.Kind !== 'type').length) + More : '—'}</b></span>
                            <span>{HasQuic ? '活跃连接' : <>活跃 TCP<span className="sr-only"> Session</span></>} <b>{!Query.data ? '—' : Summary.Active === null ? '未提供' : FormatCount(Summary.Active)}</b></span>
                        </div>
                        {(Summary.Partial || Volume.Partial) && <small>仅含已观测类型，统计不完整</small>}
                    </div>
                    {Volume.Total !== null ? (
                        <ProtocolDistribution Parts={Volume.Visible} Total={Volume.Total} Selected={Types}
                            FilterLink={FilterLink} Tints={Tints} />
                    ) : <p className="service-meta">{Query.data ? '暂无可比较的累计流量' :
                        Query.isPending ? '正在读取协议快照…' : '暂无协议快照'}</p>}
                </section>
                <section ref={Directory} tabIndex={-1} className="protocol-index" aria-label="协议与配置"
                    onKeyDownCapture={() => Cursor.Preview(null)}>
                    <header className="protocol-toolbar">
                        <h2>协议与配置</h2>
                        {Types.size > 0 && <Link className="protocol-clear"
                            aria-label="清除类型筛选" to={FilterLink([])}>
                            {Types.size === 1 ? DisplayName(TypeLabel ?? [...Types][0]!) : `${Types.size} 种协议`}
                            <X size={14} aria-hidden="true" />
                        </Link>}
                        {ShowWindow && Cursor.Control}
                        <div className="service-search">
                            <SearchIcon aria-hidden="true" />
                            <Input aria-label="搜索协议" value={Search} onChange={Event => SetParam('protocol_q', Event.target.value)}
                                placeholder="搜索协议或配置" />
                        </div>
                        <div className="protocol-order">
                            <Select value={Order ?? 'default'} onValueChange={Value => {
                                CaptureOrder();
                                SetOrder(Value === 'default' ? null : Value as SortKey);
                                SetReverse(false);
                            }}>
                                <SelectTrigger aria-label="协议排序"><SelectValue /></SelectTrigger>
                                <SelectContent>
                                    <SelectItem value="default">默认顺序</SelectItem>
                                    {(Object.keys(SortNames) as SortKey[]).map(Key =>
                                        (ShowWindow || (Key !== 'rate' && Key !== 'latency')) &&
                                        <SelectItem key={Key} value={Key}>{Key === 'errors' ? '错误数' : SortNames[Key]}</SelectItem>)}
                                </SelectContent>
                            </Select>
                            {Order && <button type="button" onClick={() => { CaptureOrder(); SetReverse(!Reverse); }}
                                aria-label={Reverse ? '改为从高到低' : '改为从低到高'}>
                                {Reverse ? <ArrowUp size={16} /> : <ArrowDown size={16} />}
                            </button>}
                        </div>
                        <div role="group" aria-label="协议视图" className="prism-options protocol-layout">
                            <Button type="button" size="sm" variant="ghost" aria-label="图表视图" title="图表视图"
                                aria-pressed={!Compact} onClick={() => { if (Compact) SetParam('protocol_layout', ''); }}>
                                <Grid2X2 aria-hidden="true" />
                            </Button>
                            <Button type="button" size="sm" variant="ghost" aria-label="清单视图" title="清单视图"
                                aria-pressed={Compact} onClick={() => { if (!Compact) SetParam('protocol_layout', 'list'); }}>
                                <List aria-hidden="true" />
                            </Button>
                        </div>
                    </header>
                    {!ShowWindow && <p role="status" className="protocol-scope">{Notice}</p>}
                    {HasKinds && <div className="prism-options protocol-kinds" role="group" aria-label="协议范围筛选">
                        {(['all', 'types', 'instances'] as const).map(Value => (
                            <Button key={Value} type="button" size="sm" variant="ghost"
                                aria-pressed={View === Value}
                                onClick={() => SetParam('protocol_view', Value === 'all' ? '' : Value)}>
                                {Value === 'all' ? '全部' : Value === 'types' ? '类型统计' : '配置实例'}
                            </Button>
                        ))}
                    </div>}
                    {CanList && Listeners.isError && <p role="status" className="service-index-note">端口清单读取失败，已隐藏端口关联。</p>}
                    {CanList && Listeners.hasNextPage && <p className="service-index-note">
                        仅列出已载入的同类型端口。
                        <button type="button" disabled={Listeners.isFetchingNextPage} onClick={() => void Listeners.fetchNextPage()}>
                            {Listeners.isFetchingNextPage ? '正在载入…' : '载入更多端口'}
                        </button>
                    </p>}
                    {Query.data && SelectedId && !Selected && (
                        <p className="service-index-note" role="status">未在当前记录中找到指定协议，未读取其他协议的趋势。
                            <button type="button" onClick={() => SetParam('protocol', '')}>清除定位</button>
                        </p>
                    )}
                    <QueryState Pending={Query.isPending} Error={Query.error} HasData={Query.data !== undefined}
                        Label="协议记录" Retry={() => void Query.refetch()} Retrying={Query.isFetching}
                        Children={!Filtered.length ? (
                            <EmptyState Title="当前范围没有协议" Detail="调整搜索或范围筛选，也可以载入更多分页记录。" />
                        ) : (
                            <div className="protocol-comparison" data-window={ShowWindow} data-latency={ShowCumulative}>
                                <div className="protocol-head">
                                    <span>{ByType.size ? '协议 / 同类端口' : '协议'}</span>
                                    {ShowWindow && <span>速率趋势</span>}
                                    {ShowWindow ? SortBy('rate') : <span>累计上下行</span>}
                                    {SortBy('volume')}
                                    {SortBy('active')}
                                    <span>绑定数</span>
                                    {ShowWindow ? SortBy('latency') : ShowCumulative && <span>累计 P50 / P95</span>}
                                    {SortBy('errors')}
                                    {!ShowWindow && <span className="sr-only">连接排查</span>}
                                </div>
                                <ul className="protocol-grid" aria-label="协议记录">
                                    {Sorted.map(Row => (
                                        <ProtocolRow key={Row.Id} Row={Row} Peak={Peak} History={History} Active={Row === Selected} Cursor={Cursor}
                                            Tint={Tints.get(ProtocolKey(Row))} Listeners={ByType.get(Row.Name.toLowerCase()) ?? []}
                                            Shared={!Row.Kind && (Shared.get(ProtocolKey(Row)) ?? 0) > 1}
                                            WithLatency={ShowCumulative} Params={Params} OnSelect={ShowWindow ? () => SetParam('protocol', Row.Id) : null} />
                                    ))}
                                </ul>
                            </div>
                        )} />
                    {(Search || Types.size > 0 || View !== 'all' || More) && (
                        <p className="service-meta protocol-matches">匹配 {Filtered.length} / 已载入 {Rows.length}{More}</p>
                    )}
                    {Query.hasNextPage && (
                        <div className="service-data-footer">
                            <Button variant="outline" size="sm" disabled={Query.isFetchingNextPage}
                                onClick={() => void Query.fetchNextPage()}>
                                {Query.isFetchingNextPage ? '正在载入…' : '载入更多协议'}
                            </Button>
                        </div>
                    )}
                </section>
                {Selected && ShowWindow && <Inspector
                    Title="协议诊断" Label={`${Selected.Name} 协议趋势`} Id={Selected.Id}
                    Description="按协议核对速率、准入延迟和累计传输。" Directory={Directory}
                    OnClose={() => SetParam('protocol', '')} ReturnLabel="定位当前记录"
                    OnPrev={Index > 0 ? () => SetParam('protocol', Sorted[Index - 1]!.Id) : undefined}
                    OnNext={Index + 1 < Sorted.length ? () => SetParam('protocol', Sorted[Index + 1]!.Id) : undefined}>
                    <ProtocolDetail Row={Selected} Tint={Tints.get(ProtocolKey(Selected))} Params={Params} History={History} WithLatency={ShowCumulative} Refresh={Refresh} Busy={Busy} />
                </Inspector>}
            </div>
        </WorkspacePage>
    );
}

const SortNames = { rate: '上下行速率', volume: '累计流量', active: '活跃连接', latency: '准入 P95', errors: '完成 / 错误' } as const;
type SortKey = keyof typeof SortNames;

function Resource(Row: ProtocolRecord): WindowTarget | null {
    const Instance = Row.Kind === 'instance';
    const Key = Instance ? Row.Id : Row.TypeKey ?? ProtocolHistoryTypeKey(Row.Name);
    return Key ? { Key, Scope: Instance ? 'protocol_instance' : 'protocol_type' } : null;
}

function Measurements<T>(Row: ProtocolRecord, Rows: ReadonlyMap<string, T>) {
    const Target = Resource(Row);
    return Target ? Rows.get(WindowId(Target)) : undefined;
}

function Bytes(Row: ProtocolRecord): bigint | null {
    return Row.Traffic ? BigInt(Row.Traffic.Up) + BigInt(Row.Traffic.Down) : null;
}

function SortValue(Row: ProtocolRecord, Key: SortKey, Rows: ProtocolCursor['Samples']) {
    if (Key === 'volume') return Bytes(Row);
    if (Key === 'active') return Row.ActiveSessions === null ? null : BigInt(Row.ActiveSessions);
    if (Key === 'errors') return Row.Traffic ? BigInt(Row.Traffic.Errors) : null;
    const Window = Measurements(Row, Rows);
    if (Key === 'latency') return Window?.Latency?.P95 ?? null;
    const Rates = Window?.Rates;
    return Rates?.Up == null || Rates.Down === null ? null : Rates.Up + Rates.Down;
}

const Marks: Record<string, typeof Network> = {
    socks5: Route, vless: Waypoints, trojan: ShieldCheck, shadowsocks: Send, http: Globe, vmess: Layers,
    hysteria2: Waves, tuic: Orbit, tls: LockKeyhole, anytls: ScanLine, trusttunnel: Cable,
};

function Mark({ Row, Tint }: Readonly<{ Row: ProtocolRecord; Tint: number | undefined }>) {
    const Name = Row.Name.toLowerCase();
    const Icon = Object.hasOwn(Marks, Name) ? Marks[Name]! : Network;
    return <span className="protocol-mark" data-tint={Tint}><Icon size={18} aria-hidden="true" /></span>;
}

function ProtocolPorts({ Name, Rows }: Readonly<{ Name: string; Rows: readonly IngressRuntimeRow[] }>) {
    if (!Rows.length) return null;
    return (
        <div className="protocol-ports" role="group" aria-label={`${Name} 同类型端口`}>
            {Rows.slice(0, 3).map(({ Value, HasRuntimeState }) => {
                const State = DecideIngressRowPresentation(Value, HasRuntimeState);
                const Transport = Value.Transport.toUpperCase();
                const Port = PortNumber(Value);
                const Query = new URLSearchParams({ ingress: Value.Id, transport: Value.Transport.toLowerCase() });
                const Label = `${Transport} ${Port || Value.Id} · ${Value.Id} · ${State.Label}`;
                return <TimeLink key={JSON.stringify([Value.Transport, Value.Id])} to={`/ingresses?${Query}`}
                    aria-label={Label} title={Label} data-tone={State.Tone}
                    onClick={Event => Event.stopPropagation()}>
                    {Transport} {Port || Value.Id}
                </TimeLink>;
            })}
            {Rows.length > 3 && <TimeLink to={`/ingresses?ingress_q=${encodeURIComponent(Name)}`}
                aria-label={`查看 ${Name} 的全部同类型端口`} onClick={Event => Event.stopPropagation()}>
                +{Rows.length - 3}
            </TimeLink>}
        </div>
    );
}

function ProtocolRow({ Row, Tint, Peak, Active, Shared, WithLatency, History, Params, OnSelect, Listeners, Cursor }: Readonly<{
    Cursor: ProtocolCursor;
    Tint: number | undefined;
    Listeners: readonly IngressRuntimeRow[];
    Shared: boolean;
    WithLatency: boolean;
    Row: ProtocolRecord;
    Peak: bigint;
    Active: boolean;
    History: WindowBatch;
    Params: URLSearchParams;
    OnSelect: (() => void) | null;
}>): ReactNode {
    const { Traffic, Latency } = Row;
    const Series = Measurements(Row, History.Rows);
    const Point = Measurements(Row, Cursor.Samples);
    const Rates = Point?.Rates;
    const Last = Point?.Latency;
    const Width = (Size: string | number) => Peak > 0n ? `${Number(Size) / Number(Peak) * 100}%` : '0%';
    const Kind = Row.Kind === 'instance' ? '配置实例' : Row.Kind === 'type' ? '类型统计' : '';
    const Details = [Row.Id.toLowerCase() === Row.Name.toLowerCase() ? '' : Row.Id, Kind].filter(Boolean).join(' · ');
    const Identity = <>
        <Mark Row={Row} Tint={Tint} />
        <span><strong>{DisplayName(Row.Name)}</strong>
            {Details && <span className="service-row-id">{Details}</span>}
            {Shared && <span className="protocol-shared" title="绑定按配置统计，活动连接与流量按协议类型共享">共享连接与流量</span>}
        </span>
    </>;
    const Missing = History.Invalid ? '区间无效' : History.Error ? '读取失败'
        : History.Pending && Resource(Row) ? '读取中' : Series || !Resource(Row) ? '未采集' : '未读取';
    const Rate = (Value: number | null | undefined) => Value == null
        ? (Series?.Traffic.Error ? '读取失败' : Missing) : <MeasureValue Value={ShortRate(Value, 1)} />;
    return (
        <li className="protocol-row" data-sort-item data-current={Active} data-tint={Tint}
            onClick={OnSelect ? Event => {
                // 拖选读数或配置 ID 用于复制时，保留选择并停在原处。
                const Selection = window.getSelection();
                if (Event.detail && Selection && !Selection.isCollapsed &&
                    Event.currentTarget.contains(Selection.anchorNode)) return;
                OnSelect();
            } : undefined}>
            <div className="protocol-name">
                {OnSelect ? (
                    <button className="protocol-heading" type="button"
                        aria-haspopup="dialog" aria-pressed={Active} data-record-id={Row.Id}
                        aria-label={`${Row.Name} ${Row.Id} ${Kind}`.trim()}>
                        {Identity}<ArrowUpRight size={17} aria-hidden="true" />
                    </button>
                ) : <div className="protocol-heading">{Identity}</div>}
                <ProtocolPorts Name={Row.Name} Rows={Listeners} />
            </div>
            {OnSelect && <ProtocolChart History={History} Cursor={Cursor} Traffic={Series?.Traffic} Rates={Rates} />}
            {!OnSelect && !Traffic && Row.ActiveSessions === null ? (
                <div className="protocol-unavailable">
                    未提供活动连接与流量
                    <Popover>
                        <PopoverTrigger asChild>
                            <button type="button" className="history-info" aria-label={`查看 ${Row.Name} 统计范围`}>
                                <Info size={14} aria-hidden="true" />
                            </button>
                        </PopoverTrigger>
                        <PopoverContent className="max-w-[calc(100vw-32px)] break-words text-sm" aria-label="统计范围">
                            {Row.Coverage || '当前快照没有该类型的活动连接和流量数据。'}
                        </PopoverContent>
                    </Popover>
                </div>
            ) : <>
                <div className="protocol-rates">
                    <div className="protocol-down">
                        <span>{OnSelect ? <i aria-hidden="true" /> : <ArrowDown size={14} aria-hidden="true" />}
                            {OnSelect ? '下行速率' : '累计下行'}</span>
                        <strong>{OnSelect ? Rate(Rates?.Down) : <MeasureValue Value={FormatBytes(Traffic?.Down)} />}</strong>
                    </div>
                    <div className="protocol-up">
                        <span>{OnSelect ? <i aria-hidden="true" /> : <ArrowUp size={14} aria-hidden="true" />}
                            {OnSelect ? '上行速率' : '累计上行'}</span>
                        <strong>{OnSelect ? Rate(Rates?.Up) : <MeasureValue Value={FormatBytes(Traffic?.Up)} />}</strong>
                    </div>
                </div>
                <span className="protocol-rule" aria-hidden="true" />
                <div className="protocol-total-bytes">
                    <span className="protocol-cell-label">累计流量</span>
                    {Traffic ? <>
                        <strong><MeasureValue Value={FormatBytes(Bytes(Row)!.toString())} /></strong>
                        <span className="protocol-volume" aria-hidden="true">
                            <span style={{ width: Width(Traffic.Up) }} />
                            <span style={{ width: Width(Traffic.Down) }} />
                        </span>
                        {OnSelect && <span className="protocol-directions">
                            <span><ArrowUp size={12} aria-hidden="true" /><span className="sr-only">累计上行 </span>{FormatBytes(Traffic.Up)}</span>
                            <span><ArrowDown size={12} aria-hidden="true" /><span className="sr-only">累计下行 </span>{FormatBytes(Traffic.Down)}</span>
                        </span>}
                    </> : '未提供'}
                </div>
                <span className="protocol-active"><span className="protocol-cell-label">活跃连接</span><span className="sr-only">活动 Session</span>
                    {Row.ActiveSessions === null ? '未提供' : FormatCount(Row.ActiveSessions)}
                </span>
            </>}
            <span className="protocol-bindings"><span className="protocol-cell-label">绑定数</span>{FormatCount(Row.ConfiguredBindings)}</span>
            {(OnSelect || WithLatency) && <span className="protocol-latency">
                <span className="protocol-cell-label">{OnSelect ? '准入 P95' : '累计 P50 / P95'}</span>
                {OnSelect
                    ? Last?.P95 == null ? (Series?.Delay.Error ? '读取失败' : Missing)
                        : <MeasureValue Value={`${Last.P95.toLocaleString('zh-CN', { maximumFractionDigits: 2 })} ms`} />
                    : Latency?.Available && BigInt(Latency.SampleCount) > 0n
                        ? `${LatencyValue(Latency.P50Ms)} / ${LatencyValue(Latency.P95Ms)}` : '未提供'}
                {OnSelect && Last?.P95 != null && <small>{FormatCount(Last.Samples)} 个样本</small>}
                {OnSelect && <span className="protocol-tails">
                    <span>P50 {Last?.P50 == null ? '—' : <MeasureValue Value={`${Last.P50.toFixed(2)} ms`} />}</span>
                    <span>P99 {Last?.P99 == null ? '—' : <MeasureValue Value={`${Last.P99.toFixed(2)} ms`} />}</span>
                </span>}
            </span>}
            <span className="protocol-events" data-errors={!!Traffic && BigInt(Traffic.Errors) > 0n}>
                <span className="protocol-cell-label">完成 / 错误</span>
                {Traffic ? `${FormatCount(Traffic.Events)} / ${FormatCount(Traffic.Errors)}` :
                    <><span aria-hidden="true">—</span><span className="sr-only">未提供</span></>}
            </span>
            <span className="sr-only">统计覆盖 {Row.Coverage || '未提供统计范围'}</span>
            {!OnSelect && <ProtocolSessions Row={Row} Params={Params} />}
        </li>
    );
}

function ProtocolDetail({ Row, Tint, Params, History, WithLatency, Refresh, Busy }: Readonly<{
    Tint: number | undefined;
    Row: ProtocolRecord;
    Params: URLSearchParams;
    History: WindowBatch;
    WithLatency: boolean;
    Refresh: () => Promise<void>;
    Busy: boolean;
}>) {
    const Value = Measurements(Row, History.Rows);
    const [Point, SetPoint] = useState<{ Key: string; Cursor: HistoryComparison['Cursor'] } | null>(null);
    const [Line, SetLine] = useState<string | null>(null);
    const [Start, End] = History.Domain;
    const Current = Point?.Key === History.RangeKey ? Point.Cursor : null;
    const Cursor = Current && Current.Time >= Start && Current.Time <= End ? Current : null;
    const Timing = { Pending: History.Pending, Retry: () => void History.Refresh(), Busy: History.Busy };
    const Empty = { Value: undefined, Data: [], Error: History.Error ?? undefined };
    return (
        <div id="service-history" className="protocol-detail">
            <div className="drawer-identity">
                <Mark Row={Row} Tint={Tint} />
                <div><h2>{DisplayName(Row.Name)}</h2><p>{Row.Kind === 'type' ? '协议类型' : '配置 ID'} · {Row.Id}</p></div>
                <ProtocolSessions Row={Row} Params={Params} />
            </div>
            <p className="drawer-context">{Row.Coverage || '未提供统计范围'}</p>
            <dl className="drawer-measures">
                <div><dt>活动 Session</dt><dd>{Row.ActiveSessions === null ? '未提供' : FormatCount(Row.ActiveSessions)}</dd></div>
                <div><dt>绑定数</dt><dd>{FormatCount(Row.ConfiguredBindings)}</dd></div>
                <div><dt>累计上行</dt><dd>{FormatBytes(Row.Traffic?.Up)}</dd></div>
                <div><dt>累计下行</dt><dd>{FormatBytes(Row.Traffic?.Down)}</dd></div>
                <div><dt>完成 / 错误</dt><dd>{Row.Traffic ? `${FormatCount(Row.Traffic.Events)} / ${FormatCount(Row.Traffic.Errors)}` : '未提供'}</dd></div>
                {WithLatency && <div><dt>累计 P50 / P95</dt><dd>
                    {Row.Latency?.Available && BigInt(Row.Latency.SampleCount) > 0n
                        ? `${LatencyValue(Row.Latency.P50Ms)} / ${LatencyValue(Row.Latency.P95Ms)}` : '未提供'}
                </dd></div>}
            </dl>
            <div className="drawer-range">
                <h3>窗口趋势</h3>
                <div className="flex items-center gap-2">
                    <TimeRangeControl ErrorId="protocol-range-error" />
                    <Button size="icon-sm" variant="outline" aria-label="刷新快照" title="刷新快照"
                        disabled={Busy} onClick={() => void Refresh()}>
                        <RefreshCw aria-hidden="true" className={Busy ? 'animate-spin motion-reduce:animate-none' : ''} />
                    </Button>
                </div>
            </div>
            {History.Invalid ? null : !Resource(Row) ? <p role="status" className="service-meta">记录缺少可核对的历史身份键，未请求趋势。</p>
                : <HistoryTracks TrafficTitle={`${Row.Name} 上下行速率`} LatencyTitle={`${Row.Name} 识别准入延迟`}
                    Invalid={History.Invalid} Comparison={{
                        Domain: History.Domain, Cursor, Line, OnSelect: SetLine,
                        OnChange: Next => SetPoint({ Key: History.RangeKey, Cursor: Next }),
                    }}
                    Traffic={{ ...Timing, ...(Value?.Traffic ?? Empty) }}
                    Delay={{ ...Timing, ...(Value?.Delay ?? Empty) }} />}
        </div>
    );
}

function ProtocolSessions({ Row, Params }: Readonly<{ Row: ProtocolRecord; Params: URLSearchParams }>): ReactNode {
    const SessionProtocol = ProtocolHistoryTypeKey(Row.Name) === null ? Row.Name : Row.Name.toLowerCase();
    const SessionPath = WithTime(`/sessions?protocol=${encodeURIComponent(SessionProtocol)}`, Params);
    return (
        <NavLink className="service-session-link" to={SessionPath}>
            {Row.Kind === 'instance' ? '该协议全部连接' : '查看关联连接'} <ArrowRight size={15} aria-hidden="true" />
        </NavLink>
    );
}

function LatencyValue(Value: string | null): string {
    return Value === null ? '未提供' : `${FormatCount(Value)} ms`;
}
