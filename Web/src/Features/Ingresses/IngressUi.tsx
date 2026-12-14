/** @file 对照端口的监听配置与运行状态，就地查看历史。 */
import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, Cable, Grid2X2, LocateFixed, Radio, RefreshCw, Search as SearchIcon, TableProperties, Waypoints } from 'lucide-react';
import { useSearchParams } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Input } from '@/Components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import {
    Badge,
    EmptyState,
    FormatCount,
    FormatTime,
    MeasureValue,
    LoadMoreButton,
    WorkspacePage,
    QueryState,
    StatusBadge,
} from '../../Components/Ui';
import type { IngressRecord } from '../../Services/DataSource';
import { useServiceHistory } from '../ServiceTrends';
import { HistoryTracks, ShortRate } from '../HistPanel';
import { usePortHistory, type PortHistory } from './PortHistory';
import { TimeRangeControl } from '../TimeRange';
import { TimeLink } from '../TimeLink';
import { useAdminInfiniteQuery, useAdminServices } from '../UseOps';
import { PortCoverage } from './PortCoverage';
import { DecideIngressRowPresentation, ListenersByType, PortNumber, PortPeaks, PresentIngressRows } from './IngressFmt';

export default function IngressUi(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const [Compare, SetCompare] = useState(false);
    const { Bootstrap, Notice } = useServiceHistory();
    const Query = useAdminInfiniteQuery('ingresses', (Source, Page) => Source.GetIngresses(Page));
    const Pages = Query.data?.pages;
    const Rows = useMemo(() => Pages?.flatMap(Page => Page.Items) ?? [], [Pages]);
    const History = usePortHistory(Rows, !Notice, Bootstrap.data);
    const DisplayRows = useMemo(() => PresentIngressRows(Rows), [Rows]);
    const RuntimeRows = DisplayRows.filter(Row => Row.HasRuntimeState).map(Row => Row.Value);
    const Ready = RuntimeRows.filter(Row => Row.Ready).length;
    const Bound = RuntimeRows.filter(Row => Row.BoundAddress !== null).length;
    const MeasuredConnections = RuntimeRows.filter(Row => Row.ActiveConnections !== null);
    const Connections = MeasuredConnections.reduce(
        (Total, Row) => Total + BigInt(Row.ActiveConnections!),
        0n,
    ).toString();
    const Search = Params.get('ingress_q') ?? '';
    const Type = Params.get('ingress_protocol')?.toLowerCase() ?? '';
    const ByType = useMemo(() => ListenersByType(Rows), [Rows]);
    const { Data, Mode } = useAdminServices();
    const ShowCoverage = Mode === 'live' && Bootstrap.isSuccess &&
        !Bootstrap.data.Capabilities.includes('history.read') &&
        Bootstrap.data.Capabilities.includes('protocols.read') && !!Data.GetProtocols && ByType.size > 0;
    const Protocols = useAdminInfiniteQuery('protocols', (Source, Page) => Source.GetProtocols!(Page), [], {
        Enabled: ShowCoverage, FilterParams: new URLSearchParams(),
    });
    const Filtered = useMemo(() => {
        const Needle = Search.trim().toLocaleLowerCase();
        const Candidates = Type ? ByType.get(Type) ?? [] : DisplayRows;
        return Needle
            ? Candidates.filter(({ Value }) =>
                  `${Value.Id} ${Value.Transport} ${Value.ConfiguredAddress} ${Value.BoundAddress ?? ''} ${Value.Protocols.join(' ')} ${Value.Carriers.join(' ')}`
                      .toLocaleLowerCase()
                      .includes(Needle),
              )
            : Candidates;
    }, [DisplayRows, Search, Type, ByType]);
    const FocusId = Params.get('ingress') ?? '';
    const Transport = Params.get('transport')?.toLowerCase();
    const Focus = FocusId
        ? Filtered.find(({ Value }) => Value.Id === FocusId && (!Transport || Value.Transport.toLowerCase() === Transport))
        : undefined;
    const Select = (Row: IngressRecord): void => {
        const Next = new URLSearchParams(Params);
        if (Focus?.Value === Row) {
            Next.delete('ingress');
            Next.delete('transport');
        } else {
            Next.set('ingress', Row.Id);
            Next.set('transport', Row.Transport);
        }
        SetParams(Next);
    };
    const UpdateSearch = (Value: string, Key = 'ingress_q'): void => {
        const Next = new URLSearchParams(Params);
        Next.delete('ingress');
        Next.delete('transport');
        if (Value) Next.set(Key, Value);
        else Next.delete(Key);
        SetParams(Next, { replace: Key === 'ingress_q' });
    };
    const Refresh = async (): Promise<void> => {
        await Promise.all([Query.refetch(), Bootstrap.refetch(), History.Refresh(),
            ...(ShowCoverage ? [Protocols.refetch()] : [])]);
    };
    const ConnectionDetail = !Query.data
        ? '快照未载入'
        : !MeasuredConnections.length
          ? '当前没有可观测连接数'
          : MeasuredConnections.length < RuntimeRows.length
            ? `仅 ${MeasuredConnections.length} / ${RuntimeRows.length} 个监听项提供连接数`
            : '已观测监听项合计';

    const Records = { Rows: Filtered, Selected: Focus?.Value, OnSelect: Notice ? null : Select, History };
    return (
        <WorkspacePage
            ClassName="service-workspace"
            Title="端口"
            Actions={
                <>
                    {!Notice && <TimeRangeControl />}
                    <Button
                        type="button"
                        variant="outline"
                        disabled={Query.isFetching || History.Busy || (ShowCoverage && Protocols.isFetching)}
                        onClick={() => void Refresh()}>
                        <RefreshCw
                            className={Query.isFetching || History.Busy || (ShowCoverage && Protocols.isFetching) ? 'animate-spin motion-reduce:animate-none' : ''}
                            aria-hidden="true"
                        />
                        刷新快照
                    </Button>
                </>
            }>
            <div className="prism-spread service-board port-board">
                <section className="service-index ingress-index" aria-label="监听清单" data-compare={Compare}>
                    <header className="service-panel-head">
                        <div className="service-totals" role="group" aria-label="端口汇总">
                            <h2 className="sr-only">监听端口</h2>
                            <span>就绪 <b>{Query.data ? (RuntimeRows.length ? `${Ready} / ${RuntimeRows.length}` : '未提供') : '—'}</b></span>
                            <span>实际绑定 <b>{Query.data ? (RuntimeRows.length ? FormatCount(Bound) : '未提供') : '—'}</b></span>
                            <span>活动连接 <b>{Query.data ? (MeasuredConnections.length ? FormatCount(Connections) : '未提供') : '—'}</b></span>
                            <small>{ConnectionDetail}{Query.hasNextPage ? '，仅汇总已载入记录' : ''}</small>
                        </div>
                        {(ByType.size > 1 || Type) && <div className="port-filtering" role="group" aria-label="按代理协议筛选端口">
                            <button type="button" aria-pressed={!Type} onClick={() => UpdateSearch('', 'ingress_protocol')}>
                                全部端口 <b>{Rows.length}</b>
                            </button>
                            {[...ByType].map(([Key, List]) => {
                                const Name = List[0]!.Value.Protocols.find(Value => Value.toLowerCase() === Key);
                                return <button type="button" key={Key} aria-pressed={Type === Key}
                                    onClick={() => UpdateSearch(Type === Key ? '' : Key, 'ingress_protocol')}>
                                    {Name} <b>{List.length}</b>
                                </button>;
                            })}
                            {Type && !ByType.has(Type) && <button type="button" aria-pressed onClick={() => UpdateSearch('', 'ingress_protocol')}>
                                {Type} ×
                            </button>}
                        </div>}
                        <div className="service-toolbar">
                            <div className="service-search ingress-search">
                                <SearchIcon aria-hidden="true" />
                                <Input aria-label="搜索端口" value={Search} onChange={Event => UpdateSearch(Event.target.value)}
                                    placeholder="搜索端口、地址、协议或承载" />
                                {Focus && !Notice && (
                                    <button className="service-locate" type="button" title="定位当前记录" aria-label="定位当前记录"
                                        onClick={() => {
                                            const Button = [...document.querySelectorAll<HTMLElement>('.ingress-index [data-record-id][aria-pressed="true"]')]
                                                .find(Node => Node.getClientRects().length > 0);
                                            Button?.focus({ preventScroll: true });
                                            Button?.scrollIntoView({ block: 'nearest' });
                                        }}>
                                        <LocateFixed size={16} aria-hidden="true" />
                                    </button>
                                )}
                            </div>
                            <div role="group" aria-label="端口排列" className="prism-options ingress-view">
                                <Button type="button" variant="ghost" size="sm" aria-label="端口卡片" title="端口卡片"
                                    aria-pressed={!Compare} onClick={() => SetCompare(false)}><Grid2X2 aria-hidden="true" /></Button>
                                <Button type="button" variant="ghost" size="sm" aria-label="端口对照表" title="端口对照表"
                                    aria-pressed={Compare} onClick={() => SetCompare(true)}><TableProperties aria-hidden="true" /></Button>
                            </div>
                        </div>
                    </header>
                    <div className="service-records-body">
                        <QueryState Pending={Query.isPending} Error={Query.error} HasData={Query.data !== undefined}
                            Label="端口记录" Retry={() => void Query.refetch()} Retrying={Query.isFetching}
                            Children={Filtered.length === 0 ? (
                                <EmptyState Title="没有匹配的端口" Detail="调整搜索词，或检查监听配置。" />
                            ) : (
                                <>
                                    {Compare && <div className="ingress-compare prism-panel hidden md:block">
                                        <IngressTable {...Records} />
                                    </div>}
                                    {!Notice && Filtered.length > 1 && <PortComparison Rows={Filtered} History={History} />}
                                    <IngressList {...Records} />
                                </>
                            )}
                        />
                        {Query.data && (Search || Type || Notice) && <div className="ingress-caption">
                            {(Search || Type) && <span>匹配 {Filtered.length} / 已载入 {Rows.length}</span>}
                            {Notice && <span role="status">{Notice}</span>}
                        </div>}
                        {ShowCoverage && Filtered.length > 0 && (
                            <QueryState Pending={Protocols.isPending} Error={Protocols.error} HasData={!!Protocols.data}
                                Label="协议接入情况" Retry={() => void Protocols.refetch()} Retrying={Protocols.isFetching}
                                Children={<PortCoverage Rows={Filtered}
                                    Protocols={Protocols.data?.pages.flatMap(Page => Page.Items) ?? []}
                                    Partial={Query.hasNextPage || Protocols.hasNextPage}
                                    OnMore={Protocols.hasNextPage ? () => void Protocols.fetchNextPage() : undefined}
                                    Busy={Protocols.isFetchingNextPage} />} />
                        )}
                        {Query.data && FocusId && !Focus && (
                            <p className="service-index-note" role="status">当前清单中找不到指定端口，已保留其他端口的对比数据。</p>
                        )}
                        {Query.hasNextPage && (
                            <div className="service-data-footer">
                                <LoadMoreButton HasMore Busy={Query.isFetchingNextPage} OnLoad={() => void Query.fetchNextPage()} />
                            </div>
                        )}
                    </div>
                </section>
            </div>
        </WorkspacePage>
    );
}

function TransportMark({ Transport }: Readonly<{ Transport: string }>): ReactNode {
    const Name = Transport.toLowerCase();
    const Icon = Name === 'tcp' ? Cable : Name === 'udp' ? Radio : Waypoints;
    return <span className="service-symbol" data-transport={Name} aria-hidden="true"><Icon /></span>;
}

function PortTitle({ Row, Active, OnSelect }: Readonly<{
    Row: IngressRecord;
    Active: boolean;
    OnSelect: ((Value: IngressRecord) => void) | null;
}>): ReactNode {
    const Content = (
        <>
            <TransportMark Transport={Row.Transport} />
            <span className="port-number">{Row.Transport.toUpperCase()} <b>{PortNumber(Row)}</b></span>
            <span className="service-row-id">{Row.Id}</span>
        </>
    );
    if (!OnSelect) return <span className="service-row-title transport-name">{Content}</span>;
    return (
        <button type="button" className="service-row-title transport-name" title={Active ? '取消标记此端口' : '标记此端口'}
            data-record-id={Row.Id} aria-pressed={Active}
            onClick={Event => {
                Event.stopPropagation();
                OnSelect(Row);
            }}>
            {Content}
        </button>
    );
}

function IngressTable(
    Input: Readonly<{
        Rows: readonly ReturnType<typeof PresentIngressRows>[number][];
        Selected: IngressRecord | undefined;
        History: PortHistory;
        OnSelect: ((Value: IngressRecord) => void) | null;
    }>,
): ReactNode {
    return (
        <Table
            aria-label="端口运行明细表"
            ScrollLabel="端口运行明细，可横向滚动查看协议、承载和状态"
            className="service-table ingress-table">
            <TableHeader>
                <TableRow>
                    <TableHead>传输 / 端口</TableHead>
                    <TableHead className="service-column-start ingress-endpoint">配置监听地址</TableHead>
                    <TableHead className="ingress-endpoint">实际绑定地址</TableHead>
                    <TableHead className="service-column-start">状态</TableHead>
                    <TableHead className="service-number">活动连接</TableHead>
                    <TableHead className="service-column-start">代理协议</TableHead>
                    <TableHead>承载方式</TableHead>
                    {Input.OnSelect && <>
                        <TableHead className="service-number">上行速率</TableHead>
                        <TableHead className="service-number">下行速率</TableHead>
                        <TableHead className="service-number">准入 P95</TableHead>
                    </>}
                </TableRow>
            </TableHeader>
            <TableBody>
                {Input.Rows.map(({ Value, HasRuntimeState }) => {
                    const Presentation = DecideIngressRowPresentation(Value, HasRuntimeState);
                    return (
                        <TableRow
                            key={JSON.stringify([Value.Transport, Value.Id])}
                            data-state={Value === Input.Selected ? 'selected' : undefined}
                            className={Input.OnSelect ? 'cursor-pointer' : undefined}
                            onClick={() => Input.OnSelect?.(Value)}>
                            <TableCell>
                                <PortTitle Row={Value} Active={Value === Input.Selected} OnSelect={Input.OnSelect} />
                            </TableCell>
                            <TableCell className="service-column-start ingress-endpoint">
                                <code>{Value.ConfiguredAddress}</code>
                                <ArrowRight className="ingress-arrow" size={14} aria-hidden="true" />
                            </TableCell>
                            <TableCell className="ingress-endpoint">
                                {Value.BoundAddress !== null ? (
                                    <code className="font-semibold">{Value.BoundAddress}</code>
                                ) : (
                                    <span className="text-muted-foreground">未提供</span>
                                )}
                            </TableCell>
                            <TableCell className="service-column-start ingress-status">
                                <span title={Presentation.Label}>
                                    <StatusBadge Label={Presentation.Label.replace('运行态报告', '')} Tone={Presentation.Tone} />
                                </span>
                                <StateNote Row={Value} Observed={HasRuntimeState} />
                            </TableCell>
                            <TableCell className="service-number">
                                {HasRuntimeState && Value.ActiveConnections !== null
                                    ? FormatCount(Value.ActiveConnections)
                                    : '未提供'}
                            </TableCell>
                            <TableCell className="service-column-start">
                                <TagList Values={Value.Protocols} Protocols />
                            </TableCell>
                            <TableCell>
                                <TagList Values={Value.Carriers} />
                            </TableCell>
                            {Input.OnSelect && <PortValues Id={Value.Id} History={Input.History} />}
                        </TableRow>
                    );
                })}
            </TableBody>
        </Table>
    );
}

function IngressList(
    Input: Readonly<{
        Rows: readonly ReturnType<typeof PresentIngressRows>[number][];
        Selected: IngressRecord | undefined;
        History: PortHistory;
        OnSelect: ((Value: IngressRecord) => void) | null;
    }>,
): ReactNode {
    return (
        <ul className="port-grid" aria-label="端口记录">
            {Input.Rows.map(({ Value, HasRuntimeState }) => {
                const Presentation = DecideIngressRowPresentation(Value, HasRuntimeState);
                return (
                    <li key={JSON.stringify([Value.Transport, Value.Id])} data-transport={Value.Transport.toLowerCase()}
                        data-current={Value === Input.Selected} className="port-card">
                        <div className="port-record" role={Input.OnSelect ? 'region' : undefined}
                            aria-label={Input.OnSelect ? `${Value.Id} 端口趋势` : undefined}>
                            <div className="port-facts">
                                <div className="port-card-title">
                                    <h2 aria-label={Value.Id}>
                                        <PortTitle Row={Value} Active={Value === Input.Selected} OnSelect={Input.OnSelect} />
                                    </h2>
                                    <span className="port-state" data-tone={Presentation.Tone} title={Presentation.Label}>
                                        <StatusBadge Label={Presentation.Label.replace('运行态报告', '')} Tone={Presentation.Tone} />
                                    </span>
                                </div>
                                <dl className="port-route">
                                    <div>
                                        <dt>配置监听地址</dt>
                                        <dd>{Value.ConfiguredAddress}</dd>
                                    </div>
                                    <div data-bound={Value.BoundAddress !== null}>
                                        <dt>实际绑定地址</dt>
                                        <dd>{Value.BoundAddress ?? '未提供'}</dd>
                                    </div>
                                </dl>
                                <dl className="port-options">
                                    <div>
                                        <dt>代理协议</dt>
                                        <dd><TagList Values={Value.Protocols} Protocols /></dd>
                                    </div>
                                    <div>
                                        <dt>承载方式</dt>
                                        <dd><TagList Values={Value.Carriers} /></dd>
                                    </div>
                                    <div>
                                        <dt>活动连接</dt>
                                        <dd>{HasRuntimeState && Value.ActiveConnections !== null
                                            ? FormatCount(Value.ActiveConnections) : '未提供'}</dd>
                                    </div>
                                </dl>
                                <StateNote Row={Value} Observed={HasRuntimeState} />
                            </div>
                            {Input.OnSelect && <PortReadings Row={Value} History={Input.History} />}
                        </div>
                    </li>
                );
            })}
        </ul>
    );
}

function PortReadings({ Row, History }: Readonly<{ Row: IngressRecord; History: PortHistory }>): ReactNode {
    const Result = History.Rows.get(Row.Id);
    const Current = { Pending: History.Pending, Retry: () => void History.Refresh(), Busy: History.Busy };
    const Missing = { Value: undefined, Data: [], Error: History.Error ?? undefined };
    if (!Row.Id) return <p className="service-meta">缺少监听项 ID，未请求历史。</p>;
    const Peaks = PortPeaks(Result?.Traffic.Data ?? []);
    const Delay = Result?.Delay.Value;
    const Samples = Delay?.Items.reduce((Total, Point) => Total + BigInt(Point.SampleCount), 0n);
    const Last = Result?.Traffic.Data.at(-1);
    const EndMissing = Peaks.Last !== null && Peaks.Last !== Last?.Time;
    return (
        <>
            <HistoryTracks TrafficTitle={`${Row.Transport.toUpperCase()} 上下行速率`} LatencyTitle="识别准入延迟"
                Invalid={History.Invalid} Comparison={History.Comparison}
                Traffic={{ ...Current, ...(Result?.Traffic ?? Missing) }}
                Delay={{ ...Current, ...(Result?.Delay ?? Missing) }} />
            {!History.Invalid && Result && (Peaks.Last !== null || Samples !== undefined) && (
                <section className="port-window" aria-label={`${Row.Id} 时段统计`}>
                    <header>
                        <h3>时段统计</h3>
                        {EndMissing && Peaks.Last !== null
                            ? <span data-caution="true">最后流量样本 {FormatTime(new Date(Peaks.Last).toISOString())}</span>
                            : Peaks.Missing || !!Result.Traffic.Value?.Gaps.length || !!Delay?.Gaps.length
                                ? <span data-caution="true">仅计已观测窗口</span>
                                : Result.Traffic.Value && <span>采样间隔 {Number(Result.Traffic.Value.ResolutionMs) / 1000} 秒</span>}
                    </header>
                    <dl>
                        <div><dt>上行峰值</dt><dd>{Peaks.Up === null ? '—' : <MeasureValue Value={ShortRate(Peaks.Up, 1)} />}</dd></div>
                        <div><dt>下行峰值</dt><dd>{Peaks.Down === null ? '—' : <MeasureValue Value={ShortRate(Peaks.Down, 1)} />}</dd></div>
                        <div><dt>准入样本</dt><dd>{Samples === undefined ? '—' : FormatCount(String(Samples))}</dd></div>
                    </dl>
                </section>
            )}
        </>
    );
}

function Latest(Id: string, History: PortHistory) {
    const Pair = History.Rows.get(Id);
    const Rate = Pair?.Traffic.Data.at(-1);
    const Delay = Pair?.Delay.Data.at(-1);
    const Missing = History.Invalid ? '区间无效' : History.Pending ? '读取中' : '未采集';
    const TrafficState = Pair?.Traffic.Error || History.Error ? '读取失败' : Missing;
    const DelayState = Pair?.Delay.Error || History.Error ? '读取失败' : Missing;
    return {
        Up: Rate?.Up == null ? TrafficState : ShortRate(Rate.Up, 1),
        Down: Rate?.Down == null ? TrafficState : ShortRate(Rate.Down, 1),
        Delay: Delay?.P95 == null ? DelayState : `${Delay.P95.toFixed(2)} ms`,
    };
}

function PortValues({ Id, History }: Readonly<{ Id: string; History: PortHistory }>): ReactNode {
    const { Up, Down, Delay } = Latest(Id, History);
    return (
        <>
            <TableCell className="service-number">{Up}</TableCell>
            <TableCell className="service-number">{Down}</TableCell>
            <TableCell className="service-number">{Delay}</TableCell>
        </>
    );
}

/** 卡片需要换行时，先用同一组列名对照所有监听项的末次读数。 */
function PortComparison({ Rows, History }: Readonly<{
    Rows: ReturnType<typeof PresentIngressRows>;
    History: PortHistory;
}>): ReactNode {
    return (
        <section className="port-overview" aria-label="各端口末次读数">
            <div className="port-overview-labels" aria-hidden="true">
                <span>端口</span><span>上行</span><span>下行</span><span>P95</span>
            </div>
            {Rows.map(({ Value }) => {
                const { Up, Down, Delay } = Latest(Value.Id, History);
                return (
                    <dl key={JSON.stringify([Value.Transport, Value.Id])} aria-label={Value.Id}>
                        <dt>{PortNumber(Value)} <small>{Value.Transport.toUpperCase()}</small></dt>
                        <dd><span className="sr-only">上行</span>{Up}</dd>
                        <dd><span className="sr-only">下行</span>{Down}</dd>
                        <dd><span className="sr-only">准入 P95</span>{Delay}</dd>
                    </dl>
                );
            })}
        </section>
    );
}

function StateNote({ Row, Observed }: Readonly<{ Row: IngressRecord; Observed: boolean }>): ReactNode {
    return (
        <>
            {Row.ExpectedState && <p className="service-meta">期望 {Row.ExpectedState}</p>}
            {Observed && Row.ActualState && <p className="service-meta">实际 {Row.ActualState}</p>}
            {Observed && Row.StateSince && <p className="service-meta">起始 <time>{Row.StateSince}</time></p>}
            {Row.Reason && <p className="ingress-reason">{Row.Reason}</p>}
        </>
    );
}

function TagList({ Values, Protocols }: Readonly<{ Values: readonly string[]; Protocols?: boolean }>): ReactNode {
    return Values.length ? (
        <div className="ingress-tags">
            {[...new Set(Values)].map(Value => Protocols ? (
                <TimeLink key={Value} to={`/protocols?protocol_q=${encodeURIComponent(Value)}`}
                    title={`查看 ${Value} 协议统计`} onClick={Event => Event.stopPropagation()}>
                    {Value}
                </TimeLink>
            ) : <Badge key={Value} Tone="neutral" ClassName="font-normal">{Value}</Badge>)}
        </div>
    ) : <span className="text-muted-foreground">未提供</span>;
}
