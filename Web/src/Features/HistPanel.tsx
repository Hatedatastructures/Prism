import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDown, ArrowUp, Info } from 'lucide-react';
import { CapabilityNotice, EmptyState, FormatCount, FormatTime, MeasureValue, QueryState } from '../Components/Ui';
import { Popover, PopoverContent, PopoverTrigger } from '../Components/ui/popover';
import type { HistoryMetric, HistoryScope, HistorySnapshot } from '../Services/DataSource';
import { HistoryChartPoints } from '../Api/Analysis';
import { HistoryTimeLabels, SampleIndex } from '../Components/SeriesMath';
import { LatencyLines, RateLines, TimeChart } from '../Components/TimeChart';
import { useAdminServices, useBootstrapIdentity } from './UseOps';
import { TimeRangeControl, useHistory, useTimeRange } from './TimeRange';

// 柱带上半部表示上行，下半部表示下行，两个方向共用同一刻度。
const Directions = [RateLines[1], RateLines[0]] as const;
type HistoryData = ReturnType<typeof HistoryChartPoints>;
type Cursor = Readonly<{ Time: number; Pinned: boolean }> | null;
export type HistoryReading = Readonly<{
    Value: HistorySnapshot | undefined;
    Data: HistoryData;
    Error: Error | undefined;
}>;
export type HistoryComparison = Readonly<{
    Domain: readonly [number, number];
    Cursor: Cursor;
    OnChange: (Next: Cursor) => void;
    Line: string | null;
    OnSelect: (Line: string | null) => void;
    Scale?: Readonly<Record<'Up' | 'Down' | 'P50' | 'P95' | 'P99', number>>;
}>;
type SharedAxis = HistoryComparison & Readonly<{
    Kind: 'traffic' | 'latency';
    ShowStamp: boolean;
}>;

function useSeries(Value?: HistorySnapshot): HistoryData {
    return useMemo(() => Value
        ? HistoryChartPoints(Value.Items, Value.ResolutionMs, Value.Gaps).filter(Point => Number.isFinite(Point.Time))
        : [], [Value]);
}

type Track = HistoryReading & Readonly<{ Pending: boolean; Retry: () => void; Busy: boolean }>;

export function HistoryTracks({ TrafficTitle, LatencyTitle, Invalid, Comparison, Traffic, Delay }: Readonly<{
    TrafficTitle: string;
    LatencyTitle: string;
    Invalid: string | null;
    Comparison: HistoryComparison;
    Traffic: Track;
    Delay: Track;
}>): ReactNode {
    const { Line, Cursor: Current } = Comparison;
    const Rates = Traffic.Data;
    const Latency = Delay.Data;
    const ShowRates = Rates.some(Row => Row.Up !== null || Row.Down !== null);
    const SameEnd = Math.floor((Rates.at(-1)?.Time ?? -1) / 1000) === Math.floor((Latency.at(-1)?.Time ?? -1) / 1000);
    const ShowLatency = Latency.some(Row => Row.P50 !== null || Row.P95 !== null || Row.P99 !== null);
    const PlotKind = Comparison.Scale
        ? (Line?.startsWith('P') ? 'latency' : 'traffic')
        : ShowLatency && (!ShowRates || Line?.startsWith('P')) ? 'latency' : 'traffic';
    if (Invalid) return (
        <div className="notice notice-warning" role="alert">
            <strong>时间区间无法查询</strong>
            <span>{Invalid} 请在上方时间控件修正。</span>
        </div>
    );
    return (
        <div className="sample-strip" data-plot={PlotKind}>
            {([
                ['traffic', TrafficTitle, Traffic, Rates],
                ['latency', LatencyTitle, Delay, Latency],
            ] as const).map(([Kind, Title, Query, Data]) => (
                <section className="sample-track" aria-label={Title} data-kind={Kind} key={Kind}>
                    <header className="history-heading">
                        <h3 aria-label={Title}>{Kind === 'traffic' ? '上下行速率' : '识别准入延迟'}</h3>
                        {Query.Value && <ReadingDetails Value={Query.Value} Title={Title}
                            Metric={Kind === 'traffic' ? 'traffic' : 'recognition_admission'} />}
                    </header>
                    {Query.Pending ? <span role="status" className="sample-state">正在读取…</span>
                        : Query.Error ? <div role="status" className="sample-state">
                            <span title={Query.Error.message}>读取失败</span>
                            <button type="button" disabled={Query.Busy} onClick={Query.Retry}>重试</button>
                        </div>
                        : Query.Value && <HistoryPlot Value={Query.Value} Data={Data} Kind={Kind}
                            Shared={{
                                ...Comparison, Kind: PlotKind,
                                ShowStamp: Kind === 'traffic' || !ShowRates || (!Current && !SameEnd),
                            }}
                        />}
                </section>
            ))}
        </div>
    );
}

export function HistPanel(
    Input: Readonly<{
        Scope: HistoryScope;
        ResourceKey: string;
        Identity: string;
        Kind: 'traffic' | 'latency';
        Metric?: Exclude<HistoryMetric, 'traffic'>;
        Title: string;
        Controls?: ReactNode;
    }>,
): ReactNode {
    const { Kind, Title } = Input;
    const Range = useTimeRange();
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const HasHistory =
        Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('history.read') === true;
    const CanReadHistory = HasHistory && !Bootstrap.error;
    const CapabilityState: ReactNode =
        Services.Mode === 'demo' ? null : Bootstrap.error ? (
            <CapabilityNotice
                Title="无法确认窗口历史能力"
                Detail="当前实例能力读取失败，未请求历史接口，也不显示旧数据冒充当前趋势。"
                Compact
            />
        ) : Bootstrap.isPending && !Bootstrap.data ? (
            <CapabilityNotice
                Title="正在核对窗口历史能力"
                Detail="确认当前实例支持后才读取历史趋势。"
                Compact
            />
        ) : !HasHistory ? (
            <CapabilityNotice
                Title="此实例未开放窗口历史"
                Detail="当前管理接口未提供历史查询；累计值不会被画成趋势。"
                Compact
            />
        ) : null;
    const Metric = Input.Metric ?? (Kind === 'latency' ? 'recognition_admission' : 'traffic');
    const Source = Services.Mode === 'demo' ? 'demo' : [Bootstrap.data?.InstanceKey, Bootstrap.data?.Incarnation];
    const Query = useHistory(Input.Scope, Input.ResourceKey, Metric, CanReadHistory, JSON.stringify([Source, Input.Identity]));
    const Data = useSeries(Query.data);
    return (
        <section className="history-figure" aria-label={Title} data-kind={Kind}>
            <header className="history-heading worker-trend-toolbar">
                {Input.Controls ?? <h3>{Title}</h3>}
                {Query.data && !CapabilityState && !Range.InvalidReason && (
                    <ReadingDetails Value={Query.data} Metric={Metric} Title={Title} />
                )}
                <TimeRangeControl />
            </header>
            {CapabilityState ?? (Range.InvalidReason ? (
                <div className="notice notice-warning" role="alert">
                    <strong>时间区间无法查询</strong>
                    <span>{Range.InvalidReason} 请在上方时间控件修正。</span>
                </div>
            ) : (
                <QueryState Pending={Query.isPending} Error={Query.error} HasData={Query.data !== undefined}
                    Label="窗口历史" Retry={() => void Query.refetch()} Retrying={Query.isFetching}
                    Children={Query.data ? <HistoryPlot Value={Query.data} Data={Data} Kind={Kind} key={Metric + Range.Key} /> : null}
                />
            ))}
        </section>
    );
}

function ReadingDetails({ Value, Metric, Title }: Readonly<{
    Value: HistorySnapshot;
    Metric: HistoryMetric;
    Title: string;
}>): ReactNode {
    const Latency = Metric !== 'traffic';
    return (
        <Popover>
            <PopoverTrigger asChild>
                <button type="button" className="history-info" aria-label={`查看${Title}采样说明`}>
                    <Info size={15} aria-hidden="true" />
                </button>
            </PopoverTrigger>
            <PopoverContent align="start" aria-label={`${Title}采样说明`} className="max-w-[calc(100vw-32px)] space-y-2 text-sm">
                <strong>{Latency ? `${LatencyLabel(Metric)} · 窗口分位值` : '上下行有效载荷'}</strong>
                <p>{Latency ? '每个采样窗口独立计算分位值，单位为毫秒。' : '每个窗口的有效载荷字节数除以窗口时长。'}</p>
                <p>采样 {FormatTime(Value.SampledAt, true)} · 分辨率 {Number(Value.ResolutionMs) / 1000}s</p>
                <p className="break-words">{Value.Coverage}</p>
                {Value.Gaps.length > 0 && <p>区间有 {Value.Gaps.length} 段未覆盖，图表保留空缺。</p>}
                {Latency && <p>区间共 {FormatCount(Value.Items.reduce((Sum, Item) =>
                    Sum + BigInt(Item.SampleCount), 0n).toString())} 个样本</p>}
                <p>点读数切换指标，再点恢复。上下行按同一比例向上和向下显示。多个窗口落在同一列时，显示该列合计最高的样本。</p>
                <p>左右方向键可逐个核对采样窗口。单击或按 Enter 固定，按 Esc 恢复最新值。</p>
            </PopoverContent>
        </Popover>
    );
}

/** 图例和读数共用同一份序列定义。末点缺测时不借用更早的值。 */
function HistoryPlot({ Value, Kind, Data, Shared }: Readonly<{
    Value: HistorySnapshot;
    Data: HistoryData;
    Shared?: SharedAxis;
    Kind: 'traffic' | 'latency';
}>): ReactNode {
    const [LocalLine, SetLocalLine] = useState<string | null>(null);
    const Pinned = Shared ? Shared.Line : LocalLine;
    const SetPinned = Shared?.OnSelect ?? SetLocalLine;
    const [Local, SetLocal] = useState<Cursor>(null);
    const Times = useMemo(() => Data.map(Point => Point.Time), [Data]);
    const IsTraffic = Kind === 'traffic';
    const Lines = IsTraffic ? Directions : LatencyLines;
    const Plot = !Shared || Shared.Kind === Kind;
    const Chosen = Lines.find(Line => Line.Key === Pinned);
    const DefaultLatency = [LatencyLines[1], LatencyLines[0], LatencyLines[2]].find(Line =>
        Data.some(Row => Row[Line.Key] !== null));
    const Drawn = Chosen ? [Chosen] : IsTraffic ? Directions : [DefaultLatency ?? LatencyLines[1]];
    const Scale = Shared?.Scale;
    const Last = Data.at(-1);
    const Domain = Shared?.Domain ?? [Data[0]?.Time ?? 0, Last?.Time ?? 0] as const;
    const Candidate = Shared ? Shared.Cursor : Local;
    const Point = Candidate && Candidate.Time >= Domain[0] && Candidate.Time <= Domain[1] ? Candidate : null;
    const SetPoint = Shared?.OnChange ?? SetLocal;
    const Match = Point ? SampleIndex(Times, Point.Time, Number(Value.ResolutionMs), Value.Gaps) : null;
    const ReadingPoint = !Point ? Last : Match === null ? undefined : Data[Match];
    const HasData = Data.some(Point => Lines.some(Line => Point[Line.Key] !== null));
    const Format = (Reading: number) => IsTraffic
        ? ShortRate(Reading, 1)
        : `${Reading.toLocaleString('zh-CN', { maximumFractionDigits: 2 })} ms`;
    const Issues = Value.Gaps.filter(Gap => Gap.Reason !== 'not_sampled');
    const Gaps = Issues.length > 0 && (
        <p className="history-gap-note" role="status">
            含 {Issues.length} 段缺测
            {Issues[0]?.Reason && <span> · {Issues[0].Reason}</span>}
        </p>
    );
    if (!HasData || !Last) return (
        <>
            {Shared
                ? <span className="sample-state">此时段无样本</span>
                : <EmptyState Title="这个区间尚无有效样本" Detail="可更改时间范围或检查采集状态。" />}
            {Gaps}
        </>
    );
    const Time = new Date(Point?.Time ?? Last.Time).toISOString();
    const ShowStamp = Shared?.ShowStamp ?? true;
    const Caption = Chosen ? `${Chosen.Label}${IsTraffic ? '速率' : ' 延迟'}` : '';
    return (
        <>
            <div className="history-readings" role="group"
                aria-label={IsTraffic ? '所选窗口的上下行速率' : '所选窗口的分位延迟'}>
                {Lines.map(Line => {
                    const Reading = ReadingPoint?.[Line.Key] ?? null;
                    const Available = Data.some(Item => Item[Line.Key] !== null);
                    return (
                        <button key={Line.Key} type="button" className="history-series-button"
                            aria-pressed={Pinned === Line.Key}
                            disabled={!Available && Pinned !== Line.Key}
                            title={Pinned === Line.Key ? '恢复默认指标' : `查看${Line.Label}变化`}
                            onClick={() => SetPinned(Pinned === Line.Key ? null : Line.Key)}
                            onKeyDown={Event => { if (Event.key === 'Escape') SetPinned(null); }}>
                            <span>
                                {Line.Key === 'Up' ? <ArrowUp size={14} aria-hidden="true" style={{ color: Line.Color }} />
                                    : Line.Key === 'Down' ? <ArrowDown size={14} aria-hidden="true" style={{ color: Line.Color }} />
                                    : <i aria-hidden="true" style={{ background: Line.Color }} />}
                                {Line.Label}
                            </span>
                            <strong data-missing={Reading === null}>
                                {Reading === null ? '未采集' : <MeasureValue Value={Format(Reading)} />}
                            </strong>
                        </button>
                    );
                })}
            </div>
            {Plot && <div className="history-plot" role="group" data-series={Drawn.map(Line => Line.Key).join(' ')}
                aria-label={IsTraffic ? '流量窗口趋势，单位字节每秒' : '延迟窗口趋势，单位毫秒'}>
                {Caption && <span className="history-plot-label">{Caption}</span>}
                <TimeChart Points={Data} AriaLabel={IsTraffic ? '流量窗口趋势' : '延迟窗口趋势'}
                    Readout={{
                        Domain,
                        ResolutionMs: Number(Value.ResolutionMs),
                        Maxima: Scale ? Drawn.map(Line => Scale[Line.Key]) : undefined,
                        Time: Point?.Time ?? null,
                        Index: Match,
                        Pinned: Point?.Pinned ?? false,
                        OnChange: (Time, Fixed) => SetPoint(Time === null ? null : { Time, Pinned: Fixed }),
                    }}
                    FormatAxis={Reading => IsTraffic
                        ? ShortRate(Reading)
                        : Reading.toLocaleString('zh-CN', { maximumSignificantDigits: 3 })}
                    {...HistoryTimeLabels([{ Time: Domain[0] }, { Time: Domain[1] }])}
                    Series={Drawn.map(Line => ({
                        ...Line,
                        Value: (Point: typeof Last) => Point[Line.Key],
                        Format,
                    }))}
                />
            </div>}
            <p className="history-stamp">
                {ShowStamp && Point?.Pinned && <button type="button" onClick={() => SetPoint(null)}
                    aria-label="清除固定读数">已固定 ×</button>}
                {ShowStamp && <time dateTime={Time}>{Point ? '' : '窗口 '}{FormatTime(Time)}</time>}
                {!IsTraffic && ReadingPoint && <span>{FormatCount(ReadingPoint.Samples)} 个样本</span>}
                {!Shared && !Issues.length && Value.Gaps.length > 0 && <span>仅显示已采样时段</span>}
            </p>
            {Gaps}
        </>
    );
}

export function ShortRate(Value: number, Precision = 0): string {
    return Value >= 1048576
        ? `${(Value / 1048576).toFixed(1)} MiB/s`
        : Value >= 1024
          ? `${(Value / 1024).toFixed(Precision)} KiB/s`
          : `${Value.toFixed(Precision)} B/s`;
}
function LatencyLabel(Metric: HistoryMetric): string {
    return Metric === 'dns_resolution' ? 'DNS 解析' : Metric === 'tcp_connect' ? 'TCP 建连' : '识别准入';
}
