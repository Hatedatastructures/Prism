import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { TimeSeriesChart } from '../../Components/TimeSeriesChart';
import { FormatRate, FormatTime } from '../../Components/Ui';
import { HistoryChartPoints } from '../../Api/Analysis';
import type { OverviewSnapshot, TrafficSample } from '../../Services/AdminDataSource';
import { BuildTrafficSeries } from './TrafficChart';
import { OverviewReadingsPanel } from './OverviewReadingsPanel';
import { useHistory, useTimeRange } from '../TimeRange';
import { useAdminServices, useBootstrapIdentity } from '../UseOperations';

type TrafficPoint = Readonly<{ Time: number; Up: number | null; Down: number | null }>;
type TrafficSeries = 'Down' | 'Up';

/** @brief 优先读取受能力控制的窗口历史；未开放时只用概览随附的真实采样。 */
export function OverviewChart(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const Range = useTimeRange();
    const HasHistory = Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('history.read') === true;
    const CanReadHistory = HasHistory && !Bootstrap.error;
    const Window = useHistory('process', '', 'traffic', CanReadHistory);
    const [Emphasis, SetEmphasis] = useState<TrafficSeries | null>(null);
    const SnapshotPoints = useMemo(() => SnapshotTrafficPoints(Input.Snapshot.History, Range.From, Range.To, Range.Valid),
        [Input.Snapshot.History, Range.From, Range.To, Range.Valid]);
    const WindowPoints = useMemo(() => Window.data
        ? HistoryChartPoints(Window.data.Items, Window.data.ResolutionMs, Window.data.Gaps) : [],
    [Window.data]);
    const Points = CanReadHistory ? WindowPoints : SnapshotPoints;
    const Loading = CanReadHistory && Window.isPending;
    const Failed = CanReadHistory && Window.isError;
    const Description = CanReadHistory
        ? '所选时间范围内的有效载荷速率'
        : '概览快照内的有效载荷速率';
    const Series = [
        { Key: 'Down', Label: '下行', Color: 'var(--chart-down)', Area: true, Value: (Point: TrafficPoint) => Point.Down, Format: FormatRate },
        { Key: 'Up', Label: '上行', Color: 'var(--chart-up)', Dash: '6 4', Value: (Point: TrafficPoint) => Point.Up, Format: FormatRate },
    ] as const;
    const Available = new Set(Series.filter(Line => Points.some(Point => Line.Value(Point) !== null)).map(Line => Line.Key));
    const ActiveSeries = Emphasis !== null && Available.has(Emphasis) ? Emphasis : null;
    return <section className="overview-traffic" aria-label="流量趋势分析">
        <header className="overview-chart-header">
            <div className="overview-chart-heading"><h2>流量趋势</h2><p>{Description}</p></div>
            <div className="overview-chart-legend" role="group" aria-label="图例">
                {Series.map(Line => <button key={Line.Key} type="button" className="overview-chart-key" aria-pressed={ActiveSeries === Line.Key}
                    aria-label={`高亮${Line.Label}曲线`} disabled={!Available.has(Line.Key) || Loading || Failed}
                    onClick={() => SetEmphasis(Previous => Previous === Line.Key ? null : Line.Key)}>
                    <i className={Line.Key === 'Down' ? 'overview-legend-down' : 'overview-legend-up'} aria-hidden="true" />{Line.Label}
                </button>)}
            </div>
        </header>
        <OverviewReadingsPanel Snapshot={Input.Snapshot} />
        <div className="overview-traffic-content">
            <div className="overview-traffic-plot">
                {Loading ? <div className="flex h-full items-center justify-center text-sm text-muted-foreground">正在读取窗口流量样本…</div>
                    : Failed ? <div role="status" className="flex h-full items-center justify-center text-sm text-muted-foreground">窗口流量样本读取失败；请重试刷新。</div>
                        : Available.size > 0 ? <TimeSeriesChart Points={Points} Series={Series} ActiveSeries={ActiveSeries} AriaLabel="历史流量速率趋势，显示下行与上行采样"
                            FormatTime={Value => FormatTime(new Date(Value).toISOString())} FormatAxis={FormatRate} />
                            : <div className="flex h-full items-center justify-center text-center text-sm text-muted-foreground">
                                {Range.InvalidReason ?? (CanReadHistory ? '当前区间没有有效流量样本。' : '概览快照没有足够的流量样本。')}
                            </div>}
            </div>
            {CanReadHistory && Window.data && <p className="overview-chart-scope">
                采样 {FormatTime(Window.data.SampledAt)} · 分辨率 {Number(Window.data.ResolutionMs) / 1000}s · {Window.data.Coverage}
            </p>}
            {CanReadHistory && (Window.data?.Gaps.length ?? 0) > 0 && <p role="status" className="overview-chart-gap">
                区间包含 {Window.data!.Gaps.length} 段缺测；曲线保留断点。
            </p>}
        </div>
    </section>;
}

function SnapshotTrafficPoints(History: readonly TrafficSample[], From: string, To: string, Valid: boolean): TrafficPoint[] {
    if (!Valid) return [];
    const Begin = Date.parse(From), End = Date.parse(To);
    return BuildTrafficSeries(History).flatMap(Point => {
        const Time = Date.parse(Point.Time);
        return Number.isFinite(Time) && Time >= Begin && Time <= End ? [{ Time, Up: Point.Up, Down: Point.Down }] : [];
    });
}
