import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { TimeChart } from '../../Components/TimeChart';
import { FormatRate, FormatTime, MeasureValue } from '../../Components/Ui';
import { HistoryChartPoints } from '../../Api/Analysis';
import type { OverviewSnapshot, TrafficSample } from '../../Services/DataSource';
import { BuildTrafficSeries } from './Traffic';
import { TimeRangeControl, useHistory, useTimeRange } from '../TimeRange';
import { useAdminServices, useBootstrapIdentity } from '../UseOps';

/** @brief 图表速率点：时间为 Unix 毫秒，上下行以字节每秒计，缺值为 null。 */
type TrafficPoint = Readonly<{ Time: number; Up: number | null; Down: number | null }>;
/** @brief 可在图例中高亮的上下行速率系列。 */
type TrafficSeries = 'Down' | 'Up';
/** @brief 速率轴使用 1024 倍数换算，最高单位为 TiB/s。 */
const RateUnits = ['B/s', 'KiB/s', 'MiB/s', 'GiB/s', 'TiB/s'].map((Label, Index) => ({ Label, Scale: 1024 ** Index }));
const AxisNumbers = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });
const AxisMinutes = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false });
const AxisDays = new Intl.DateTimeFormat('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

/**
 * @brief 显示当前时间范围内的上下行速率、区间峰值和历史状态。
 * @param Input 提供概览快照；无可用历史能力或能力查询出错时使用其采样。
 * @return 包含时间范围、曲线或状态提示和峰值图例的节点。
 * @note 可读取窗口历史时，缺测保留断点，查询失败或无数据不回退快照。
 */
export function HomeChart(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const Range = useTimeRange();
    const HasHistory =
        Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('history.read') === true;
    const CanReadHistory = HasHistory && !Bootstrap.error;
    const Window = useHistory('process', '', 'traffic', CanReadHistory);
    const [Emphasis, SetEmphasis] = useState<TrafficSeries | null>(null);
    const SnapshotPoints = useMemo(
        () => SnapshotTrafficPoints(Input.Snapshot.History, Range.From, Range.To, Range.Valid),
        [Input.Snapshot.History, Range.From, Range.To, Range.Valid],
    );
    const WindowPoints = useMemo(
        () =>
            Window.data
                ? HistoryChartPoints(Window.data.Items, Window.data.ResolutionMs, Window.data.Gaps)
                : [],
        [Window.data],
    );
    const Points = CanReadHistory ? WindowPoints : SnapshotPoints;
    const Peaks = useMemo(() => {
        let Up: number | null = null;
        let Down: number | null = null;
        for (const Point of Points) {
            if (Point.Up !== null) Up = Math.max(Up ?? 0, Point.Up);
            if (Point.Down !== null) Down = Math.max(Down ?? 0, Point.Down);
        }
        return { Up, Down };
    }, [Points]);
    const Peak = Math.max(Peaks.Up ?? 0, Peaks.Down ?? 0);
    const Unit = RateUnits.findLast(Value => Peak >= Value.Scale) ?? RateUnits[0]!;
    const Span = (Points.at(-1)?.Time ?? 0) - (Points[0]?.Time ?? 0);
    const AxisTimes = Span >= 86_400_000 ? AxisDays : Span >= 120_000 ? AxisMinutes : null;
    const Loading = CanReadHistory && Window.isPending;
    const Failed = CanReadHistory && Window.isError;
    const Series = [
        {
            Key: 'Down',
            Label: '下行',
            Color: 'var(--chart-down)',
            Area: true,
            Value: (Point: TrafficPoint) => Point.Down,
            Format: FormatRate,
        },
        {
            Key: 'Up',
            Label: '上行',
            Color: 'var(--chart-up)',
            Dash: '6 4',
            Value: (Point: TrafficPoint) => Point.Up,
            Format: FormatRate,
        },
    ] as const;
    const Available = new Set(
        Series.filter(Line => Peaks[Line.Key] !== null).map(Line => Line.Key),
    );
    const ActiveSeries = Emphasis !== null && Available.has(Emphasis) ? Emphasis : null;
    return (
        <section className="overview-traffic" aria-label="流量趋势分析">
            <header className="overview-card-heading">
                <div className="overview-chart-title">
                    <h2>流量趋势</h2>
                    <p>有效载荷速率{Available.size > 0 && ` · ${Unit.Label}`}</p>
                </div>
                <TimeRangeControl />
            </header>
            <div className="overview-traffic-content">
                <div className="overview-traffic-plot">
                    {Loading ? (
                        <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
                            正在读取窗口流量样本…
                        </div>
                    ) : Failed ? (
                        <div
                            role="status"
                            className="flex h-full items-center justify-center text-sm text-muted-foreground">
                            窗口流量样本读取失败；请重试刷新。
                        </div>
                    ) : Available.size > 0 ? (
                        <TimeChart
                            Points={Points}
                            Series={Series}
                            ActiveSeries={ActiveSeries}
                            ShowEndpoints
                            AriaLabel="历史流量速率趋势，显示下行与上行采样"
                            FormatTime={Value => FormatTime(new Date(Value).toISOString(), Span >= 86_400_000)}
                            FormatAxisTime={Value => AxisTimes?.format(Value) ?? FormatTime(new Date(Value).toISOString())}
                            AxisScale={Unit.Scale}
                            AxisLabelWidth={48}
                            FormatAxis={Value => AxisNumbers.format(Value / Unit.Scale)}
                        />
                    ) : (
                        <div className="flex h-full items-center justify-center text-center text-sm text-muted-foreground">
                            {Range.InvalidReason ??
                                (CanReadHistory
                                    ? '当前区间没有有效流量样本。'
                                    : '概览快照没有足够的流量样本。')}
                        </div>
                    )}
                </div>
                <div className="overview-chart-legend" role="group" aria-label="图例">
                    <p>区间峰值</p>
                    {Series.map(Line => (
                        <button key={Line.Key} type="button" className="overview-chart-key"
                            aria-pressed={ActiveSeries === Line.Key}
                            aria-label={`高亮${Line.Label}曲线`}
                            disabled={!Available.has(Line.Key) || Loading || Failed}
                            onClick={() => SetEmphasis(Previous => Previous === Line.Key ? null : Line.Key)}>
                            <i className={Line.Key === 'Down' ? 'overview-legend-down' : 'overview-legend-up'}
                                aria-hidden="true" />
                            <span>{Line.Label}</span>
                            <strong>
                                <MeasureValue Value={FormatRate(Failed || Loading ? null : Peaks[Line.Key])} />
                            </strong>
                        </button>
                    ))}
                </div>
                {CanReadHistory && (Window.data?.Gaps.length ?? 0) > 0 && (
                    <p role="status" className="overview-chart-gap">
                        区间包含 {Window.data!.Gaps.length} 段缺测；曲线保留断点。
                    </p>
                )}
            </div>
            <footer className="overview-card-footer">
                <span>{CanReadHistory ? '历史采样' : '快照采样'}</span>
                {CanReadHistory && Window.data && (
                    <span>
                        采样 {FormatTime(Window.data.SampledAt)} · {Number(Window.data.ResolutionMs) / 1000}s
                        间隔 · {Window.data.Coverage}
                    </span>
                )}
            </footer>
        </section>
    );
}

/**
 * @brief 从快照累计流量计算速率并按时间范围筛选。
 * @param History 按原顺序使用的累计流量采样。
 * @param From 时间范围起点。
 * @param To 时间范围终点。
 * @param Valid 是否允许使用该范围。
 * @return 范围无效或端点不可解析时为空；否则保留时间可解析且位于闭区间内的点。
 * @note 先计算相邻差再筛选，区间内首点可使用区间外的前一采样。
 */
function SnapshotTrafficPoints(
    History: readonly TrafficSample[],
    From: string,
    To: string,
    Valid: boolean,
): TrafficPoint[] {
    if (!Valid) return [];
    const Begin = Date.parse(From),
        End = Date.parse(To);
    return BuildTrafficSeries(History).flatMap(Point => {
        const Time = Date.parse(Point.Time);
        return Number.isFinite(Time) && Time >= Begin && Time <= End
            ? [{ Time, Up: Point.Up, Down: Point.Down }]
            : [];
    });
}
