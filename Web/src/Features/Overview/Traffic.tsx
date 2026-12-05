import { TimeLink as Link } from '../TimeLink';
import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { Area, AreaChart, Brush, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

import { CalendarDays } from 'lucide-react';
import { EmptyState, FormatBytes, FormatCount, FormatRate, FormatTime, Panel } from '../../Components/Ui';
import { SelectBox } from '../../Components/SelectBox';
import type { OverviewSnapshot, TrafficSample } from '../../Services/DataSource';

/** @brief 相邻快照采样的速率点：时间取后一采样，上下行以字节每秒计，null 表示无法计算。 */
export type SamplePoint = Readonly<{ Time: string; Up: number | null; Down: number | null }>;
const Ranges = [
    { Value: '30', Label: '最近 30 秒' },
    { Value: '60', Label: '最近 1 分钟' },
    { Value: 'all', Label: '全部采样' },
] as const;
/** @brief 可见速率点选区的首尾索引；结束索引包含在选区内。 */
type SampleSelection = Readonly<{ Start: number; End: number }>;

/**
 * @brief 按输入顺序将相邻累计字节采样换算为上下行速率。
 * @param History 按原顺序使用的快照采样。
 * @return 以后一个采样时间表示的速率点；不足两个采样时为空数组。
 * @note 时间无效或不递增、计数回退或解析失败时，对应速率为 null。
 */
export function BuildTrafficSeries(History: readonly TrafficSample[]): SamplePoint[] {
    return History.slice(1).map((Sample, Index) => {
        const Previous = History[Index];
        if (!Previous) return { Time: Sample.Time, Up: null, Down: null };
        const Seconds = (Date.parse(Sample.Time) - Date.parse(Previous.Time)) / 1000;
        return {
            Time: Sample.Time,
            Up: CounterRate(Previous.Traffic.Up, Sample.Traffic.Up, Seconds),
            Down: CounterRate(Previous.Traffic.Down, Sample.Traffic.Down, Seconds),
        };
    });
}

/**
 * @brief 用相邻累计字节和时间差计算单方向速率。
 * @param Previous 上一次累计字节数。
 * @param Current 本次累计字节数。
 * @param Seconds 两次采样的时间差，单位为秒。
 * @return 字节每秒；时间差无效或非正、计数解析失败或回退时返回 null。
 * @note 整数差值转为 number 时可能损失精度。
 */
function CounterRate(Previous: string | number, Current: string | number, Seconds: number): number | null {
    if (!Number.isFinite(Seconds) || Seconds <= 0) return null;
    try {
        const Difference = BigInt(Current) - BigInt(Previous);
        return Difference < 0n ? null : Number(Difference) / Seconds;
    } catch {
        return null;
    }
}

/**
 * @brief 显示快照流量速率、范围选择和协议会话，默认使用最近 60 秒。
 * @param Input 提供概览快照及可选的样式类名、面板外观。
 * @return 可见点不足 2 个时显示空状态，2 至 4 个显示表格，5 个及以上显示图表。
 * @note 秒数范围以最后一个速率点的时间为基准，拖选前的点数决定展示分支。
 * @note 空速率在曲线中保留断点。
 */
export function TrafficPanel(
    Input: Readonly<{
        Snapshot: OverviewSnapshot;
        ClassName?: string;
        Variant?: 'surface' | 'section';
    }>,
): ReactNode {
    const [Range, SetRange] = useState('60');
    const [Selection, SetSelection] = useState<SampleSelection | null>(null);
    const [RangeOpen, SetRangeOpen] = useState(false);
    const Points = useMemo(() => BuildTrafficSeries(Input.Snapshot.History), [Input.Snapshot.History]);
    const LastTime = Date.parse(Points.at(-1)?.Time ?? '');
    const Visible = useMemo(
        () =>
            Range === 'all'
                ? Points
                : Points.filter(Point => Date.parse(Point.Time) >= LastTime - Number(Range) * 1000),
        [Points, Range, LastTime],
    );
    const Selected = Selection ?? { Start: 0, End: Math.max(1, Visible.length - 1) };
    const ChartPoints = Visible.slice(Selected.Start, Selected.End + 1);
    /**
     * @brief 切换快照时间范围并清除已有拖选。
     * @param Value 选定的秒数文本或 all。
     */
    function ChangeRange(Value: string): void {
        SetRange(Value);
        SetSelection(null);
    }
    const Interval = FormatCount(Input.Snapshot.SampleIntervalMs);
    return (
        <Panel
            ClassName={`traffic-panel ${Input.ClassName ?? ''}`}
            Variant={Input.Variant ?? 'surface'}
            Title="流量趋势"
            Subtitle={`概览快照保留 ${FormatCount(Input.Snapshot.History.length)} 个流量样本 · 相邻计数差换算速率 · 采样间隔 ${Interval} ms`}
            Action={
                <div className="traffic-controls" title={`采样间隔 ${Interval} ms`}>
                    <div className="chart-legend">
                        <span>
                            <i className="legend-dot legend-down" />
                            下行
                        </span>
                        <span>
                            <i className="legend-dot legend-up" />
                            上行
                        </span>
                    </div>
                    <SelectBox
                        Label="流量图时间范围"
                        Value={Range}
                        Options={Ranges}
                        OnChange={ChangeRange}
                    />
                    {Visible.length >= 2 && (
                        <details
                            className="chart-range-detail"
                            onToggle={Event => SetRangeOpen(Event.currentTarget.open)}
                            onKeyDown={Event => {
                                if (Event.key === 'Escape') {
                                    Event.currentTarget.open = false;
                                    Event.currentTarget.querySelector('summary')?.focus();
                                }
                            }}>
                            <summary>
                                <CalendarDays size={15} />
                                选择采样区间<span className="sr-only">{ChartPoints.length} 个采样点</span>
                            </summary>
                            {RangeOpen && (
                                <div className="chart-range-popover">
                                    <RangeChart
                                        Points={Visible}
                                        Selection={Selected}
                                        OnChange={SetSelection}
                                    />
                                    <small>已选 {ChartPoints.length} 个采样点</small>
                                </div>
                            )}
                        </details>
                    )}
                </div>
            }>
            {Visible.length < 2 ? (
                <EmptyState Title="流量样本不足" Detail="至少需要两个有效采样点才能计算速率。" />
            ) : Visible.length < 5 ? (
                <SparseTrafficSamples Points={ChartPoints} />
            ) : (
                <>
                    <div
                        className="traffic-chart"
                        role="group"
                        aria-label="流量趋势。聚焦图表后可使用左右方向键查看采样点。">
                        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                            <AreaChart
                                data={ChartPoints}
                                margin={{ top: 12, right: 8, bottom: 0, left: 0 }}
                                accessibilityLayer>
                                <defs>
                                    <linearGradient id="traffic-down" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="0%" stopColor="var(--chart-down)" stopOpacity={0.22} />
                                        <stop offset="60%" stopColor="var(--chart-down)" stopOpacity={0.05} />
                                        <stop offset="100%" stopColor="var(--chart-down)" stopOpacity={0} />
                                    </linearGradient>
                                    <linearGradient id="traffic-up" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="0%" stopColor="var(--chart-up)" stopOpacity={0.16} />
                                        <stop offset="100%" stopColor="var(--chart-up)" stopOpacity={0} />
                                    </linearGradient>
                                </defs>
                                <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
                                <XAxis
                                    dataKey="Time"
                                    tickFormatter={Value => FormatTime(String(Value))}
                                    axisLine={false}
                                    tickLine={false}
                                    minTickGap={40}
                                    tick={{ fill: 'var(--muted)', fontSize: 12 }}
                                    dy={4}
                                    height={26}
                                />
                                <YAxis
                                    tickFormatter={AxisRate}
                                    axisLine={false}
                                    tickLine={false}
                                    width={70}
                                    tickCount={4}
                                    tick={{ fill: 'var(--muted)', fontSize: 12 }}
                                />
                                <Tooltip
                                    content={<TrafficTooltip />}
                                    cursor={{ stroke: 'var(--muted-light)', strokeDasharray: '3 3' }}
                                    isAnimationActive={false}
                                />
                                <Area
                                    type="monotone"
                                    dataKey="Down"
                                    name="下行"
                                    stroke="var(--chart-down)"
                                    fill="url(#traffic-down)"
                                    strokeWidth={2.2}
                                    strokeLinecap="round"
                                    connectNulls={false}
                                    isAnimationActive={false}
                                    activeDot={{ r: 4, strokeWidth: 3, stroke: 'var(--surface)' }}
                                />
                                <Area
                                    type="monotone"
                                    dataKey="Up"
                                    name="上行"
                                    stroke="var(--chart-up)"
                                    fill="url(#traffic-up)"
                                    strokeWidth={1.8}
                                    strokeLinecap="round"
                                    connectNulls={false}
                                    isAnimationActive={false}
                                    activeDot={{ r: 4, strokeWidth: 3, stroke: 'var(--surface)' }}
                                />
                            </AreaChart>
                        </ResponsiveContainer>
                    </div>
                </>
            )}
            <div className="dashboard-protocols" role="group" aria-label="协议会话与绑定">
                <span>协议会话</span>
                {Input.Snapshot.Protocols.map(Protocol => (
                    <Link
                        key={Protocol.Id}
                        to={'/sessions?protocol=' + encodeURIComponent(Protocol.Name)}
                        title={`${Protocol.Coverage} · ${FormatCount(Protocol.ConfiguredBindings)} 个绑定`}>
                        {Protocol.Name}
                        <strong>
                            {Protocol.ActiveSessions === null ? '—' : FormatCount(Protocol.ActiveSessions)}
                        </strong>
                    </Link>
                ))}
            </div>
        </Panel>
    );
}

/**
 * @brief 逐行显示选中的稀疏流量速率采样。
 * @param Input 包含要显示的速率点。
 * @return 包含采样时间及上下行速率的表格，缺值显示为未提供。
 */
function SparseTrafficSamples(Input: Readonly<{ Points: readonly SamplePoint[] }>): ReactNode {
    return (
        <div
            className="traffic-sample-ledger"
            role="group"
            aria-label="流量离散采样点；只显示真实采样值，不在点间插值">
            <p>当前保留样本较少，列出可计算的相邻计数差速率。</p>
            <table>
                <thead>
                    <tr>
                        <th scope="col">采样时间</th>
                        <th scope="col">下行速率</th>
                        <th scope="col">上行速率</th>
                    </tr>
                </thead>
                <tbody>
                    {Input.Points.map((Point, Index) => (
                        <tr key={`${Point.Time}-${Index}`}>
                            <td>{FormatTime(Point.Time, true)}</td>
                            <td>{RateCell(Point.Down)}</td>
                            <td>{RateCell(Point.Up)}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}

/**
 * @brief 格式化采样表中的速率。
 * @param Value 字节每秒速率，null 表示缺值。
 * @return 缺值返回未提供；其他值四舍五入后交给速率格式化函数。
 */
function RateCell(Value: number | null): string {
    return Value === null ? '未提供' : FormatRate(Math.round(Value));
}

/**
 * @brief 格式化快照曲线的纵轴速率刻度。
 * @param Value 字节每秒速率。
 * @return 零返回 0；其他值四舍五入后附带每秒单位。
 */
function AxisRate(Value: number): string {
    return Value === 0 ? '0' : `${FormatBytes(Math.round(Value)).replace(' ', '')}/s`;
}

/**
 * @brief 显示激活的快照曲线采样读数。
 * @param Input 图表交付的激活状态、标签及数据条目。
 * @return 未激活或无条目时返回 null；否则显示条目及可用的时间标签。
 * @note 非数值条目显示为未提供。
 */
function TrafficTooltip(
    Input: Readonly<{
        active?: boolean;
        label?: unknown;
        payload?: readonly Readonly<{
            name?: string | number;
            value?: string | number | readonly (string | number)[];
            color?: string;
        }>[];
    }>,
): ReactNode {
    if (!Input.active || !Input.payload?.length) return null;
    return (
        <div className="traffic-tooltip">
            <time>{typeof Input.label === 'string' ? FormatTime(Input.label) : ''}</time>
            {Input.payload.map(Item => (
                <div key={String(Item.name)}>
                    <span>
                        <i style={{ background: Item.color }} />
                        {Item.name}
                    </span>
                    <strong>
                        {typeof Item.value === 'number' ? FormatRate(Math.round(Item.value)) : '未提供'}
                    </strong>
                </div>
            ))}
        </div>
    );
}

/**
 * @brief 显示下行速率预览与采样区间拖选器。
 * @param Input 可见采样点、包含首尾的选区索引及更新回调。
 * @return 包含时间范围和拖选器的节点。
 * @note 仅在首尾索引都存在时交付选择；不改写原始累计采样。
 */
function RangeChart(
    Input: Readonly<{
        Points: readonly SamplePoint[];
        Selection: SampleSelection;
        OnChange: (Value: SampleSelection) => void;
    }>,
): ReactNode {
    const Selection = Input.Selection;
    return (
        <div className="range-chart">
            <p>
                {FormatTime(Input.Points[Selection.Start]?.Time)}{' — '}{FormatTime(Input.Points[Selection.End]?.Time)}
            </p>
            <ResponsiveContainer width="100%" height={76} minWidth={0}>
                <AreaChart data={Input.Points}>
                    <Area
                        dataKey="Down"
                        stroke="var(--chart-down)"
                        fill="var(--plot-area)"
                        fillOpacity={0.12}
                        isAnimationActive={false}
                    />
                    <Brush
                        dataKey="Time"
                        tickFormatter={Value => FormatTime(String(Value))}
                        height={26}
                        stroke="var(--chart-down)"
                        fill="var(--surface)"
                        startIndex={Selection.Start}
                        endIndex={Selection.End}
                        onChange={Range => {
                            if (Range.startIndex !== undefined && Range.endIndex !== undefined)
                                Input.OnChange({ Start: Range.startIndex, End: Range.endIndex });
                        }}
                    />
                </AreaChart>
            </ResponsiveContainer>
        </div>
    );
}
