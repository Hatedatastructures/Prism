import { useEffect, useId, useMemo, useRef, useState } from 'react';
import type { KeyboardEvent, PointerEvent, ReactNode } from 'react';
import {
    FiniteTimeSegments,
    IntegerTicks,
    LinearTicks,
    NearestTimeIndex,
    TimeTickIndices,
} from './SeriesMath';
import type { TimeSeriesPoint } from './SeriesMath';

/** @brief 概览与资源历史图共用下行实线、上行虚线和图例颜色。 */
export const RateLines = [
    { Key: 'Down', Label: '下行', Color: 'var(--chart-down)' },
    { Key: 'Up', Label: '上行', Color: 'var(--chart-up)', Dash: '6 4' },
] as const;

/** @brief 不同采样范围使用同一分位标记，计量单位仍由各图表提供。 */
export const LatencyLines = [
    { Key: 'P50', Label: 'P50', Color: 'var(--plot-line-faint)', Dash: '6 4' },
    { Key: 'P95', Label: 'P95', Color: 'var(--plot-line)' },
    { Key: 'P99', Label: 'P99', Color: 'var(--plot-line-soft)', Dash: '2 4' },
] as const;

/**
 * @brief 时间图中单条数据序列的取值、样式和格式配置。
 * @template Point 序列使用的采样点类型。
 */
export type TimeSeriesSeries<Point extends TimeSeriesPoint> = Readonly<{
    Key: string;
    Label: string;
    Color: string;
    Value: (Point: Point) => number | null;
    Format: (Value: number) => string;
    Area?: boolean;
    Dash?: string;
}>;

/**
 * @brief 时间序列图的采样、序列、格式化与交互选项。
 * @template Point 图表使用的采样点类型。
 */
type TimeSeriesChartProps<Point extends TimeSeriesPoint> = Readonly<{
    Points: readonly Point[];
    Series: readonly TimeSeriesSeries<Point>[];
    AriaLabel: string;
    FormatTime: (Time: number) => string;
    FormatAxisTime?: (Time: number) => string;
    FormatAxis: (Value: number) => string;
    AxisScale?: number;
    /** 例如百分比刻度至少覆盖 0–100，实际读数更大时仍完整显示。 */
    MinimumAxisMax?: number;
    AxisLabelWidth?: number;
    ActiveSeries?: string | null;
    SelectedTime?: number | null;
    IntegerAxis?: boolean;
    ShowEndpoints?: boolean;
    /** 记录内的柱带使用外部读数，第二条序列沿基线向下绘制。 */
    Readout?: Readonly<{
        Domain: readonly [number, number];
        Time: number | null;
        Index: number | null;
        Pinned: boolean;
        ResolutionMs: number;
        Maxima: readonly number[] | undefined;
        OnChange: (Time: number | null, Pinned: boolean) => void;
    }>;
}>;

export function TimeChart<Point extends TimeSeriesPoint>(
    Input: TimeSeriesChartProps<Point>,
): ReactNode {
    const UniqueId = useId().replace(/:/g, '');
    const ContainerRef = useRef<HTMLDivElement>(null);
    const [Size, SetSize] = useState({ Width: 0, Height: 0 });
    const [LocalIndex, SetLocalIndex] = useState<number | null>(null);
    const [LocalPinned, SetLocalPinned] = useState(false);
    const { Readout } = Input;
    const HoverIndex = Readout ? Readout.Index : LocalIndex;
    const Pinned = Readout ? Readout.Pinned : LocalPinned;
    function Move(Index: number | null, Pin = Pinned): void {
        if (Readout) {
            const Time = Index === null ? null : Input.Points[Index]?.Time ?? null;
            if (Time !== Readout.Time || Pin !== Pinned) Readout.OnChange(Time, Pin);
        } else {
            SetLocalIndex(Index);
            SetLocalPinned(Pin);
        }
    }
    const [Announcement, SetAnnouncement] = useState('');
    const DragRef = useRef<Readonly<{ StartIndex: number; Moved: boolean }> | null>(null);
    const Margin = Readout ? { Top: 3, Right: 5, Bottom: 23, Left: 5 }
        : { Top: 14, Right: 14, Bottom: 30, Left: Input.AxisLabelWidth ?? 80 };
    const Times = useMemo(() => Input.Points.map(Point => Point.Time), [Input.Points]);
    useEffect(() => {
        const Node = ContainerRef.current;
        if (!Node) return;
        const Observer = new ResizeObserver(Entries => {
            const Box = Entries[0]?.contentRect;
            if (Box) SetSize({ Width: Box.width, Height: Box.height });
        });
        Observer.observe(Node);
        return () => Observer.disconnect();
    }, []);
    const InnerWidth = Math.max(0, Size.Width - Margin.Left - Margin.Right);
    const InnerHeight = Math.max(0, Size.Height - Margin.Top - Margin.Bottom);
    const TimeMin = Readout?.Domain[0] ?? Times[0] ?? 0;
    const TimeMax = Readout?.Domain[1] ?? Times[Times.length - 1] ?? TimeMin;
    const TimeSpan = TimeMax - TimeMin || 1;
    const Values = useMemo(
        () =>
            Input.Series.flatMap(Series =>
                Input.Points.map(Point => Series.Value(Point)).filter(
                    (Value): Value is number => Value !== null && Number.isFinite(Value),
                ),
            ),
        [Input.Points, Input.Series],
    );
    const MaxValue = Math.max(Input.MinimumAxisMax ?? 0, Values.length > 0 ? Math.max(...Values) : 1);
    const AxisScale = Input.AxisScale ?? 1;
    const Ticks = useMemo(
        () => (Input.IntegerAxis
            ? IntegerTicks(MaxValue)
            : LinearTicks(MaxValue / AxisScale, 4).map(Tick => Tick * AxisScale)),
        [MaxValue, Input.IntegerAxis, AxisScale],
    );
    const YMax = Ticks[Ticks.length - 1] ?? 1;
    const TimeTickCount = Math.max(2, Math.min(5, Math.floor(InnerWidth / 90) + 1));
    const FormatTick = Input.FormatAxisTime ?? Input.FormatTime;
    const TimeLabels = useMemo(() => {
        if (Times.length === 0) return [];
        // 12px 等宽数字每字符预留 8px，并给相邻时间标签留出间隔。
        const LabelCharacters = Math.max(FormatTick(TimeMin).length, FormatTick(TimeMax).length);
        const MinimumTickGap = ((LabelCharacters * 8 + 8) * TimeSpan) / Math.max(1, InnerWidth);
        // 两组数据的首尾可能不一致，共用的横轴仍覆盖整个已返回区间。
        const Axis = Times[0] === TimeMin && Times.at(-1) === TimeMax
            ? Times
            : [TimeMin, ...Times.filter(Time => Time > TimeMin && Time < TimeMax), TimeMax];
        return TimeTickIndices(Axis, TimeTickCount, MinimumTickGap).map(Index => ({
            Time: Axis[Index]!,
            Label: FormatTick(Axis[Index]!),
        }));
    }, [Times, TimeTickCount, FormatTick, TimeMin, TimeMax, TimeSpan, InnerWidth]);
    const X = (Time: number): number => Margin.Left + ((Time - TimeMin) / TimeSpan) * InnerWidth;
    const Y = (Value: number): number =>
        Margin.Top + InnerHeight - Math.max(0, Math.min(1, Value / YMax)) * InnerHeight;
    const Hovered = HoverIndex === null ? null : (Input.Points[HoverIndex] ?? null);
    const HoverTime = Readout?.Time ?? Hovered?.Time;
    const HoverX = HoverTime != null && HoverTime >= TimeMin && HoverTime <= TimeMax ? X(HoverTime) : null;
    const SelectedX = Input.SelectedTime != null && Times.includes(Input.SelectedTime) ? X(Input.SelectedTime) : null;
    const ActiveKey = Input.ActiveSeries ?? null;
    function DescribeReading(Series: TimeSeriesSeries<Point>, Sample: Point): string {
        const Value = Series.Value(Sample);
        return `${Series.Label}：${Value === null || !Number.isFinite(Value) ? '未采集' : Series.Format(Value)}`;
    }
    function AnnouncePoint(Index: number, Status?: string): void {
        const Point = Input.Points[Index];
        if (!Point) {
            SetAnnouncement(Status ? `${Status}。未采集。` : '未采集。');
            return;
        }
        const Readings = Input.Series.map(Series => DescribeReading(Series, Point)).join('，');
        SetAnnouncement(
            [Status, `采样时间 ${Input.FormatTime(Point.Time)}`, Readings || '未采集']
                .filter(Boolean)
                .join('。'),
        );
    }
    function ResolveIndex(ClientX: number): number {
        const Node = ContainerRef.current;
        if (!Node || Times.length === 0) return -1;
        const Box = Node.getBoundingClientRect();
        const Pixel = Math.max(Margin.Left, Math.min(Box.width - Margin.Right, ClientX - Box.left));
        return NearestTimeIndex(
            Times,
            TimeMin + ((Pixel - Margin.Left) / Math.max(1, InnerWidth)) * TimeSpan,
        );
    }
    function HandlePointerMove(Event: PointerEvent<HTMLDivElement>): void {
        const Index = ResolveIndex(Event.clientX);
        if (Index < 0) return;
        if (DragRef.current) {
            if (Index !== DragRef.current.StartIndex)
                DragRef.current = { StartIndex: DragRef.current.StartIndex, Moved: true };
            return;
        }
        if (!Pinned) Move(Index);
    }
    function HandlePointerDown(Event: PointerEvent<HTMLDivElement>): void {
        const Index = ResolveIndex(Event.clientX);
        if (Index < 0) return;
        Event.currentTarget.setPointerCapture(Event.pointerId);
        DragRef.current = { StartIndex: Index, Moved: false };
        Move(Index, true);
    }
    function HandlePointerUp(Event: PointerEvent<HTMLDivElement>): void {
        const Drag = DragRef.current;
        DragRef.current = null;
        if (Event.currentTarget.hasPointerCapture(Event.pointerId))
            Event.currentTarget.releasePointerCapture(Event.pointerId);
        if (!Drag?.Moved) return;
        const EndIndex = ResolveIndex(Event.clientX);
        if (EndIndex >= 0) Move(EndIndex);
    }
    function HandlePointerLeave(): void {
        DragRef.current = null;
        if (!Pinned) Move(null);
    }
    function HandleKeyDown(Event: KeyboardEvent<HTMLDivElement>): void {
        if (Event.key === 'Escape') {
            Move(null, false);
            SetAnnouncement('已清除读数。');
            return;
        }
        if (Event.key === 'Enter' || Event.key === ' ') {
            Event.preventDefault();
            if (Times.length === 0) {
                if (Pinned) {
                    Move(null, false);
                    SetAnnouncement('已解除固定读数。未采集。');
                } else {
                    SetAnnouncement('未采集，无法固定读数。');
                }
                return;
            }
            const NextPinned = !Pinned;
            const NextIndex = HoverIndex ?? Times.length - 1;
            Move(NextIndex, NextPinned);
            AnnouncePoint(NextIndex, NextPinned ? '已固定读数' : '已解除固定');
            return;
        }
        if (Event.key !== 'ArrowLeft' && Event.key !== 'ArrowRight') return;
        Event.preventDefault();
        if (Times.length === 0) {
            SetAnnouncement('未采集。');
            return;
        }
        const Current = HoverIndex ?? (Event.key === 'ArrowLeft' ? Times.length : -1);
        const Step = Event.key === 'ArrowLeft' ? -1 : 1;
        const Next = Math.max(0, Math.min(Times.length - 1, Current + Step));
        Move(Next);
        AnnouncePoint(Next);
    }
    if (Size.Width <= 0 || Size.Height <= 0)
        return <div ref={ContainerRef} className="time-series-chart" aria-hidden="true" />;
    return (
        <div
            ref={ContainerRef}
            className="time-series-chart"
            role="group"
            tabIndex={0}
            aria-label={`${Input.AriaLabel.replace(/。$/, '')}。使用左右方向键查看采样点，Enter 固定读数，Escape 清除。`}
            onKeyDown={HandleKeyDown}
            onPointerDown={HandlePointerDown}
            onPointerLeave={HandlePointerLeave}
            onPointerMove={HandlePointerMove}
            onPointerUp={HandlePointerUp}>
            <svg
                className="time-series-chart__svg"
                width={Size.Width}
                height={Size.Height}
                viewBox={`0 0 ${Size.Width} ${Size.Height}`}
                preserveAspectRatio="none"
                aria-hidden="true">
                <defs>
                    {Input.Series.filter(Series => Series.Area === true).map(Series => (
                        <linearGradient
                            id={`${UniqueId}-fill-${Series.Key}`}
                            key={Series.Key}
                            x1="0"
                            y1="0"
                            x2="0"
                            y2="1">
                            <stop offset="0%" stopColor={Series.Color} stopOpacity=".19" />
                            <stop offset="70%" stopColor={Series.Color} stopOpacity=".05" />
                            <stop offset="100%" stopColor={Series.Color} stopOpacity="0" />
                        </linearGradient>
                    ))}
                    <linearGradient id={`${UniqueId}-crosshair`} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--plot-cursor)" stopOpacity="0" />
                        <stop offset="10%" stopColor="var(--plot-cursor)" stopOpacity=".8" />
                        <stop offset="90%" stopColor="var(--plot-cursor)" stopOpacity=".8" />
                        <stop offset="100%" stopColor="var(--plot-cursor)" stopOpacity="0" />
                    </linearGradient>
                    <clipPath id={`${UniqueId}-band`}>
                        <rect
                            height={InnerHeight + 12}
                            width={34}
                            x={(HoverX ?? 0) - 17}
                            y={Margin.Top - 6}
                        />
                    </clipPath>
                </defs>
                {!Readout && <g className="time-series-chart__grid">
                    {Ticks.map(Tick => (
                        <line
                            key={Tick}
                            x1={Margin.Left}
                            x2={Size.Width - Margin.Right}
                            y1={Y(Tick)}
                            y2={Y(Tick)}
                        />
                    ))}
                </g>}
                {SelectedX !== null && (
                    <line
                        data-sample-time={Input.SelectedTime}
                        x1={SelectedX}
                        x2={SelectedX}
                        y1={Margin.Top}
                        y2={Margin.Top + InnerHeight}
                        stroke="var(--focus)"
                        strokeWidth={1.5}
                        strokeDasharray="4 4"
                        pointerEvents="none"
                    />
                )}
                <g className="time-series-chart__axis">
                    {!Readout && Ticks.map(Tick => (
                        <text
                            key={Tick}
                            x={Margin.Left - 9}
                            y={Y(Tick)}
                            textAnchor="end"
                            dominantBaseline="middle">
                            {Input.FormatAxis(Tick)}
                        </text>
                    ))}
                    {TimeLabels.map(({ Time, Label }) => {
                        const TickX = X(Time);
                        const Distance =
                            HoverX === null || Readout ? Number.POSITIVE_INFINITY : Math.abs(TickX - HoverX);
                        const Opacity = Distance < 28 ? 0 : Distance < 54 ? (Distance - 28) / 26 : 1;
                        return (
                            <text
                                key={Time}
                                x={TickX}
                                y={Size.Height - 9}
                                textAnchor={Time === TimeMin ? 'start' : Time === TimeMax ? 'end' : 'middle'}
                                style={{ opacity: Opacity }}>
                                {Label}
                            </text>
                        );
                    })}
                </g>
                {Readout ? (
                    <TimeBars Points={Input.Points} Series={Input.Series}
                        Start={TimeMin} Span={TimeSpan} Resolution={Readout.ResolutionMs} SharedMaxima={Readout.Maxima}
                        Left={Margin.Left} Top={Margin.Top} Width={InnerWidth} Height={InnerHeight}
                        Selected={HoverTime ?? null} />
                ) : <g className="time-series-chart__series">
                    {Input.Series.map(Series => {
                        const Segments = FiniteTimeSegments(Input.Points, Series.Value);
                        const ClassName =
                            ActiveKey !== null && ActiveKey !== Series.Key
                                ? 'is-dimmed'
                                : ActiveKey === Series.Key
                                  ? 'is-focused'
                                  : '';
                        const Endpoint = Input.ShowEndpoints && HoverX === null ? Input.Points.at(-1) : undefined;
                        const EndpointValue = Endpoint ? Series.Value(Endpoint) : null;
                        return (
                            <g key={Series.Key} className={ClassName}>
                                {Series.Area &&
                                    Segments.map((Segment, Index) =>
                                        Segment.length > 1 ? (
                                            <path
                                                key={`area-${Index}`}
                                                className="time-series-chart__area"
                                                fill={`url(#${UniqueId}-fill-${Series.Key})`}
                                                d={AreaPath(
                                                    Segment,
                                                    Series.Value,
                                                    X,
                                                    Y,
                                                    Margin.Top + InnerHeight,
                                                )}
                                            />
                                        ) : null,
                                    )}
                                {Segments.map((Segment, Index) => {
                                    if (Segment.length === 1)
                                        return (
                                            <circle
                                                key={`dot-${Index}`}
                                                cx={X(Segment[0]?.Time ?? TimeMin)}
                                                cy={Y(Series.Value(Segment[0] as Point) ?? 0)}
                                                r={2.25}
                                                fill={Series.Color}
                                            />
                                        );
                                    return (
                                        <path
                                            key={`line-${Index}`}
                                            className="time-series-chart__line"
                                            stroke={Series.Color}
                                            strokeDasharray={Series.Dash}
                                            d={LinePath(Segment, Series.Value, X, Y)}
                                        />
                                    );
                                })}
                                {Endpoint && EndpointValue !== null && Number.isFinite(EndpointValue) && (
                                    <circle className="time-series-chart__endpoint" cx={X(Endpoint.Time)} cy={Y(EndpointValue)}
                                        r={3.5} fill={Series.Color} stroke="var(--surface)" strokeWidth={1.5} />
                                )}
                            </g>
                        );
                    })}
                </g>}
                {!Readout && HoverX !== null && (
                    <g className="time-series-chart__hover" clipPath={`url(#${UniqueId}-band)`}>
                        {Input.Series.map(Series =>
                            FiniteTimeSegments(Input.Points, Series.Value).map((Segment, Index) =>
                                Segment.length > 1 ? (
                                    <path
                                        key={`${Series.Key}-bright-${Index}`}
                                        className="time-series-chart__highlight"
                                        stroke={Series.Color}
                                        strokeDasharray={Series.Dash}
                                        d={LinePath(Segment, Series.Value, X, Y)}
                                    />
                                ) : null,
                            ),
                        )}
                    </g>
                )}
                {HoverX !== null && (
                    <g className="time-series-chart__crosshair">
                        <rect
                            x={HoverX - 0.5}
                            y={Margin.Top}
                            width={1}
                            height={InnerHeight}
                            fill={Readout ? 'var(--ink)' : `url(#${UniqueId}-crosshair)`}
                        />
                        {!Readout && Input.Series.map(Series => {
                            const Value = Hovered ? Series.Value(Hovered) : null;
                            if (Value === null || !Number.isFinite(Value)) return null;
                            return (
                                <g key={Series.Key} className="time-series-chart__dot">
                                    <circle
                                        cx={HoverX}
                                        cy={Y(Value)}
                                        r={8}
                                        fill={Series.Color}
                                        opacity=".16"
                                    />
                                    <circle
                                        cx={HoverX}
                                        cy={Y(Value)}
                                        r={4}
                                        fill={Series.Color}
                                        stroke="var(--surface)"
                                        strokeWidth={2}
                                    />
                                </g>
                            );
                        })}
                    </g>
                )}
            </svg>
            <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
                {Announcement}
            </div>
            {!Readout && Hovered && HoverX !== null && (
                <div
                    className={`chart-tooltip time-series-chart__tooltip${Pinned ? ' is-pinned' : ''}`}
                    style={{ left: Math.max(94, Math.min(Size.Width - 94, HoverX)) }}>
                    <span className="chart-tooltip__time">
                        {Input.FormatTime(Hovered.Time)}
                        {Pinned ? ' · 已固定' : ''}
                    </span>
                    {Input.Series.map(Series => {
                        const Value = Series.Value(Hovered);
                        const Reading =
                            Value === null || !Number.isFinite(Value) ? '未采集' : Series.Format(Value);
                        return (
                            <div className="chart-tooltip__row" key={Series.Key}>
                                <span>
                                    <i style={{ background: Series.Color }} />
                                    {Series.Label}
                                </span>
                                <strong>{Reading}</strong>
                            </div>
                        );
                    })}
                </div>
            )}
        </div>
    );
}

/** 以同一标尺比较上下行。过密时每列保留实际合计最高的样本，缺口仍留空。 */
function TimeBars<Point extends TimeSeriesPoint>(Input: Readonly<{
    Points: readonly Point[];
    Series: readonly TimeSeriesSeries<Point>[];
    Start: number;
    Span: number;
    Resolution: number;
    SharedMaxima: readonly number[] | undefined;
    Left: number;
    Top: number;
    Width: number;
    Height: number;
    Selected: number | null;
}>): ReactNode {
    const { Points, Series, Start, Span, Resolution, Left, Top, Width, Height, Selected } = Input;
    const Id = useId().replace(/:/g, '');
    const Slots = Math.max(1, Math.min(60, Math.floor(Width / 8), Math.round(Span / Math.max(1, Resolution)) + 1));
    const Step = Slots > 1 ? Width / (Slots - 1) : 0;
    const Slot = (Time: number) => Math.round((Time - Start) * (Slots - 1) / Span);
    const Bars = new Map<number, { Values: (number | null)[]; Sum: number }>();
    const Maxima = Series.map((_, Index) => Input.SharedMaxima?.[Index] ?? 0);
    for (const Point of Points) {
        const Key = Slot(Point.Time);
        const Values = Series.map(Line => Line.Value(Point));
        // 缺口插入的空点可能与下一条有效样本落在同一个像素列，不能遮掉有效值。
        if (Values.every(Value => Value === null)) continue;
        const Old = Bars.get(Key);
        const Sum = Values.reduce<number>((Total, Value) => Total + (Value ?? 0), 0);
        if (Old && Old.Sum >= Sum) continue;
        Bars.set(Key, { Values, Sum });
        Values.forEach((Value, Index) => { Maxima[Index] = Math.max(Maxima[Index]!, Value ?? 0); });
    }
    const Gap = Series.length > 1 ? 4 : 0;
    const Scale = (Height - Gap) / (Maxima.reduce((Total, Max) => Total + Max, 0) || 1);
    const HasAmplitude = Maxima.some(Max => Max > 0);
    const Center = !HasAmplitude ? Top + (Height - Gap) / 2 :
        Series.length > 1 ? Top + (Maxima[0] ?? 0) * Scale : Top + Height;
    const BarWidth = Math.min(5, Step ? Step * .55 : 5);
    return (
        <g className="time-series-chart__bars">
            <defs>
                {Series.map((Line, Index) => (
                    <linearGradient key={Line.Key} id={`${Id}-bars-${Index}`} x1="0" x2="0"
                        y1={Index ? '1' : '0'} y2={Index ? '0' : '1'}>
                        <stop offset="0" stopColor={Line.Color} />
                        <stop offset="1" stopColor={Line.Color} stopOpacity=".57" />
                    </linearGradient>
                ))}
            </defs>
            {[...Bars].map(([Key, Bar]) => (
                <g key={Key} opacity={Selected === null || Slot(Selected) === Key ? 1 : .45}>
                    {Bar.Values.map((Value, Index) => {
                        if (Value === null) return null;
                        const X = Left + Step * Key;
                        // 有采样的零值落在基线上，缺测列完全留空。
                        if (Value === 0) return <circle key={Index} cx={X} cy={Center + (Index ? Gap : 0)}
                            r={Math.min(1.25, BarWidth / 2)} fill={Series[Index]!.Color} />;
                        const Size = Value * Scale;
                        return <rect key={Index} x={X - BarWidth / 2} y={Index ? Center + Gap : Center - Size}
                            width={BarWidth} height={Size} rx={BarWidth / 2}
                            fill={`url(#${Id}-bars-${Index})`} />;
                    })}
                </g>
            ))}
        </g>
    );
}

function LinePath<Point extends TimeSeriesPoint>(
    Points: readonly Point[],
    Value: (Point: Point) => number | null,
    X: (Time: number) => number,
    Y: (Value: number) => number,
): string {
    return Points.map((Point, Index) => {
        const Reading = Value(Point);
        return `${Index === 0 ? 'M' : 'L'}${X(Point.Time).toFixed(2)},${Y(Reading ?? 0).toFixed(2)}`;
    }).join(' ');
}

function AreaPath<Point extends TimeSeriesPoint>(
    Points: readonly Point[],
    Value: (Point: Point) => number | null,
    X: (Time: number) => number,
    Y: (Value: number) => number,
    Baseline: number,
): string {
    const Line = LinePath(Points, Value, X, Y);
    const First = Points[0];
    const Last = Points[Points.length - 1];
    if (!First || !Last) return '';
    return `${Line} L${X(Last.Time).toFixed(2)},${Baseline.toFixed(2)} L${X(First.Time).toFixed(2)},${Baseline.toFixed(2)} Z`;
}
