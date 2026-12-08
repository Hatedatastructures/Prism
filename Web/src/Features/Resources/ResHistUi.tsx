import { useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Button } from '@/Components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { TimeChart } from '../../Components/TimeChart';
import { FormatBytes, FormatTime } from '../../Components/Ui';
import type { BootstrapSnapshot, OverviewSnapshot } from '../../Services/DataSource';
import { AppendResourceSample } from './ResHistory';
import type { ResourceHistory, ResourcePoint } from './ResHistory';

/** @brief 资源历史图表可选择的指标类别。 */
type ChartKind = 'memory' | 'pmr' | 'pool' | 'latency';
/** @brief 资源历史图表中一条曲线对应的字段和样式。 */
type ChartLine = Readonly<{
    Key: Exclude<keyof ResourcePoint, 'Time'>;
    Label: string;
    Color: string;
    Dash?: string;
}>;
const ChartLabels: Record<ChartKind, string> = {
    memory: '内存用量',
    pmr: 'PMR 次数 / 秒',
    pool: '字节池次数 / 秒',
    latency: '识别准入延迟',
};
const ChartKinds = Object.keys(ChartLabels) as ChartKind[];
const SubsecondTime = new Intl.DateTimeFormat('zh-CN', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    fractionalSecondDigits: 3,
    hour12: false,
});
const SubsecondAxisTime = new Intl.DateTimeFormat('zh-CN', {
    minute: '2-digit',
    second: '2-digit',
    fractionalSecondDigits: 3,
});
const SampleTime = new Intl.DateTimeFormat('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    fractionalSecondDigits: 3,
    hourCycle: 'h23',
});
const Lines: Record<ChartKind, readonly ChartLine[]> = {
    memory: [
        { Key: 'RssBytes', Label: '进程 RSS', Color: 'var(--plot-line)' },
        { Key: 'PmrBytes', Label: 'Process PMR 请求量', Color: 'var(--plot-line-soft)', Dash: '6 4' },
        { Key: 'PoolBytes', Label: 'BytePool 整块占用', Color: 'var(--plot-line-faint)', Dash: '2 4' },
    ],
    pmr: [
        { Key: 'PmrAllocateRate', Label: '分配', Color: 'var(--plot-line)' },
        { Key: 'PmrReleaseRate', Label: '释放', Color: 'var(--plot-line-soft)', Dash: '6 4' },
    ],
    pool: [
        { Key: 'PoolAllocateRate', Label: '成功租约', Color: 'var(--plot-line)' },
        { Key: 'PoolReleaseRate', Label: '归还租约', Color: 'var(--plot-line-soft)', Dash: '6 4' },
    ],
    latency: [
        { Key: 'P50Ms', Label: 'P50', Color: 'var(--plot-line)' },
        { Key: 'P95Ms', Label: 'P95', Color: 'var(--plot-line-soft)', Dash: '6 4' },
        { Key: 'P99Ms', Label: 'P99', Color: 'var(--plot-line-faint)', Dash: '2 4' },
    ],
};
const Descriptions: Record<ChartKind, string> = {
    memory: '三个值覆盖范围不同，不能相加；PMR 是请求字节，BytePool 是整块预约量。',
    pmr: '相邻快照的成功分配、释放次数之差除以实际间隔；仅覆盖 Process TrackingResource。',
    pool: '相邻快照的成功租约及归还次数之差除以实际间隔；不包含失败的准入请求。',
    latency: '识别准入的累计分位桶下界，单位为向下取整的整数毫秒；不是内存分配耗时。',
};

export function ResHistUi(
    Input: Readonly<{ Snapshot: OverviewSnapshot; Bootstrap: BootstrapSnapshot; Failed: boolean }>,
): ReactNode {
    const [History, SetHistory] = useState<ResourceHistory | null>(null);
    const [Kind, SetKind] = useState<ChartKind>('memory');
    const [SelectedTime, SetSelectedTime] = useState<number | null>(null);
    const Gap = useRef(false);
    const LastAccepted = useRef<{ Scope: string; Time: number } | null>(null);
    const Scope =
        Input.Bootstrap.ProcessId === Input.Snapshot.Process.Id
            ? `${Input.Bootstrap.InstanceKey}:${Input.Bootstrap.Incarnation}:${Input.Snapshot.Process.GenerationId}`
            : null;
    useEffect(() => {
        if (Input.Failed || !Scope) {
            Gap.current = true;
            return;
        }
        const Time = Date.parse(Input.Snapshot.SampledAt);
        if (!Number.isFinite(Time)) {
            Gap.current = true;
            return;
        }
        const Previous = LastAccepted.current;
        if (Previous?.Scope === Scope && Previous.Time === Time) return;
        if (!Previous || Previous.Scope !== Scope || Time < Previous.Time) SetSelectedTime(null);
        LastAccepted.current = { Scope, Time };
        const HadGap = Gap.current;
        SetHistory(Previous => AppendResourceSample(Previous, Scope, Input.Snapshot, HadGap));
        Gap.current = false;
    }, [Input.Snapshot, Input.Failed, Scope]);
    const Current = Scope && History?.Scope === Scope ? History : null;
    const ReadablePoints = useMemo(() => {
        if (!Current) return [];
        const Times = new Set(Current.Samples.map(Snapshot => Date.parse(Snapshot.SampledAt)));
        return Current.Points.filter(Point => Times.has(Point.Time));
    }, [Current]);
    const Samples = Current?.Samples.length ?? 0;
    return (
        <Tabs
            className="resource-explorer__trends"
            value={Kind}
            onValueChange={Value => SetKind(Value as ChartKind)}>
            <header className="resource-explorer__trend-head">
                <div>
                    <h2>实时资源采样</h2>
                    <p className="service-meta">本页已采集 {Samples} 个快照；断线不连接曲线。</p>
                </div>
                <TabsList className="resource-explorer__tabs" aria-label="资源趋势类型">
                    {ChartKinds.map(Value => (
                        <TabsTrigger key={Value} value={Value}>
                            {ChartLabels[Value]}
                        </TabsTrigger>
                    ))}
                </TabsList>
            </header>
            {ChartKinds.map(Value => (
                <TabsContent key={Value} value={Value}>
                    {Kind === Value && (
                        <ResourceChart
                            Points={Current?.Points ?? []}
                            Kind={Value}
                            Samples={Samples}
                            Scoped={Scope !== null}
                            ReadablePoints={ReadablePoints}
                            SelectedTime={SelectedTime}
                            OnSelectTime={SetSelectedTime}
                        />
                    )}
                </TabsContent>
            ))}
        </Tabs>
    );
}

function ResourceChart(
    Input: Readonly<{
        Points: readonly ResourcePoint[];
        Kind: ChartKind;
        Samples: number;
        Scoped: boolean;
        ReadablePoints: readonly ResourcePoint[];
        SelectedTime: number | null;
        OnSelectTime: (Time: number | null) => void;
    }>,
): ReactNode {
    const ChartLines = Lines[Input.Kind];
    const HasValues = Input.Points.some(Point => ChartLines.some(Line => Point[Line.Key] !== null));
    const Empty = !Input.Scoped
        ? '正在核对实例身份；身份不可确认时不拼接采样。'
        : Input.Samples < 2
          ? '等待下一次采样，也可点击“刷新快照”。'
          : HasValues
            ? null
            : '当前采样没有可用读数。';
    const Format = (Value: number): string =>
        Input.Kind === 'memory'
            ? FormatBytes(Math.round(Value))
            : `${Value.toLocaleString('zh-CN', { maximumFractionDigits: 1 })}${Input.Kind === 'latency' ? ' ms' : ' 次/秒'}`;
    const First = Input.Points[0];
    const Last = Input.Points.at(-1);
    const ShortWindow = First && Last && Last.Time - First.Time < 1000;
    const FormatSampleTime = (Value: number): string =>
        ShortWindow ? SubsecondTime.format(Value) : FormatTime(new Date(Value).toISOString());
    const PeakMemory = Input.Kind === 'memory'
        ? Math.max(1, ...Input.Points.flatMap(Point =>
            ChartLines.map(Line => Point[Line.Key]).filter(Value => Value !== null),
        ))
        : 1;
    const AxisScale = 1024 ** Math.min(4, Math.floor(Math.log2(PeakMemory) / 10));
    const Series = ChartLines.map(Line => ({
        Key: Line.Key,
        Label: Line.Label,
        Color: Line.Color,
        Value: (Point: ResourcePoint) => Point[Line.Key],
        Format,
        ...(Line.Dash ? { Dash: Line.Dash } : {}),
    }));
    return (
        <>
            <div className="resource-explorer__chart">
                <div className="resource-explorer__plot">
                    {Empty ? (
                        <p className="resource-explorer__plot-empty">{Empty}</p>
                    ) : (
                        <TimeChart
                            Points={Input.Points}
                            Series={Series}
                            AriaLabel={`资源采样：${Descriptions[Input.Kind]}`}
                            FormatTime={FormatSampleTime}
                            FormatAxisTime={Time => ShortWindow ? SubsecondAxisTime.format(Time) : FormatSampleTime(Time)}
                            FormatAxis={Format}
                            AxisScale={AxisScale}
                            AxisLabelWidth={76}
                            IntegerAxis={Input.Kind === 'latency'}
                            SelectedTime={Input.SelectedTime}
                            ShowEndpoints
                        />
                    )}
                </div>
                {Input.ReadablePoints.length > 0 && (
                    <SampleReadings
                        Points={Input.ReadablePoints}
                        SelectedTime={Input.SelectedTime}
                        OnSelectTime={Input.OnSelectTime}
                        Lines={ChartLines}
                        Format={Format}
                    />
                )}
            </div>
            <div className="resource-explorer__chart-footer">
                <p className="service-meta">{Descriptions[Input.Kind]}</p>
            </div>
        </>
    );
}

function SampleReadings(
    Input: Readonly<{
        Points: readonly ResourcePoint[];
        SelectedTime: number | null;
        OnSelectTime: (Time: number | null) => void;
        Lines: readonly ChartLine[];
        Format: (Value: number) => string;
    }>,
): ReactNode {
    const SelectedIndex = Input.Points.findIndex(Point => Point.Time === Input.SelectedTime);
    const Following = SelectedIndex < 0;
    const Index = Following ? Input.Points.length - 1 : SelectedIndex;
    const Point = Input.Points[Index];
    if (!Point) return null;
    const Time = SampleTime.format(Point.Time);
    const Readings = Input.Lines.map(Line => {
        const Value = Point[Line.Key];
        return { ...Line, Reading: Value === null ? '未采集' : Input.Format(Value) };
    });

    return (
        <div className="resource-explorer__sample" role="group" aria-label="采样点读数">
            <div className="resource-explorer__sample-controls">
                <div className="resource-explorer__sample-header">
                    <span>{Following ? '最新快照' : '已选快照'}</span>
                    <time dateTime={new Date(Point.Time).toISOString()}>{Time}</time>
                </div>
                {Input.Points.length > 1 && (
                    <div className="resource-explorer__sample-navigation">
                        <input
                            type="range"
                            min={0}
                            max={Input.Points.length - 1}
                            value={Index}
                            aria-label="采样点"
                            aria-valuetext={`${Time}，第 ${Index + 1} 个快照，共 ${Input.Points.length} 个。${Readings.map(
                                Line => `${Line.Label} ${Line.Reading}`,
                            ).join('，')}`}
                            onChange={Event => {
                                const Selected = Input.Points[Event.currentTarget.valueAsNumber];
                                if (Selected) Input.OnSelectTime(Selected.Time);
                            }}
                        />
                        <Button
                            size="sm"
                            variant="ghost"
                            aria-disabled={Following}
                            onClick={() => Input.OnSelectTime(null)}>
                            回到最新
                        </Button>
                    </div>
                )}
            </div>
            <dl className="resource-explorer__sample-values">
                {Readings.map(Line => (
                    <div key={Line.Key}>
                        <dt>
                            <svg width="18" height="8" viewBox="0 0 18 8" aria-hidden="true">
                                <line
                                    x1="0"
                                    x2="18"
                                    y1="4"
                                    y2="4"
                                    strokeWidth="2"
                                    stroke={Line.Color}
                                    strokeDasharray={Line.Dash}
                                />
                            </svg>
                            <span>{Line.Label}</span>
                        </dt>
                        <dd>{Line.Reading}</dd>
                    </div>
                ))}
            </dl>
        </div>
    );
}
