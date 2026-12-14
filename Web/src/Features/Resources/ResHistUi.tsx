import { useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ChartNoAxesCombined } from 'lucide-react';
import { Button } from '@/Components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { LatencyLines, TimeChart } from '../../Components/TimeChart';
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
        { Key: 'PmrBytes', Label: 'PMR 总请求量', Color: 'var(--plot-line-soft)', Dash: '6 4' },
        { Key: 'PoolBytes', Label: 'BytePool 占用', Color: 'var(--plot-line-faint)', Dash: '2 4' },
    ],
    pmr: [
        { Key: 'PmrAllocateRate', Label: '分配', Color: 'var(--plot-line)' },
        { Key: 'PmrReleaseRate', Label: '释放', Color: 'var(--plot-line-soft)', Dash: '6 4' },
    ],
    pool: [
        { Key: 'PoolAllocateRate', Label: '租约', Color: 'var(--plot-line)' },
        { Key: 'PoolReleaseRate', Label: '归还', Color: 'var(--plot-line-soft)', Dash: '6 4' },
    ],
    latency: LatencyLines.map(Line => ({ ...Line, Key: `${Line.Key}Ms` as const })),
};
const Descriptions: Record<ChartKind, string> = {
    memory: '三个值覆盖范围不同，不能相加；PMR 是请求字节，BytePool 是整块预约量。',
    pmr: '相邻快照的成功分配和释放次数分别按实际间隔折算。',
    pool: 'BytePool 每秒块租约与归还速率。',
    latency: '识别准入的累计分位桶下界，单位为向下取整的整数毫秒；不是内存分配耗时。',
};

const PmrScopes = ['进程', '工作线程', '合计'] as const;
type PmrScope = (typeof PmrScopes)[number];
const PmrLines: Record<PmrScope, readonly ChartLine[]> = {
    进程: [{ ...Lines.pmr[0]!, Key: 'ProcessAllocateRate' }, { ...Lines.pmr[1]!, Key: 'ProcessReleaseRate' }],
    工作线程: [{ ...Lines.pmr[0]!, Key: 'WorkerAllocateRate' }, { ...Lines.pmr[1]!, Key: 'WorkerReleaseRate' }],
    合计: Lines.pmr,
};

function ScopedLines(Kind: ChartKind, Scope: PmrScope): readonly ChartLine[] {
    if (Kind === 'pmr') return PmrLines[Scope];
    if (Kind !== 'memory' || Scope === '合计') return Lines[Kind];
    const Key = Scope === '进程' ? 'ProcessPmrBytes' : 'WorkerPmrBytes';
    return Lines.memory.map(Line =>
        Line.Key === 'PmrBytes' ? { ...Line, Key, Label: `${Scope} PMR 请求量` } : Line);
}

export function ResHistUi(
    Input: Readonly<{ Snapshot: OverviewSnapshot; Bootstrap: BootstrapSnapshot; Failed: boolean }>,
): ReactNode {
    const [History, SetHistory] = useState<ResourceHistory | null>(null);
    const [Kind, SetKind] = useState<ChartKind>('memory');
    const [PmrScope, SetPmrScope] = useState<PmrScope>('进程');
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
                            PmrScope={PmrScope}
                            OnScope={SetPmrScope}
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
        PmrScope: PmrScope;
        OnScope: (Scope: PmrScope) => void;
        Samples: number;
        Scoped: boolean;
        ReadablePoints: readonly ResourcePoint[];
        SelectedTime: number | null;
        OnSelectTime: (Time: number | null) => void;
    }>,
): ReactNode {
    const Scope = Input.PmrScope;
    const ChartLines = ScopedLines(Input.Kind, Scope);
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
    const FirstReading = Input.Samples === 1 && HasValues && Input.Scoped && Input.Kind === 'memory';
    const Series = ChartLines.map((Line, Index) => ({
        Key: Line.Key,
        Label: Line.Label,
        Color: Line.Color,
        Area: Input.Kind === 'latency' ? Line.Key === 'P95Ms' : Index === 0,
        Value: (Point: ResourcePoint) => Point[Line.Key],
        Format,
        ...(Line.Dash ? { Dash: Line.Dash } : {}),
    }));
    return (
        <>
            {(Input.Kind === 'pmr' || Input.Kind === 'memory') && (
                <div className="flex flex-wrap items-center gap-3 py-2">
                    <span className="service-meta">PMR 范围</span>
                    <div className="prism-options" role="group" aria-label="PMR 分配器范围">
                        {PmrScopes.map(Value => <button type="button" key={Value} onClick={() => Input.OnScope(Value)}
                            aria-pressed={Value === Scope}>{Value}</button>)}
                    </div>
                </div>
            )}
            <div className="resource-explorer__chart" data-snapshot={FirstReading}>
                <div className="resource-explorer__plot">
                    {Empty ? (
                        <p className="resource-explorer__plot-empty">
                            <ChartNoAxesCombined size={18} strokeWidth={1.7} aria-hidden="true" />
                            {Empty}
                        </p>
                    ) : (
                        <TimeChart
                            Points={Input.Points}
                            Series={Series}
                            AriaLabel={`资源采样：${Descriptions[Input.Kind]}${Input.Kind === 'pmr' ? Scope : ''}`}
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
                        Compare={FirstReading}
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
        Compare: boolean;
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
        return { ...Line, Value, Reading: Value === null ? '未采集' : Input.Format(Value) };
    });
    const Maximum = Math.max(1, ...Readings.map(Line => Line.Value ?? 0));

    return (
        <div className="resource-explorer__sample" role="group" aria-label="采样点读数">
            <div className="resource-explorer__sample-controls">
                <div className="resource-explorer__sample-header">
                    <span>{Following ? '最新快照' : '已选快照'}</span>
                    {Input.Compare && <span>条长按本次最大读数缩放</span>}
                    <time dateTime={new Date(Point.Time).toISOString()}>{Time}</time>
                </div>
                {Input.Points.length > 1 && (
                    <div className="resource-explorer__sample-navigation">
                        <input
                            className="prism-sample-slider" type="range"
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
                        {Input.Compare && Line.Value !== null && (
                            <dd className="resource-snapshot-bar" aria-hidden="true">
                                <i style={{ background: Line.Color, width: `${Line.Value / Maximum * 100}%` }} />
                            </dd>
                        )}
                    </div>
                ))}
            </dl>
        </div>
    );
}
