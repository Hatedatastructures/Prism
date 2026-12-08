import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, ChevronDown, Gauge, MemoryStick, ScanLine } from 'lucide-react';
import { NavLink } from 'react-router';
import { TimeChart } from '../../Components/TimeChart';
import { FormatBytes, FormatCount, FormatTime, MeasureValue } from '../../Components/Ui';
import { ReadResourceSample, AppendResourceSample } from '../Resources/ResHistory';
import type { ResourceHistory, ResourcePoint } from '../Resources/ResHistory';
import { WithTime } from '../TimeRange';
import { useAdminQuery, useAdminServices } from '../UseOps';

/** @brief 仅连接已核验实例的概览快照；页面离开后丢弃本地采样。 */
export function ResCharts(
    Input: Readonly<{ Params: URLSearchParams; Process: Readonly<{ Id: string; GenerationId: string }> }>,
): ReactNode {
    const Services = useAdminServices();
    const Query = useAdminQuery('overview-resource-sample', ReadResourceSample, { Scope: [Services.Mode] });
    const [History, SetHistory] = useState<ResourceHistory | null>(null);
    const Last = useRef<{ Scope: string; Time: number } | null>(null);
    const Gap = useRef(false);
    const Data = Query.data;
    const MatchesOverview =
        !!Data &&
        Data.Snapshot.Process.Id === Input.Process.Id &&
        Data.Snapshot.Process.GenerationId === Input.Process.GenerationId;
    const Scope =
        Data && MatchesOverview
            ? JSON.stringify([
                  Data.Identity.InstanceKey,
                  Data.Identity.Incarnation,
                  Data.Snapshot.Process.Id,
                  Data.Snapshot.Process.GenerationId,
              ])
            : null;
    useEffect(() => {
        if (Services.Mode !== 'demo') return;
        const Timer = window.setInterval(() => {
            void Query.refetch();
        }, 5000);
        return () => window.clearInterval(Timer);
    }, [Services.Mode, Query.refetch]);
    useEffect(() => {
        if (Query.error || !Data || !Scope) {
            Gap.current = true;
            return;
        }
        const Time = Date.parse(Data.Snapshot.SampledAt);
        if (!Number.isFinite(Time)) {
            Gap.current = true;
            return;
        }
        if (Last.current?.Scope === Scope && Last.current.Time === Time) return;
        Last.current = { Scope, Time };
        const HadGap = Gap.current;
        SetHistory(Previous => AppendResourceSample(Previous, Scope, Data.Snapshot, HadGap));
        Gap.current = false;
    }, [Data, Query.error, Scope]);
    const Current = History?.Scope === Scope ? History : null;
    const Snapshot = MatchesOverview ? Data?.Snapshot : undefined;
    const Latency = Snapshot?.Latency.RecognitionAdmission;
    const P95 = Latency?.Available && Latency.P95Ms !== null ? `${FormatCount(Latency.P95Ms)} ms` : '未采集';
    const Rss =
        Snapshot?.Memory.ProcessAvailable && Snapshot.Memory.ProcessRssBytes !== null
            ? FormatBytes(Snapshot.Memory.ProcessRssBytes)
            : '未采集';
    const SampleTime = Snapshot ? `采样 ${FormatTime(Snapshot.SampledAt)}` : '';
    const State =
        !MatchesOverview && Data
            ? '指标与资源快照的进程或代次不同，已隐藏这些指标'
            : Query.error
              ? Data
                  ? `读取失败，显示上次成功采样 · ${SampleTime}`
                  : '采样读取失败'
              : Query.isPending
                ? '正在读取采样'
                : `${SampleTime} · 本页采样 ${Current?.Samples.length ?? 0} 次`;
    return (
        <section className="overview-resource-rail" aria-label="资源趋势">
            <header className="overview-card-heading">
                <h2>
                    <ScanLine aria-hidden="true" />
                    资源采样
                </h2>
                <NavLink className="overview-link" to={WithTime('/resources', Input.Params)}>
                    资源分析
                    <ArrowRight aria-hidden="true" />
                </NavLink>
            </header>
            <TrendSection
                Title="延迟趋势"
                Value={P95}
                Detail={
                    Latency?.Available
                        ? `识别准入 P95 桶下界 · ${FormatCount(Latency.SampleCount)} 个累计样本`
                        : '识别准入暂无可用样本'
                }
                Points={Current?.Points ?? []}
                Samples={Current?.Samples.length ?? 0}
                Kind="latency"
            />
            <TrendSection
                Title="进程 RSS"
                Value={Rss}
                Detail="当前进程驻留内存"
                Points={Current?.Points ?? []}
                Samples={Current?.Samples.length ?? 0}
                Kind="memory"
            />
            <p
                className="overview-card-footer"
                role={Query.error || (!MatchesOverview && Data) ? 'status' : undefined}>
                {State}
            </p>
        </section>
    );
}

function TrendSection(
    Input: Readonly<{
        Title: string;
        Value: string;
        Detail: string;
        Points: readonly ResourcePoint[];
        Samples: number;
        Kind: 'latency' | 'memory';
    }>,
): ReactNode {
    const [Expanded, SetExpanded] = useState(false);
    const IsLatency = Input.Kind === 'latency';
    const Format = (Value: number): string =>
        IsLatency
            ? `${Value.toLocaleString('zh-CN', { maximumFractionDigits: 1 })} ms`
            : FormatBytes(Math.round(Value));
    const Series = IsLatency
        ? [
              {
                  Key: 'p50',
                  Label: '识别 P50',
                  Color: 'var(--plot-line-soft)',
                  Dash: '5 3',
                  Value: (Point: ResourcePoint) => Point.P50Ms,
                  Format,
              },
              {
                  Key: 'p95',
                  Label: '识别 P95',
                  Color: 'var(--plot-line)',
                  Value: (Point: ResourcePoint) => Point.P95Ms,
                  Format,
              },
              {
                  Key: 'p99',
                  Label: '识别 P99',
                  Color: 'var(--chart-down)',
                  Dash: '2 3',
                  Value: (Point: ResourcePoint) => Point.P99Ms,
                  Format,
              },
          ]
        : [
              {
                  Key: 'rss',
                  Label: '进程 RSS',
                  Color: 'var(--plot-line)',
                  Value: (Point: ResourcePoint) => Point.RssBytes,
                  Format,
              },
          ];
    const HasValues = Input.Points.some(Point => Series.some(Line => Line.Value(Point) !== null));
    const CanPlot = Input.Samples >= 2 && HasValues;
    const PlotId = `overview-${Input.Kind}-trend`;
    return (
        <section className="overview-resource-section" aria-label={`${Input.Title}摘要`}>
            <header className="overview-resource-title">
                <h3>
                    {IsLatency ? <Gauge aria-hidden="true" /> : <MemoryStick aria-hidden="true" />}
                    {Input.Title}
                </h3>
                <p className="overview-resource-value">
                    <MeasureValue Value={Input.Value} />
                </p>
            </header>
            <p className="overview-resource-detail">{Input.Detail}</p>
            {IsLatency && (
                <p className="overview-resource-detail">Worker 延迟：未采集 · 内存分配延迟：未采集</p>
            )}
            {CanPlot ? (
                <>
                    <button
                        type="button"
                        aria-label={`${Expanded ? '收起' : '展开'}${Input.Title}图表`}
                        className="overview-link overview-disclosure"
                        aria-expanded={Expanded}
                        aria-controls={PlotId}
                        onClick={() => SetExpanded(Value => !Value)}>
                        {Expanded ? '收起趋势' : '展开趋势'}
                        <ChevronDown aria-hidden="true" />
                    </button>
                    <div id={PlotId} className="overview-trend-content min-w-0" hidden={!Expanded}>
                        {IsLatency && (
                            <div className="mb-1 flex flex-wrap gap-x-2 gap-y-1 text-xs leading-4 text-muted-foreground">
                                <span>识别 P50 · 虚线</span>
                                <span>识别 P95 · 实线</span>
                                <span>识别 P99 · 点线</span>
                            </div>
                        )}
                        <div className="h-32 min-w-0">
                            <TimeChart
                                Points={Input.Points}
                                Series={Series}
                                AriaLabel={
                                    IsLatency ? '识别准入累计分位数桶下界，单位毫秒' : '进程驻留内存趋势'
                                }
                                FormatTime={Value => FormatTime(new Date(Value).toISOString())}
                                FormatAxis={Format}
                            />
                        </div>
                    </div>
                </>
            ) : (
                <p className="overview-resource-detail">
                    {!HasValues && Input.Samples >= 2 ? '当前没有可绘制的数据' : '等待连续采样后显示趋势'}
                </p>
            )}
        </section>
    );
}
