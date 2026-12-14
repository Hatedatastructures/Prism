import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, ChevronDown } from 'lucide-react';
import { NavLink } from 'react-router';
import { LatencyLines, TimeChart } from '../../Components/TimeChart';
import { FormatBytes, FormatCount, FormatTime, MeasureValue } from '../../Components/Ui';
import { AppendResourceSample, SumTrackedPmr } from '../Resources/ResHistory';
import { DecideBytePoolUsage } from '../Resources/ResAvail';
import type { ResourceHistory, ResourcePoint } from '../Resources/ResHistory';
import { WithTime } from '../TimeRange';
import type { MonitorSample } from './Monitor';

/** @brief 仅连接已核验实例的概览快照；页面离开后丢弃本地采样。 */
export function ResCharts(
    Input: Readonly<{
        Params: URLSearchParams;
        Process: Readonly<{ Id: string; GenerationId: string }>;
        Sample: MonitorSample | undefined;
        Error: Error | null;
        Pending: boolean;
    }>,
): ReactNode {
    const [History, SetHistory] = useState<ResourceHistory | null>(null);
    const Last = useRef<{ Scope: string; Time: number } | null>(null);
    const Gap = useRef(false);
    const Data = Input.Sample?.Resource.Data;
    const MatchesOverview =
        !!Data &&
        Data.Process.Id === Input.Process.Id &&
        Data.Process.GenerationId === Input.Process.GenerationId;
    const Scope =
        Data && MatchesOverview && Input.Sample
            ? JSON.stringify([
                  Input.Sample.Identity.InstanceKey,
                  Input.Sample.Identity.Incarnation,
                  Data.Process.Id,
                  Data.Process.GenerationId,
              ])
            : null;
    useEffect(() => {
        if (Input.Error || !Data || !Scope) {
            Gap.current = true;
            return;
        }
        const Time = Date.parse(Data.SampledAt);
        if (!Number.isFinite(Time)) {
            Gap.current = true;
            return;
        }
        if (Last.current?.Scope === Scope && Last.current.Time === Time) return;
        Last.current = { Scope, Time };
        const HadGap = Gap.current;
        SetHistory(Previous => AppendResourceSample(Previous, Scope, Data, HadGap));
        Gap.current = false;
    }, [Data, Input.Error, Scope]);
    const Current = History?.Scope === Scope ? History : null;
    const Snapshot = MatchesOverview ? Data : undefined;
    const Latency = Snapshot?.Latency.RecognitionAdmission;
    const P99 = Latency?.Available && BigInt(Latency.SampleCount) > 0n && Latency.P99Ms !== null
        ? `${FormatCount(Latency.P99Ms)} ms` : '未采集';
    const Pool = Snapshot?.Memory.BytePool;
    const Usage = Pool ? DecideBytePoolUsage(Pool.Available, Pool.UsedBytes, Pool.CapacityBytes) : null;
    const TotalPmr = Snapshot ? SumTrackedPmr(Snapshot.Memory) : null;
    const Rss =
        Snapshot?.Memory.ProcessAvailable && Snapshot.Memory.ProcessRssBytes !== null
            ? FormatBytes(Snapshot.Memory.ProcessRssBytes)
            : '未采集';
    const SampleTime = Snapshot ? `采样 ${FormatTime(Snapshot.SampledAt)}` : '';
    const State =
        !MatchesOverview && Data
            ? '指标与资源快照的进程或代次不同，已隐藏这些指标'
            : Input.Error
              ? Data
                  ? `读取失败，显示上次成功采样 · ${SampleTime}`
                  : '采样读取失败'
              : Input.Pending
                ? '正在读取采样'
                : `${SampleTime} · 本页采样 ${Current?.Samples.length ?? 0} 次`;
    return (
        <section className="overview-resource-rail prism-panel" aria-label="资源趋势">
            <header className="overview-heading">
                <h2>资源采样</h2>
                <NavLink className="overview-link" to={WithTime('/resources', Input.Params)}>
                    资源分析
                    <ArrowRight aria-hidden="true" />
                </NavLink>
            </header>
            <TrendSection
                Title="延迟趋势"
                Value={P99}
                Detail={
                    Latency?.Available && BigInt(Latency.SampleCount) > 0n
                        ? `识别准入 P99 桶下界 · ${FormatCount(Latency.SampleCount)} 样本`
                        : '暂无样本'
                }
                Points={Current?.Points ?? []}
                Samples={Current?.Samples.length ?? 0}
                Kind="latency"
            />
            <TrendSection
                Title="进程 RSS"
                Value={Rss}
                Detail={Snapshot?.Memory.ProcessAvailable && Snapshot.Memory.ProcessPeakRssBytes !== null
                    ? `峰值 ${FormatBytes(Snapshot.Memory.ProcessPeakRssBytes)}` : '当前驻留内存'}
                Points={Current?.Points ?? []}
                Samples={Current?.Samples.length ?? 0}
                Kind="memory"
            />
            {TotalPmr && (
                <div className="overview-resource-section">
                    <dl className="overview-resource-title">
                        <dt>PMR 分配</dt>
                        <dd className="overview-resource-value">
                            <MeasureValue Value={FormatBytes(TotalPmr.CurrentBytes.toString())} />
                        </dd>
                    </dl>
                    <p className="overview-resource-detail">
                        累计 {FormatCount(TotalPmr.AllocationCount.toString())} 次 · 峰值 {FormatBytes(TotalPmr.PeakBytes.toString())}
                    </p>
                </div>
            )}
            {Pool?.Available && Usage && (
                <div className="overview-resource-section">
                    <dl className="overview-resource-title">
                        <dt>字节池占用</dt>
                        <dd className="overview-resource-value">
                            {Usage.Value !== null ? `${Usage.Value.toFixed(1)}%` : '—'}
                        </dd>
                    </dl>
                    {Usage.Value !== null && <div className="overview-pool-meter" aria-hidden="true">
                        <span style={{ width: `${Math.min(100, Usage.Value)}%` }} />
                    </div>}
                    <p className="overview-resource-detail">
                        {Usage.State === 'zero-capacity' ? '容量为 0，无法计算占用率'
                            : Usage.Value === null ? '用量或容量无法核对'
                            : `${FormatBytes(Pool.UsedBytes)} / ${FormatBytes(Pool.CapacityBytes)}`}
                        {Pool.AvailableBlocks !== null && ` · 可用 ${FormatCount(Pool.AvailableBlocks)} 块`}
                    </p>
                </div>
            )}
            <p
                className="overview-footnote"
                role={Input.Error || (!MatchesOverview && Data) ? 'status' : undefined}>
                {State}
                {Snapshot && Snapshot.Latency.Stages.length === 0 && (
                    <span className="block">本次快照 · Worker 延迟：未采集 · 内存分配延迟：未采集</span>
                )}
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
        ? LatencyLines.map(Line => ({
              ...Line,
              Label: `识别 ${Line.Label}`,
              Value: (Point: ResourcePoint) => Point[`${Line.Key}Ms`],
              Format,
          }))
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
                <h3>{Input.Title}</h3>
                <p className="overview-resource-value">
                    <MeasureValue Value={Input.Value} />
                </p>
            </header>
            <p className="overview-resource-detail">{Input.Detail}</p>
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
