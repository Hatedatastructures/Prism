import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, Gauge, MemoryStick } from 'lucide-react';
import { NavLink } from 'react-router';
import { TimeSeriesChart } from '../../Components/TimeSeriesChart';
import { FormatBytes, FormatCount, FormatTime } from '../../Components/Ui';
import { ReadResourceSample, AppendResourceSample } from '../Resources/ResourceHistory';
import type { ResourceHistory, ResourcePoint } from '../Resources/ResourceHistory';
import { WithTime } from '../TimeRange';
import { useAdminQuery, useAdminServices } from '../UseOperations';

/** @brief 仅连接已核验实例的概览快照；页面离开后丢弃本地采样。 */
export function OverviewResourceCharts(Input: Readonly<{ Params: URLSearchParams; Process: Readonly<{ Id: string; GenerationId: string }> }>): ReactNode {
    const Services = useAdminServices();
    const Query = useAdminQuery('overview-resource-sample', ReadResourceSample, { Scope: [Services.Mode] });
    const [History, SetHistory] = useState<ResourceHistory | null>(null);
    const Last = useRef<{ Scope: string; Time: number } | null>(null);
    const Gap = useRef(false);
    const Data = Query.data;
    const MatchesOverview = !!Data && Data.Snapshot.Process.Id === Input.Process.Id && Data.Snapshot.Process.GenerationId === Input.Process.GenerationId;
    const Scope = Data && MatchesOverview ? JSON.stringify([Data.Identity.InstanceKey, Data.Identity.Incarnation, Data.Snapshot.Process.Id, Data.Snapshot.Process.GenerationId]) : null;
    useEffect(() => {
        if (Services.Mode !== 'demo') return;
        const Timer = window.setInterval(() => { void Query.refetch(); }, 5000);
        return () => window.clearInterval(Timer);
    }, [Services.Mode, Query.refetch]);
    useEffect(() => {
        if (Query.error || !Data || !Scope) { Gap.current = true; return; }
        const Time = Date.parse(Data.Snapshot.SampledAt);
        if (!Number.isFinite(Time)) { Gap.current = true; return; }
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
    const Rss = Snapshot?.Memory.ProcessAvailable && Snapshot.Memory.ProcessRssBytes !== null ? FormatBytes(Snapshot.Memory.ProcessRssBytes) : '未采集';
    const SampleTime = Snapshot ? `采样 ${FormatTime(Snapshot.SampledAt)}` : '';
    const State = !MatchesOverview && Data ? '指标与资源快照的进程或代次不同，已隐藏这些指标' : Query.error ? Data ? `读取失败，显示上次成功采样 · ${SampleTime}` : '采样读取失败' : Query.isPending ? '正在读取采样' : `${SampleTime} · 本页采样 ${Current?.Samples.length ?? 0} 次`;
    return <section className="overview-resource-rail" aria-label="资源趋势">
        <div className="overview-resource-heading"><span className="overview-eyebrow">资源采样</span><span>本页连续快照</span></div>
        <TrendSection Title="延迟趋势" Value={P95} Detail={Latency?.Available ? `识别准入 P95 桶下界 · ${FormatCount(Latency.SampleCount)} 个累计样本` : '识别准入暂无可用样本'}
            Points={Current?.Points ?? []} Samples={Current?.Samples.length ?? 0} Kind="latency" Params={Input.Params} />
        <TrendSection Title="进程 RSS" Value={Rss} Detail="当前进程驻留内存" Points={Current?.Points ?? []}
            Samples={Current?.Samples.length ?? 0} Kind="memory" Params={Input.Params} />
        <p className="overview-resource-scope" role={Query.error || !MatchesOverview && Data ? 'status' : undefined}>{State} · 断线不连接</p>
    </section>;
}

function TrendSection(Input: Readonly<{ Title: string; Value: string; Detail: string; Points: readonly ResourcePoint[]; Samples: number; Kind: 'latency' | 'memory'; Params: URLSearchParams }>): ReactNode {
    const [Expanded, SetExpanded] = useState(false);
    const IsLatency = Input.Kind === 'latency';
    const Format = (Value: number): string => IsLatency ? `${Value.toLocaleString('zh-CN', { maximumFractionDigits: 1 })} ms` : FormatBytes(Math.round(Value));
    const Series = IsLatency ? [
        { Key: 'p50', Label: '识别 P50', Color: 'var(--chart-up)', Dash: '5 3', Value: (Point: ResourcePoint) => Point.P50Ms, Format },
        { Key: 'p95', Label: '识别 P95', Color: 'var(--plot-line)', Value: (Point: ResourcePoint) => Point.P95Ms, Format },
        { Key: 'p99', Label: '识别 P99', Color: 'var(--chart-down)', Dash: '2 3', Value: (Point: ResourcePoint) => Point.P99Ms, Format },
    ] : [{ Key: 'rss', Label: '进程 RSS', Color: 'var(--plot-line)', Value: (Point: ResourcePoint) => Point.RssBytes, Format }];
    const HasValues = Input.Points.some(Point => Series.some(Line => Line.Value(Point) !== null));
    const CanPlot = Input.Samples >= 2 && HasValues;
    const PlotId = `overview-${Input.Kind}-trend`;
    return <section className="overview-resource-section" aria-label={`${Input.Title}摘要`}>
        <header><div className="overview-resource-title"><h2>{IsLatency ? <Gauge aria-hidden="true" /> : <MemoryStick aria-hidden="true" />}{Input.Title}</h2><NavLink className="overview-resource-link" aria-label={`查看${Input.Title}资源详情`} to={WithTime('/resources', Input.Params)}><ArrowRight aria-hidden="true" /></NavLink></div>
            <div className="overview-resource-reading"><p className="overview-resource-value">{Input.Value}</p><p className="overview-resource-detail">{Input.Detail}</p></div>
        </header>
        <div className="mt-2 min-w-0">
            {CanPlot ? <><button type="button" aria-label={`${Expanded ? '收起' : '展开'}${Input.Title}图表`} className="rounded-sm text-xs font-medium text-primary underline underline-offset-4 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring" aria-expanded={Expanded} aria-controls={PlotId} onClick={() => SetExpanded(Value => !Value)}>{Expanded ? '收起趋势' : '展开趋势'}</button>
                <div id={PlotId} className={Expanded ? 'mt-2 min-w-0' : 'hidden min-w-0'}>{IsLatency && <div className="mb-1 flex flex-wrap gap-x-2 gap-y-1 text-xs leading-4 text-muted-foreground"><span>识别 P50 · 虚线</span><span>识别 P95 · 实线</span><span>识别 P99 · 点线</span></div>}
                    <div className="h-32 min-w-0"><TimeSeriesChart Points={Input.Points} Series={Series} AriaLabel={`${Input.Title}趋势，${IsLatency ? '识别准入累计分位数桶下界，单位毫秒' : '进程驻留内存'}`} FormatTime={Value => FormatTime(new Date(Value).toISOString())} FormatAxis={Format} /></div>
                </div></> : <p className="text-xs leading-5 text-muted-foreground">{!HasValues && Input.Samples >= 2 ? '当前没有可绘制的数据' : '等待连续采样后显示趋势'}</p>}
            {IsLatency && <p className="mt-1 text-xs leading-4 text-muted-foreground">Worker 延迟：未采集 · 内存分配延迟：未采集</p>}
        </div>
    </section>;
}
