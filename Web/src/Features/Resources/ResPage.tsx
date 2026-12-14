/** @file 按采样范围、内存与观测质量组织资源分析。 */
import { useEffect } from 'react';
import type { ReactNode } from 'react';
import { Boxes, HardDrive, MemoryStick, RefreshCw } from 'lucide-react';
import { NavLink } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Progress } from '@/Components/ui/progress';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { EmptyState, FormatCount, FormatTime, MeasureValue, WorkspacePage, QueryState } from '../../Components/Ui';
import type { OverviewSnapshot, UInt64Value } from '../../Services/DataSource';
import { useAdminQuery, useAdminServices } from '../UseOps';
import { WorkerTargetPath } from '../Workers/WorkerId';
import {
    AvailableBytes as Bytes,
    AvailableCount as Count,
    DecideBytePoolUsage,
} from './ResAvail';
import { ResHistUi } from './ResHistUi';
import { ReadResourceSample, SumTrackedPmr } from './ResHistory';
import { MetricView } from './MetricView';

export default function ResPage(): ReactNode {
    const Services = useAdminServices();
    const Query = useAdminQuery('resource-sample', ReadResourceSample, { Scope: [Services.Mode] });
    useEffect(() => {
        const Interval = Services.Mode === 'demo' ? 5000 : 2000;
        const Timer = window.setInterval(() => {
            if (document.visibilityState === 'visible') {
                void Query.refetch();
            }
        }, Interval);
        return () => window.clearInterval(Timer);
    }, [Services.Mode, Query.refetch]);
    const Sample = Query.data;
    const Refresh = (): void => {
        void Query.refetch();
    };
    return (
        <WorkspacePage
            ClassName="service-workspace resource-workspace"
            Title="资源分析"
            Actions={
                <Button variant="outline" disabled={Query.isFetching} aria-busy={Query.isFetching} onClick={Refresh}>
                    <RefreshCw
                        className={Query.isFetching ? 'animate-spin motion-reduce:animate-none' : ''}
                        aria-hidden="true"
                    />
                    刷新快照
                </Button>
            }>
            <QueryState
                Pending={Query.isPending}
                Error={Query.error}
                Label="资源快照"
                HasData={Query.data !== undefined}
                Retry={Refresh}
                Retrying={Query.isFetching}
                Children={
                    Sample ? (
                        <div className="resource-explorer prism-spread">
                            <div className="resource-console">
                                <section className="prism-panel" aria-label="资源摘要">
                                    <SnapshotReadings Snapshot={Sample.Snapshot} />
                                </section>
                                <section className="prism-panel" aria-label="资源趋势">
                                    <ResHistUi
                                        Snapshot={Sample.Snapshot}
                                        Bootstrap={Sample.Identity}
                                        Failed={!!Query.error}
                                    />
                                </section>
                            </div>
                            <section id="resource-diagnostics" tabIndex={-1} className="prism-panel" aria-label="资源诊断">
                                <div className="resource-explorer__diagnostic-summary">
                                    <LatencySnapshot Snapshot={Sample.Snapshot} />
                                    <BytePoolCapacity Pool={Sample.Snapshot.Memory.BytePool} />
                                    <ObservationQuality Snapshot={Sample.Snapshot} />
                                </div>
                                <details className="resource-explorer__detail">
                                    <summary>
                                        <span>
                                            诊断明细
                                            <span className="service-meta">观测计数与近期识别样本</span>
                                        </span>
                                    </summary>
                                    <div className="resource-explorer__detail-body">
                                        <MetricView Snapshot={Sample.Snapshot} Identity={Sample.Identity} />
                                    </div>
                                </details>
                            </section>
                            <div className="resource-explorer__allocations">
                                <WorkerAllocations Snapshot={Sample.Snapshot} />
                            </div>
                        </div>
                    ) : null
                }
            />
        </WorkspacePage>
    );
}

function SnapshotReadings(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const { Snapshot } = Input;
    const { Memory } = Snapshot;
    const TotalPmr = SumTrackedPmr(Memory);
    return (
        <div className="resource-explorer__snapshot">
            <header className="resource-explorer__snapshot-head">
                <h2>资源快照</h2>
                <div role="group" aria-label="资源快照采样范围" className="resource-snapshot-meta">
                    <span>
                        采样于 <strong>{FormatTime(Snapshot.SampledAt, true)}</strong>
                    </span>
                    <span>采样间隔 {FormatCount(Snapshot.SampleIntervalMs)} ms</span>
                    <span>
                        Process <code>{Snapshot.Process.Id}</code> · G{Snapshot.Process.GenerationId}
                    </span>
                </div>
            </header>
            <dl className="resource-explorer__readings">
                <ResourceReading
                    Icon={<MemoryStick />}
                    Label="进程 RSS"
                    Value={Bytes(Memory.ProcessAvailable, Memory.ProcessRssBytes)}
                    Detail={`峰值 ${Bytes(Memory.ProcessAvailable, Memory.ProcessPeakRssBytes)}`}
                />
                <ResourceReading
                    Icon={<Boxes />}
                    Label="PMR 总请求量"
                    Value={TotalPmr ? Bytes(true, TotalPmr.CurrentBytes.toString()) : '未采集'}
                    Detail={
                        TotalPmr
                            ? `累计 ${FormatCount(TotalPmr.AllocationCount.toString())} 次分配 · ${TotalPmr.WorkerCount} 线程`
                            : '未采集'
                    }
                />
                <ResourceReading
                    Icon={<HardDrive />}
                    Label="BytePool 使用"
                    Value={Bytes(Memory.BytePool.Available, Memory.BytePool.UsedBytes)}
                    Detail={`容量 ${Bytes(Memory.BytePool.Available, Memory.BytePool.CapacityBytes)}`}
                />
            </dl>
        </div>
    );
}

function ObservationQuality(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const { Observations } = Input.Snapshot;
    return (
        <section className="resource-explorer__diagnostic" aria-labelledby="resource-quality-title">
            <h2 id="resource-quality-title">观测质量</h2>
            <Facts
                ClassName="resource-explorer__quality-counts"
                Items={[
                    ['累计丢弃', FormatCount(Observations.Dropped)],
                    ['聚合失败', FormatCount(Observations.AggregationFailures)],
                    ['已入队', FormatCount(Observations.Accepted)],
                    ['已消费', FormatCount(Observations.Consumed)],
                ]}
            />
        </section>
    );
}

function BytePoolCapacity(Input: Readonly<{ Pool: OverviewSnapshot['Memory']['BytePool'] }>): ReactNode {
    const { Pool } = Input;
    return (
        <section id="resource-pool" tabIndex={-1} className="resource-explorer__diagnostic" aria-labelledby="resource-pool-title">
            <h2 id="resource-pool-title">BytePool 容量</h2>
            <PoolUsage Available={Pool.Available} Used={Pool.UsedBytes} Capacity={Pool.CapacityBytes} />
            <Facts
                ClassName="resource-facts"
                Items={[
                    ['峰值 / 单块', `${Bytes(Pool.Available, Pool.PeakUsedBytes)} / ${Bytes(Pool.Available, Pool.BlockSize)}`],
                    ['可用块', Count(Pool.Available, Pool.AvailableBlocks)],
                    [
                        '分配 / 释放',
                        `${Count(Pool.Available, Pool.AllocationCount)} / ${Count(Pool.Available, Pool.ReleaseCount)}`,
                    ],
                ]}
            />
        </section>
    );
}

function ResourceReading(Input: Readonly<{ Icon: ReactNode; Label: string; Value: string; Detail: string }>): ReactNode {
    return (
        <div className="resource-explorer__reading">
            <dt><span className="service-symbol" aria-hidden="true">{Input.Icon}</span>{Input.Label}</dt>
            <dd><MeasureValue Value={Input.Value} /></dd>
            <dd className="service-meta">{Input.Detail}</dd>
        </div>
    );
}

function WorkerAllocations(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const Snapshot = Input.Snapshot,
        Memory = Snapshot.Memory;
    const WorkerPath = (Id: string): string =>
        WorkerTargetPath('workers', {
            Id,
            ProcessId: Snapshot.Process.Id,
            GenerationId: Snapshot.Process.GenerationId,
        });
    const ActiveAllocs = (Available: boolean, Alloc: UInt64Value | null, Release: UInt64Value | null): string => {
        if (!Available || Alloc === null || Release === null) return '未采集';
        const Diff = BigInt(Alloc) - BigInt(Release);
        return FormatCount((Diff > 0n ? Diff : 0n).toString());
    };
    const Process = Memory.Allocations;
    return (
        <section id="resource-allocation" tabIndex={-1} className="prism-panel resource-allocations" aria-label="Worker 受追踪分配">
            <header className="service-panel-head">
                <h2>PMR 分配明细</h2>
                <p className="service-meta">进程与 {Memory.WorkerAllocations.length} 个工作线程</p>
            </header>
            <details className="resource-pmr-scope">
                <summary>Process PMR 调用与统计范围</summary>
                <Facts ClassName="resource-facts" Items={[
                    ['当前请求量', Bytes(Process.Available, Process.CurrentBytes)],
                    ['峰值请求量', Bytes(Process.Available, Process.PeakBytes)],
                    ['成功分配次数', Count(Process.Available, Process.AllocationCount)],
                    ['释放次数', Count(Process.Available, Process.ReleaseCount)],
                    ['活跃块', ActiveAllocs(Process.Available, Process.AllocationCount, Process.ReleaseCount)],
                ]} />
                <p className="service-meta">{Process.Coverage || '未提供统计范围'}</p>
            </details>
            <div className="service-records-body">
                <div className="hidden md:block">
                    <Table
                        aria-label="Worker 受追踪分配表"
                        ScrollLabel="Worker 受追踪分配表"
                        className="service-table resource-allocation-table">
                        <TableHeader>
                            <TableRow>
                                <TableHead>Worker</TableHead>
                                <TableHead className="service-number">当前请求量</TableHead>
                                <TableHead className="service-number">峰值请求量</TableHead>
                                <TableHead className="service-number service-column-start">成功分配次数</TableHead>
                                <TableHead className="service-number">释放次数</TableHead>
                                <TableHead>统计范围</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {Memory.WorkerAllocations.map(Row => (
                                <TableRow key={Row.WorkerId}>
                                    <TableCell>
                                        <NavLink className="service-row-title" to={WorkerPath(Row.WorkerId)}>
                                            {Row.WorkerId}
                                        </NavLink>
                                    </TableCell>
                                    <TableCell className="service-number">
                                        {Bytes(Row.Allocation.Available, Row.Allocation.CurrentBytes)}
                                    </TableCell>
                                    <TableCell className="service-number">
                                        {Bytes(Row.Allocation.Available, Row.Allocation.PeakBytes)}
                                    </TableCell>
                                    <TableCell className="service-number service-column-start">
                                        {Count(Row.Allocation.Available, Row.Allocation.AllocationCount)}
                                    </TableCell>
                                    <TableCell className="service-number">
                                        {Count(Row.Allocation.Available, Row.Allocation.ReleaseCount)}
                                    </TableCell>
                                    <TableCell className="resource-coverage">
                                        <details>
                                            <summary>范围</summary>
                                            <p>{Row.Allocation.Coverage || '未提供统计范围'}</p>
                                            <p>活跃块 {ActiveAllocs(Row.Allocation.Available, Row.Allocation.AllocationCount,
                                                Row.Allocation.ReleaseCount)}</p>
                                        </details>
                                    </TableCell>
                                </TableRow>
                            ))}
                        </TableBody>
                    </Table>
                </div>
                {Memory.WorkerAllocations.length === 0 ? (
                    <EmptyState Title="没有 Worker 分配记录" Detail="当前快照未返回 Worker 分配器数据。" />
                ) : (
                    <ul className="service-mobile-records md:hidden" aria-label="Worker 分配记录">
                        {Memory.WorkerAllocations.map(Row => (
                            <li key={Row.WorkerId}>
                                <NavLink className="service-row-title resource-worker-link" to={WorkerPath(Row.WorkerId)}>
                                    {Row.WorkerId}
                                </NavLink>
                                <dl className="service-record-facts">
                                    <AllocationFact Label="当前请求量" Value={Bytes(Row.Allocation.Available, Row.Allocation.CurrentBytes)} />
                                    <AllocationFact Label="峰值请求量" Value={Bytes(Row.Allocation.Available, Row.Allocation.PeakBytes)} />
                                </dl>
                                <details className="resource-coverage">
                                    <summary>调用次数与范围</summary>
                                    <dl className="service-record-facts">
                                        <AllocationFact Label="成功分配次数" Value={Count(Row.Allocation.Available, Row.Allocation.AllocationCount)} />
                                        <AllocationFact Label="释放次数" Value={Count(Row.Allocation.Available, Row.Allocation.ReleaseCount)} />
                                        <AllocationFact Label="活跃块" Value={ActiveAllocs(Row.Allocation.Available,
                                            Row.Allocation.AllocationCount, Row.Allocation.ReleaseCount)} />
                                        <AllocationFact Label="统计范围" Value={Row.Allocation.Coverage || '未提供统计范围'} />
                                    </dl>
                                </details>
                            </li>
                        ))}
                    </ul>
                )}
            </div>
        </section>
    );
}

function AllocationFact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{Input.Label}</dt>
            <dd className="mt-1 break-words font-medium tabular-nums">{Input.Value}</dd>
        </div>
    );
}

function LatencySnapshot(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const Latency = Input.Snapshot.Latency.RecognitionAdmission;
    const Time = (Value: string | null): string =>
        Latency.Available && Value !== null ? `${FormatCount(Value)} ms` : '未采集';
    return (
        <section className="resource-explorer__diagnostic" aria-labelledby="resource-latency-title">
            <header className="resource-explorer__latency-head">
                <h2 id="resource-latency-title">识别准入延迟</h2>
                <p className="service-meta">
                    当前代次累计 · {Latency.Available ? `${FormatCount(Latency.SampleCount)} 个样本` : '样本数未采集'}
                </p>
            </header>
            <p className="service-meta">内存分配耗时未采集；分位值为整数毫秒桶下界。</p>
            <dl className="resource-explorer__latency-counts">
                <LatencyFact Label="P50" Value={Time(Latency.P50Ms)} />
                <LatencyFact Label="P95" Value={Time(Latency.P95Ms)} Primary />
                <LatencyFact Label="P99" Value={Time(Latency.P99Ms)} />
                <LatencyFact Label="最大值" Value={Time(Latency.MaxMs)} />
            </dl>
        </section>
    );
}

function LatencyFact(Input: Readonly<{ Label: string; Value: string; Primary?: boolean }>): ReactNode {
    return (
        <div className={Input.Primary ? 'resource-explorer__latency-primary' : undefined}>
            <dt className="service-meta">{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}

function PoolUsage(
    Input: Readonly<{ Available: boolean; Used: UInt64Value | null; Capacity: UInt64Value | null }>,
): ReactNode {
    const Usage = DecideBytePoolUsage(Input.Available, Input.Used, Input.Capacity);
    if (Usage.Value === null)
        return (
            <p className="text-sm text-muted-foreground">
                {Usage.State === 'unavailable'
                    ? 'BytePool 使用率未采集。'
                    : Usage.State === 'zero-capacity'
                      ? '容量为 0，无法计算使用率。'
                      : '用量或容量缺失，无法计算使用率。'}
            </p>
        );
    return (
        <div className="resource-pool-usage">
            <div className="flex items-baseline justify-between gap-3 text-sm">
                <span>使用率</span>
                <strong className="text-lg font-semibold tabular-nums">{Usage.Value.toFixed(1)}%</strong>
            </div>
            <Progress value={Usage.Value} aria-label="BytePool 使用率" />
        </div>
    );
}

function Facts(Input: Readonly<{ ClassName: string; Items: readonly (readonly [string, string])[] }>): ReactNode {
    return (
        <dl className={Input.ClassName}>
            {Input.Items.map(([Label, Value]) => (
                <div key={Label}>
                    <dt>{Label}</dt>
                    <dd>{Value}</dd>
                </div>
            ))}
        </dl>
    );
}
