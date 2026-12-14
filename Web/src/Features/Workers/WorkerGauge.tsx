/** @file 工作线程状态筛选与已载入范围内的调度计数。 */
import type { ReactNode } from 'react';
import { Activity, CircleAlert, Cpu, Info, Layers, ListTodo } from 'lucide-react';
import { Popover, PopoverContent, PopoverTrigger } from '@/Components/ui/popover';
import { FormatCount } from '../../Components/Ui';
import type { WorkerRecord } from '../../Services/DataSource';

const States = [
    { Name: '全部', Key: 'all' },
    { Name: '接收中', Key: 'accepting' },
    { Name: '排空中', Key: 'draining' },
    { Name: '已停止', Key: 'stopped' },
] as const;

export type WorkerFilter = (typeof States)[number]['Key'];

export function WorkerStatus(Row: WorkerRecord): Exclude<WorkerFilter, 'all'> {
    return !Row.Running ? 'stopped' : Row.Accepting ? 'accepting' : 'draining';
}

export function WorkerCpu(Worker: WorkerRecord): string {
    const Cpu = Worker.LoadPercent;
    if (Cpu === null) return '—';
    return Cpu > 0 && Cpu < 0.1 ? '<0.1%' : `${Cpu.toFixed(1)}%`;
}

export function ThreadInfo() {
    return (
        <Popover>
            <PopoverTrigger asChild>
                <button type="button" aria-label="查看工作线程采样说明" className="thread-info" title="工作线程采样说明">
                    <Info size={16} aria-hidden="true" />
                </button>
            </PopoverTrigger>
            <PopoverContent align="end" className="max-w-[calc(100vw-32px)] space-y-2 text-sm">
                <strong>线程与 CPU 采样</strong>
                <p>每个 Worker 由一条工作线程驱动，可以同时处理多个会话和任务。编号由 Prism 分配，系统线程 ID 未上报。</p>
                <p>运行线程包括接收中和排空中。排空时不再接收新任务，已有任务可能仍在执行。</p>
                <p>一个逻辑核的占用为 100%。最高值只比较已载入且有 CPU 读数的运行线程。缺少连续采样时显示「—」。</p>
                <p>命令队列显示当前深度与容量。派发、命令和流量是累计计数。</p>
            </PopoverContent>
        </Popover>
    );
}

/** 状态计数始终针对已读的清单，与下方筛选后的方块分开。 */
export function WorkerGauge({ Workers, Partial, Filter, OnFilter }: Readonly<{
    Workers: readonly WorkerRecord[] | null;
    Partial: boolean;
    Filter: WorkerFilter;
    OnFilter: (Value: WorkerFilter) => void;
}>): ReactNode {
    const Rows = Workers ?? [];
    const Counts = { all: Rows.length, accepting: 0, draining: 0, stopped: 0 };
    for (const Row of Rows) Counts[WorkerStatus(Row)]++;
    const TotalOf = (Key: 'QueueDepth' | 'ActiveTasks' | 'CommandsFailed') =>
        Workers ? FormatCount(Rows.reduce((Sum, Row) => Sum + BigInt(Row[Key]), 0n).toString()) : '—';
    const Peak = Rows.reduce<WorkerRecord | undefined>((Best, Row) =>
        Row.Running && Row.LoadPercent !== null && Row.LoadPercent > (Best?.LoadPercent ?? -1) ? Row : Best, undefined);
    const Stats = [
        { Label: '运行线程', Value: Workers ? FormatCount(Counts.accepting + Counts.draining) : '—', Icon: Activity,
            Suffix: Workers && <small> / {FormatCount(Counts.all)}</small> },
        { Label: '最高线程 CPU', Value: Peak ? WorkerCpu(Peak) : '—', Icon: Cpu,
            Suffix: Peak && <small className="worker-peak-name">{Peak.Name}</small> },
        { Label: '活动任务', Value: TotalOf('ActiveTasks'), Icon: ListTodo },
        { Label: '待处理命令', Value: TotalOf('QueueDepth'), Icon: Layers },
        { Label: '累计命令失败', Value: TotalOf('CommandsFailed'), Icon: CircleAlert,
            Issue: Rows.some(Row => BigInt(Row.CommandsFailed) > 0n) },
    ];
    return (
        <>
            <div className="worker-gauge" role="group" aria-label="Worker 当前汇总">
                <dl>
                    {Stats.map(({ Label, Value, Icon, Suffix, Issue }) => (
                        <div key={Label} data-issue={Issue}>
                            <dt><Icon size={19} strokeWidth={1.7} aria-hidden="true" />{Label}</dt>
                            <dd>{Value}{Suffix}</dd>
                        </div>
                    ))}
                </dl>
                {Partial && <small>仅汇总已载入线程</small>}
            </div>
            <div className="worker-filters" role="group" aria-label="Worker 状态筛选">
                {States.map(({ Key, Name }) => (
                    <button type="button" key={Key} data-filter={Key} aria-pressed={Filter === Key}
                        onClick={() => OnFilter(Key)}>
                        {Name}<span>{Workers ? FormatCount(Counts[Key]) : '—'}</span>
                    </button>
                ))}
            </div>
        </>
    );
}
