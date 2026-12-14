import { useState, type ReactNode } from 'react';
import { ArrowRight, ChevronDown, Cpu, Info } from 'lucide-react';
import { Popover, PopoverContent, PopoverTrigger } from '../../Components/ui/popover';
import { FormatBytes, FormatCount, FormatRate } from '../../Components/Ui';
import type { OverviewSnapshot } from '../../Services/DataSource';
import { TimeLink } from '../TimeLink';
import { PerSecond, Proportion, Seconds } from './Activity';
import { PreviewWorkers, WorkerReadings, type WorkerFrame, type WorkerReading, type WindowReadings } from './Monitor';

const CompactLimit = 6;

/** 队列反映采样瞬间，派发按两次响应的增量比较。线程停收后仍可能有传输。 */
export function WorkerBoard(Input: Readonly<{
    Snapshot: OverviewSnapshot;
    Frame: WorkerFrame | null;
    Recent: ReturnType<typeof WindowReadings>;
    Error: Error | null;
    Pending: boolean;
}>): ReactNode {
    const { Snapshot, Error, Frame, Pending } = Input;
    const [Cumulative, SetCumulative] = useState(false);
    const [Expanded, SetExpanded] = useState(false);
    const [Focused, SetFocused] = useState<string | null>(null);
    const Samples = Frame && !Error
        ? !Cumulative && Input.Recent ? Input.Recent : WorkerReadings(Frame, null, Snapshot)
        : null;
    const Rows = Samples?.Rows ?? [];
    const Visible = Expanded ? Rows : PreviewWorkers(Rows, CompactLimit, Focused);
    const Elapsed = Samples?.Elapsed ?? null;
    const Scale = Samples?.Total ?? Rows.reduce((Max, Row) => Row.Bytes !== null && Row.Bytes > Max ? Row.Bytes : Max, 0n);
    const FullTotal = Rows.reduce((Sum, Row) => Sum + BigInt(Row.Worker.DispatchFull), 0n);
    const FailureTotal = Rows.reduce((Sum, Row) => Sum + BigInt(Row.Worker.CommandsFailed), 0n);
    const { WorkersAccepting, WorkersTotal } = Snapshot.Counts;
    const Empty = Error ? '读取失败，暂停比较线程流量' :
        Pending ? '正在读取线程采样…' :
        !Samples ? '线程身份与概览不一致，等待重新采样' :
        !Samples.Complete ? '线程清单未完整返回，无法比较' : '当前没有线程记录';
    return (
        <section className="overview-dispatch prism-panel" aria-label="线程分流" id="worker-distribution" tabIndex={-1}>
            <header className="overview-heading">
                <div className="overview-chart-title">
                    <h2>Worker 调度</h2>
                    <Popover>
                        <PopoverTrigger asChild>
                            <button type="button" className="overview-info" aria-label="查看线程分流口径">
                                <Info size={15} aria-hidden="true" />
                            </button>
                        </PopoverTrigger>
                        <PopoverContent align="start" className="max-w-[calc(100vw-32px)] text-sm" aria-label="线程分流口径">
                            <strong>Worker 流量与命令队列</strong>
                            <p>按已归属到 Worker 的上下行字节计算占比，不含未归属流量。缺少线程或统计时仅比较条长，最长条为已知最大值。</p>
                            <p>按本页最近 60 秒内连续收到的清单估算速率。派发受理统计进入命令队列的次数，单线程直连可以绕过队列。</p>
                            <p>队列为当前深度与容量。遇满后可以重试。拒绝包括关闭、线程不可用和代次不符。观测损失包括丢弃与聚合失败。</p>
                        </PopoverContent>
                    </Popover>
                    <span>接收中 {FormatCount(WorkersAccepting)} / {FormatCount(WorkersTotal)}</span>
                </div>
                {Rows.length > 0 && Samples && (
                    <div className="dispatch-toolbar">
                        <span>{Elapsed !== null ? `本页近 ${Seconds(Elapsed)} · 已归属流量`
                            : Cumulative ? '累计流量与派发' : '先显示累计，等待下一次采样'}</span>
                        <div role="group" aria-label="线程统计范围" className="dispatch-options">
                            <button type="button" aria-pressed={Elapsed !== null} onClick={() => SetCumulative(false)}>近期</button>
                            <button type="button" aria-pressed={Elapsed === null} onClick={() => SetCumulative(true)}>累计</button>
                        </div>
                    </div>
                )}
                <TimeLink className="overview-link" to="/workers">
                    全部线程 <ArrowRight aria-hidden="true" />
                </TimeLink>
            </header>
            {Rows.length > 0 && Samples ? (
                <>
                    {!Samples.Complete && <p className="dispatch-note" role="status">
                        已载入 {FormatCount(Rows.length)} / {FormatCount(WorkersTotal)} 个线程，范围不完整。
                    </p>}
                    <div className="dispatch-columns" aria-hidden="true">
                        <span>工作线程</span>
                        <span>{Elapsed ? '合计速率' : '累计流量'} / 占比</span>
                        <span>任务</span><span>{Elapsed ? '受理/秒' : '派发受理'}</span><span>当前队列</span><span>遇满</span>
                        <span>拒绝 / 失败 / 丢弃</span>
                    </div>
                    <ul id="dispatch-rows"
                        onFocus={Event => SetFocused(Event.target.closest('a')?.dataset.worker ?? null)}
                        onBlur={Event => {
                            if (!Event.currentTarget.contains(Event.relatedTarget)) SetFocused(null);
                        }}>
                        {Visible.map(Row => (
                            <DispatchTile Row={Row} Total={Samples.Total} Peak={Scale} Elapsed={Elapsed}
                                key={JSON.stringify([Row.Worker.ProcessId, Row.Worker.GenerationId, Row.Worker.Id])} />
                        ))}
                    </ul>
                    <div className="dispatch-totals">
                        {!Samples.Complete && <span>已载入线程小计</span>}
                        <span>累计派发队列满 <b>{FormatCount(String(FullTotal))}</b></span>
                        <span>命令失败 <b>{FormatCount(String(FailureTotal))}</b></span>
                    </div>
                    {Rows.length > CompactLimit && (
                        <button type="button" aria-controls="dispatch-rows" aria-expanded={Expanded}
                            className="overview-link overview-disclosure" onClick={() => SetExpanded(!Expanded)}>
                            {Expanded ? '收起线程' : `优先显示繁忙和异常线程 · 展开全部 ${Rows.length} 个`} <ChevronDown aria-hidden="true" />
                        </button>
                    )}
                    {Samples.Total === null && Samples.Complete && (
                        <p className="dispatch-note">部分线程缺少流量统计，暂不计算占比。</p>
                    )}
                    {Samples.Total === 0n && <p className="dispatch-note">本次统计没有传输量。</p>}
                </>
            ) : <p role="status" className="overview-footnote">{Empty}</p>}
        </section>
    );
}

function DispatchTile({ Row, Elapsed, Total, Peak }: Readonly<{
    Row: WorkerReading;
    Elapsed: number | null;
    Total: bigint | null;
    Peak: bigint;
}>): ReactNode {
    const { Worker, Bytes, Accepted } = Row;
    const Params = new URLSearchParams({ worker: Worker.Id, process: Worker.ProcessId, generation: Worker.GenerationId });
    const State = !Worker.Running ? '已停止' : Worker.Accepting ? '接收中' : '排空中';
    const Volume = Bytes === null ? '—' : Elapsed
        ? Bytes > 0n && Number(Bytes) * 1000 < Elapsed ? '<1 B/s' : FormatRate(Number(Bytes) * 1000 / Elapsed)
        : FormatBytes(String(Bytes));
    const Dispatch = Accepted === null ? '—' : Elapsed ? PerSecond(Accepted, Elapsed) : FormatCount(String(Accepted));
    const Issues = [
        ['拒绝', Row.Rejected], ['命令失败', Row.Failed], ['观测损失', Row.Lost],
    ] as const;
    const Notes = Issues.flatMap(([Name, Count]) => Count === 0n ? [] :
        [Name + ' ' + (Count === null ? '—' : FormatCount(String(Count)))]);
    const Full = BigInt(Worker.QueueCapacity) > 0n && BigInt(Worker.QueueDepth) >= BigInt(Worker.QueueCapacity);
    return (
        <li>
            <TimeLink to={`/workers?${Params}`} className="dispatch-item" data-worker={Worker.Id}>
                <span className="dispatch-worker" data-state={Worker.State}>
                    <strong><Cpu size={16} aria-hidden="true" />{Worker.Name}</strong>
                    <span className="sr-only">进程 {Worker.ProcessId} · 代次 {Worker.GenerationId}</span>
                    <small>{State}</small>
                </span>
                <span className="dispatch-volume">
                    <span className="sr-only">{Elapsed ? '上下行合计速率' : '累计上下行合计'}</span>
                    <span className="dispatch-measure">{Volume}</span>
                    {Bytes !== null && Total !== null && Total > 0n && <small>{Proportion(Bytes, Total)}</small>}
                    {Bytes !== null && Peak > 0n && (
                        <span className="dispatch-meter" aria-hidden="true">
                            <span style={{ width: `${Number(Bytes) / Number(Peak) * 100}%` }} />
                        </span>
                    )}
                </span>
                <span className="dispatch-stats">
                    <span><small>任务</small>{FormatCount(Worker.ActiveTasks)}</span>
                    <span><small>{Elapsed ? '受理/秒' : '派发受理'}</small>{Dispatch}</span>
                    <span data-attention={Full}><small>当前队列</small>{FormatCount(Worker.QueueDepth)} / {FormatCount(Worker.QueueCapacity)}</span>
                    <span data-attention={Row.Full !== null && Row.Full > 0n}>
                        <small>遇满</small>{Row.Full === null ? '—' : FormatCount(String(Row.Full))}
                    </span>
                </span>
                <span className="dispatch-counts" aria-hidden="true">
                    {Issues.map(([Name, Count]) => <span key={Name} data-attention={Count !== null && Count > 0n}>
                        {Count === null ? '—' : FormatCount(String(Count))}
                    </span>)}
                </span>
                {Notes.length > 0 && <span className="dispatch-notes">{Notes.join(' · ')}</span>}
            </TimeLink>
        </li>
    );
}
