import type { ReactNode } from 'react';
import { ArrowRight, ChevronDown, CircleAlert, CircleCheck, TriangleAlert } from 'lucide-react';
import { NavLink } from 'react-router';
import { FormatBytes, FormatCount, FormatTime } from '../../Components/Ui';
import type { CursorPage, EventPage, IngressRecord, OverviewSnapshot, WorkerRecord } from '../../Services/DataSource';
import { WithTime } from '../TimeRange';
import { HighestQueue, type DispatchIssues } from './Monitor';
import { Seconds } from './Activity';
import { DecideOverview } from './HomeLogic';
import type { OverviewQueryState } from './HomeLogic';

/** @brief 显示后端现有健康、采样质量和识别准入指标，保留来源范围与缺测。 */
export function HomeStatus(
    Input: Readonly<{
        Snapshot: OverviewSnapshot;
        Ingresses: CursorPage<IngressRecord> | null;
        Workers: CursorPage<WorkerRecord> | null;
        Issues: ReturnType<typeof DispatchIssues>;
        Events: EventPage | null;
        OverviewState: OverviewQueryState;
        IngressState: OverviewQueryState;
        EventState: OverviewQueryState;
        Params: URLSearchParams;
    }>,
): ReactNode {
    const Decision = DecideOverview({
        NowMs: Date.now(),
        Snapshot: Input.Snapshot,
        Ingresses: Input.Ingresses,
        Events: Input.Events,
        Queries: { Overview: Input.OverviewState, Ingresses: Input.IngressState, Events: Input.EventState },
    });
    const Latency = Input.Snapshot.Latency.RecognitionAdmission;
    const Tone =
        Decision.Availability.State === 'normal'
            ? 'good'
            : Decision.Availability.State === 'affected'
              ? 'danger'
              : 'warning';
    const StatusIcon = Tone === 'good' ? CircleCheck : Tone === 'danger' ? CircleAlert : TriangleAlert;
    const HasObservationNotice = Decision.Observation.State !== 'reported';
    const LostRanges = Input.EventState === 'success' ? (Input.Events?.LostRanges ?? []) : [];
    const { Health, Counts } = Input.Snapshot;
    const Worker = HighestQueue(Input.Workers?.Items ?? []);
    const QueueComplete = Input.Workers && !Input.Workers.HasMore &&
        BigInt(Input.Workers.Items.length) === BigInt(Counts.WorkersTotal) &&
        Input.Workers.Items.every(Row => BigInt(Row.QueueCapacity) > 0n);
    const Queue = Worker && QueueComplete
        ? BigInt(Worker.QueueDepth) > 0n
            ? `队列占用最高 · ${Worker.Name}　${FormatCount(Worker.QueueDepth)} / ${FormatCount(Worker.QueueCapacity)}`
            : '当前队列均为空'
        : '查看线程分流';
    const Issues = Input.Issues;
    const DispatchNotice = Issues && [
        Issues.Full > 0n && `遇满 ${FormatCount(String(Issues.Full))} 次`,
        Issues.Rejected > 0n && `拒绝 ${FormatCount(String(Issues.Rejected))} 次`,
        Issues.Failed > 0n && `命令失败 ${FormatCount(String(Issues.Failed))} 次`,
    ].filter(Boolean).join(' · ');
    const ProtocolReports = [
        { Label: 'TCP', Ready: Health.TcpReady },
        { Label: 'UDP', Ready: Health.UdpReady },
        { Label: 'QUIC', Ready: Health.QuicReady },
    ].map(Protocol => {
        const Listed = Input.IngressState === 'success' && Input.Ingresses?.Items.some(
            Row => Row.Transport.toUpperCase() === Protocol.Label,
        );
        const Complete = Input.IngressState === 'success' && Input.Ingresses && !Input.Ingresses.HasMore;
        const State = Listed ? (Protocol.Ready ? '上报就绪' : '未就绪') : Complete ? '未列出入口' : '范围待核对';
        return { ...Protocol, State, Ready: Boolean(Listed && Protocol.Ready) };
    });
    const ShowProtocolReports =
        Input.OverviewState === 'success' &&
        Decision.Availability.Code !== 'snapshot-invalid' &&
        Decision.Availability.Code !== 'snapshot-stale';
    return (
        <section className="overview-status" data-tone={Tone} aria-label="运行状态与数据质量">
            <header className="overview-heading">
                <h2>
                    <span className="overview-health-icon"><StatusIcon aria-hidden="true" /></span>
                    {Decision.Availability.Title}
                </h2>
                <span className="overview-status-sample">
                    {Input.OverviewState === 'error' ? '上次采样' : '采样'}{' '}
                    <time dateTime={Input.Snapshot.SampledAt}>{FormatTime(Input.Snapshot.SampledAt)}</time>
                </span>
            </header>
            <div className="overview-status-main">
                <p className="overview-status-detail">{Decision.Availability.Detail}</p>
                {ShowProtocolReports && (
                    <dl className="overview-protocol-report" aria-label="快照报告的协议状态">
                        {ProtocolReports.map(Protocol => (
                            <div key={Protocol.Label} data-ready={Protocol.Ready}>
                                <dt>{Protocol.Label}</dt>
                                <dd>{Protocol.State}</dd>
                            </div>
                        ))}
                    </dl>
                )}
                {ShowProtocolReports && (
                    <button type="button" className="overview-queue-link"
                        onClick={() => {
                            const Target = document.getElementById('worker-distribution');
                            Target?.focus({ preventScroll: true });
                            Target?.scrollIntoView({ block: 'start', behavior: 'instant' });
                        }}>
                        <span>
                            <strong>接收线程 {FormatCount(Counts.WorkersAccepting)} / {FormatCount(Counts.WorkersTotal)}</strong>
                            {BigInt(Counts.WorkersAccepting) === 0n && (
                                <span className="dispatch-alert">当前没有线程接收新任务</span>
                            )}
                            <span>{Queue}</span>
                            {DispatchNotice && Issues && (
                                <span className="dispatch-alert">近 {Seconds(Issues.Elapsed)} · {DispatchNotice}</span>
                            )}
                        </span>
                        <ArrowRight aria-hidden="true" />
                    </button>
                )}
                {HasObservationNotice && (
                    <div role="status" className="overview-status-notice">
                        <span>
                            {Decision.Observation.Detail}
                            {LostRanges.length > 0 && (
                                <>
                                    {' '}
                                    <span className="inline-block max-w-full">
                                        不可恢复范围：
                                        {LostRanges.map(Range => `${Range.First}–${Range.Last}`).join('、')}。
                                    </span>
                                </>
                            )}
                        </span>
                    </div>
                )}
            </div>
            <div className="overview-status-footer">
                <NavLink className="overview-link" to={WithTime(Decision.Availability.NextPath, Input.Params)}>
                    {Decision.Availability.NextLabel}
                    <ArrowRight aria-hidden="true" />
                </NavLink>
                <details
                    className="overview-status-evidence"
                    onBlur={Event => {
                        const Evidence = Event.currentTarget;
                        if (!Evidence.open || Evidence.contains(Event.relatedTarget)) return;
                        // 窄屏说明参与页面排版，在指针按下时收起会把目标移出指针下方。
                        const Body = Evidence.querySelector('.overview-status-evidence-body');
                        if (Body && getComputedStyle(Body).position === 'absolute') Evidence.open = false;
                    }}
                    onKeyDown={Event => {
                        if (Event.key === 'Escape') {
                            Event.currentTarget.open = false;
                            Event.currentTarget.querySelector('summary')?.focus();
                        }
                    }}>
                    <summary>
                        <span className="overview-status-disclosure">
                            实例与判定依据
                            <ChevronDown aria-hidden="true" />
                        </span>
                    </summary>
                    <div className="overview-status-evidence-body" tabIndex={0} role="region" aria-label="实例与判定依据详情">
                        <div className="min-w-0 space-y-2">
                            <p className="font-semibold">实例身份</p>
                            <p className="break-all font-mono">
                                Process {Input.Snapshot.Process.Id} · G{Input.Snapshot.Process.GenerationId}
                            </p>
                            <p className="overview-status-muted">
                                运行阶段 <span className="font-mono">{Input.Snapshot.Process.Phase}</span>
                            </p>
                            <ul className="overview-status-muted space-y-1">
                                {Decision.Availability.Evidence.map(Evidence => (
                                    <li className="break-words" key={Evidence}>
                                        {Evidence}
                                    </li>
                                ))}
                            </ul>
                        </div>
                        <div className="space-y-2">
                            <p className="font-semibold">指标与覆盖范围</p>
                            <p title="后端将微秒桶下界向下取整为毫秒">{'识别准入 P95 桶下界（整数 ms） '}<strong className="font-medium">
                                    {Latency.Available && Latency.P95Ms !== null
                                        ? `${Latency.P95Ms} ms`
                                        : '未提供'}
                                </strong>
                            </p>
                            <p>{'识别样本 '}<strong className="font-medium">
                                    {Latency.Available ? FormatCount(Latency.SampleCount) : '未提供'}
                                </strong>
                            </p>
                            <p>{'进程 RSS '}<strong className="font-medium">
                                    {Input.Snapshot.Memory.ProcessAvailable
                                        ? FormatMemory(Input.Snapshot.Memory.ProcessRssBytes)
                                        : '未提供'}
                                </strong>
                            </p>
                            <p className="overview-status-muted">{Decision.Observation.Detail}</p>
                            <p className="overview-status-muted">
                                观测质量影响诊断证据的完整性。接入状态依据运行快照和入口范围判定。
                            </p>
                            <p>
                                累计观测丢弃 {FormatCount(Input.Snapshot.Observations.Dropped)}{' · 聚合失败 '}{FormatCount(Input.Snapshot.Observations.AggregationFailures)}
                            </p>
                            <NavLink
                                className="inline-block font-medium underline underline-offset-4"
                                to={WithTime('/resources', Input.Params)}>
                                资源详情
                            </NavLink>
                        </div>
                    </div>
                </details>
            </div>
        </section>
    );
}

function FormatMemory(Value: OverviewSnapshot['Memory']['ProcessRssBytes']): string {
    return Value === null ? '未提供' : FormatBytes(Value);
}
