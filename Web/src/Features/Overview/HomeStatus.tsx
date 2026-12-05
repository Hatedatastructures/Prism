import type { ReactNode } from 'react';
import { ChevronDown, ChevronRight, CircleAlert, CircleCheck, Clock3, TriangleAlert } from 'lucide-react';
import { NavLink } from 'react-router';
import { FormatBytes, FormatCount, FormatTime } from '../../Components/Ui';
import type { CursorPage, EventPage, IngressRecord, OverviewSnapshot } from '../../Services/DataSource';
import { WithTime } from '../TimeRange';
import { DecideOverview } from './HomeLogic';
import type { OverviewQueryState } from './HomeLogic';

/** @brief 显示后端现有健康、采样质量和识别准入指标，保留来源范围与缺测。 */
export function HomeStatus(
    Input: Readonly<{
        Snapshot: OverviewSnapshot;
        Ingresses: CursorPage<IngressRecord> | null;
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
    const Health = Input.Snapshot.Health;
    const ProtocolReports = [
        { Label: 'TCP', Ready: Health.TcpReady },
        { Label: 'UDP', Ready: Health.UdpReady },
        { Label: 'QUIC', Ready: Health.QuicReady },
    ];
    const ShowProtocolReports =
        Input.OverviewState === 'success' &&
        Decision.Availability.Code !== 'snapshot-invalid' &&
        Decision.Availability.Code !== 'snapshot-stale';
    return (
        <section className="overview-status" data-tone={Tone} aria-label="运行状态与数据质量">
            <div className="overview-status-main">
                <div className="overview-status-copy">
                    <div className="overview-status-icon">
                        <StatusIcon aria-hidden="true" />
                    </div>
                    <div className="overview-status-text">
                        <h2>{Decision.Availability.Title}</h2>
                        <p className="overview-status-detail">{Decision.Availability.Detail}</p>
                    </div>
                    <div className="overview-status-actions">
                        <NavLink
                            className="overview-link overview-status-action"
                            to={WithTime(Decision.Availability.NextPath, Input.Params)}>
                            {Decision.Availability.NextLabel}
                            <ChevronRight aria-hidden="true" />
                        </NavLink>
                        <span className="overview-status-sample">
                            <Clock3 aria-hidden="true" />
                            <span>{Input.OverviewState === 'error' ? '上次采样' : '快照采样'}</span>
                            <time dateTime={Input.Snapshot.SampledAt}>{FormatTime(Input.Snapshot.SampledAt)}</time>
                        </span>
                    </div>
                </div>
                {ShowProtocolReports && (
                    <dl className="overview-protocol-report" aria-label="快照报告的协议状态">
                        {ProtocolReports.map(Protocol => (
                            <div key={Protocol.Label}>
                                <dt>{Protocol.Label}</dt>
                                <dd data-ready={Protocol.Ready}>{Protocol.Ready ? '上报就绪' : '未就绪'}</dd>
                            </div>
                        ))}
                    </dl>
                )}
            </div>
            <div className="overview-status-footer">
                {HasObservationNotice && (
                    <div role="status" className="overview-status-notice">
                        <strong>观测质量</strong>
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
                <details
                    className="overview-status-evidence"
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
                    <div className="overview-status-evidence-body">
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
