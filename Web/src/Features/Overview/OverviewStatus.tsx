import type { ReactNode } from 'react';
import { ArrowRight, ChevronDown, CircleAlert, CircleCheck, TriangleAlert } from 'lucide-react';
import { NavLink } from 'react-router';
import { FormatBytes, FormatCount, FormatTime } from '../../Components/Ui';
import type { CursorPage, EventPage, IngressRecord, OverviewSnapshot } from '../../Services/AdminDataSource';
import { WithTime } from '../TimeRange';
import { DecideOverview } from './OverviewDecision';
import type { OverviewQueryState } from './OverviewDecision';

/** @brief 显示后端现有健康、采样质量和识别准入指标，保留来源范围与缺测。 */
export function OverviewStatus(Input: Readonly<{
    Snapshot: OverviewSnapshot; Ingresses: CursorPage<IngressRecord> | null; Events: EventPage | null;
    OverviewState: OverviewQueryState; IngressState: OverviewQueryState; EventState: OverviewQueryState; Params: URLSearchParams;
}>): ReactNode {
    const Decision = DecideOverview({ NowMs: Date.now(), Snapshot: Input.Snapshot, Ingresses: Input.Ingresses, Events: Input.Events,
        Queries: { Overview: Input.OverviewState, Ingresses: Input.IngressState, Events: Input.EventState } });
    const Latency = Input.Snapshot.Latency.RecognitionAdmission;
    const Tone = Decision.Availability.State === 'normal' ? 'good' : Decision.Availability.State === 'affected' ? 'danger' : 'warning';
    const StatusIcon = Tone === 'good' ? CircleCheck : Tone === 'danger' ? CircleAlert : TriangleAlert;
    const HasObservationNotice = Decision.Observation.State !== 'reported';
    const LostRanges = Input.EventState === 'success' ? Input.Events?.LostRanges ?? [] : [];
    return <section className="overview-status" data-tone={Tone} aria-label="运行状态与数据质量">
        <div className="overview-status-main">
            <span className="overview-status-icon"><StatusIcon aria-hidden="true" /></span>
            <h2>{Decision.Availability.Title}</h2>
            <p className="overview-status-detail">{Decision.Availability.Detail}</p>
            <NavLink className="overview-link overview-status-action" to={WithTime(Decision.Availability.NextPath, Input.Params)}>
                {Decision.Availability.NextLabel}<ArrowRight aria-hidden="true" />
            </NavLink>
        </div>
        {HasObservationNotice && <div role="status" className="overview-status-notice">
            <strong>观测质量</strong><span>{Decision.Observation.Detail}
                {LostRanges.length > 0 && <> <span className="inline-block max-w-full">不可恢复范围：{LostRanges.map(Range => `${Range.First}–${Range.Last}`).join('、')}。</span></>}
            </span>
        </div>}
        <details className="overview-status-evidence" onKeyDown={Event => { if (Event.key === 'Escape') { Event.currentTarget.open = false; Event.currentTarget.querySelector('summary')?.focus(); } }}>
            <summary>
                <span className="overview-status-disclosure">实例与判定依据<ChevronDown aria-hidden="true" /></span>
                <span className="tabular-nums">阶段 <span className="font-mono">{Input.Snapshot.Process.Phase}</span> · 采样 <time dateTime={Input.Snapshot.SampledAt}>{FormatTime(Input.Snapshot.SampledAt)}</time></span>
            </summary>
            <div className="overview-status-evidence-body">
                <div className="min-w-0 space-y-2"><p className="font-semibold">实例身份</p><p className="break-all font-mono">Process {Input.Snapshot.Process.Id} · G{Input.Snapshot.Process.GenerationId}</p>
                    <ul className="space-y-1 text-muted-foreground">{Decision.Availability.Evidence.map(Evidence => <li className="break-words" key={Evidence}>{Evidence}</li>)}</ul>
                </div>
                <div className="space-y-2"><p className="font-semibold">指标与覆盖范围</p>
                    <p title="后端将微秒桶下界向下取整为毫秒">识别准入 P95 桶下界（整数 ms） <strong className="font-medium">{Latency.Available && Latency.P95Ms !== null ? `${Latency.P95Ms} ms` : '未提供'}</strong></p>
                    <p>识别样本 <strong className="font-medium">{Latency.Available ? FormatCount(Latency.SampleCount) : '未提供'}</strong></p>
                    <p>进程 RSS <strong className="font-medium">{Input.Snapshot.Memory.ProcessAvailable ? FormatMemory(Input.Snapshot.Memory.ProcessRssBytes) : '未提供'}</strong></p>
                    <p className="text-muted-foreground">{Decision.Observation.Detail}</p>
                    <p className="text-muted-foreground">观测质量影响诊断证据的完整性。接入状态依据运行快照和入口范围判定。</p>
                    <p>累计观测丢弃 {FormatCount(Input.Snapshot.Observations.Dropped)} · 聚合失败 {FormatCount(Input.Snapshot.Observations.AggregationFailures)}</p>
                    <NavLink className="inline-block font-medium underline underline-offset-4" to={WithTime('/resources', Input.Params)}>资源详情</NavLink>
                </div>
            </div>
        </details>
    </section>;
}

function FormatMemory(Value: OverviewSnapshot['Memory']['ProcessRssBytes']): string {
    return Value === null ? '未提供' : FormatBytes(Value);
}
