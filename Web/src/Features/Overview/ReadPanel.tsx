import type { ReactNode } from 'react';
import { ArrowDownLeft, ArrowUpRight, ArrowRight, Info } from 'lucide-react';
import { HomeChart } from './HomeChart';
import { FormatBytes, FormatCount, FormatRate, FormatTime, MeasureValue } from '../../Components/Ui';
import { Popover, PopoverContent, PopoverTrigger } from '../../Components/ui/popover';
import type { OverviewSnapshot } from '../../Services/DataSource';
import { TimeLink } from '../TimeLink';
import { PerSecond, Proportion, RecentActivity, Seconds } from './Activity';
import { SampleFreshness } from './HomeLogic';

/** 上下行速率、历史流量和近期完成事件各自使用对应采样范围。 */
export function ReadPanel(Input: Readonly<{ Snapshot: OverviewSnapshot; Retained: boolean }>): ReactNode {
    const { Traffic } = Input.Snapshot;
    const Fresh = !Input.Retained && SampleFreshness(Input.Snapshot.SampledAt, Date.now()) === 'current';
    return (
        <section className="overview-readings prism-panel" aria-label="运行指标">
            {!Fresh && <p className="overview-sample-notice">速率与连接读数来自上次快照，请核对采样时间。</p>}
            <div className="overview-speeds">
                <Reading
                    Label="下行速率"
                    Value={FormatRate(Traffic.Available ? Traffic.DownBytesPerSecond : null)}
                    Detail={`累计 ${Traffic.Available ? FormatBytes(Traffic.DownBytes) : '未提供'}`}
                    Direction="down"
                />
                <Reading
                    Label="上行速率"
                    Value={FormatRate(Traffic.Available ? Traffic.UpBytesPerSecond : null)}
                    Detail={`累计 ${Traffic.Available ? FormatBytes(Traffic.UpBytes) : '未提供'}`}
                    Direction="up"
                />
            </div>
            <HomeChart Snapshot={Input.Snapshot} />
            <ConnectionActivity Snapshot={Input.Snapshot} Fresh={Fresh} />
        </section>
    );
}

function Reading(Input: Readonly<{
    Label: string;
    Value: string;
    Detail: string;
    Direction: 'up' | 'down';
}>): ReactNode {
    const Icon = Input.Direction === 'up' ? ArrowUpRight : ArrowDownLeft;
    return (
        <div className="overview-reading" data-direction={Input.Direction}>
            <dl>
                <dt>
                    <span className="overview-reading-icon" aria-hidden="true"><Icon /></span>
                    {Input.Label}
                </dt>
                <dd className="overview-reading-value"><MeasureValue Value={Input.Value} /></dd>
                <dd className="overview-reading-detail">{Input.Detail}</dd>
            </dl>
        </div>
    );
}

function ConnectionActivity({ Snapshot, Fresh }: Readonly<{ Snapshot: OverviewSnapshot; Fresh: boolean }>): ReactNode {
    const { Counts, Observations, Traffic } = Snapshot;
    const Window = RecentActivity(Snapshot);
    const Admission = Snapshot.Latency.RecognitionAdmission;
    const HasLatency = Admission.Available && BigInt(Admission.SampleCount) > 0n && Admission.P95Ms !== null;
    const Rate = Window ? PerSecond(Window.Completed, Window.DurationMs) : null;
    const HasErrors = Window && Window.Errors > 0n;
    const HasLoss = BigInt(Observations.Dropped) > 0n || BigInt(Observations.AggregationFailures) > 0n;
    return (
        <section className="overview-activity" aria-label="连接活动">
            <header className="overview-heading">
                <div className="overview-chart-title">
                    <h2>连接活动</h2>
                    <Popover>
                        <PopoverTrigger asChild>
                            <button type="button" className="overview-info" aria-label="查看连接统计口径">
                                <Info aria-hidden="true" size={15} />
                            </button>
                        </PopoverTrigger>
                        <PopoverContent className="max-w-[calc(100vw-32px)] space-y-2 text-sm"
                            aria-label="连接统计口径" align="start">
                            <strong>传输完成与错误</strong>
                            <p>活跃 Session 取当前登记的 TCP 会话数，含正在排空的连接。活跃账户数取自同一次概览快照。</p>
                            <p>UDP 计原生端口的活动关联，QUIC 计活动连接。通过 TCP 协商的数据报仍归属原来的 TCP 入口。</p>
                            <p>取进程最近最多 60 秒的连续采样。每个已上报的完成事件计一次，包括复用子流。一次连接可产生多个事件。</p>
                            <p>错误占比为期间错误数除以完成数。正常结束和取消不计入错误。没有完成事件时不计算比例。</p>
                            <p>识别准入 P95 是当前代次累计样本的直方图桶下界，精度为整数毫秒。</p>
                            {Window && <p>末次采样 {FormatTime(new Date(Window.End).toISOString())}</p>}
                            {Traffic.Available && <p>累计完成 {FormatCount(Traffic.Events)} · 累计错误 {FormatCount(Traffic.Errors)}</p>}
                            {HasLoss && <p>存在累计观测丢弃或聚合失败，统计可能不完整。</p>}
                        </PopoverContent>
                    </Popover>
                </div>
                <div className="overview-session-link">
                    <span>UDP {OptionalCount(Counts.UdpConnections)} · QUIC {OptionalCount(Counts.QuicConnections)}</span>
                    <TimeLink className="overview-link" to="/sessions?view=list" aria-describedby="activity-current">
                        查看会话 <ArrowRight aria-hidden="true" />
                    </TimeLink>
                </div>
            </header>
            <dl className="overview-connection-facts">
                <div id="activity-current">
                    <dt>活跃 Session</dt>
                    <dd><span className="sr-only">TCP </span>{FormatCount(Counts.TcpSessions)}</dd>
                    <dd>TCP · 含排空</dd>
                </div>
                <div>
                    <dt>活跃账户</dt>
                    <dd>{FormatCount(Counts.ActiveAccounts)}</dd>
                    <dd>共 {FormatCount(Counts.ConfiguredAccounts)} 个账户</dd>
                </div>
                <div>
                    <dt>传输完成</dt>
                    <dd>{Rate ?? '—'}{Rate !== null && <span> 次/s</span>}</dd>
                    <dd>{Window ? `${Fresh ? '近' : '原窗口'} ${Seconds(Window.DurationMs)} · ${FormatCount(String(Window.Completed))} 次`
                        : Traffic.Available ? '连续采样不足' : '统计不可用'}</dd>
                </div>
                <div>
                    <dt>错误占比</dt>
                    <dd data-errors={Boolean(HasErrors)}>{Window ? Proportion(Window.Errors, Window.Completed) : '—'}</dd>
                    <dd>{Window ? Window.Completed > 0n ? `其中 ${FormatCount(String(Window.Errors))} 次错误` : '暂无完成事件'
                        : '缺少可比样本'}</dd>
                </div>
                <div>
                    <dt>识别准入 P95</dt>
                    <dd>{HasLatency ? FormatCount(Admission.P95Ms) : '—'}{HasLatency && <span> ms</span>}</dd>
                    <dd>{HasLatency ? '当前代次 · 桶下界' : '未采集'}</dd>
                </div>
            </dl>
        </section>
    );
}

function OptionalCount(Value: string | number | null): string {
    return Value === null ? '未提供' : FormatCount(Value);
}
