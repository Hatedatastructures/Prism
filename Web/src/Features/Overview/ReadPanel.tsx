import type { ReactNode } from 'react';
import { ArrowDown, ArrowUp, ArrowUpRight, Network, Server } from 'lucide-react';
import { FormatBytes, FormatCount, FormatRate, MeasureValue } from '../../Components/Ui';
import type { OverviewSnapshot } from '../../Services/DataSource';
import { TimeLink } from '../TimeLink';

/** @brief 展示快照的速率和运行读数，保留未采集值及资源入口。 */
export function ReadPanel(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const { Traffic, Counts } = Input.Snapshot;
    return (
        <section className="overview-readings" aria-label="运行指标">
            <Reading
                Icon={<ArrowDown />}
                Label="下行速率"
                Value={FormatRate(Traffic.Available ? Traffic.DownBytesPerSecond : null)}
                Detail={`累计 ${Traffic.Available ? FormatBytes(Traffic.DownBytes) : '未提供'}`}
                Direction="down"
            />
            <Reading
                Icon={<ArrowUp />}
                Label="上行速率"
                Value={FormatRate(Traffic.Available ? Traffic.UpBytesPerSecond : null)}
                Detail={`累计 ${Traffic.Available ? FormatBytes(Traffic.UpBytes) : '未提供'}`}
                Direction="up"
            />
            <Reading
                Icon={<Network />}
                Label="活动 TCP 会话"
                Value={FormatCount(Counts.TcpSessions)}
                Detail={`UDP ${OptionalCount(Counts.UdpConnections)} · QUIC ${OptionalCount(Counts.QuicConnections)}`}
                Path="/sessions"
            />
            <Reading
                Icon={<Server />}
                Label="接收中 Worker"
                Value={`${FormatCount(Counts.WorkersAccepting)} / ${FormatCount(Counts.WorkersTotal)}`}
                Detail={`活跃账户 ${FormatCount(Counts.ActiveAccounts)} / ${FormatCount(Counts.ConfiguredAccounts)}`}
                Path="/workers"
            />
        </section>
    );
}

function Reading(Input: Readonly<{
    Icon: ReactNode;
    Label: string;
    Value: string;
    Detail: string;
    Path?: string;
    Direction?: 'up' | 'down';
}>): ReactNode {
    const Content = (
        <dl>
            <dt className="overview-reading-label">
                <span className="overview-reading-icon" data-direction={Input.Direction} aria-hidden="true">{Input.Icon}</span>
                {Input.Label}
                {Input.Path && <ArrowUpRight className="overview-reading-link" aria-hidden="true" />}
            </dt>
            <dd className="overview-reading-value">
                {Input.Direction ? <MeasureValue Value={Input.Value} /> : Input.Value}
            </dd>
            <dd className="overview-reading-detail">{Input.Detail}</dd>
        </dl>
    );
    return Input.Path ? (
        <TimeLink className="overview-reading overview-reading-interactive" to={Input.Path}>{Content}</TimeLink>
    ) : (
        <div className="overview-reading">{Content}</div>
    );
}

function OptionalCount(Value: string | number | null): string {
    return Value === null ? '未提供' : FormatCount(Value);
}
