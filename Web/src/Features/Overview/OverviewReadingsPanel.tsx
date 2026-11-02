import type { ReactNode } from 'react';
import { ArrowDown, ArrowRight, ArrowUp, Network, Server } from 'lucide-react';
import { FormatBytes, FormatCount, FormatRate } from '../../Components/Ui';
import type { OverviewSnapshot } from '../../Services/AdminDataSource';
import { TimeLink } from '../TimeLink';

/** @brief 将当前快照压成一条可横向比较的运行读数带。 */
export function OverviewReadingsPanel(Input: Readonly<{ Snapshot: OverviewSnapshot }>): ReactNode {
    const Value = Input.Snapshot, Traffic = Value.Traffic;
    return <section className="overview-readings" aria-label="运行指标">
        <Reading Icon={<ArrowDown />} Label="下行速率" Value={FormatRate(Traffic.Available ? Traffic.DownBytesPerSecond : null)}
            Detail={`累计 ${Traffic.Available ? FormatBytes(Traffic.DownBytes) : '未提供'}`} Kind="down" />
        <Reading Icon={<ArrowUp />} Label="上行速率" Value={FormatRate(Traffic.Available ? Traffic.UpBytesPerSecond : null)}
            Detail={`累计 ${Traffic.Available ? FormatBytes(Traffic.UpBytes) : '未提供'}`} Kind="up" />
        <Reading Icon={<Network />} Label="活动 TCP Session" Value={FormatCount(Value.Counts.TcpSessions)}
            Detail={`UDP ${OptionalCount(Value.Counts.UdpConnections)} · QUIC ${OptionalCount(Value.Counts.QuicConnections)}`} Path="/sessions" />
        <Reading Icon={<Server />} Label="接收中 Worker" Value={`${FormatCount(Value.Counts.WorkersAccepting)} / ${FormatCount(Value.Counts.WorkersTotal)}`}
            Detail={`活跃账户 ${FormatCount(Value.Counts.ActiveAccounts)} / ${FormatCount(Value.Counts.ConfiguredAccounts)}`} Path="/workers" />
    </section>;
}

function Reading(Input: Readonly<{ Icon: ReactNode; Label: string; Value: string; Detail: string; Path?: string; Kind?: 'down' | 'up' }>): ReactNode {
    const Content = <dl><dt className="overview-reading-label"><span className="overview-reading-icon" aria-hidden="true">{Input.Icon}</span>{Input.Label}</dt>
        <dd className="overview-reading-value"><ReadingValue Value={Input.Value} />{Input.Path && <ArrowRight className="overview-reading-link" aria-hidden="true" />}</dd>
        <dd className="overview-reading-detail">{Input.Detail}</dd></dl>;
    return Input.Path ? <TimeLink className="overview-reading overview-reading-interactive" to={Input.Path}>{Content}</TimeLink>
        : <div className="overview-reading" data-kind={Input.Kind}>{Content}</div>;
}

function ReadingValue(Input: Readonly<{ Value: string }>): ReactNode {
    const Rate = /^(\S+) (\S+\/s)$/.exec(Input.Value);
    return Rate ? <><span className="min-w-0 break-all text-[32px] leading-none">{Rate[1]}</span>{' '}<span className="text-xs font-medium text-muted-foreground">{Rate[2]}</span></>
        : <span className="min-w-0 break-words text-[32px] leading-none [overflow-wrap:anywhere]">{Input.Value}</span>;
}

function OptionalCount(Value: string | number | null): string { return Value === null ? '未提供' : FormatCount(Value); }
