/** @file 无历史时从已载入的快照核对监听就绪情况与各协议的共享流量。 */
import { ArrowRight } from 'lucide-react';
import { FormatBytes, FormatCount } from '../../Components/Ui';
import type { ProtocolRecord } from '../../Services/DataSource';
import { ProtocolReadings } from '../Protocols/ProtoInfo';
import { TimeLink } from '../TimeLink';
import { DecideIngressRowPresentation, GroupListeners, PortNumber, type IngressRuntimeRow } from './IngressFmt';

export function PortCoverage({ Rows, Protocols, Partial, OnMore, Busy }: Readonly<{
    Rows: readonly IngressRuntimeRow[];
    Protocols: readonly ProtocolRecord[];
    Partial: boolean;
    OnMore?: (() => void) | undefined;
    Busy: boolean;
}>) {
    const Types = GroupListeners(Rows);
    if (!Types.size) return null;
    const Counters = ProtocolReadings(Protocols);
    return (
        <section aria-label="协议接入情况" className="port-coverage prism-panel">
            <header>
                <div>
                    <h2>协议接入情况</h2>
                    <p>列出匹配端口上的全部协议。连接数和流量按协议类型汇总。{Partial && '仅覆盖已载入的记录。'}</p>
                </div>
                <TimeLink to="/protocols" className="service-session-link">协议统计 <ArrowRight size={15} aria-hidden="true" /></TimeLink>
            </header>
            <div className="coverage-key" aria-hidden="true">
                <span>协议</span><span>监听项</span><span>就绪 / 可观测</span><span>活跃 TCP</span><span>累计上行</span><span>累计下行</span>
            </div>
            {[...Types].map(([Name, List]) => {
                const Observed = List.filter(Item => Item.HasRuntimeState);
                const Ready = Observed.filter(Item => Item.Value.Ready).length;
                const Entry = Counters.get(Name);
                return (
                    <div key={Name} className="coverage-entry">
                        <TimeLink to={`/protocols?protocol_q=${encodeURIComponent(Name)}`}>{Name}</TimeLink>
                        <div className="coverage-endpoints">
                            {List.map(({ Value, HasRuntimeState }) => {
                                const State = DecideIngressRowPresentation(Value, HasRuntimeState);
                                return <span key={JSON.stringify([Value.Transport,Value.Id])}
                                    data-tone={State.Tone} title={`${Value.Id} · ${State.Label}`}>
                                    {Value.Transport.toUpperCase()} {PortNumber(Value) || Value.Id}
                                    {State.Tone === 'good' ? <span className="sr-only">{State.Label}</span>
                                        : ' · ' + State.Label.replace('运行态报告', '')}
                                </span>;
                            })}
                        </div>
                        <span><small>就绪 / 可观测</small>{Observed.length ? `${Ready} / ${Observed.length}` : '未观测'}</span>
                        <span><small>活跃 TCP</small>{FormatCount(Entry?.Active?.toString())}</span>
                        <span><small>累计上行</small>{FormatBytes(Entry?.Up?.toString())}</span>
                        <span><small>累计下行</small>{FormatBytes(Entry?.Down?.toString())}</span>
                    </div>
                );
            })}
            {OnMore && <button disabled={Busy} onClick={OnMore} type="button" className="service-session-link">
                {Busy ? '正在载入…' : '载入更多协议统计'}
            </button>}
        </section>
    );
}
