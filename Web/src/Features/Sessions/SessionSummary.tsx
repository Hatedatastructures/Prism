import { useEffect, useRef, type ReactNode } from 'react';
import { Activity, List, RefreshCw, UsersRound, Network } from 'lucide-react';
import { useLocation, useSearchParams } from 'react-router';
import { FormatCount, FormatTime, QueryState, WorkspacePage } from '../../Components/Ui';
import { Button } from '../../Components/ui/button';
import { SampleFreshness } from '../Overview/HomeLogic';
import { ProtocolActivity } from '../Protocols/ProtoInfo';
import { useAdminQuery } from '../UseOps';

/** 仅订阅外壳正在刷新的进程快照。活动总数不依赖会话清单的分页和存活时间。 */
export function SessionSummary(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const Location = useLocation();
    const OpenButton = useRef<HTMLButtonElement>(null);
    useEffect(() => {
        if (Location.state?.FocusSessionSummary) OpenButton.current?.focus();
    }, [Location.state]);
    const Overview = useAdminQuery('overview', Source => Source.GetOverview(), { Enabled: false });
    const Snapshot = Overview.data;
    const Counts = Snapshot?.Counts;
    const Fresh = Snapshot && !Overview.isError && SampleFreshness(Snapshot.SampledAt, Date.now()) === 'current';
    const Protocols = ProtocolActivity(Snapshot?.Protocols ?? []).filter(Row => Row.Count !== null && !Row.Conflict);
    const Refresh = () => { void Overview.refetch({ cancelRefetch: false }); };
    const OpenList = () => {
        const Next = new URLSearchParams(Params);
        Next.set('view', 'list');
        SetParams(Next, { state: { FocusSessionDirectory: true } });
    };
    return (
        <WorkspacePage
            Title="连接"
            ClassName="traffic-page traffic-sessions-page"
            Actions={
                <Button variant="outline" type="button" onClick={Refresh} disabled={Overview.isFetching}>
                    <RefreshCw aria-hidden="true" className={Overview.isFetching ? 'animate-spin motion-reduce:animate-none' : ''} />
                    刷新
                </Button>
            }>
            <section className="prism-sheet session-counts" aria-label="连接摘要">
                <header>
                    <div>
                        <h2>当前连接</h2>
                        {Snapshot && (
                            <p className="session-sampled" data-stale={!Fresh}>
                                {Fresh ? '采样于' : '上次快照'} <time dateTime={Snapshot.SampledAt}>{FormatTime(Snapshot.SampledAt, !Fresh)}</time>
                            </p>
                        )}
                    </div>
                    <Button ref={OpenButton} type="button" variant="outline" size="sm" onClick={OpenList}>
                        <List aria-hidden="true" />
                        查看清单
                    </Button>
                </header>
                <QueryState
                    Pending={Overview.isPending}
                    Error={Overview.error}
                    HasData={!!Snapshot}
                    Label="连接摘要"
                    Retry={Refresh}
                    Retrying={Overview.isFetching}
                    Children={Snapshot && Counts ? (
                        <>
                            <dl className="session-count-values">
                                <div>
                                    <dt><Activity aria-hidden="true" />活跃 Session</dt>
                                    <dd>{FormatCount(Counts.TcpSessions)}</dd>
                                    <dd>TCP · 含排空中</dd>
                                </div>
                                <div>
                                    <dt><UsersRound aria-hidden="true" />活跃账户</dt>
                                    <dd>{FormatCount(Counts.ActiveAccounts)}</dd>
                                    <dd>共 {FormatCount(Counts.ConfiguredAccounts)} 个账户</dd>
                                </div>
                                {Counts.QuicConnections !== null && (
                                    <div>
                                        <dt><Network aria-hidden="true" />QUIC 连接</dt>
                                        <dd>{FormatCount(Counts.QuicConnections)}</dd>
                                    </div>
                                )}
                            </dl>
                            {Protocols.length > 0 && (
                                <div className="session-protocol-summary">
                                    <h3>按协议</h3>
                                    <dl className="session-protocol-counts" aria-label="各协议活跃 Session">
                                        {Protocols.map(Row => (
                                            <div key={Row.Key}>
                                                <dt>{Row.Name}</dt>
                                                <dd>{FormatCount(String(Row.Count))}</dd>
                                            </div>
                                        ))}
                                    </dl>
                                </div>
                            )}
                        </>
                    ) : null}
                />
            </section>
        </WorkspacePage>
    );
}
