/** @file Prism 运行概览；优先呈现当前运行读数、主趋势和可追溯的资源预览。 */
import type { ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { FormatTime, PageHeader, QueryState } from '../../Components/Ui';
import { TimeRangeControl } from '../TimeRange';
import { useAdminQuery } from '../UseOperations';
import { OverviewChart } from './OverviewChart';
import { OverviewReadingsPanel } from './OverviewReadingsPanel';
import { OverviewResourceCharts } from './OverviewResourceCharts';
import { OverviewConnectionsChart } from './OverviewConnectionsChart';
import { OverviewPreviews } from './OverviewPreviews';
import { OverviewRefresh } from './OverviewRefresh';
import { OverviewStatus } from './OverviewStatus';

/** @brief 统计仍来自原有查询，预览只收缩呈现范围，不改变加载或身份规则。 */
export default function OverviewPage(): ReactNode {
    const [Params] = useSearchParams();
    const QueryClient = useQueryClient();
    const Overview = useAdminQuery('overview', Source => Source.GetOverview());
    const Workers = useAdminQuery('overview-workers', Source => Source.GetWorkers({ Cursor: '0', Limit: 12 }));
    const Ingresses = useAdminQuery('overview-ingresses', Source => Source.GetIngresses({ Cursor: '0', Limit: 12 }));
    const Accounts = useAdminQuery('overview-accounts', Source => Source.GetAccounts({ Cursor: '0', Limit: 8 }));
    const Events = useAdminQuery('overview-events', Source => Source.GetEvents({ Cursor: '0', Limit: 50 }));
    const Snapshot = Overview.data;
    const Refresh = async (): Promise<boolean> => {
        const Results = await Promise.all([Overview.refetch(), Workers.refetch(), Ingresses.refetch(), Accounts.refetch(), Events.refetch()]);
        try {
            await Promise.all([
                QueryClient.invalidateQueries({ queryKey: ['operations', 'overview-resource-sample'] }, { throwOnError: true }),
                QueryClient.invalidateQueries({ queryKey: ['operations', 'history'] }, { throwOnError: true }),
            ]);
        } catch {
            return false;
        }
        return Results.every(Result => !Result.isError);
    };
    const Busy = Overview.isFetching || Workers.isFetching || Ingresses.isFetching || Accounts.isFetching || Events.isFetching;

    return <div className="overview-workspace">
        <PageHeader Title="运行概览" Description={Snapshot ? `最近采样 ${FormatTime(Snapshot.SampledAt)} · 当前实例的代理接入、流量与资源` : '当前实例的代理接入、流量与资源。'}
            Actions={<div className="flex flex-wrap items-center gap-2"><TimeRangeControl /><OverviewRefresh OnRefresh={Refresh} Busy={Busy} /></div>} />
        <QueryState Pending={Overview.isPending} Error={Overview.error} HasData={Snapshot !== undefined} Label="运行概览"
            Retry={() => { void Refresh(); }} Retrying={Busy} Children={Snapshot ? <>
                <OverviewStatus Snapshot={Snapshot} Ingresses={Ingresses.data ?? null} Events={Events.data ?? null}
                    OverviewState={Overview.isError ? 'error' : Overview.isPending ? 'pending' : 'success'}
                    IngressState={Ingresses.isError ? 'error' : Ingresses.isPending ? 'pending' : 'success'}
                    EventState={Events.isError ? 'error' : Events.isPending ? 'pending' : 'success'} Params={Params} />
                <section className="overview-monitor" aria-label="流量监测工作区">
                    <div className="overview-monitor-heading"><span className="overview-eyebrow">流量监测</span><span>当前实例 · 有效载荷与运行负载</span></div>
                    <OverviewReadingsPanel Snapshot={Snapshot} />
                    <section className="overview-monitor-body" aria-label="运行趋势">
                        <OverviewChart History={Snapshot.History} />
                        <OverviewResourceCharts Params={Params} Process={Snapshot.Process} />
                    </section>
                    <OverviewConnectionsChart Snapshot={Snapshot} Params={Params} />
                </section>
                <section className="overview-directory" aria-label="运行资源目录">
                    <div className="overview-directory-heading"><div><span className="overview-eyebrow">运行资源目录</span><h2>从入口到运行对象</h2></div><p>只展示当前已载入记录；每类保留稳定的前三条。</p></div>
                    <OverviewPreviews Params={Params} Protocols={Snapshot.Protocols}
                        Ingresses={{ Data: Ingresses.data, Pending: Ingresses.isPending, Error: Ingresses.error }}
                        Workers={{ Data: Workers.data, Pending: Workers.isPending, Error: Workers.error }}
                        Accounts={{ Data: Accounts.data, Pending: Accounts.isPending, Error: Accounts.error }} />
                </section>
            </> : null} />
    </div>;
}
