/** @file Prism 运行概览；优先呈现当前运行读数、主趋势和可追溯的资源预览。 */
import type { ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { PageHeader, QueryState } from '../../Components/Ui';
import { TimeRangeControl } from '../TimeRange';
import { useAdminQuery } from '../UseOperations';
import { OverviewChart } from './OverviewChart';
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
        <PageHeader Title="运行概览"
            Actions={<><TimeRangeControl /><OverviewRefresh OnRefresh={Refresh} Busy={Busy} /></>} />
        <QueryState Pending={Overview.isPending} Error={Overview.error} HasData={Snapshot !== undefined} Label="运行概览"
            Retry={() => { void Refresh(); }} Retrying={Busy} Children={Snapshot ? <>
                <section className="overview-monitor-body" aria-label="运行趋势">
                    <OverviewStatus Snapshot={Snapshot} Ingresses={Ingresses.data ?? null} Events={Events.data ?? null}
                        OverviewState={Overview.isError ? 'error' : Overview.isPending ? 'pending' : 'success'}
                        IngressState={Ingresses.isError ? 'error' : Ingresses.isPending ? 'pending' : 'success'}
                        EventState={Events.isError ? 'error' : Events.isPending ? 'pending' : 'success'} Params={Params} />
                    <OverviewChart Snapshot={Snapshot} />
                    <OverviewResourceCharts Params={Params} Process={Snapshot.Process} />
                </section>
                <OverviewConnectionsChart Snapshot={Snapshot} Params={Params} />
                <section className="overview-directory" aria-label="运行资源目录">
                    <h2 className="overview-directory-heading">运行资源</h2>
                    <OverviewPreviews Params={Params} Protocols={Snapshot.Protocols}
                        Ingresses={{ Data: Ingresses.data, Pending: Ingresses.isPending, Error: Ingresses.error }}
                        Workers={{ Data: Workers.data, Pending: Workers.isPending, Error: Workers.error }}
                        Accounts={{ Data: Accounts.data, Pending: Accounts.isPending, Error: Accounts.error }} />
                </section>
            </> : null} />
    </div>;
}
