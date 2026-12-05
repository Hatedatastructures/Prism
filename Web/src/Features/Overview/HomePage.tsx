/** @file Prism 运行概览；优先呈现当前运行读数、主趋势和可追溯的资源预览。 */
import type { ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { PageHeader, QueryState } from '../../Components/Ui';
import { useAdminQuery } from '../UseOps';
import { AlertPeek } from './AlertPeek';
import { HomeChart } from './HomeChart';
import { ResCharts } from './ResCharts';
import { ConnChart } from './ConnChart';
import { HomeCards } from './HomeCards';
import { HomeReload } from './HomeReload';
import { ReadPanel } from './ReadPanel';
import { HomeStatus } from './HomeStatus';

/** @brief 统计仍来自原有查询，预览只收缩呈现范围，不改变加载或身份规则。 */
export default function HomePage(): ReactNode {
    const [Params] = useSearchParams();
    const QueryClient = useQueryClient();
    const Overview = useAdminQuery('overview', Source => Source.GetOverview());
    const Workers = useAdminQuery('overview-workers', Source =>
        Source.GetWorkers({ Cursor: '0', Limit: 12 }),
    );
    const Ingresses = useAdminQuery('overview-ingresses', Source =>
        Source.GetIngresses({ Cursor: '0', Limit: 12 }),
    );
    const Accounts = useAdminQuery('overview-accounts', Source =>
        Source.GetAccounts({ Cursor: '0', Limit: 8 }),
    );
    const Events = useAdminQuery('overview-events', Source => Source.GetEvents({ Cursor: '0', Limit: 50 }));
    const Snapshot = Overview.data;
    const Refresh = async (): Promise<boolean> => {
        const Results = await Promise.all([
            Overview.refetch(),
            Workers.refetch(),
            Ingresses.refetch(),
            Accounts.refetch(),
            Events.refetch(),
        ]);
        try {
            await Promise.all([
                QueryClient.invalidateQueries(
                    { queryKey: ['operations', 'overview-resource-sample'] },
                    { throwOnError: true },
                ),
                QueryClient.invalidateQueries(
                    { queryKey: ['operations', 'history'] },
                    { throwOnError: true },
                ),
            ]);
        } catch {
            return false;
        }
        return Results.every(Result => !Result.isError);
    };
    const Busy =
        Overview.isFetching ||
        Workers.isFetching ||
        Ingresses.isFetching ||
        Accounts.isFetching ||
        Events.isFetching;
    const EventState = Events.isError ? 'error' : Events.isPending ? 'pending' : 'success';

    return (
        <div className="overview-workspace">
            <PageHeader
                Title="运行概览"
                Actions={<HomeReload OnRefresh={Refresh} Busy={Busy} />}
            />
            <QueryState
                Pending={Overview.isPending}
                Error={Overview.error}
                HasData={Snapshot !== undefined}
                Label="运行概览"
                Retry={() => {
                    void Refresh();
                }}
                Retrying={Busy}
                Children={
                    Snapshot ? (
                        <>
                            <HomeStatus
                                Snapshot={Snapshot}
                                Ingresses={Ingresses.data ?? null}
                                Events={Events.data ?? null}
                                OverviewState={
                                    Overview.isError ? 'error' : Overview.isPending ? 'pending' : 'success'
                                }
                                IngressState={
                                    Ingresses.isError ? 'error' : Ingresses.isPending ? 'pending' : 'success'
                                }
                                EventState={EventState}
                                Params={Params}
                            />
                            <ReadPanel Snapshot={Snapshot} />
                            <section className="overview-monitor-body" aria-label="运行趋势">
                                <HomeChart Snapshot={Snapshot} />
                                <div className="overview-monitor-rail">
                                    <AlertPeek
                                        Events={Events.data}
                                        State={EventState}
                                        ProcessId={Snapshot.Process.Id}
                                        Params={Params}
                                    />
                                    <ResCharts Params={Params} Process={Snapshot.Process} />
                                </div>
                                <ConnChart Snapshot={Snapshot} Params={Params} />
                            </section>
                            <section className="overview-directory" aria-label="运行资源目录">
                                <h2 className="overview-directory-heading">运行资源</h2>
                                <HomeCards
                                    Params={Params}
                                    Protocols={Snapshot.Protocols}
                                    Ingresses={{
                                        Data: Ingresses.data,
                                        Pending: Ingresses.isPending,
                                        Error: Ingresses.error,
                                    }}
                                    Workers={{
                                        Data: Workers.data,
                                        Pending: Workers.isPending,
                                        Error: Workers.error,
                                    }}
                                    Accounts={{
                                        Data: Accounts.data,
                                        Pending: Accounts.isPending,
                                        Error: Accounts.error,
                                    }}
                                />
                            </section>
                        </>
                    ) : null
                }
            />
        </div>
    );
}
