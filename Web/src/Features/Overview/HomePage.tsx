/** @file Prism 运行概览；优先呈现当前运行读数、主趋势和可追溯的资源预览。 */
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { ArrowRight, RefreshCw, ServerOff } from 'lucide-react';
import { PageHeader, QueryState } from '../../Components/Ui';
import { Button } from '../../Components/ui/button';
import { useAdminQuery, useAdminServices } from '../UseOps';
import { AlertPeek } from './AlertPeek';
import { ResCharts } from './ResCharts';
import { AppendWorkerFrame, DispatchIssues, MatchesProcess, WindowReadings } from './Monitor';
import type { WorkerFrame } from './Monitor';
import { useMonitor } from './UseMonitor';
import { WorkerBoard } from './WorkerBoard';
import { HomeCards } from './HomeCards';
import { HomeReload } from './HomeReload';
import { ReadPanel } from './ReadPanel';
import { HomeStatus } from './HomeStatus';

/** @brief 进程、资源趋势和线程分流使用同一轮核对过实例身份的采样。 */
export default function HomePage(): ReactNode {
    const [Params] = useSearchParams();
    const Services = useAdminServices();
    const QueryClient = useQueryClient();
    const Monitor = useMonitor(Services, true);
    const Snapshot = Monitor.data?.Resource.Data ?? undefined;
    const Frame = Monitor.data?.Frame ?? null;
    const WorkerError = Monitor.error ?? Monitor.data?.WorkerError ??
        (Frame && Snapshot && !MatchesProcess(Frame, Snapshot.Process)
            ? new Error('工作线程的进程或代次与概览不一致') : null);
    const Ingresses = useAdminQuery('overview-ingresses', Source =>
        Source.GetIngresses({ Cursor: '0', Limit: 12 }),
    );
    const Accounts = useAdminQuery('overview-accounts', Source =>
        Source.GetAccounts({ Cursor: '0', Limit: 8 }),
    );
    const Events = useAdminQuery('overview-events', Source => Source.GetEvents({ Cursor: '0', Limit: 50 }));
    const [History, SetHistory] = useState<readonly WorkerFrame[]>([]);
    const Current = WorkerError ? null : Frame;
    useEffect(() => {
        SetHistory(Previous => AppendWorkerFrame(Previous, Current, Snapshot));
    }, [Current, Snapshot]);
    const Recent = useMemo(
        () => Snapshot ? WindowReadings(AppendWorkerFrame(History, Current, Snapshot), Snapshot) : null,
        [Current, History, Snapshot],
    );
    // 无快照时，Query 后台重试会短暂回到 pending。保留原提示和重试焦点，直到读到数据。
    const [LastFailure, SetLastFailure] = useState<string | null>(null);
    const Failure = Monitor.error?.message ?? LastFailure;
    useEffect(() => {
        if (Snapshot) SetLastFailure(null);
        else if (Monitor.error) SetLastFailure(Monitor.error.message);
    }, [Monitor.error, Snapshot]);
    const Refresh = async (): Promise<boolean> => {
        const Results = await Promise.all([
            Monitor.refetch(),
            Ingresses.refetch(),
            Accounts.refetch(),
            Events.refetch(),
        ]);
        try {
            await QueryClient.invalidateQueries(
                { queryKey: ['operations', 'history'] },
                { throwOnError: true },
            );
        } catch {
            return false;
        }
        const Sample = Results[0].data;
        if (!Results.every(Result => !Result.isError) || !Sample?.Frame ||
            !Sample.Resource.Data || Sample.WorkerError) return false;
        return MatchesProcess(Sample.Frame, Sample.Resource.Data.Process);
    };
    const Busy =
        Monitor.isFetching ||
        Ingresses.isFetching ||
        Accounts.isFetching ||
        Events.isFetching;
    const EventState = Events.isError ? 'error' : Events.isPending ? 'pending' : 'success';

    // 只有首次读取没有快照时才单独引导重试。保留旧快照的刷新错误仍由 QueryState 标明。
    if (Services.Mode === 'live' && Failure !== null && !Snapshot) {
        return (
            <div className="overview-workspace">
                <PageHeader Title="运行概览" />
                <section className="prism-sheet overview-unavailable" aria-labelledby="overview-unavailable-title">
                    <ServerOff aria-hidden="true" strokeWidth={1.6} />
                    <div role="alert">
                        <h2 id="overview-unavailable-title">暂时无法读取真实实例</h2>
                        <p>{Failure}</p>
                    </div>
                    <p>页面会自动重试。也可以先用演示数据查看控制台。</p>
                    <div className="flex flex-wrap justify-center gap-3">
                        <Button
                            type="button"
                            aria-disabled={Busy}
                            onClick={() => {
                                if (!Busy) void Refresh();
                            }}>
                            <RefreshCw className={Busy ? 'animate-spin' : ''} aria-hidden="true" />
                            重试读取
                        </Button>
                        <Button variant="outline" asChild>
                            <a href="/?source=demo">
                                打开演示预览
                                <ArrowRight aria-hidden="true" />
                            </a>
                        </Button>
                    </div>
                </section>
            </div>
        );
    }

    return (
        <div className="overview-workspace">
            <PageHeader
                Title="运行概览"
                Actions={<HomeReload OnRefresh={Refresh} Busy={Busy} />}
            />
            <QueryState
                Pending={Monitor.isPending}
                Error={Monitor.error}
                HasData={Snapshot !== undefined}
                Label="运行概览"
                Retry={() => {
                    void Refresh();
                }}
                Retrying={Busy}
                Children={
                    Snapshot ? (
                        <>
                            <section className="overview-monitor-body prism-spread" aria-label="运行趋势">
                                <ReadPanel Snapshot={Snapshot} Retained={Monitor.isError} />
                                <div className="overview-diagnostics prism-panel">
                                    <HomeStatus
                                        Snapshot={Snapshot}
                                        Workers={WorkerError ? null : Frame?.Page ?? null}
                                        Issues={DispatchIssues(Recent)}
                                        Ingresses={Ingresses.data ?? null}
                                        Events={Events.data ?? null}
                                        OverviewState={
                                            Monitor.isError ? 'error' : Monitor.isPending ? 'pending' : 'success'
                                        }
                                        IngressState={
                                            Ingresses.isError ? 'error' : Ingresses.isPending ? 'pending' : 'success'
                                        }
                                        EventState={EventState}
                                        Params={Params}
                                    />
                                    <AlertPeek
                                        Events={Events.data}
                                        State={EventState}
                                        ProcessId={Snapshot.Process.Id}
                                        Params={Params}
                                    />
                                </div>
                                <WorkerBoard
                                    Snapshot={Snapshot}
                                    Frame={Frame}
                                    Recent={Recent}
                                    Error={WorkerError}
                                    Pending={Monitor.isPending}
                                />
                                <ResCharts
                                    Params={Params}
                                    Process={Snapshot.Process}
                                    Sample={Monitor.data}
                                    Pending={Monitor.isPending}
                                    Error={Monitor.error ?? Monitor.data?.Resource.Error ?? null}
                                />
                            </section>
                            <section className="overview-directory prism-spread" aria-label="运行资源目录">
                                <h2 className="overview-directory-heading">运行资源</h2>
                                <HomeCards
                                    Params={Params}
                                    Protocols={Snapshot.Protocols}
                                    Ingresses={{
                                        Data: Ingresses.data,
                                        Pending: Ingresses.isPending,
                                        Error: Ingresses.error,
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
