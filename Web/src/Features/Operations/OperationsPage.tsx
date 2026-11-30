/** @file 操作目录与结果核验共享连续工作面。 */
import { useState } from 'react';
import type { ReactNode } from 'react';
import { CircleAlert, ExternalLink, RefreshCw } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { EmptyState, FormatTime, MobileMasterBack, PageHeader, QueryState, StatusBadge, useMobileMasterFocus } from '../../Components/Ui';
import type { OperationRecord, OperationScope } from '../../Services/AdminDataSource';
import { OperationPresentation } from './OperationPresentation';
import { useAdminInfiniteQuery, useAdminQuery, useBootstrapIdentity } from '../UseOperations';

export default function OperationsPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const [MobileView, SetMobileView] = useState<'list' | 'detail'>(() => Params.has('operation') ? 'detail' : 'list');
    useMobileMasterFocus(MobileView);
    const Bootstrap = useBootstrapIdentity();
    const CurrentScope: OperationScope | null = Bootstrap.data ? { ProcessId: Bootstrap.data.ProcessId, Incarnation: Bootstrap.data.Incarnation } : null;
    const RouteId = Params.get('operation') ?? '', RouteProcess = Params.get('process') ?? '', RouteIncarnation = Params.get('incarnation') ?? '';
    const RouteScope: OperationScope | null = RouteProcess && RouteIncarnation ? { ProcessId: RouteProcess, Incarnation: RouteIncarnation } : null;
    const ScopeMatches = !RouteId || !!CurrentScope && !!RouteScope && CurrentScope.ProcessId === RouteScope.ProcessId && CurrentScope.Incarnation === RouteScope.Incarnation;
    const Query = useAdminInfiniteQuery('operations', (Source, Page) => CurrentScope ? Source.GetOperations(Page, CurrentScope) : Promise.resolve({ Items: [], NextCursor: '0', HasMore: false }), CurrentScope ? [CurrentScope.ProcessId, CurrentScope.Incarnation] : ['scope-unavailable']);
    const Operations = Query.data?.pages.flatMap(Page => Page.Items) ?? [];
    const Selected = RouteId && ScopeMatches ? Operations.find(Value => Value.Id === RouteId) ?? null : !RouteId ? Operations[0] ?? null : null;
    const Status = useAdminQuery('operation-status', Source => Selected && CurrentScope ? Source.GetOperationStatus(Selected.Id, CurrentScope) : Promise.reject(new Error('未选择可核验操作。')), { Enabled: !!Selected && !!CurrentScope && ScopeMatches, Scope: [Selected?.Id ?? '', CurrentScope?.ProcessId ?? '', CurrentScope?.Incarnation ?? ''] });
    const Detail = (Status.data?.Id === Selected?.Id ? Status.data : Selected) ?? null;
    const SetOperation = (Value: OperationRecord): void => { if (!CurrentScope) return; const Next = new URLSearchParams(Params); Next.set('operation', Value.Id); Next.set('process', CurrentScope.ProcessId); Next.set('incarnation', CurrentScope.Incarnation); SetParams(Next); SetMobileView('detail'); };
    const Refresh = (): void => { void Promise.all([Bootstrap.refetch(), Query.refetch(), Status.refetch()]); };
    const Completed = Operations.filter(Value => Value.State === 'completed').length, Running = Operations.filter(Value => Value.State === 'accepted' || Value.State === 'running').length, Failed = Operations.filter(Value => ['failed', 'rejected', 'timed_out', 'blocked', 'conflict', 'invalid'].includes(Value.State)).length;
    return <div className="access-page"><PageHeader Title="操作中心" Description="核对管理命令的目标与真实结果；受理不等于执行完成。" Actions={<Button variant="outline" disabled={Query.isFetching || Bootstrap.isFetching} onClick={Refresh}><RefreshCw className={Query.isFetching ? 'animate-spin' : ''} aria-hidden="true" />刷新操作</Button>} />
        {!CurrentScope && <Alert variant="destructive"><CircleAlert aria-hidden="true" /><AlertTitle>当前实例身份尚未核实</AlertTitle><AlertDescription>{Bootstrap.error?.message ?? '读取 Process 与 Incarnation 后才会查询操作记录。'}</AlertDescription></Alert>}
        {RouteId && !ScopeMatches && <Alert variant="destructive"><CircleAlert aria-hidden="true" /><AlertTitle>操作来源实例已变化或链接范围不完整</AlertTitle><AlertDescription>不会在新实例中复用同一个操作 ID。请查看当前实例的操作列表并按目标和时间核对。</AlertDescription></Alert>}
        <section aria-label="操作状态汇总" className="access-summary"><dl className="access-summary-values">
            <Summary Label="已载入" Value={CurrentScope && Query.data ? String(Operations.length) : '—'} />
            <Summary Label="已完成" Value={CurrentScope && Query.data ? String(Completed) : '—'} />
            <Summary Label="进行中" Value={CurrentScope && Query.data ? String(Running) : '—'} />
            <Summary Label="失败 / 拒绝" Value={CurrentScope && Query.data ? String(Failed) : '—'} />
        </dl><p className="access-summary-scope">当前实例已载入范围</p></section>
        <div className="access-workspace">
            <section role="region" aria-label="操作目录" className={`access-directory ${MobileView === 'detail' ? 'hidden md:block' : ''}`} data-mobile-master-list tabIndex={-1}>
                <header className="access-directory-header"><h2 className="font-semibold">近期操作</h2></header>
                <QueryState Pending={Bootstrap.isPending || Query.isPending} Error={Bootstrap.error ?? Query.error} Label="操作记录" HasData={!!CurrentScope && Query.data !== undefined} Retry={Refresh} Retrying={Query.isFetching}
                    Children={Operations.length === 0 ? <EmptyState Title="暂无操作记录" Detail="提交管理命令后，会在当前实例范围内显示结果。" /> : <>
                        <OperationList Rows={Operations} Selected={Selected} OnSelect={SetOperation} />
                        {Query.hasNextPage && <div className="mt-4 flex justify-center"><Button variant="outline" disabled={Query.isFetchingNextPage} onClick={() => void Query.fetchNextPage()}>{Query.isFetchingNextPage ? '正在载入…' : '载入更多操作'}</Button></div>}
                    </>} />
            </section>
            <section role="region" aria-label="操作详情" className={`access-detail ${MobileView === 'list' ? 'hidden md:block' : ''}`}>
                <div className="access-mobile-back md:hidden"><MobileMasterBack Label="返回操作目录" OnClick={() => SetMobileView('list')} /></div>
                <OperationInspector Value={Detail} Pending={!!Selected && Status.isPending} Error={Status.error}
                    Refreshing={Status.isFetching} CanRefresh={!!Selected && !!CurrentScope && ScopeMatches}
                    ReadAt={Status.dataUpdatedAt || Query.dataUpdatedAt}
                    OnRefresh={() => { if (Selected && CurrentScope && ScopeMatches) void Status.refetch(); }} />
            </section>
        </div>
    </div>;
}

function OperationList(Input: Readonly<{ Rows: readonly OperationRecord[]; Selected: OperationRecord | null; OnSelect: (Value: OperationRecord) => void }>): ReactNode {
    return <ul aria-label="操作列表" className="divide-y">{Input.Rows.map(Value => {
        const State = OperationPresentation(Value.State);
        return <li key={Value.Id} className="py-2 first:pt-0">
            <button type="button" aria-label={`${Value.Name} ${Value.Id}`} aria-pressed={Input.Selected?.Id === Value.Id} onClick={() => Input.OnSelect(Value)} className="access-directory-entry">
                <span className="flex flex-wrap items-center justify-between gap-x-2 text-sm font-medium"><span className="[overflow-wrap:anywhere]">{Value.Name}</span><StatusBadge Label={State.Label} Tone={State.Tone} /></span>
                <span className="mt-1 block text-sm text-muted-foreground [overflow-wrap:anywhere]">{Value.Target || '目标未提供'}</span>
                <span className="mt-1 flex flex-wrap gap-x-2 text-xs tabular-nums text-muted-foreground"><span className="font-mono [overflow-wrap:anywhere]">{Value.Id}</span><span>提交于 {FormatTime(Value.StartedAt, true)}</span></span>
            </button>
            <details className="px-3 py-1"><summary className="w-fit cursor-pointer rounded-sm text-xs font-medium text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">记录字段</summary>
                <div className="mt-3 space-y-3"><p className="break-words text-sm">{Value.Message || '消息未提供'}</p>{Value.Failure && <p className="break-words text-sm text-destructive">{Value.Failure}</p>}
                    <dl className="grid gap-2 text-sm"><Fact Label="原始状态" Value={Value.State} /><Fact Label="最后更新" Value={FormatTime(Value.UpdatedAt, true)} /><Fact Label="Correlation ID" Value={Value.CorrelationId} /><Fact Label="Generation" Value={Value.GenerationId ?? '未提供'} /><OperationScopeFacts Value={Value} /></dl>
                </div>
            </details>
        </li>;
    })}</ul>;
}

function OperationInspector(Input: Readonly<{ Value: OperationRecord | null; Pending: boolean; Error: Error | null;
    Refreshing: boolean; CanRefresh: boolean; ReadAt: number; OnRefresh: () => void }>): ReactNode {
    if (Input.Pending) return <p role="status" className="py-12 text-center text-sm text-muted-foreground">正在核验操作状态…</p>;
    if (!Input.Value) return <EmptyState Title="选择一条操作" Detail={Input.Error ? Input.Error.message : '从操作目录选择一条当前实例内的操作。'} />;
    const Value = Input.Value, State = OperationPresentation(Value.State);
    return <div className="access-inspector"><header className="access-inspector-header"><div className="min-w-0"><h2 className="text-xl font-semibold [overflow-wrap:anywhere]">{Value.Name}</h2><p className="access-identity">{Value.Id}</p></div><StatusBadge Label={State.Label} Tone={State.Tone} /></header>
        <Tabs defaultValue="result" className="min-w-0"><TabsList variant="line" className="access-tabs"><TabsTrigger className="flex-none" value="result">结果</TabsTrigger><TabsTrigger className="flex-none" value="scope">作用范围</TabsTrigger></TabsList>
            <TabsContent value="result" className="min-w-0 space-y-4">
                <section className="space-y-3 border-b pb-4" aria-label="操作结果">
                    <div className="flex flex-wrap items-start justify-between gap-2"><div className="min-w-0"><p className="text-xs text-muted-foreground">操作目标</p><h3 className="font-mono font-semibold [overflow-wrap:anywhere]">{Value.Target || '未提供'}</h3></div><p className="text-xs text-muted-foreground">原始状态 · <code>{Value.State}</code></p></div>
                    <p className="text-sm [overflow-wrap:anywhere]">{Value.Message}</p>{Value.Failure && <p className="text-sm text-destructive [overflow-wrap:anywhere]">{Value.Failure}</p>}
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                        <Button type="button" variant="outline" size="sm" disabled={!Input.CanRefresh || Input.Refreshing} onClick={Input.OnRefresh}>
                            <RefreshCw className={Input.Refreshing ? 'animate-spin motion-reduce:animate-none' : ''} aria-hidden="true" />{Input.Refreshing ? '正在查询结果…' : '重新查询结果'}
                        </Button>
                        <p className="text-xs tabular-nums text-muted-foreground">最近成功读取 · {Input.ReadAt ? <time dateTime={new Date(Input.ReadAt).toISOString()}>{FormatTime(new Date(Input.ReadAt).toISOString(), true)}</time> : '未读取'}</p>
                    </div>
                </section>
                <dl className="access-activity-facts" aria-label="操作时间记录"><OperationTimestamp Label="提交时间" Value={Value.StartedAt} /><OperationTimestamp Label="最后更新" Value={Value.UpdatedAt} /></dl>
                {Input.Error && <Alert><CircleAlert aria-hidden="true" /><AlertTitle>状态刷新失败</AlertTitle><AlertDescription>{Input.Error.message}；保留列表最后读取的记录，不能据此推断操作未执行。</AlertDescription></Alert>}
                <section className="border-t pt-4" aria-label="操作核验标识"><h3 className="mb-2 text-sm font-semibold">核验标识</h3><dl className="access-activity-facts"><Fact Label="Correlation ID" Value={Value.CorrelationId} /><Fact Label="Generation" Value={Value.GenerationId ?? '未提供'} /></dl></section>
            </TabsContent>
            <TabsContent value="scope" className="min-w-0 space-y-4"><dl className="access-activity-facts"><OperationScopeFacts Value={Value} /></dl><RelatedLinks Value={Value} /></TabsContent>
        </Tabs>
    </div>;
}

function OperationScopeFacts(Input: Readonly<{ Value: OperationRecord }>): ReactNode {
    const Value = Input.Value;
    return <><Fact Label="Process" Value={Value.ProcessId ?? '未提供'} /><Fact Label="Worker" Value={Value.WorkerId ?? '未提供'} /><Fact Label="账户" Value={Value.AccountId ?? '未提供'} /><Fact Label="Session" Value={Value.SessionId ?? '未提供'} /><Fact Label="Stream" Value={Value.StreamId ?? '未提供'} /><Fact Label="Task" Value={Value.TaskId ?? '未提供'} /><Fact Label="父 Task" Value={Value.ParentTaskId ?? '未提供'} /></>;
}

function Summary(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return <div className="access-summary-reading"><dt>{Input.Label}</dt><dd>{Input.Value}</dd></div>;
}

function OperationTimestamp(Input: Readonly<{ Label: string; Value: string | null | undefined }>): ReactNode {
    return <div className="access-fact"><dt>{Input.Label}</dt><dd>{Input.Value ? <time dateTime={Input.Value}>{FormatTime(Input.Value, true)}</time> : '未提供'}</dd></div>;
}

function RelatedLinks(Input: Readonly<{ Value: OperationRecord }>): ReactNode { const Value = Input.Value; return <div className="flex flex-wrap gap-2">{Value.WorkerId && <NavLink className="inline-flex items-center rounded-md border px-3 py-1.5 text-sm hover:bg-muted" to={`/workers?${new URLSearchParams({ worker: Value.WorkerId, process: Value.ProcessId ?? '', generation: Value.GenerationId ?? '' })}`}>Worker<ExternalLink className="ml-1 size-3.5" /></NavLink>}{Value.AccountId && <NavLink className="inline-flex items-center rounded-md border px-3 py-1.5 text-sm hover:bg-muted" to={`/accounts?account=${encodeURIComponent(Value.AccountId)}`}>账户<ExternalLink className="ml-1 size-3.5" /></NavLink>}</div>; }
function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode { return <div className="access-fact"><dt>{Input.Label}</dt><dd>{Input.Value}</dd></div>; }
