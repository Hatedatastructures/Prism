/** @file 操作目录与结果核验共享连续工作面。 */
import { useState } from 'react';
import type { ReactNode } from 'react';
import { CircleAlert, CircleCheck, Clock3, ExternalLink, History, RefreshCw, Timer, TriangleAlert } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { SearchField } from '../../Components/ResControl';
import {
    Badge,
    EmptyState,
    FormatTime,
    MobileMasterBack,
    WorkspacePage,
    QueryState,
    useMobileMasterFocus,
} from '../../Components/Ui';
import type { OperationRecord, OperationScope } from '../../Services/DataSource';
import { ConfirmAct } from '../../Components/ConfirmAct';
import { ActionNote } from '../ActionNote';
import { OperationDetail, OperationPresentation, OperationTitle } from './OpPresent';
import { useAdminInfiniteQuery, useAdminQuery, useBootstrapIdentity, useAdminMutation } from '../UseOps';

export default function OpsPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const MobileView = Params.get('mobile_view') === 'list'
        ? 'list'
        : Params.has('operation') ? 'detail' : 'list';
    const ReturnToDirectory = (): void => {
        const Next = new URLSearchParams(Params);
        Next.set('mobile_view', 'list');
        SetParams(Next, { replace: true });
    };
    const [Search, SetSearch] = useState('');
    useMobileMasterFocus(MobileView);
    const Bootstrap = useBootstrapIdentity();
    const CurrentScope: OperationScope | null = Bootstrap.data
        ? { ProcessId: Bootstrap.data.ProcessId, Incarnation: Bootstrap.data.Incarnation }
        : null;
    const RouteId = Params.get('operation') ?? '',
        RouteProcess = Params.get('process') ?? '',
        RouteIncarnation = Params.get('incarnation') ?? '';
    const RouteScope: OperationScope | null =
        RouteProcess && RouteIncarnation ? { ProcessId: RouteProcess, Incarnation: RouteIncarnation } : null;
    const ScopeMatches =
        !RouteId ||
        (!!CurrentScope &&
            !!RouteScope &&
            CurrentScope.ProcessId === RouteScope.ProcessId &&
            CurrentScope.Incarnation === RouteScope.Incarnation);
    const Query = useAdminInfiniteQuery(
        'operations',
        (Source, Page) =>
            CurrentScope
                ? Source.GetOperations(Page, CurrentScope)
                : Promise.resolve({ Items: [], NextCursor: '0', HasMore: false }),
        CurrentScope ? [CurrentScope.ProcessId, CurrentScope.Incarnation] : ['scope-unavailable'],
    );
    const Operations = Query.data?.pages.flatMap(Page => Page.Items) ?? [];
    const SearchTerm = Search.trim().toLocaleLowerCase();
    const VisibleOperations = Operations.filter(Value =>
        `${Value.Name} ${OperationTitle(Value.Name)} ${Value.Target ?? ''} ${Value.Id}`.toLocaleLowerCase().includes(SearchTerm),
    );
    const Selected =
        RouteId && ScopeMatches
            ? (Operations.find(Value => Value.Id === RouteId) ?? null)
            : !RouteId
              ? (VisibleOperations[0] ?? null)
              : null;
    const Status = useAdminQuery(
        'operation-status',
        Source =>
            Selected && CurrentScope
                ? Source.GetOperationStatus(Selected.Id, CurrentScope)
                : Promise.reject(new Error('未选择可核验操作。')),
        {
            Enabled: !!Selected && !!CurrentScope && ScopeMatches,
            Scope: [Selected?.Id ?? '', CurrentScope?.ProcessId ?? '', CurrentScope?.Incarnation ?? ''],
        },
    );
    const Detail = OperationDetail(Selected, Status.data);
    const SetOperation = (Value: OperationRecord): void => {
        if (!CurrentScope) return;
        const Next = new URLSearchParams(Params);
        Next.set('operation', Value.Id);
        Next.delete('mobile_view');
        Next.set('process', CurrentScope.ProcessId);
        Next.set('incarnation', CurrentScope.Incarnation);
        SetParams(Next);
    };
    const Refresh = (): void => {
        void Promise.all([
            Bootstrap.refetch(),
            Query.refetch(),
            ...(Selected && CurrentScope && ScopeMatches ? [Status.refetch()] : []),
        ]);
    };
    const Completed = Operations.filter(Value => Value.State === 'completed').length,
        Running = Operations.filter(Value => Value.State === 'accepted' || Value.State === 'running').length,
        Failed = Operations.filter(Value =>
            ['failed', 'rejected', 'timed_out', 'blocked', 'conflict', 'invalid', 'unavailable', 'interrupted'].includes(Value.State),
        ).length;
    return (
        <WorkspacePage
            ClassName="access-page operations-console"
            MobileView={MobileView}
            Title="操作中心"
            Actions={
                <Button
                    variant="outline"
                    disabled={Query.isFetching || Bootstrap.isFetching}
                    onClick={Refresh}>
                    <RefreshCw className={Query.isFetching ? 'animate-spin' : ''} aria-hidden="true" />
                    刷新操作
                </Button>
            }>
            {!CurrentScope && (
                <Alert variant="destructive">
                    <CircleAlert aria-hidden="true" />
                    <AlertTitle>当前实例身份尚未核实</AlertTitle>
                    <AlertDescription>
                        {Bootstrap.error?.message ?? '读取 Process 与 Incarnation 后才会查询操作记录。'}
                    </AlertDescription>
                </Alert>
            )}
            {RouteId && !ScopeMatches && (
                <Alert variant="destructive">
                    <CircleAlert aria-hidden="true" />
                    <AlertTitle>操作来源实例已变化或链接范围不完整</AlertTitle>
                    <AlertDescription>
                        不会在新实例中复用同一个操作 ID。请查看当前实例的操作列表并按目标和时间核对。
                    </AlertDescription>
                </Alert>
            )}
            <div className="access-workspace prism-spread">
                <section
                    role="region"
                    aria-label="操作目录"
                    className={`access-directory prism-panel ${MobileView === 'detail' ? 'hidden md:block' : ''}`}
                    data-mobile-master-list
                    tabIndex={-1}>
                    <header className="access-directory-header">
                        <h2>近期操作</h2>
                        <span className="access-directory-count">
                            {CurrentScope && Query.data ? VisibleOperations.length : '—'}
                            {!SearchTerm && Query.hasNextPage ? '+' : ''}
                        </span>
                    </header>
                    <section className="access-toolbar" aria-label="操作检索">
                        <SearchField
                            Label="搜索操作"
                            Value={Search}
                            OnValueChange={SetSearch}
                            Placeholder="命令、目标或操作 ID"
                            ClassName="access-toolbar-search"
                        />
                    </section>
                    <QueryState
                        Pending={Bootstrap.isPending || Query.isPending}
                        Error={Bootstrap.error ?? Query.error}
                        Label="操作记录"
                        HasData={!!CurrentScope && Query.data !== undefined}
                        Retry={Refresh}
                        Retrying={Query.isFetching}
                        Children={
                            <>
                                {VisibleOperations.length === 0 ? (
                                    <EmptyState
                                        Title={SearchTerm ? '没有匹配的操作' : '暂无操作记录'}
                                        Detail={
                                            SearchTerm
                                                ? '调整搜索词，或继续载入操作以核对更早的记录。'
                                                : '提交管理命令后，会在当前实例范围内显示结果。'
                                        }
                                    />
                                ) : (
                                    <OperationList
                                        Rows={VisibleOperations}
                                        Selected={Selected}
                                        OnSelect={SetOperation}
                                    />
                                )}
                                {Query.hasNextPage && (
                                    <div className="access-directory-more">
                                        <Button
                                            variant="outline"
                                            disabled={Query.isFetchingNextPage}
                                            onClick={() => void Query.fetchNextPage()}>
                                            {Query.isFetchingNextPage ? '正在载入…' : '载入更多操作'}
                                        </Button>
                                    </div>
                                )}
                            </>
                        }
                    />
                </section>
                <section
                    role="region"
                    aria-label="操作详情"
                    className={`access-detail prism-panel ${MobileView === 'list' ? 'hidden md:block' : ''}`}>
                    <div className="access-mobile-back md:hidden">
                        <MobileMasterBack Label="返回操作目录" OnClick={ReturnToDirectory} />
                    </div>
                    {Selected && !VisibleOperations.includes(Selected) && (
                        <p className="access-outside-filter" role="status">当前操作不在搜索结果中，仍显示所选操作。</p>
                    )}
                    <OperationInspector
                        Value={Detail}
                        Pending={!!Selected && Status.isPending}
                        Error={Status.error}
                        Refreshing={Status.isFetching}
                        CanRefresh={!!Selected && !!CurrentScope && ScopeMatches}
                        ReadAt={Status.dataUpdatedAt || Query.dataUpdatedAt}
                        OnRefresh={() => {
                            if (Selected && CurrentScope && ScopeMatches) void Status.refetch();
                        }}
                    />
                </section>
                <section aria-label="操作状态汇总" className="access-summary prism-panel">
                    <dl className="access-summary-values">
                        <Summary
                            Label="已载入"
                            Value={CurrentScope && Query.data ? String(Operations.length) : '—'}
                        />
                        <Summary Label="已完成" Value={CurrentScope && Query.data ? String(Completed) : '—'} />
                        <Summary Label="进行中" Value={CurrentScope && Query.data ? String(Running) : '—'} />
                        <Summary Label="失败 / 拒绝" Value={CurrentScope && Query.data ? String(Failed) : '—'} />
                    </dl>
                    <p className="access-summary-scope">当前实例已载入范围</p>
                </section>
            </div>
            {CurrentScope && ScopeMatches && Bootstrap.data && !Bootstrap.error &&
                !Bootstrap.data.ReadOnly && Bootstrap.data.Capabilities.includes('process.drain') && (
                    <DrainControl key={CurrentScope.Incarnation} Scope={CurrentScope} />
                )}
        </WorkspacePage>
    );
}

function DrainControl({ Scope }: Readonly<{ Scope: OperationScope }>): ReactNode {
    const Drain = useAdminMutation(async (Source, Target: OperationScope) => {
        if (!Source.DrainProcess) throw new Error('当前实例不支持进程排空。');
        return Source.DrainProcess(Target);
    });
    const Sent = Drain.data && ['accepted', 'running', 'unknown', 'completed'].includes(Drain.data.Status ?? '');
    return (
        <details className="prism-panel p-4 text-sm">
            <summary className="cursor-pointer font-medium">进程维护</summary>
            <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                <p className="text-muted-foreground">停止全部端口接入，排空后退出当前 Prism 进程。管理页面将失去连接。</p>
                <ConfirmAct Label="排空并退出" Title="排空全部工作线程并退出进程？"
                    Description={`目标进程 ${Scope.ProcessId} · 实例 ${Scope.Incarnation.slice(0, 8)}。操作影响全部端口和账户。恢复服务需要重新启动 Prism。`}
                    ConfirmLabel="确认排空并退出" Tone="danger" Busy={Drain.isPending} Disabled={!!Sent}
                    OnConfirm={() => Drain.mutateAsync(Scope)} />
            </div>
            {Drain.data && <ActionNote Result={Drain.data} />}
        </details>
    );
}

function OperationIcon({ Value }: Readonly<{ Value: OperationRecord }>): ReactNode {
    const State = OperationPresentation(Value.State);
    const Icon = State.Tone === 'good' ? CircleCheck : State.Tone === 'danger' ? CircleAlert :
        State.Tone === 'warning' ? TriangleAlert : Value.State === 'running' ? Timer :
        Value.State === 'accepted' ? Clock3 : History;
    return <span className="operation-symbol" data-tone={State.Tone} aria-hidden="true"><Icon /></span>;
}

function OperationList(
    Input: Readonly<{
        Rows: readonly OperationRecord[];
        Selected: OperationRecord | null;
        OnSelect: (Value: OperationRecord) => void;
    }>,
): ReactNode {
    return (
        <ul aria-label="操作列表" className="access-directory-list">
            {Input.Rows.map(Value => {
                const State = OperationPresentation(Value.State);
                return (
                    <li key={Value.Id} className="access-operation-entry">
                        <button
                            type="button"
                            aria-label={`${OperationTitle(Value.Name)} ${Value.Id}`}
                            aria-pressed={Input.Selected?.Id === Value.Id}
                            onClick={() => Input.OnSelect(Value)}
                            className="access-directory-entry">
                            <OperationIcon Value={Value} />
                            <span className="access-directory-title">
                                <span className="access-directory-name">{OperationTitle(Value.Name)}</span>
                                <Badge ClassName="access-inline-status" Tone={State.Tone} Dot>
                                    {State.Label}
                                </Badge>
                            </span>
                            <span className="access-directory-meta">
                                {Value.Target || '目标未提供'}
                            </span>
                            <span className="access-directory-id">{Value.Id}</span>
                            <span className="access-directory-meta">提交于 {FormatTime(Value.StartedAt, true)}</span>
                        </button>
                        <details className="access-record-fields">
                            <summary>记录字段</summary>
                            <div className="mt-3 space-y-3">
                                <p className="break-words text-sm">{Value.Message || '消息未提供'}</p>
                                {Value.Failure && (
                                    <p className="break-words text-sm text-destructive">{Value.Failure}</p>
                                )}
                                <dl className="grid gap-2 text-sm">
                                    <Fact Label="原始状态" Value={Value.State} />
                                    <Fact Label="最后更新" Value={FormatTime(Value.UpdatedAt, true)} />
                                    <Fact Label="Correlation ID" Value={Value.CorrelationId} />
                                    <Fact Label="Generation" Value={Value.GenerationId ?? '未提供'} />
                                    <OperationScopeFacts Value={Value} />
                                </dl>
                            </div>
                        </details>
                    </li>
                );
            })}
        </ul>
    );
}

function OperationInspector(
    Input: Readonly<{
        Value: OperationRecord | null;
        Pending: boolean;
        Error: Error | null;
        Refreshing: boolean;
        CanRefresh: boolean;
        ReadAt: number;
        OnRefresh: () => void;
    }>,
): ReactNode {
    if (Input.Pending)
        return (
            <p role="status" className="py-12 text-center text-sm text-muted-foreground">
                正在核验操作状态…
            </p>
        );
    if (!Input.Value)
        return (
            <EmptyState
                Title="选择一条操作"
                Detail={Input.Error ? Input.Error.message : '从操作目录选择一条当前实例内的操作。'}
            />
        );
    const Value = Input.Value,
        State = OperationPresentation(Value.State);
    return (
        <div className="access-inspector">
            <header className="access-inspector-header">
                <div className="access-record-heading">
                    <OperationIcon Value={Value} />
                    <h2 className="access-object-title">{OperationTitle(Value.Name)}</h2>
                    <p className="access-identity">操作 ID · {Value.Id}</p>
                </div>
            </header>
            <Tabs defaultValue="result" className="min-w-0">
                <TabsList className="access-tabs">
                    <TabsTrigger className="flex-none" value="result">
                        结果
                    </TabsTrigger>
                    <TabsTrigger className="flex-none" value="scope">
                        作用范围
                    </TabsTrigger>
                </TabsList>
                <TabsContent value="result" className="access-tab-content access-operation-result">
                    <section className="access-operation-outcome" data-result={Value.State} data-tone={State.Tone} aria-label="操作结果">
                        <div className="access-operation-reading">
                            <div className="access-operation-heading">
                                <div>
                                    <p className="access-section-title">当前结果</p>
                                    <h3 className="access-operation-state" data-tone={State.Tone}>{State.Label}</h3>
                                </div>
                                <p className="access-operation-raw">
                                    原始状态 · <code>{Value.State}</code>
                                </p>
                            </div>
                            <p className="access-operation-message">{Value.Message || '消息未提供'}</p>
                            {Value.Failure && (
                                <p className="text-sm text-destructive [overflow-wrap:anywhere]">
                                    {Value.Failure}
                                </p>
                            )}
                        </div>
                        <div className="access-operation-actions">
                            <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={!Input.CanRefresh || Input.Refreshing}
                                onClick={Input.OnRefresh}>
                                <RefreshCw
                                    className={
                                        Input.Refreshing ? 'animate-spin motion-reduce:animate-none' : ''
                                    }
                                    aria-hidden="true"
                                />
                                {Input.Refreshing ? '正在查询结果…' : '重新查询结果'}
                            </Button>
                            <p className="text-xs tabular-nums text-muted-foreground">{'最近成功读取 · '}{Input.ReadAt ? (
                                    <time dateTime={new Date(Input.ReadAt).toISOString()}>
                                        {FormatTime(new Date(Input.ReadAt).toISOString(), true)}
                                    </time>
                                ) : (
                                    '未读取'
                                )}
                            </p>
                        </div>
                    </section>
                    {Input.Error && (
                        <Alert>
                            <CircleAlert aria-hidden="true" />
                            <AlertTitle>状态刷新失败</AlertTitle>
                            <AlertDescription>
                                {Input.Error.message}；保留最近读取的记录，不能据此推断操作未执行。
                            </AlertDescription>
                        </Alert>
                    )}
                    <section className="access-operation-context" aria-label="操作目标与时间">
                        <h3 className="access-section-heading">目标与时间</h3>
                        <dl className="access-operation-facts" aria-label="操作时间记录">
                            <Fact Label="操作目标" Value={Value.Target || '未提供'} />
                            <OperationTimestamp Label="提交时间" Value={Value.StartedAt} />
                            <OperationTimestamp Label="最后更新" Value={Value.UpdatedAt} />
                        </dl>
                    </section>
                    <section className="access-operation-context" aria-label="操作核验标识">
                        <h3 className="access-section-heading">核验标识</h3>
                        <dl className="access-activity-facts">
                            <Fact Label="Correlation ID" Value={Value.CorrelationId} />
                            <Fact Label="Generation" Value={Value.GenerationId ?? '未提供'} />
                        </dl>
                    </section>
                </TabsContent>
                <TabsContent value="scope" className="access-tab-content space-y-4">
                    <dl className="access-activity-facts">
                        <OperationScopeFacts Value={Value} />
                    </dl>
                    <RelatedLinks Value={Value} />
                </TabsContent>
            </Tabs>
        </div>
    );
}

function OperationScopeFacts(Input: Readonly<{ Value: OperationRecord }>): ReactNode {
    const Value = Input.Value;
    return (
        <>
            <Fact Label="Process" Value={Value.ProcessId ?? '未提供'} />
            <Fact Label="Worker" Value={Value.WorkerId ?? '未提供'} />
            <Fact Label="账户" Value={Value.AccountId ?? '未提供'} />
            <Fact Label="Session" Value={Value.SessionId ?? '未提供'} />
            <Fact Label="Stream" Value={Value.StreamId ?? '未提供'} />
            <Fact Label="Task" Value={Value.TaskId ?? '未提供'} />
            <Fact Label="父 Task" Value={Value.ParentTaskId ?? '未提供'} />
        </>
    );
}

function Summary(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="access-summary-reading">
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}

function OperationTimestamp(Input: Readonly<{ Label: string; Value: string | null | undefined }>): ReactNode {
    return (
        <div className="access-fact">
            <dt>{Input.Label}</dt>
            <dd>
                {Input.Value ? <time dateTime={Input.Value}>{FormatTime(Input.Value, true)}</time> : '未提供'}
            </dd>
        </div>
    );
}

function RelatedLinks(Input: Readonly<{ Value: OperationRecord }>): ReactNode {
    const Value = Input.Value;
    return (
        <div className="flex flex-wrap gap-2">
            {Value.WorkerId && (
                <NavLink
                    className="inline-flex items-center rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
                    to={`/workers?${new URLSearchParams({ worker: Value.WorkerId, process: Value.ProcessId ?? '', generation: Value.GenerationId ?? '' })}`}>
                    Worker
                    <ExternalLink className="ml-1 size-3.5" />
                </NavLink>
            )}
            {Value.AccountId && (
                <NavLink
                    className="inline-flex items-center rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
                    to={`/accounts?account=${encodeURIComponent(Value.AccountId)}`}>
                    账户
                    <ExternalLink className="ml-1 size-3.5" />
                </NavLink>
            )}
        </div>
    );
}
function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="access-fact">
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}
