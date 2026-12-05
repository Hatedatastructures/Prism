import { useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, ChevronDown } from 'lucide-react';
import { NavLink } from 'react-router';
import { EmptyState, FormatBytes, FormatCount, Panel, StatusBadge } from '../../Components/Ui';
import type {
    AccountRecord,
    CursorPage,
    IngressRecord,
    ProtocolRecord,
    WorkerRecord,
} from '../../Services/DataSource';
import { DecideIngressRowPresentation, PresentIngressRows } from '../Ingresses/IngressFmt';
import { WithTime } from '../TimeRange';

/**
 * @brief 概览资源预览使用的分页数据、加载及错误状态。
 * @template Value 分页中单条资源的类型。
 */
type PreviewQuery<Value> = Readonly<{
    Data: CursorPage<Value> | undefined;
    Pending: boolean;
    Error: Error | null;
}>;

/** @brief 首页只预览稳定排序的三条资源；载入范围、失败和完整目录入口持续可见。 */
export function HomeCards(
    Input: Readonly<{
        Ingresses: PreviewQuery<IngressRecord>;
        Workers: PreviewQuery<WorkerRecord>;
        Accounts: PreviewQuery<AccountRecord>;
        Protocols: readonly ProtocolRecord[];
        Params: URLSearchParams;
    }>,
): ReactNode {
    const Ingresses = PresentIngressRows(Input.Ingresses.Data?.Items ?? [])
        .toSorted((Left, Right) => CompareId(Left.Value.Id, Right.Value.Id))
        .slice(0, 3);
    const Workers = (Input.Workers.Data?.Items ?? [])
        .toSorted((Left, Right) =>
            CompareId(
                `${Left.ProcessId}:${Left.GenerationId}:${Left.Id}`,
                `${Right.ProcessId}:${Right.GenerationId}:${Right.Id}`,
            ),
        )
        .slice(0, 3);
    const Accounts = (Input.Accounts.Data?.Items ?? [])
        .toSorted((Left, Right) => CompareId(Left.Id, Right.Id))
        .slice(0, 3);
    const Protocols = Input.Protocols.toSorted((Left, Right) => CompareId(Left.Id, Right.Id)).slice(0, 3);
    return (
        <div className="overview-preview-grid">
            <section className="overview-preview-group" aria-label="入口和调度">
                <PreviewPanel
                    Title="监听端口"
                    Path="/ingresses"
                    LinkLabel="查看入口"
                    Params={Input.Params}
                    Count={Ingresses.length}
                    Scope={ScopeLabel(Input.Ingresses, Ingresses.length)}
                    Pending={Input.Ingresses.Pending}
                    Error={Input.Ingresses.Error}>
                    {Ingresses.length === 0 ? (
                        <EmptyState
                            Title="尚无入口记录"
                            Detail="配置并发布监听后，这里会显示真实绑定能力。"
                        />
                    ) : (
                        <ul className="divide-y">
                            {Ingresses.map(Row => (
                                <IngressPreview
                                    key={Row.Value.Id}
                                    Row={Row.Value}
                                    HasRuntimeState={Row.HasRuntimeState}
                                    Params={Input.Params}
                                />
                            ))}
                        </ul>
                    )}
                </PreviewPanel>
                <PreviewPanel
                    Title="Worker 调度"
                    Path="/workers"
                    LinkLabel="查看全部 Worker"
                    Params={Input.Params}
                    Count={Workers.length}
                    Scope={ScopeLabel(Input.Workers, Workers.length)}
                    Pending={Input.Workers.Pending}
                    Error={Input.Workers.Error}>
                    {Workers.length === 0 ? (
                        <EmptyState
                            Title="尚无 Worker 记录"
                            Detail="运行时返回 Worker 后会在此显示调度槽位。"
                        />
                    ) : (
                        <ul className="divide-y">
                            {Workers.map(Row => (
                                <WorkerPreview
                                    key={`${Row.ProcessId}-${Row.GenerationId}-${Row.Id}`}
                                    Row={Row}
                                    Params={Input.Params}
                                />
                            ))}
                        </ul>
                    )}
                </PreviewPanel>
            </section>
            <section className="overview-preview-group" aria-label="账户和协议">
                <PreviewPanel
                    Title="账户使用"
                    Path="/accounts"
                    LinkLabel="管理账户"
                    Params={Input.Params}
                    Count={Accounts.length}
                    Scope={ScopeLabel(Input.Accounts, Accounts.length)}
                    Pending={Input.Accounts.Pending}
                    Error={Input.Accounts.Error}>
                    {Accounts.length === 0 ? (
                        <EmptyState Title="尚无账户记录" Detail="配置代理账户后会在此显示其使用状态。" />
                    ) : (
                        <ul className="divide-y">
                            {Accounts.map(Row => (
                                <AccountPreview key={Row.Id} Row={Row} Params={Input.Params} />
                            ))}
                        </ul>
                    )}
                </PreviewPanel>
                <PreviewPanel
                    Title="协议使用"
                    Path="/protocols"
                    LinkLabel="查看协议"
                    Params={Input.Params}
                    Count={Protocols.length}
                    Scope={`展示 ${Protocols.length} / 概览返回 ${Input.Protocols.length} 条 · 统计范围按每条记录标明`}>
                    {Protocols.length === 0 ? (
                        <EmptyState Title="暂无协议配置" Detail="后端返回协议配置后会显示其统计覆盖。" />
                    ) : (
                        <ul className="divide-y">
                            {Protocols.map(Row => (
                                <ProtocolPreview key={Row.Id} Row={Row} Params={Input.Params} />
                            ))}
                        </ul>
                    )}
                </PreviewPanel>
            </section>
        </div>
    );
}

function PreviewPanel(
    Input: Readonly<{
        Title: string;
        Path: string;
        LinkLabel: string;
        Params: URLSearchParams;
        Count: number;
        Scope: string;
        Pending?: boolean;
        Error?: Error | null;
        children: ReactNode;
    }>,
): ReactNode {
    const [Expanded, SetExpanded] = useState(false);
    const ContentId = `overview-preview-${Input.Path.slice(1)}`;
    const IsPreviewVisible = Expanded || (Input.Count === 0 && !Input.Error);
    return (
        <Panel
            ClassName="overview-preview-panel"
            HeadingLevel={3}
            Title={Input.Title}
            Subtitle={Input.Scope}
            Action={
                <NavLink className="overview-link" to={WithTime(Input.Path, Input.Params)}>
                    {Input.LinkLabel}
                    <ArrowRight aria-hidden="true" />
                </NavLink>
            }>
            {Input.Pending ? (
                <p role="status" className="text-sm text-muted-foreground">
                    正在读取{Input.Title}…
                </p>
            ) : (
                <>
                    {Input.Error && (
                        <p role="status" className="mb-2 text-sm text-destructive">
                            读取失败：{Input.Error.message}
                            {Input.Count > 0 ? '；下方保留上次成功读取的记录。' : '；当前范围无法核对。'}
                        </p>
                    )}
                    {Input.Count > 0 && (
                        <button
                            type="button"
                            aria-label={`${Expanded ? '收起' : '展开'}${Input.Title}预览`}
                            className="overview-link overview-disclosure min-h-8 w-full justify-between lg:hidden"
                            aria-expanded={Expanded}
                            aria-controls={ContentId}
                            onClick={() => SetExpanded(Value => !Value)}>
                            {Expanded ? '收起预览' : `展开 ${Input.Count} 条预览`}
                            <ChevronDown aria-hidden="true" />
                        </button>
                    )}
                    <div
                        id={ContentId}
                        className={IsPreviewVisible ? 'min-w-0' : 'hidden min-w-0 lg:block'}
                        data-preview-expanded={Expanded}>
                        {Input.children}
                    </div>
                </>
            )}
        </Panel>
    );
}

function IngressPreview(
    Input: Readonly<{ Row: IngressRecord; HasRuntimeState: boolean; Params: URLSearchParams }>,
): ReactNode {
    const Row = Input.Row,
        Presentation = DecideIngressRowPresentation(Row, Input.HasRuntimeState);
    return (
        <li className="space-y-2 py-3 first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-start justify-between gap-2">
                <NavLink
                    className="min-w-0 font-medium hover:underline"
                    to={WithTime(`/ingresses?ingress=${encodeURIComponent(Row.Id)}`, Input.Params)}>
                    {Row.Transport.toUpperCase()}{' '}
                    <span className="ml-1 break-all font-mono text-xs font-normal text-muted-foreground">
                        {Row.Id}
                    </span>
                </NavLink>
                <StatusBadge Label={Presentation.Label} Tone={Presentation.Tone} />
            </div>
            <div className="grid gap-1 text-xs text-muted-foreground sm:grid-cols-2">
                <p className="break-all">
                    配置监听 <span className="font-mono text-foreground">{Row.ConfiguredAddress}</span>
                </p>
                <p className="break-all">
                    实际绑定 <span className="font-mono text-foreground">{Row.BoundAddress ?? '未提供'}</span>
                </p>
            </div>
            <p className="text-xs leading-5 text-muted-foreground">{'活动连接 '}<span className="font-medium text-foreground">
                    {Input.HasRuntimeState && Row.ActiveConnections !== null
                        ? FormatCount(Row.ActiveConnections)
                        : '未提供'}
                </span>
                <span className="mx-2">·</span>
                {Row.Protocols.join(' · ') || '协议未提供'}
            </p>
        </li>
    );
}

function WorkerPreview(Input: Readonly<{ Row: WorkerRecord; Params: URLSearchParams }>): ReactNode {
    const Row = Input.Row;
    const Path = `/workers?worker=${encodeURIComponent(Row.Id)}&process=${encodeURIComponent(Row.ProcessId)}&generation=${encodeURIComponent(Row.GenerationId)}`;
    return (
        <li className="space-y-2 py-3 first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                    <NavLink className="font-medium hover:underline" to={WithTime(Path, Input.Params)}>
                        {Row.Name}
                    </NavLink>
                    <p className="break-all font-mono text-xs text-muted-foreground">
                        {Row.Name === Row.Id
                            ? `Generation ${Row.GenerationId}`
                            : `${Row.Id} · G${Row.GenerationId}`}
                    </p>
                </div>
                <StatusBadge
                    Label={Row.Accepting ? '接收中' : Row.State === 'draining' ? '排空中' : '已停止'}
                />
            </div>
            <p className="text-xs text-muted-foreground">
                活动任务 <span className="font-medium text-foreground">{FormatCount(Row.ActiveTasks)}</span>
                <span className="mx-2">·</span>{'命令邮箱 '}<span className="font-medium text-foreground">
                    {FormatCount(Row.QueueDepth)} / {FormatCount(Row.QueueCapacity)}
                </span>
            </p>
            <p className="text-xs text-muted-foreground">
                累计派发队列满 {FormatCount(Row.DispatchFull)} · 命令失败 {FormatCount(Row.CommandsFailed)}
            </p>
        </li>
    );
}

function AccountPreview(Input: Readonly<{ Row: AccountRecord; Params: URLSearchParams }>): ReactNode {
    const Row = Input.Row;
    return (
        <li className="space-y-2 py-3 first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                    <NavLink
                        className="font-medium hover:underline"
                        to={WithTime(`/accounts?account=${encodeURIComponent(Row.Id)}`, Input.Params)}>
                        {Row.Label}
                    </NavLink>
                    <p className="break-all text-xs text-muted-foreground">{Row.GroupId ?? '未分组'}</p>
                </div>
                <StatusBadge Label={Row.Revoked ? '已撤销' : '有效'} />
            </div>
            <p className="text-xs text-muted-foreground">
                根连接 <span className="font-medium text-foreground">{FormatCount(Row.ActiveSessions)}</span>
                <span className="mx-2">·</span>累计上行 {FormatBytes(Row.Traffic?.Up)}{' · 下行 '}{FormatBytes(Row.Traffic?.Down)}
            </p>
        </li>
    );
}

function ProtocolPreview(Input: Readonly<{ Row: ProtocolRecord; Params: URLSearchParams }>): ReactNode {
    const Row = Input.Row;
    return (
        <li className="space-y-2 py-3 first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-start justify-between gap-2">
                <NavLink
                    className="font-medium hover:underline"
                    to={WithTime(`/protocols?protocol=${encodeURIComponent(Row.Id)}`, Input.Params)}>
                    {Row.Name}
                </NavLink>
                <span className="text-xs text-muted-foreground">
                    {FormatCount(Row.ConfiguredBindings)} 个绑定
                </span>
            </div>
            <p className="text-xs text-muted-foreground">{'活动 Session '}<span className="font-medium text-foreground">{FormatCount(Row.ActiveSessions)}</span>
                <span className="mx-2">·</span>累计上行 {FormatBytes(Row.Traffic?.Up)}{' · 下行 '}{FormatBytes(Row.Traffic?.Down)}
            </p>
            <p className="text-xs leading-5 text-muted-foreground">
                {Row.Coverage || '统计范围未提供'}{' · 累计 P95 '}{Row.Latency?.Available && Row.Latency.P95Ms !== null
                    ? `${FormatCount(Row.Latency.P95Ms)} ms`
                    : '未提供'}
            </p>
        </li>
    );
}

function ScopeLabel<Value>(Query: PreviewQuery<Value>, Shown: number): string {
    if (Query.Pending) return '正在核对已载入范围';
    const Count = Query.Data?.Items.length;
    if (Count === undefined) return '读取失败，载入范围未知';
    return `${Query.Error ? '上次成功读取 · ' : ''}展示 ${Shown} / 已载入 ${Count} 条${Query.Data?.HasMore ? ' · 仍有未载入记录' : ' · 当前返回范围'}`;
}

function CompareId(Left: string, Right: string): number {
    return Left < Right ? -1 : Left > Right ? 1 : 0;
}
