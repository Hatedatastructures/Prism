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
    UInt64Value,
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
        Accounts: PreviewQuery<AccountRecord>;
        Protocols: readonly ProtocolRecord[];
        Params: URLSearchParams;
    }>,
): ReactNode {
    const Ingresses = PresentIngressRows(Input.Ingresses.Data?.Items ?? [])
        .toSorted((Left, Right) =>
            CompareBigIntDesc(Left.Value.ActiveConnections, Right.Value.ActiveConnections) ||
            CompareId(Left.Value.Id, Right.Value.Id),
        )
        .slice(0, 3);
    // 账户预览按身份保持位置，避免流量轮询让正在核对的链接换行。
    const Accounts = (Input.Accounts.Data?.Items ?? [])
        .toSorted((Left, Right) => CompareId(Left.Id, Right.Id))
        .slice(0, 3);
    const Protocols = Input.Protocols.toSorted((Left, Right) =>
        CompareTrafficDesc(Left.Traffic, Right.Traffic) ||
        CompareBigIntDesc(Left.ActiveSessions, Right.ActiveSessions) ||
        CompareId(Left.Id, Right.Id),
    ).slice(0, 3);
    return (
        <section className="overview-preview-grid" aria-label="端口、账户与协议">
            <PreviewPanel
                Title="监听端口"
                Path="/ingresses"
                LinkLabel="查看端口"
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
                Scope={`按流量展示 ${Protocols.length} / ${Input.Protocols.length} 项`}>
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
            ClassName="overview-preview-panel prism-panel"
            Variant="section"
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
                            className="overview-link overview-disclosure min-h-8 w-full justify-between"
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

/** @brief 每行首列可直达对象，状态靠右，范围和计数在次行。 */
function PreviewRow(Input: Readonly<{
    Name: string;
    Path: string;
    Meta?: string;
    Status: ReactNode;
    children: ReactNode;
}>): ReactNode {
    return (
        <li className="overview-preview-row">
            <div className="overview-preview-title">
                <NavLink to={Input.Path}>{Input.Name}</NavLink>
                {Input.Meta && <span>{Input.Meta}</span>}
            </div>
            <div className="overview-preview-state">{Input.Status}</div>
            <div className="overview-preview-values">{Input.children}</div>
        </li>
    );
}

function IngressPreview(
    { Row, HasRuntimeState, Params }: Readonly<{ Row: IngressRecord; HasRuntimeState: boolean; Params: URLSearchParams }>,
): ReactNode {
    const Presentation = DecideIngressRowPresentation(Row, HasRuntimeState);
    const Connections = HasRuntimeState && Row.ActiveConnections !== null
        ? FormatCount(Row.ActiveConnections)
        : '未提供';
    return (
        <PreviewRow
            Name={Row.Transport.toUpperCase()}
            Path={WithTime(`/ingresses?ingress=${encodeURIComponent(Row.Id)}`, Params)}
            Meta={Row.Id}
            Status={<StatusBadge Label={Presentation.Label} Tone={Presentation.Tone} />}>
            {Row.ConfiguredAddress === Row.BoundAddress
                ? <span>监听与绑定 {Row.ConfiguredAddress}</span>
                : <><span>配置监听 {Row.ConfiguredAddress}</span>
                    <span>实际绑定 {Row.BoundAddress ?? '未提供'}</span></>}
            <span>活动连接 {Connections}</span>
            <span>{Row.Protocols.join(' · ') || '协议未提供'}</span>
        </PreviewRow>
    );
}

function AccountPreview({ Row, Params }: Readonly<{ Row: AccountRecord; Params: URLSearchParams }>): ReactNode {
    return (
        <PreviewRow
            Name={Row.Label}
            Path={WithTime(`/accounts?account=${encodeURIComponent(Row.Id)}`, Params)}
            Meta={Row.GroupId ?? '未分组'}
            Status={<StatusBadge Label={Row.Revoked ? '已撤销' : '有效'} />}>
            <span>根连接 {FormatCount(Row.ActiveSessions)}</span>
            <span>累计上行 {FormatBytes(Row.Traffic?.Up)}</span>
            <span>下行 {FormatBytes(Row.Traffic?.Down)}</span>
        </PreviewRow>
    );
}

function ProtocolPreview({ Row, Params }: Readonly<{ Row: ProtocolRecord; Params: URLSearchParams }>): ReactNode {
    const Latency = Row.Latency?.Available && Row.Latency.P95Ms !== null
        ? `${FormatCount(Row.Latency.P95Ms)} ms`
        : '未提供';
    return (
        <PreviewRow
            Name={Row.Name}
            Path={WithTime(`/protocols?protocol=${encodeURIComponent(Row.Id)}`, Params)}
            Meta={`${FormatCount(Row.ConfiguredBindings)} 个绑定`}
            Status={`活动 Session ${FormatCount(Row.ActiveSessions)}`}>
            <span>累计上行 {FormatBytes(Row.Traffic?.Up)}</span>
            <span>下行 {FormatBytes(Row.Traffic?.Down)}</span>
            {Latency !== '未提供' && <span>累计 P95 {Latency}</span>}
            {Row.Coverage && <span className="sr-only">{Row.Coverage}</span>}
        </PreviewRow>
    );
}

function ScopeLabel<Value>(Query: PreviewQuery<Value>, Shown: number): string {
    if (Query.Pending) return '读取中…';
    const Count = Query.Data?.Items.length;
    if (Count === undefined) return '读取失败';
    const Prefix = Query.Error ? '缓存 · ' : '';
    const Suffix = Query.Data?.HasMore ? '+' : '';
    return `${Prefix}展示 ${Shown} / ${Count}${Suffix} 项`;
}

function CompareTrafficDesc(
    Left: Readonly<{ Up: UInt64Value; Down: UInt64Value }> | null | undefined,
    Right: Readonly<{ Up: UInt64Value; Down: UInt64Value }> | null | undefined,
): number {
    const LeftTotal = Left ? BigInt(Left.Up) + BigInt(Left.Down) : -1n;
    const RightTotal = Right ? BigInt(Right.Up) + BigInt(Right.Down) : -1n;
    return LeftTotal > RightTotal ? -1 : LeftTotal < RightTotal ? 1 : 0;
}

function CompareBigIntDesc(Left: UInt64Value | null | undefined, Right: UInt64Value | null | undefined): number {
    const LeftVal = Left !== null && Left !== undefined ? BigInt(Left) : -1n;
    const RightVal = Right !== null && Right !== undefined ? BigInt(Right) : -1n;
    return LeftVal > RightVal ? -1 : LeftVal < RightVal ? 1 : 0;
}

function CompareId(Left: string, Right: string): number {
    return Left < Right ? -1 : Left > Right ? 1 : 0;
}
