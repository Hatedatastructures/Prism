/** @file 以横向监听清单和选中入口趋势构成的代理入口页。 */
import { useMemo } from 'react';
import type { ReactNode } from 'react';
import { RefreshCw, Search as SearchIcon } from 'lucide-react';
import { useSearchParams } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Input } from '@/Components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import {
    Badge,
    EmptyState,
    FormatCount,
    LoadMoreButton,
    PageHeader,
    QueryState,
    StatusBadge,
} from '../../Components/Ui';
import type { IngressRecord } from '../../Services/DataSource';
import { HistPanel } from '../HistPanel';
import { TimeRangeControl } from '../TimeRange';
import { useAdminInfiniteQuery } from '../UseOps';
import { DecideIngressRowPresentation, PresentIngressRows } from './IngressFmt';

export default function IngressUi(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const Query = useAdminInfiniteQuery('ingresses', (Source, Page) => Source.GetIngresses(Page));
    const Pages = Query.data?.pages;
    const Rows = useMemo(() => Pages?.flatMap(Page => Page.Items) ?? [], [Pages]);
    const DisplayRows = useMemo(() => PresentIngressRows(Rows), [Rows]);
    const RuntimeRows = DisplayRows.filter(Row => Row.HasRuntimeState).map(Row => Row.Value);
    const Ready = RuntimeRows.filter(Row => Row.Ready).length;
    const Bound = RuntimeRows.filter(Row => Row.BoundAddress !== null).length;
    const MeasuredConnections = RuntimeRows.filter(Row => Row.ActiveConnections !== null);
    const Connections = MeasuredConnections.reduce(
        (Total, Row) => Total + BigInt(Row.ActiveConnections!),
        0n,
    ).toString();
    const Search = Params.get('ingress_q') ?? '';
    const Filtered = useMemo(() => {
        const Needle = Search.trim().toLocaleLowerCase();
        return Needle
            ? DisplayRows.filter(({ Value }) =>
                  `${Value.Id} ${Value.Transport} ${Value.ConfiguredAddress} ${Value.BoundAddress ?? ''} ${Value.Protocols.join(' ')} ${Value.Carriers.join(' ')}`
                      .toLocaleLowerCase()
                      .includes(Needle),
              )
            : DisplayRows;
    }, [DisplayRows, Search]);
    const FocusId = Params.get('ingress') ?? '';
    const Focus = FocusId ? (Filtered.find(Row => Row.Value.Id === FocusId) ?? null) : null;
    const Select = (Row: IngressRecord): void => {
        const Next = new URLSearchParams(Params);
        if (Row.Id === FocusId) {
            Next.delete('ingress');
            Next.delete('transport');
        } else {
            Next.set('ingress', Row.Id);
            Next.set('transport', Row.Transport);
        }
        SetParams(Next);
    };
    const UpdateSearch = (Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value) Next.set('ingress_q', Value);
        else Next.delete('ingress_q');
        SetParams(Next, { replace: true });
    };
    const Refresh = async (): Promise<void> => {
        await Query.refetch();
    };
    const SnapshotCaption = !Query.data
        ? Query.error ? '快照读取失败。' : '等待快照。'
        : Query.hasNextPage ? '汇总仅包含已载入记录，仍有更多分页。' : '汇总基于已载入记录。';
    const ConnectionDetail = !Query.data
        ? '快照未载入'
        : !MeasuredConnections.length
          ? '当前没有可观测连接数'
          : MeasuredConnections.length < RuntimeRows.length
            ? `仅 ${MeasuredConnections.length} / ${RuntimeRows.length} 个 listener 提供连接数`
            : '已观测 listener 合计';

    return (
        <div className="service-workspace">
            <PageHeader
                Title="代理入口"
                Description="核对配置端点、实际绑定和监听器就绪状态。"
                Actions={
                    <Button
                        type="button"
                        variant="outline"
                        disabled={Query.isFetching}
                        onClick={() => void Refresh()}>
                        <RefreshCw
                            className={Query.isFetching ? 'animate-spin motion-reduce:animate-none' : ''}
                            aria-hidden="true"
                        />
                        刷新快照
                    </Button>
                }
            />
            <div className="service-surface">
                <dl className="service-kpis ingress-readiness" aria-label="入口汇总">
                    <Reading
                        Label="运行态就绪"
                        Value={Query.data ? (RuntimeRows.length ? `${Ready} / ${RuntimeRows.length}` : '未提供') : '—'}
                        Indicator={
                            RuntimeRows.length > 0 && (
                                <progress aria-hidden="true" value={Ready} max={RuntimeRows.length} />
                            )
                        }
                    />
                    <Reading
                        Label="已载入入口"
                        Value={Query.data ? `${Rows.length}${Query.hasNextPage ? '+' : ''}` : '—'}
                    />
                    <Reading
                        Label="有实际绑定"
                        Value={Query.data ? (RuntimeRows.length ? FormatCount(Bound) : '未提供') : '—'}
                    />
                    <Reading
                        Label="活动连接"
                        Value={Query.data ? (MeasuredConnections.length ? FormatCount(Connections) : '未提供') : '—'}
                        Detail={ConnectionDetail}
                    />
                </dl>

                <section className="min-w-0" aria-label="监听清单">
                    <header className="service-panel-head">
                        <div className="min-w-0">
                            <h2>监听清单</h2>
                            <p className="service-meta">
                                显示 {Filtered.length} / 已载入 {Rows.length}{Query.hasNextPage ? '+' : ''}
                                {' · '}{SnapshotCaption}
                            </p>
                        </div>
                        <div className="service-search ingress-search">
                            <SearchIcon aria-hidden="true" />
                            <Input
                                aria-label="搜索代理入口"
                                value={Search}
                                onChange={Event => UpdateSearch(Event.target.value)}
                                placeholder="搜索传输、配置 ID、地址、协议或承载方式"
                            />
                        </div>
                    </header>
                    <div className="service-records-body">
                        <QueryState
                            Pending={Query.isPending}
                            Error={Query.error}
                            Label="入口记录"
                            HasData={Query.data !== undefined}
                            Retry={() => void Query.refetch()}
                            Retrying={Query.isFetching}
                            Children={
                                Filtered.length === 0 ? (
                                    <EmptyState
                                        Title="没有匹配的入口"
                                        Detail="调整搜索词，或等待数据源返回监听配置。"
                                    />
                                ) : (
                                    <>
                                        <div className="hidden md:block">
                                            <IngressTable
                                                Rows={Filtered}
                                                FocusId={Focus?.Value.Id ?? ''}
                                                OnSelect={Select}
                                            />
                                        </div>
                                        <IngressList
                                            Rows={Filtered}
                                            FocusId={Focus?.Value.Id ?? ''}
                                            OnSelect={Select}
                                        />
                                        {Query.hasNextPage && (
                                            <div className="service-data-footer">
                                                <LoadMoreButton
                                                    HasMore={Query.hasNextPage}
                                                    Busy={Query.isFetchingNextPage}
                                                    OnLoad={() => void Query.fetchNextPage()}
                                                />
                                            </div>
                                        )}
                                    </>
                                )
                            }
                        />
                    </div>
                </section>
                {Focus && <IngressDetails Row={Focus.Value} HasRuntimeState={Focus.HasRuntimeState} />}
            </div>
        </div>
    );
}

function IngressTable(
    Input: Readonly<{
        Rows: readonly ReturnType<typeof PresentIngressRows>[number][];
        FocusId: string;
        OnSelect: (Value: IngressRecord) => void;
    }>,
): ReactNode {
    return (
        <Table
            aria-label="代理入口运行明细表"
            ScrollLabel="代理入口运行明细，可横向滚动查看协议、承载和状态"
            className="service-table ingress-table">
            <TableHeader>
                <TableRow>
                    <TableHead>传输 / 入口 ID</TableHead>
                    <TableHead className="service-column-start ingress-endpoint">配置监听地址</TableHead>
                    <TableHead className="ingress-endpoint">实际绑定地址</TableHead>
                    <TableHead className="service-column-start">状态</TableHead>
                    <TableHead className="service-number">活动连接</TableHead>
                    <TableHead className="service-column-start">代理协议</TableHead>
                    <TableHead>承载方式</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {Input.Rows.map(({ Value, HasRuntimeState }) => {
                    const Presentation = DecideIngressRowPresentation(Value, HasRuntimeState);
                    return (
                        <TableRow
                            key={Value.Id}
                            data-state={Value.Id === Input.FocusId ? 'selected' : undefined}
                            className="cursor-pointer"
                            onClick={() => Input.OnSelect(Value)}>
                            <TableCell>
                                <button
                                    type="button"
                                    className="service-row-title"
                                    aria-pressed={Value.Id === Input.FocusId}
                                    onClick={Event => {
                                        Event.stopPropagation();
                                        Input.OnSelect(Value);
                                    }}>
                                    {Value.Transport.toUpperCase()}
                                    <span className="service-row-id">
                                        {Value.Id}
                                    </span>
                                </button>
                            </TableCell>
                            <TableCell className="service-column-start ingress-endpoint">
                                <code>{Value.ConfiguredAddress}</code>
                            </TableCell>
                            <TableCell className="ingress-endpoint">
                                {Value.BoundAddress !== null ? (
                                    <code className="font-semibold">{Value.BoundAddress}</code>
                                ) : (
                                    <span className="text-muted-foreground">未提供</span>
                                )}
                            </TableCell>
                            <TableCell className="service-column-start ingress-status">
                                <StatusBadge Label={Presentation.Label} Tone={Presentation.Tone} />
                                {Value.Reason && <p className="service-meta mt-1">{Value.Reason}</p>}
                            </TableCell>
                            <TableCell className="service-number">
                                {HasRuntimeState && Value.ActiveConnections !== null
                                    ? FormatCount(Value.ActiveConnections)
                                    : '未提供'}
                            </TableCell>
                            <TableCell className="service-column-start">
                                <TagList Values={Value.Protocols} />
                            </TableCell>
                            <TableCell>
                                <TagList Values={Value.Carriers} />
                            </TableCell>
                        </TableRow>
                    );
                })}
            </TableBody>
        </Table>
    );
}

function IngressList(
    Input: Readonly<{
        Rows: readonly ReturnType<typeof PresentIngressRows>[number][];
        FocusId: string;
        OnSelect: (Value: IngressRecord) => void;
    }>,
): ReactNode {
    return (
        <ul className="service-mobile-records md:hidden" aria-label="代理入口记录">
            {Input.Rows.map(({ Value, HasRuntimeState }) => {
                const Presentation = DecideIngressRowPresentation(Value, HasRuntimeState);
                return (
                    <li key={Value.Id}>
                        <button
                            type="button"
                            className="service-record-select flex items-start justify-between gap-3"
                            aria-pressed={Value.Id === Input.FocusId}
                            onClick={() => Input.OnSelect(Value)}>
                            <span className="min-w-0">
                                <span className="block font-semibold">{Value.Transport.toUpperCase()}</span>
                                <span className="service-row-id">{Value.Id}</span>
                            </span>
                            <StatusBadge Label={Presentation.Label} Tone={Presentation.Tone} />
                        </button>
                        <dl className="service-record-facts ingress-mobile-facts">
                            <MobileFact Label="配置监听地址" Value={Value.ConfiguredAddress} />
                            <MobileFact Label="实际绑定地址" Value={Value.BoundAddress ?? '未提供'} />
                            <MobileFact
                                Label="活动连接"
                                Value={
                                    HasRuntimeState && Value.ActiveConnections !== null
                                        ? FormatCount(Value.ActiveConnections)
                                        : '未提供'
                                }
                            />
                        </dl>
                        <details className="service-record-more">
                            <summary className="cursor-pointer font-medium">
                                协议与承载详情
                            </summary>
                            <div className="mt-3 grid gap-3">
                                <TagSection Title="代理协议" Values={Value.Protocols} />
                                <TagSection Title="承载方式" Values={Value.Carriers} />
                                {Value.Reason && <p className="text-muted-foreground">{Value.Reason}</p>}
                            </div>
                        </details>
                    </li>
                );
            })}
        </ul>
    );
}

function MobileFact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="min-w-0">
            <dt className="service-meta">{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}

function IngressDetails(Input: Readonly<{ Row: IngressRecord; HasRuntimeState: boolean }>): ReactNode {
    const Row = Input.Row;
    const Presentation = DecideIngressRowPresentation(Row, Input.HasRuntimeState);
    return (
        <section className="service-detail" aria-label={`${Row.Id} 入口详情`}>
            <header className="service-panel-head">
                <div className="min-w-0">
                    <h2 className="break-all">{Row.Id}</h2>
                    <p className="service-meta">{Row.Transport.toUpperCase()} listener</p>
                </div>
                <StatusBadge Label={Presentation.Label} Tone={Presentation.Tone} />
            </header>
            <div className="ingress-inspection">
                <section className="service-panel-body ingress-binding">
                    <h3 className="service-section-title">绑定与承载</h3>
                    <dl className="ingress-binding-addresses">
                        <Fact Label="配置监听" Value={Row.ConfiguredAddress} />
                        <Fact Label="实际绑定" Value={Row.BoundAddress ?? '未提供'} />
                    </dl>
                    <dl className="ingress-binding-facts">
                        <Fact Label="期望状态" Value={Row.ExpectedState ?? '未提供'} />
                        <Fact
                            Label="实际状态"
                            Value={Input.HasRuntimeState ? (Row.ActualState ?? '未提供') : '未单独观测'}
                        />
                        <Fact Label="状态起始" Value={Row.StateSince ?? '未提供'} />
                        <Fact
                            Label="活动连接"
                            Value={
                                Input.HasRuntimeState && Row.ActiveConnections !== null
                                    ? FormatCount(Row.ActiveConnections)
                                    : '未提供'
                            }
                        />
                    </dl>
                    <div className="grid grid-cols-2 gap-3 pt-3">
                        <TagSection Title="代理协议" Values={Row.Protocols} />
                        <TagSection Title="承载方式" Values={Row.Carriers} />
                    </div>
                    {Row.Reason && <p className="ingress-reason">{Row.Reason}</p>}
                </section>
                <section className="service-panel-body" aria-label="入口历史趋势">
                    <div className="service-trend-head">
                        <h3 className="service-section-title">入口历史趋势</h3>
                        <TimeRangeControl />
                    </div>
                    <div className="service-trend-grid">
                        <HistPanel
                            Scope="ingress"
                            ResourceKey={Row.Id}
                            Title={`${Row.Transport.toUpperCase()} 上下行速率`}
                            Kind="traffic"
                            Variant="section"
                        />
                        <HistPanel
                            Scope="ingress"
                            ResourceKey={Row.Id}
                            Title="识别准入延迟"
                            Kind="latency"
                            Metric="recognition_admission"
                            Variant="section"
                        />
                    </div>
                </section>
            </div>
        </section>
    );
}

function TagSection(Input: Readonly<{ Title: string; Values: readonly string[] }>): ReactNode {
    return (
        <section>
            <h3 className="text-xs font-medium text-muted-foreground">{Input.Title}</h3>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
                {Input.Values.length ? (
                    Input.Values.map(Value => (
                        <Badge key={Value} Tone="neutral">
                            {Value}
                        </Badge>
                    ))
                ) : (
                    <span className="text-sm text-muted-foreground">未提供</span>
                )}
            </div>
        </section>
    );
}

function TagList(Input: Readonly<{ Values: readonly string[] }>): ReactNode {
    return Input.Values.length ? (
        <div className="flex max-w-56 flex-wrap gap-1">
            {Input.Values.slice(0, 3).map(Value => (
                <Badge key={Value} Tone="neutral" ClassName="font-normal">
                    {Value}
                </Badge>
            ))}
            {Input.Values.length > 3 && <Badge Tone="neutral">+{Input.Values.length - 3}</Badge>}
        </div>
    ) : (
        <span className="text-muted-foreground">未提供</span>
    );
}

function Reading(Input: Readonly<{ Label: string; Value: string; Detail?: string; Indicator?: ReactNode }>): ReactNode {
    return (
        <div className="service-reading">
            <dt>{Input.Label}</dt>
            <dd>
                {Input.Value}
                {Input.Indicator}
            </dd>
            {Input.Detail && <dd className="service-meta">{Input.Detail}</dd>}
        </div>
    );
}

function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div>
            <dt className="service-meta">{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}
