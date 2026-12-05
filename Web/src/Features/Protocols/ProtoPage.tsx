/** @file 以协议清单、覆盖范围和选中对象历史组织协议分析页。 */
import { useMemo } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, RefreshCw, Search as SearchIcon } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Input } from '@/Components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { Badge, EmptyState, FormatBytes, FormatCount, PageHeader, QueryState } from '../../Components/Ui';
import type { ProtocolRecord } from '../../Services/DataSource';
import { ProtocolHistoryTypeKey } from '../../Api/ProtoId';
import { HistPanel } from '../HistPanel';
import { TimeRangeControl, WithTime } from '../TimeRange';
import { useAdminInfiniteQuery, useAdminServices, useBootstrapIdentity } from '../UseOps';
import { SummarizeProtocols } from './ProtoInfo';

/** @brief 协议页面的全部、类型和实例视图。 */
type ProtocolView = 'all' | 'types' | 'instances';

export default function ProtoPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const Query = useAdminInfiniteQuery('protocols', (Source, Page) =>
        Source.GetProtocols
            ? Source.GetProtocols(Page)
            : Source.GetOverview().then(Value => ({
                  Items: Value.Protocols,
                  NextCursor: '0',
                  HasMore: false,
              })),
    );
    const Rows = Query.data?.pages.flatMap(Page => Page.Items) ?? [];
    const Search = Params.get('protocol_q') ?? '';
    const SelectedId = Params.get('protocol') ?? '';
    const RequestedView = Params.get('protocol_view');
    const View: ProtocolView =
        RequestedView === 'types' || RequestedView === 'instances' ? RequestedView : 'all';
    const CanReadHistory =
        Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('history.read') === true;
    const Filtered = useMemo(() => {
        const Needle = Search.trim().toLocaleLowerCase();
        return Rows.filter(Row => {
            const KindMatches =
                View === 'all' ||
                (View === 'instances' && Row.Kind === 'instance') ||
                (View === 'types' && Row.Kind !== 'instance');
            const SearchMatches =
                !Needle ||
                `${Row.Name} ${Row.Id} ${Row.TypeKey ?? ''} ${Row.Coverage}`
                    .toLocaleLowerCase()
                    .includes(Needle);
            return KindMatches && SearchMatches;
        });
    }, [Rows, Search, View]);
    const Selected = Rows.find(Row => Row.Id === SelectedId) ?? null;
    const Types = Rows.filter(Row => Row.Kind !== 'instance');
    const Instances = Rows.filter(Row => Row.Kind === 'instance');
    const Summary = SummarizeProtocols(Types, Query.hasNextPage ?? false);
    const Set = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value) Next.set(Key, Value);
        else Next.delete(Key);
        SetParams(Next, { replace: Key === 'protocol_q' });
    };
    const SelectProtocol = (Row: ProtocolRecord): void => {
        const Next = new URLSearchParams(Params);
        if (SelectedId === Row.Id) Next.delete('protocol');
        else Next.set('protocol', Row.Id);
        SetParams(Next);
    };
    const Refresh = async (): Promise<void> => {
        await Promise.all([Query.refetch(), Bootstrap.refetch()]);
    };
    const SnapshotCaption = !Query.data
        ? Query.error ? '快照读取失败。' : '等待快照。'
        : Query.hasNextPage ? '汇总仅包含已载入记录，仍有更多分页。' : '汇总基于已载入记录。';

    return (
        <div className="service-workspace">
            <PageHeader
                Title="协议"
                Description="查看协议类型、配置实例及服务端提供的统计覆盖。"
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
                <section className="min-w-0" aria-label="协议与配置">
                    <header className="service-panel-head service-panel-start">
                        <h2>协议与配置</h2>
                        <p className="service-meta">
                            显示 {Filtered.length} / 已载入 {Rows.length}{Query.hasNextPage ? '+' : ''}
                        </p>
                    </header>
                    <div className="service-toolbar">
                        <div className="service-search">
                            <SearchIcon aria-hidden="true" />
                            <Input
                                aria-label="搜索协议"
                                value={Search}
                                onChange={Event => Set('protocol_q', Event.target.value)}
                                placeholder="搜索名称、配置 ID 或统计覆盖"
                            />
                        </div>
                        <div className="service-filters" role="group" aria-label="协议范围筛选">
                            {(['all', 'types', 'instances'] as const).map(Value => (
                                <Button
                                    key={Value}
                                    type="button"
                                    size="sm"
                                    variant="ghost"
                                    aria-pressed={View === Value}
                                    onClick={() => Set('protocol_view', Value === 'all' ? '' : Value)}>
                                    {Value === 'all' ? '全部' : Value === 'types' ? '类型统计' : '配置实例'}
                                </Button>
                            ))}
                        </div>
                    </div>
                    <div className="protocol-browser">
                        <aside className="protocol-summary" aria-label="协议汇总">
                            <dl className="service-kpis">
                                <Reading
                                    Label="已载入协议类型"
                                    Value={Query.data ? `${FormatCount(Summary.Types)}${Summary.Partial ? '+' : ''}` : '—'}
                                    Detail="同类型配置只计一次"
                                />
                                <Reading
                                    Label="配置实例"
                                    Value={
                                        Query.data ? `${FormatCount(Instances.length)}${Query.hasNextPage ? '+' : ''}` : '—'
                                    }
                                    Detail="服务端明确返回的实例行"
                                />
                                <Reading
                                    Label="活动 TCP Session"
                                    Value={!Query.data ? '—' : Summary.Active === null ? '未提供' : FormatCount(Summary.Active)}
                                    Detail={Summary.Partial ? '已知类型小计，可能仍有分页' : '按类型统计的可观测值'}
                                />
                            </dl>
                            <p className="service-meta">{SnapshotCaption}</p>
                        </aside>
                        <div className="service-records-body">
                            <QueryState
                                Pending={Query.isPending}
                                Error={Query.error}
                                Label="协议记录"
                                HasData={Query.data !== undefined}
                                Retry={() => void Query.refetch()}
                                Retrying={Query.isFetching}
                                Children={
                                    Filtered.length === 0 ? (
                                        <EmptyState
                                            Title="当前范围没有协议"
                                            Detail="调整搜索或范围筛选，也可以载入更多分页记录。"
                                        />
                                    ) : (
                                        <>
                                            <div className="hidden md:block">
                                                <ProtocolTable
                                                    Rows={Filtered}
                                                    SelectedId={SelectedId}
                                                    OnSelect={SelectProtocol}
                                                />
                                            </div>
                                            <ProtocolList
                                                Rows={Filtered}
                                                SelectedId={SelectedId}
                                                OnSelect={SelectProtocol}
                                            />
                                            <div className="service-data-footer">
                                                <p>
                                                    类型值与配置实例不可相加。流量为累计字节，累计 P95 为分位桶下界。
                                                </p>
                                                {Query.hasNextPage && (
                                                    <Button
                                                        variant="outline"
                                                        size="sm"
                                                        disabled={Query.isFetchingNextPage}
                                                        onClick={() => void Query.fetchNextPage()}>
                                                        {Query.isFetchingNextPage ? '正在载入…' : '载入更多协议'}
                                                    </Button>
                                                )}
                                            </div>
                                        </>
                                    )
                                }
                            />
                        </div>
                    </div>
                </section>
                {Selected && <ProtocolDetails Row={Selected} CanReadHistory={CanReadHistory} Params={Params} />}
            </div>
        </div>
    );
}

function ProtocolTable(
    Input: Readonly<{
        Rows: readonly ProtocolRecord[];
        SelectedId: string;
        OnSelect: (Row: ProtocolRecord) => void;
    }>,
): ReactNode {
    return (
        <Table
            aria-label="协议类型运行明细表"
            ScrollLabel="协议类型运行明细表，可横向滚动查看覆盖范围"
            className="service-table protocol-table">
            <TableHeader>
                <TableRow>
                    <TableHead>协议 / 配置</TableHead>
                    <TableHead>范围</TableHead>
                    <TableHead className="protocol-coverage">统计覆盖</TableHead>
                    <TableHead className="service-number service-column-start">绑定数</TableHead>
                    <TableHead className="service-number">活动 Session</TableHead>
                    <TableHead className="service-number service-column-start">累计上行</TableHead>
                    <TableHead className="service-number">累计下行</TableHead>
                    <TableHead className="service-number">累计 P95</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {Input.Rows.map(Row => (
                    <TableRow
                        key={Row.Id}
                        data-state={Row.Id === Input.SelectedId ? 'selected' : undefined}
                        className="cursor-pointer"
                        onClick={() => Input.OnSelect(Row)}>
                        <TableCell>
                            <button
                                type="button"
                                className="service-row-title"
                                aria-pressed={Row.Id === Input.SelectedId}
                                onClick={Event => {
                                    Event.stopPropagation();
                                    Input.OnSelect(Row);
                                }}>
                                {Row.Name}
                                <span className="service-row-id">{Row.Id}</span>
                            </button>
                        </TableCell>
                        <TableCell>
                            <span className="text-muted-foreground">
                                {Row.Kind === 'instance' ? '配置实例' : '类型统计'}
                            </span>
                        </TableCell>
                        <TableCell className="protocol-coverage">{Row.Coverage || '未提供'}</TableCell>
                        <TableCell className="service-number service-column-start">
                            {FormatCount(Row.ConfiguredBindings)}
                        </TableCell>
                        <TableCell className="service-number">
                            {Row.ActiveSessions === null ? '未提供' : FormatCount(Row.ActiveSessions)}
                        </TableCell>
                        <TableCell className="service-number service-column-start">
                            {Row.Traffic === null ? '未提供' : FormatBytes(Row.Traffic.Up)}
                        </TableCell>
                        <TableCell className="service-number">
                            {Row.Traffic === null ? '未提供' : FormatBytes(Row.Traffic.Down)}
                        </TableCell>
                        <TableCell className="service-number">
                            {Row.Latency?.Available && Row.Latency.P95Ms !== null
                                ? `${FormatCount(Row.Latency.P95Ms)} ms`
                                : '未提供'}
                        </TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    );
}

function ProtocolList(
    Input: Readonly<{
        Rows: readonly ProtocolRecord[];
        SelectedId: string;
        OnSelect: (Row: ProtocolRecord) => void;
    }>,
): ReactNode {
    return (
        <ul className="service-mobile-records md:hidden" aria-label="协议记录">
            {Input.Rows.map(Row => (
                <li key={Row.Id}>
                    <button
                        type="button"
                        aria-pressed={Row.Id === Input.SelectedId}
                        className="service-record-select flex items-start justify-between gap-3"
                        onClick={() => Input.OnSelect(Row)}>
                        <span className="min-w-0">
                            <span className="block break-words font-semibold">{Row.Name}</span>
                            <span className="service-row-id">{Row.Id}</span>
                        </span>
                        <Badge Tone="neutral">
                            {Row.Kind === 'instance' ? '配置实例' : '类型统计'}
                        </Badge>
                    </button>
                    <dl className="service-record-facts">
                        <div className="col-span-2">
                            <dt className="service-meta">统计覆盖</dt>
                            <dd className="break-words">{Row.Coverage || '未提供'}</dd>
                        </div>
                        <MobileFact Label="绑定数" Value={FormatCount(Row.ConfiguredBindings)} />
                        <MobileFact
                            Label="活动 Session"
                            Value={Row.ActiveSessions === null ? '未提供' : FormatCount(Row.ActiveSessions)}
                        />
                        <MobileFact
                            Label="累计上行"
                            Value={Row.Traffic === null ? '未提供' : FormatBytes(Row.Traffic.Up)}
                        />
                        <MobileFact
                            Label="累计下行"
                            Value={Row.Traffic === null ? '未提供' : FormatBytes(Row.Traffic.Down)}
                        />
                    </dl>
                    <details className="service-record-more">
                        <summary className="cursor-pointer font-medium">累计延迟</summary>
                        <dl className="mt-3 grid gap-3">
                            <MobileFact
                                Label="累计 P95"
                                Value={
                                    Row.Latency?.Available && Row.Latency.P95Ms !== null
                                        ? `${FormatCount(Row.Latency.P95Ms)} ms`
                                        : '未提供'
                                }
                            />
                        </dl>
                    </details>
                </li>
            ))}
        </ul>
    );
}

function MobileFact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{Input.Label}</dt>
            <dd className="mt-1 break-words font-medium tabular-nums">{Input.Value}</dd>
        </div>
    );
}

function ProtocolDetails(
    Input: Readonly<{ Row: ProtocolRecord; CanReadHistory: boolean; Params: URLSearchParams }>,
): ReactNode {
    const Row = Input.Row;
    const IsInstance = Row.Kind === 'instance';
    const Scope = IsInstance ? 'protocol_instance' : 'protocol_type';
    const Key = IsInstance ? Row.Id : (Row.TypeKey ?? ProtocolHistoryTypeKey(Row.Name));
    const SessionProtocol = ProtocolHistoryTypeKey(Row.Name) === null ? Row.Name : Row.Name.toLowerCase();
    const SessionPath = WithTime(`/sessions?protocol=${encodeURIComponent(SessionProtocol)}`, Input.Params);
    return (
        <section className="service-detail" aria-label={`${Row.Name} 协议详情`}>
            <header className="service-panel-head">
                <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                        <h2 className="break-all">{Row.Name}</h2>
                        <Badge Tone="neutral">
                            {IsInstance ? '配置实例' : '类型统计'}
                        </Badge>
                    </div>
                    <p className="service-row-id">
                        {Row.Id}
                        {!IsInstance && Key ? ` · 历史键 ${Key}` : ''}
                    </p>
                </div>
                <NavLink
                    className="inline-flex h-9 items-center rounded-md border px-3 text-sm font-medium hover:bg-muted"
                    to={SessionPath}>
                    查看关联连接
                    <ArrowRight className="ml-1 size-4" aria-hidden="true" />
                </NavLink>
            </header>
            <div className="protocol-detail-stats">
                <div className="service-panel-body">
                    <h3 className="service-section-title">当前统计与归属范围</h3>
                    <p className="service-meta">{Row.Coverage || '服务端未提供统计范围'}</p>
                </div>
                <dl className="service-kpis">
                    <Reading Label="配置绑定" Value={FormatCount(Row.ConfiguredBindings)} />
                    <Reading
                        Label="活动 Session"
                        Value={Row.ActiveSessions === null ? '未提供' : FormatCount(Row.ActiveSessions)}
                    />
                    <Reading Label="累计上行" Value={Row.Traffic ? FormatBytes(Row.Traffic.Up) : '未提供'} />
                    <Reading Label="累计下行" Value={Row.Traffic ? FormatBytes(Row.Traffic.Down) : '未提供'} />
                    <Reading Label="累计 P50" Value={LatencyValue(Row.Latency?.P50Ms ?? null)} />
                    <Reading Label="累计 P95" Value={LatencyValue(Row.Latency?.P95Ms ?? null)} />
                </dl>
            </div>
            {Input.CanReadHistory && Key ? (
                <section className="service-panel-body" aria-label="协议窗口趋势">
                    <div className="service-trend-head">
                        <h3 className="service-section-title">协议窗口趋势</h3>
                        <TimeRangeControl />
                    </div>
                    <div className="service-trend-grid">
                        <HistPanel
                            Scope={Scope}
                            ResourceKey={Key}
                            Title={`${Row.Name} 上下行速率`}
                            Kind="traffic"
                            Variant="section"
                        />
                        <HistPanel
                            Scope={Scope}
                            ResourceKey={Key}
                            Title={`${Row.Name} 识别准入延迟`}
                            Kind="latency"
                            Metric="recognition_admission"
                            Variant="section"
                        />
                    </div>
                </section>
            ) : (
                <div className="service-panel-body text-sm text-muted-foreground" role="status">
                    {!Input.CanReadHistory
                        ? '当前实例未开放窗口历史，累计统计不会被画成趋势。'
                        : '协议记录缺少可核对的历史身份键，因此没有发送趋势查询。'}
                </div>
            )}
        </section>
    );
}

function Reading(Input: Readonly<{ Label: string; Value: string; Detail?: string }>): ReactNode {
    return (
        <div className="service-reading">
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
            {Input.Detail && <dd className="service-meta">{Input.Detail}</dd>}
        </div>
    );
}

function LatencyValue(Value: string | null): string {
    return Value === null ? '未提供' : `${FormatCount(Value)} ms`;
}
