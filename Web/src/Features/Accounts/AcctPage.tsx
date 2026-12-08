/** @file Shadcn UI 代理账户管理页。 */
import { useId, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { CircleAlert, Ellipsis, RefreshCw } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import {
    Dialog,
    DialogClose,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from '@/Components/ui/dialog';
import { DropMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/Components/ui/DropMenu';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { Switch } from '@/Components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { SearchField } from '../../Components/ResControl';
import {
    Badge,
    EmptyState,
    FormatBytes,
    FormatCount,
    FormatRate,
    MeasureValue,
    MobileMasterBack,
    PageHeader,
    QueryState,
    StatusBadge,
    useMobileMasterFocus,
} from '../../Components/Ui';
import type { AccountRecord, AdminActionResult, SessionRecord } from '../../Services/DataSource';
import { WithTime } from '../TimeRange';
import { useAdminInfiniteQuery, useAdminMutation, useAdminQuery } from '../UseOps';
import { AcctUsage } from './AcctUsage';

/** @brief 账户列表支持的状态筛选值。 */
type AccountFilter = 'all' | 'active' | 'revoked';

export default function AcctPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const [MobileView, SetMobileView] = useState<'list' | 'detail'>(() =>
        Params.has('account') || Params.get('mobile_view') === 'detail' ? 'detail' : 'list',
    );
    useMobileMasterFocus(MobileView);
    const [RevokeTarget, SetRevokeTarget] = useState<string | null>(null);
    const [CloseSessions, SetCloseSessions] = useState(true);
    const AccountsQuery = useAdminInfiniteQuery('accounts', (Source, Page) => Source.GetAccounts(Page));
    const GroupsQuery = useAdminInfiniteQuery('groups', (Source, Page) => Source.GetGroups(Page));
    const SessionsQuery = useAdminInfiniteQuery('sessions', (Source, Page) => Source.GetSessions(Page));
    const Revoke = useAdminMutation((Source, Input: Readonly<{ Id: string; CloseSessions: boolean }>) =>
        Source.RevokeAccount(Input.Id, Input.CloseSessions),
    );
    const Accounts = AccountsQuery.data?.pages.flatMap(Page => Page.Items) ?? [];
    const Groups = GroupsQuery.data?.pages.flatMap(Page => Page.Items) ?? [];
    const Sessions = SessionsQuery.data?.pages.flatMap(Page => Page.Items) ?? [];
    const Search = Params.get('q') ?? '';
    const CandidateFilter = Params.get('state') ?? 'all';
    const Filter: AccountFilter =
        CandidateFilter === 'active' || CandidateFilter === 'revoked' ? CandidateFilter : 'all';
    const SelectedId = Params.get('account') ?? '';
    const Filtered = useMemo(
        () =>
            Accounts.filter(Account => {
                const Matches =
                    !Search ||
                    `${Account.Id} ${Account.Label} ${Account.GroupId ?? ''}`
                        .toLocaleLowerCase()
                        .includes(Search.toLocaleLowerCase());
                return (
                    Matches &&
                    (Filter === 'all' ||
                        (Filter === 'active' && !Account.Revoked) ||
                        (Filter === 'revoked' && Account.Revoked))
                );
            }),
        [Accounts, Filter, Search],
    );
    const Exact = useAdminQuery(
        'account-target',
        Source => Source.GetAccounts({ Cursor: '0', Limit: 1, Id: SelectedId }),
        { Enabled: !!SelectedId, Scope: [SelectedId] },
    );
    const Selected = SelectedId
        ? (Accounts.find(Account => Account.Id === SelectedId) ??
          Exact.data?.Items.find(Account => Account.Id === SelectedId) ??
          null)
        : (Filtered[0] ?? null);
    const Update = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value && Value !== 'all') Next.set(Key, Value);
        else Next.delete(Key);
        SetParams(Next, { replace: Key === 'q' });
    };
    const Select = (Account: AccountRecord): void => {
        Update('account', Account.Id);
        SetMobileView('detail');
    };
    const Refresh = async (): Promise<void> => {
        await Promise.all([
            AccountsQuery.refetch(),
            GroupsQuery.refetch(),
            SessionsQuery.refetch(),
            SelectedId ? Exact.refetch() : Promise.resolve(),
        ]);
    };
    const ExecuteRevoke = (): void => {
        if (!Selected || Selected.Revoked || RevokeTarget !== Selected.Id || Revoke.isPending) return;
        Revoke.mutate(
            { Id: Selected.Id, CloseSessions },
            { onSettled: () => SetRevokeTarget(Target => (Target === Selected.Id ? null : Target)) },
        );
    };
    const Active = Accounts.filter(Account => !Account.Revoked).length;
    const InUse = Accounts.filter(Account => !Account.Revoked && BigInt(Account.ActiveSessions) > 0n).length;
    const Revoked = Accounts.filter(Account => Account.Revoked).length;

    return (
        <div className="access-page account-console" data-mobile-view={MobileView}>
            <PageHeader
                Title="代理账户"
                Actions={
                    <Button
                        type="button"
                        variant="outline"
                        onClick={() => void Refresh()}
                        disabled={
                            AccountsQuery.isFetching || GroupsQuery.isFetching || SessionsQuery.isFetching
                        }>
                        <RefreshCw
                            className={AccountsQuery.isFetching ? 'animate-spin' : ''}
                            aria-hidden="true"
                        />
                        刷新快照
                    </Button>
                }
            />
            <section className="account-snapshot" role="group" aria-label="账户状态汇总">
                <dl>
                    <AccountSummaryItem
                        Label="当前已载入账户"
                        Value={
                            AccountsQuery.data
                                ? `${FormatCount(Accounts.length)}${AccountsQuery.hasNextPage ? '+' : ''}`
                                : '—'
                        }
                    />
                    <AccountSummaryItem Label="有效账户" Value={AccountsQuery.data ? FormatCount(Active) : '—'} />
                    <AccountSummaryItem
                        Label="匹配账户"
                        Value={AccountsQuery.data ? FormatCount(Filtered.length) : '—'}
                    />
                    <AccountSummaryItem
                        Label="用户组"
                        Value={
                            GroupsQuery.data
                                ? `${FormatCount(Groups.length)}${GroupsQuery.hasNextPage ? '+' : ''}`
                                : '—'
                        }
                    />
                </dl>
                <p>
                    {AccountsQuery.data
                        ? `统计覆盖当前已载入范围 · 有效数不含已撤销账户 · 使用中 ${FormatCount(InUse)} · 已撤销 ${FormatCount(Revoked)}`
                        : '账户快照未载入'}
                    {AccountsQuery.error && AccountsQuery.data ? ' · 账户快照刷新失败' : ''}
                    {GroupsQuery.error ? ' · 用户组读取失败' : ''}
                    {Search || Filter !== 'all' ? ' · 已应用目录筛选' : ''}
                </p>
            </section>
            <div className="access-workspace">
                <section
                    role="region"
                    aria-label="账户目录"
                    className={`${MobileView === 'detail' ? 'hidden md:block' : ''} access-directory`}
                    data-mobile-master-list
                    tabIndex={-1}>
                    <header className="account-directory-head">
                        <div className="account-directory-title">
                            <h2>账户目录</h2>
                            {AccountsQuery.data && (
                                <span className="access-directory-count">
                                    {FormatCount(Filtered.length)} 条匹配
                                </span>
                            )}
                        </div>
                        <section className="account-directory-controls" aria-label="账户检索">
                            <SearchField
                                Label="搜索账户"
                                Value={Search}
                                OnValueChange={Value => Update('q', Value)}
                                Placeholder="账户 ID、名称或用户组 ID"
                                ClassName="account-directory-search"
                            />
                            <div className="access-filters" role="group" aria-label="账户状态筛选">
                                {(['all', 'active', 'revoked'] as const).map(Value => (
                                    <Button
                                        key={Value}
                                        type="button"
                                        size="sm"
                                        variant="ghost"
                                        aria-pressed={Filter === Value}
                                        onClick={() => Update('state', Value)}>
                                        {AccountFilterLabel(Value)}
                                    </Button>
                                ))}
                            </div>
                        </section>
                    </header>
                    <div className="account-directory-records">
                        <QueryState
                            Pending={AccountsQuery.isPending}
                            Error={AccountsQuery.error}
                            Label="账户目录"
                            HasData={AccountsQuery.data !== undefined}
                            Retry={() => void AccountsQuery.refetch()}
                            Retrying={AccountsQuery.isFetching}
                            Children={
                                <>
                                    {Filtered.length === 0 ? (
                                        <EmptyState
                                            Title="没有匹配账户"
                                            Detail={
                                                Search || Filter !== 'all'
                                                    ? '当前已载入的账户没有匹配项。可调整搜索词或状态筛选。'
                                                    : '当前快照没有返回账户。'
                                            }
                                        />
                                    ) : (
                                        <AccountTable
                                            Rows={Filtered}
                                            Selected={Selected}
                                            Groups={Groups}
                                            OnSelect={Select}
                                        />
                                    )}
                                    {AccountsQuery.hasNextPage && (
                                        <div className="access-directory-more">
                                            <Button
                                                variant="outline"
                                                disabled={AccountsQuery.isFetchingNextPage}
                                                onClick={() => void AccountsQuery.fetchNextPage()}>
                                                {AccountsQuery.isFetchingNextPage
                                                    ? '正在载入…'
                                                    : '载入更多账户'}
                                            </Button>
                                        </div>
                                    )}
                                </>
                            }
                        />
                    </div>
                </section>
                <section
                    role="region"
                    aria-label="账户详情"
                    className={`${MobileView === 'list' ? 'hidden md:block' : ''} access-detail`}>
                    <div className="access-mobile-back md:hidden">
                        <MobileMasterBack Label="返回账户目录" OnClick={() => SetMobileView('list')} />
                    </div>
                    {SelectedId && !Selected && !Exact.isPending ? (
                        <Alert className="account-target-alert" variant="destructive">
                            <CircleAlert aria-hidden="true" />
                            <AlertTitle>指定账户不在当前快照</AlertTitle>
                            <AlertDescription>
                                {Exact.error
                                    ? Exact.error.message
                                    : '当前快照找不到这条账户记录。可以在目录中选择一个账户。'}
                            </AlertDescription>
                        </Alert>
                    ) : (
                        <AccountInspector
                            Account={Selected}
                            ExactPending={!!SelectedId && Exact.isPending}
                            Sessions={Sessions}
                            SessionsPending={SessionsQuery.isPending}
                            SessionsError={SessionsQuery.error}
                            SessionsHasMore={SessionsQuery.hasNextPage ?? false}
                            Params={Params}
                            GroupName={Groups.find(Group => Group.Id === Selected?.GroupId)?.Name}
                            RevokeOpen={Selected !== null && RevokeTarget === Selected.Id}
                            SetRevokeOpen={Open => SetRevokeTarget(Open ? (Selected?.Id ?? null) : null)}
                            CloseSessions={CloseSessions}
                            SetCloseSessions={SetCloseSessions}
                            Busy={Revoke.isPending}
                            OnRevoke={ExecuteRevoke}
                            Result={Revoke.variables?.Id === Selected?.Id ? Revoke.data : undefined}
                            ResultError={
                                Revoke.variables?.Id === Selected?.Id ? Revoke.error?.message : undefined
                            }
                        />
                    )}
                </section>
            </div>
        </div>
    );
}

function AccountTable(
    Input: Readonly<{
        Rows: readonly AccountRecord[];
        Selected: AccountRecord | null;
        Groups: readonly Readonly<{ Id: string; Name: string }>[];
        OnSelect: (Account: AccountRecord) => void;
    }>,
): ReactNode {
    const ListId = useId();
    return (
        <ul className="access-directory-list" aria-label="账户列表">
            {Input.Rows.map((Account, Index) => {
                const LabelId = `${ListId}-label-${Index}`;
                const AccountId = `${ListId}-account-${Index}`;
                const Group =
                    Account.GroupId === null
                        ? '未分组'
                        : (Input.Groups.find(Value => Value.Id === Account.GroupId)?.Name ??
                          Account.GroupId ??
                          '未提供');
                const Usage = FormatCount(Account.ActiveSessions);
                const InUse = BigInt(Account.ActiveSessions) > 0n;
                const Status = Account.Revoked ? '已撤销' : InUse ? '使用中' : '未使用';
                return (
                    <li key={Account.Id}>
                        <button
                            type="button"
                            aria-labelledby={`${LabelId} ${AccountId}`}
                            aria-description={`${Group} · ${Usage} 根连接租约 ${Status}`}
                            aria-pressed={Account.Id === Input.Selected?.Id}
                            onClick={() => Input.OnSelect(Account)}
                            className="access-directory-entry">
                            <span className="access-directory-title">
                                <span id={LabelId} className="access-directory-name">{Account.Label}</span>
                                <span
                                    aria-hidden="true"
                                    className="account-directory-status"
                                    data-state={Account.Revoked ? 'revoked' : InUse ? 'in-use' : 'idle'}>
                                    {Account.Revoked ? '已撤销' : InUse ? '活动中' : '有效'}
                                </span>
                            </span>
                            <span id={AccountId} className="access-directory-id">{Account.Id}</span>
                            <span className="access-directory-meta" aria-hidden="true">
                                {Group} · {Usage} 个根连接
                            </span>
                        </button>
                    </li>
                );
            })}
        </ul>
    );
}

function AccountSummaryItem(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div>
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}

function AccountInspector(
    Input: Readonly<{
        Account: AccountRecord | null;
        ExactPending: boolean;
        Sessions: readonly SessionRecord[];
        SessionsPending: boolean;
        SessionsError: Error | null;
        SessionsHasMore: boolean;
        Params: URLSearchParams;
        GroupName: string | undefined;
        RevokeOpen: boolean;
        SetRevokeOpen: (Open: boolean) => void;
        CloseSessions: boolean;
        SetCloseSessions: (Value: boolean) => void;
        Busy: boolean;
        OnRevoke: () => void;
        Result: AdminActionResult | undefined;
        ResultError: string | undefined;
    }>,
): ReactNode {
    const [Tab, SetTab] = useState('overview');
    const UsageTab = useRef<HTMLButtonElement>(null);
    const AccountTitle = useRef<HTMLHeadingElement>(null);
    const ManageTrigger = useRef<HTMLButtonElement>(null);
    const CancelRevoke = useRef<HTMLButtonElement>(null);
    const OpeningRevokeFromMenu = useRef(false);
    const RevokeHintId = useId();
    if (Input.ExactPending)
        return (
            <p role="status" className="py-12 text-center text-sm text-muted-foreground">
                正在精确核验账户目标…
            </p>
        );
    if (!Input.Account)
        return <EmptyState Title="选择一个账户" Detail="从账户目录选择身份，查看其策略来源与当前连接。" />;
    const Account = Input.Account;
    const AccountSessions = Input.Sessions.filter(Session => Session.AccountId === Account.Id);
    const Policy = Account.EffectivePolicy;
    return (
        <div className="access-inspector">
            <header className="access-inspector-header">
                <div className="min-w-0">
                    <div className="account-identity-heading">
                        <h2 ref={AccountTitle} tabIndex={-1} className="access-object-title">
                            {Account.Label}
                        </h2>
                        <Badge Tone={Account.Revoked ? 'danger' : 'good'}>
                            {Account.Revoked ? '已撤销' : '有效'}
                        </Badge>
                    </div>
                    <dl className="account-identity-meta">
                        <div>
                            <dt>账户 ID</dt>
                            <dd>{Account.Id}</dd>
                        </div>
                        <div>
                            <dt>Generation</dt>
                            <dd>{Account.GenerationId}</dd>
                        </div>
                    </dl>
                </div>
                {!Account.Revoked && (
                    <DropMenu modal={false}>
                        <DropdownMenuTrigger asChild>
                            <Button
                                ref={ManageTrigger}
                                className="account-manage-trigger"
                                type="button"
                                variant="ghost"
                                size="sm">
                                管理账户
                                <Ellipsis aria-hidden="true" />
                            </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent
                            align="end"
                            className="account-manage-menu"
                            onCloseAutoFocus={Event => {
                                // 菜单的退出动画可能晚于确认框接收焦点。
                                if (!OpeningRevokeFromMenu.current) return;
                                Event.preventDefault();
                                OpeningRevokeFromMenu.current = false;
                            }}>
                            <DropdownMenuItem
                                className="account-manage-item"
                                variant="destructive"
                                aria-describedby={RevokeHintId}
                                disabled={Input.Busy}
                                onSelect={() => {
                                    OpeningRevokeFromMenu.current = true;
                                    Input.SetRevokeOpen(true);
                                }}>
                                <span>撤销账户</span>
                                <span id={RevokeHintId} className="account-manage-hint" aria-hidden="true">
                                    拒绝后续认证，提交前需确认。
                                </span>
                            </DropdownMenuItem>
                        </DropdownMenuContent>
                    </DropMenu>
                )}
            </header>
            <Dialog
                open={Input.RevokeOpen}
                onOpenChange={Open => {
                    if (!Input.Busy) Input.SetRevokeOpen(Open);
                }}>
                <DialogContent
                    className="max-h-[calc(100dvh-2rem)] overflow-y-auto"
                    showCloseButton={false}
                    aria-busy={Input.Busy}
                    onOpenAutoFocus={Event => {
                        Event.preventDefault();
                        CancelRevoke.current?.focus();
                    }}
                    onCloseAutoFocus={Event => {
                        Event.preventDefault();
                        (ManageTrigger.current ?? AccountTitle.current)?.focus();
                    }}>
                    <DialogHeader>
                        <DialogTitle className="[overflow-wrap:anywhere]">撤销 {Account.Label}？</DialogTitle>
                        <DialogDescription>
                            此请求会拒绝账户后续认证。可选择同时关闭当前活动连接。
                        </DialogDescription>
                    </DialogHeader>
                    <label className="flex items-center justify-between gap-4 rounded-lg border p-3 text-sm">
                        <span>
                            <strong className="block">关闭活动连接</strong>
                            <span className="text-muted-foreground">要求关联 Session 进入关闭流程。</span>
                        </span>
                        <Switch
                            checked={Input.CloseSessions}
                            onCheckedChange={Input.SetCloseSessions}
                            aria-label="撤销时关闭活动连接"
                            disabled={Input.Busy}
                        />
                    </label>
                    {Account.Revoked && !Input.Busy && (
                        <p role="status" className="text-sm text-muted-foreground">
                            当前快照已标记此账户为撤销。
                        </p>
                    )}
                    <DialogFooter className="flex-col">
                        <DialogClose asChild>
                            <Button
                                ref={CancelRevoke}
                                type="button"
                                variant="outline"
                                aria-disabled={Input.Busy}
                                className="aria-disabled:opacity-50">
                                取消
                            </Button>
                        </DialogClose>
                        <Button
                            type="button"
                            variant="destructive"
                            aria-disabled={Input.Busy || Account.Revoked}
                            className="aria-disabled:opacity-50"
                            onClick={Input.OnRevoke}>
                            {Input.Busy ? '正在提交…' : '确认撤销'}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
            <RevokeFeedback Result={Input.Result} Error={Input.ResultError} />
            <Tabs value={Tab} onValueChange={SetTab}>
                <TabsList variant="line" className="access-tabs">
                    <TabsTrigger className="min-w-max flex-none" value="overview">
                        身份与流量
                    </TabsTrigger>
                    <TabsTrigger ref={UsageTab} className="min-w-max flex-none" value="usage">
                        周期额度
                    </TabsTrigger>
                    <TabsTrigger className="min-w-max flex-none" value="sessions">
                        关联 Session
                    </TabsTrigger>
                    <TabsTrigger className="min-w-max flex-none" value="policy">
                        策略来源
                    </TabsTrigger>
                </TabsList>
                <TabsContent value="overview" className="access-tab-content account-overview">
                    <div className="account-readings">
                        <dl aria-label="账户维度流量计数" className="account-traffic">
                            <div className="access-fact access-identity-row">
                                <dt>用户组</dt>
                                <dd>
                                    {Account.GroupId == null ? (
                                        Account.GroupId === null ? '未分组' : '未提供'
                                    ) : (
                                        <NavLink
                                            className="access-related-link"
                                            to={WithTime(
                                                `/user-groups?group=${encodeURIComponent(Account.GroupId)}`,
                                                Input.Params,
                                            )}>
                                            {Input.GroupName ?? Account.GroupId}
                                        </NavLink>
                                    )}
                                </dd>
                            </div>
                            <div>
                                <dt className="account-section-title">累计流量</dt>
                                <dd>
                                    <TrafficDirections Traffic={Account.Traffic} />
                                    <dl className="account-transfer-events">
                                        {Account.Traffic?.Events != null && (
                                            <Fact Label="完成传输事件" Value={FormatCount(Account.Traffic.Events)} />
                                        )}
                                        {Account.Traffic?.Errors != null && (
                                            <Fact Label="失败传输事件" Value={FormatCount(Account.Traffic.Errors)} />
                                        )}
                                    </dl>
                                    <p className="account-reading-note">周期账本中的已结算量分开计算。</p>
                                </dd>
                            </div>
                        </dl>
                        <AcctUsage
                            key={Account.AccountKey ?? Account.Id}
                            Account={Account}
                            OnOpenLedger={() => {
                                SetTab('usage');
                                UsageTab.current?.focus();
                            }}
                        />
                    </div>
                    <section
                        className="account-activity"
                        role="region"
                        aria-label="账户当前关联 Session">
                        <header className="account-activity-heading">
                            <h3 className="account-section-title">当前活动</h3>
                            <NavLink
                                className="account-context-action"
                                to={WithTime(
                                    `/sessions?account=${encodeURIComponent(Account.Id)}`,
                                    Input.Params,
                                )}>
                                查看会话
                            </NavLink>
                        </header>
                        <dl className="account-activity-facts">
                            <Fact Label="根连接" Value={FormatCount(Account.ActiveSessions)} />
                            {Account.ActiveStreams != null && (
                                <Fact Label="活动子流" Value={FormatCount(Account.ActiveStreams)} />
                            )}
                            {Account.ActiveConnections != null && (
                                <Fact Label="活动连接" Value={FormatCount(Account.ActiveConnections)} />
                            )}
                            {Account.UploadBytesPerSecond != null && (
                                <Fact Label="上行速率" Value={FormatRate(Account.UploadBytesPerSecond)} />
                            )}
                            {Account.DownloadBytesPerSecond != null && (
                                <Fact Label="下行速率" Value={FormatRate(Account.DownloadBytesPerSecond)} />
                            )}
                        </dl>
                        <header className="access-session-preview-heading">
                            <h4 className="account-section-title">关联 Session</h4>
                        </header>
                        <p className="access-session-preview-scope">
                            {Input.SessionsPending
                                ? '正在读取会话'
                                : Input.SessionsError
                                  ? `会话读取失败：${Input.SessionsError.message}`
                                  : `已载入 ${AccountSessions.length} 条关联会话${Input.SessionsHasMore ? '，列表仍有更多分页' : ''}`}
                        </p>
                        {!Input.SessionsPending && !Input.SessionsError && AccountSessions.length > 0 && (
                            <Table
                                aria-label="账户关联 Session 摘要"
                                ScrollLabel="账户关联 Session 摘要，可横向滚动"
                                className="access-data-table min-w-[760px]">
                                <TableHeader>
                                    <TableRow>
                                        <TableHead>Session / 协议</TableHead>
                                        <TableHead>Worker / 任务</TableHead>
                                        <TableHead>来源 / 目标</TableHead>
                                        <TableHead>累计流量</TableHead>
                                        <TableHead>状态</TableHead>
                                    </TableRow>
                                </TableHeader>
                                <TableBody>
                                    {AccountSessions.slice(0, 3).map(Session => (
                                        <TableRow key={`${Session.ProcessId}-${Session.Id}`}>
                                            <TableCell className="whitespace-normal">
                                                <span className="block font-mono">{Session.Id}</span>
                                                <span className="text-xs text-muted-foreground">
                                                    {Session.Transport.toUpperCase()} / {Session.Protocol}
                                                </span>
                                            </TableCell>
                                            <TableCell className="whitespace-normal">
                                                <span className="block font-mono">{Session.WorkerId}</span>
                                                <span className="text-xs text-muted-foreground">
                                                    活动任务 {FormatCount(Session.ActiveTasks)}
                                                </span>
                                            </TableCell>
                                            <TableCell className="max-w-56 whitespace-normal">
                                                <span className="block font-mono">
                                                    {Session.SourceAddress || '来源未提供'}
                                                </span>
                                                <span
                                                    className="block truncate font-mono"
                                                    title={Session.Target}>
                                                    → {Session.Target || '目标未提供'}
                                                </span>
                                            </TableCell>
                                            <TableCell className="whitespace-normal">
                                                <span className="block">
                                                    <span className="text-muted-foreground">上行</span>{' '}
                                                    {FormatBytes(Session.Traffic?.Up)}
                                                </span>
                                                <span className="block">
                                                    <span className="text-muted-foreground">下行</span>{' '}
                                                    {FormatBytes(Session.Traffic?.Down)}
                                                </span>
                                            </TableCell>
                                            <TableCell>
                                                <StatusBadge
                                                    Label={
                                                        Session.Draining
                                                            ? '排空中'
                                                            : Session.Active
                                                              ? '活动中'
                                                              : '已结束'
                                                    }
                                                />
                                            </TableCell>
                                        </TableRow>
                                    ))}
                                </TableBody>
                            </Table>
                        )}
                    </section>
                </TabsContent>
                <TabsContent value="usage" className="access-tab-content">
                    <AcctUsage key={Account.AccountKey ?? Account.Id} Account={Account} />
                </TabsContent>
                <TabsContent value="sessions" className="access-tab-content">
                    <QueryState
                        Pending={Input.SessionsPending}
                        Error={Input.SessionsError}
                        Label="账户关联 Session"
                        HasData={!Input.SessionsPending && !Input.SessionsError}
                        Children={
                            AccountSessions.length === 0 ? (
                                <EmptyState
                                    Title="当前已载入范围没有关联 Session"
                                    Detail="这不代表该账户没有更早的连接或其他分页中的记录。"
                                />
                            ) : (
                                <div className="divide-y">
                                    {AccountSessions.slice(0, 8).map(Session => (
                                        <NavLink
                                            key={`${Session.ProcessId}-${Session.Id}`}
                                            to={`/sessions?session=${encodeURIComponent(Session.Id)}&process=${encodeURIComponent(Session.ProcessId)}&identity_worker=${encodeURIComponent(Session.WorkerId)}&identity_account=${encodeURIComponent(Session.AccountId)}&generation=${encodeURIComponent(Session.GenerationId)}`}
                                            className="block p-3 transition-colors hover:bg-muted/50">
                                            <div className="flex items-center justify-between gap-3">
                                                <code className="font-mono text-xs">{Session.Id}</code>
                                                <StatusBadge
                                                    Label={
                                                        Session.Draining
                                                            ? '排空中'
                                                            : Session.Active
                                                              ? '活动中'
                                                              : '已结束'
                                                    }
                                                />
                                            </div>
                                            <p className="mt-1 text-sm text-muted-foreground">
                                                {Session.Transport.toUpperCase()} · {Session.Protocol}{' · '}{Session.Target}
                                            </p>
                                        </NavLink>
                                    ))}
                                </div>
                            )
                        }
                    />
                </TabsContent>
                <TabsContent value="policy" className="access-tab-content space-y-3">
                    {Policy ? (
                        <>
                            <dl className="grid grid-cols-2 gap-2 text-sm min-[1920px]:grid-cols-3">
                                {Object.entries(Policy).map(([Name, Value]) => (
                                    <Fact key={Name} Label={Name} Value={PolicyValue(Value)} />
                                ))}
                            </dl>
                            <div className="divide-y">
                                {Object.entries(Account.PolicySources ?? {}).map(([Name, Source]) => (
                                    <div
                                        key={Name}
                                        className="flex flex-wrap items-start justify-between gap-3 py-3 text-sm">
                                        <span className="text-muted-foreground">{Name}</span>
                                        <code className="font-mono text-xs">{Source}</code>
                                    </div>
                                ))}
                            </div>
                        </>
                    ) : (
                        <EmptyState
                            Title="没有可呈现的有效策略"
                            Detail="当前快照没有提供账户策略；不会以用户组猜测或补造策略。"
                        />
                    )}
                </TabsContent>
            </Tabs>
        </div>
    );
}

function RevokeFeedback(
    Input: Readonly<{ Result: AdminActionResult | undefined; Error: string | undefined }>,
): ReactNode {
    if (!Input.Error && !Input.Result) return null;
    const Status = Input.Result?.Status;
    const Pending = Status === 'accepted' || Status === 'running';
    const Unconfirmed = !!Input.Error || Status === 'unknown' || Status === 'interrupted';
    const Failed = !Unconfirmed && !Pending && Input.Result?.Ok === false;
    const NeedsAttention = Unconfirmed || Failed;
    return (
        <Alert
            className="account-revoke-feedback"
            variant={NeedsAttention ? 'destructive' : 'default'}
            role={NeedsAttention ? 'alert' : 'status'}>
            <AlertTitle>
                {Unconfirmed
                    ? '撤销结果尚未确认'
                    : Failed
                      ? '撤销未完成'
                      : Pending
                        ? '撤销请求已受理'
                        : Status === 'completed'
                          ? '撤销已完成'
                          : '撤销请求已提交'}
            </AlertTitle>
            <AlertDescription>
                {Input.Error ?? Input.Result?.Message}
                {Pending && ' 请刷新快照确认最终状态。'}
            </AlertDescription>
        </Alert>
    );
}

function TrafficDirections(Input: Readonly<{ Traffic: AccountRecord['Traffic'] }>): ReactNode {
    const Up = Input.Traffic?.Up;
    const Down = Input.Traffic?.Down;
    const Total = Up == null || Down == null ? null : BigInt(Up) + BigInt(Down);
    const Share = Total !== null && Total > 0n && Up != null ? (Number(Up) / Number(Total)) * 100 : null;
    return (
        <>
            <dl className="account-traffic-directions">
                <div data-direction="up">
                    <dt>累计上行</dt>
                    <dd><MeasureValue Value={FormatBytes(Up)} /></dd>
                </div>
                <div data-direction="down">
                    <dt>累计下行</dt>
                    <dd><MeasureValue Value={FormatBytes(Down)} /></dd>
                </div>
            </dl>
            {Share !== null && (
                <div className="account-traffic-bar" aria-hidden="true">
                    <span data-direction="up" style={{ width: `${Share}%` }} />
                    <span data-direction="down" style={{ width: `${100 - Share}%` }} />
                </div>
            )}
        </>
    );
}

function AccountFilterLabel(Value: AccountFilter): string {
    return Value === 'active' ? '有效' : Value === 'revoked' ? '已撤销' : '全部';
}
function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="access-fact">
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
        </div>
    );
}
function PolicyValue(Value: unknown): string {
    return Value === null
        ? '未限制'
        : typeof Value === 'string' || typeof Value === 'number' || typeof Value === 'boolean'
          ? String(Value)
          : JSON.stringify(Value);
}
