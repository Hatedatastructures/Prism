/** @file Shadcn UI 代理账户管理页。 */
import { useId, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDownLeft, ArrowUpRight, ArrowUpRightFromSquare, CircleAlert, Ellipsis, QrCode, RefreshCw } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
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
    IdentityMark,
    ShareRing,
    MeasureValue,
    MobileMasterBack,
    WorkspacePage,
    QueryState,
    StatusBadge,
    useMobileMasterFocus,
} from '../../Components/Ui';
import type { AccountRecord, AdminActionResult, GroupRecord, SessionRecord } from '../../Services/DataSource';
import { WithTime } from '../TimeRange';
import { useAdminInfiniteQuery, useAdminMutation, useAdminQuery, useBootstrapIdentity } from '../UseOps';
import { AcctUsage } from './AcctUsage';
import { AccountContext } from './AcctContext';
import { AccountSubStudio } from './AccountSubStudio';
import { Proportion } from '../Overview/Activity';

/** @brief 账户列表支持的状态筛选值。 */
type AccountFilter = 'all' | 'active' | 'revoked';

export default function AcctPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const Client = useQueryClient();
    const Access = useBootstrapIdentity();
    const CanRevoke = Access.isSuccess && !Access.data.ReadOnly && Access.data.Capabilities.includes('accounts.revoke');
    const MobileView = Params.get('mobile_view') === 'list'
        ? 'list'
        : Params.has('account') || Params.get('mobile_view') === 'detail' ? 'detail' : 'list';
    const [Panel, SetPanel] = useState({ Target: '', Tab: 'overview' });
    const ReturnToDirectory = (): void => {
        SetPanel({ Target: '', Tab: 'overview' });
        const Next = new URLSearchParams(Params);
        Next.set('mobile_view', 'list');
        SetParams(Next, { replace: true });
    };
    useMobileMasterFocus(MobileView);
    const [RevokeTarget, SetRevokeTarget] = useState<string | null>(null);
    const [CloseSessions, SetCloseSessions] = useState(true);
    const [StudioOpen, SetStudioOpen] = useState(false);
    const AccountsQuery = useAdminInfiniteQuery('accounts', (Source, Page) => Source.GetAccounts(Page));
    const GroupsQuery = useAdminInfiniteQuery('account-groups', (Source, Page) => Source.GetGroups(Page));
    const Revoke = useAdminMutation((Source, Input: Readonly<{ Id: string; CloseSessions: boolean }>) =>
        Source.RevokeAccount(Input.Id, Input.CloseSessions),
    );
    const AccountPages = AccountsQuery.data?.pages;
    const GroupPages = GroupsQuery.data?.pages;
    const Accounts = useMemo(() => AccountPages?.flatMap(Page => Page.Items) ?? [], [AccountPages]);
    const Groups = useMemo(() => GroupPages?.flatMap(Page => Page.Items) ?? [], [GroupPages]);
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
    const Target = Selected ? JSON.stringify([Selected.Id, Selected.GenerationId]) : '';
    const Tab = Panel.Target === Target ? Panel.Tab : 'overview';
    const ReadSessions = !!Selected && Tab === 'sessions';
    // 账户的 active_sessions 是根连接租约。仅明确查看明细时读取会话快照。
    const SessionsQuery = useAdminInfiniteQuery(
        'sessions',
        (Source, Page) => Source.GetSessions(Page),
        ['account-detail', Target],
        {
            Enabled: ReadSessions,
            Refresh: false,
            FilterParams: new URLSearchParams(Selected ? { account: Selected.Id } : {}),
        },
    );
    const Sessions = ReadSessions ? (SessionsQuery.data?.pages.flatMap(Page => Page.Items) ?? []) : [];
    const Update = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value && Value !== 'all') Next.set(Key, Value);
        else Next.delete(Key);
        SetParams(Next, { replace: Key === 'q' });
    };
    const Select = (Account: AccountRecord): void => {
        if (Account.Id !== Selected?.Id) SetPanel({ Target: '', Tab: 'overview' });
        const Next = new URLSearchParams(Params);
        Next.set('account', Account.Id);
        Next.delete('mobile_view');
        SetParams(Next);
    };
    const Refresh = async (): Promise<void> => {
        await Promise.all([
            AccountsQuery.refetch(),
            GroupsQuery.refetch(),
            Client.refetchQueries({ queryKey: ['operations', 'account-usage'], type: 'active' }),
            ReadSessions ? SessionsQuery.refetch() : Promise.resolve(),
            SelectedId ? Exact.refetch() : Promise.resolve(),
        ]);
    };
    const ExecuteRevoke = (): void => {
        if (!CanRevoke || !Selected || Selected.Revoked || RevokeTarget !== Selected.Id || Revoke.isPending) return;
        Revoke.mutate(
            { Id: Selected.Id, CloseSessions },
            { onSettled: () => SetRevokeTarget(Target => (Target === Selected.Id ? null : Target)) },
        );
    };
    const Active = Accounts.filter(Account => !Account.Revoked).length;
    const InUse = Accounts.filter(Account => !Account.Revoked && BigInt(Account.ActiveSessions) > 0n).length;
    const Revoked = Accounts.filter(Account => Account.Revoked).length;

    return (
        <WorkspacePage
            ClassName="access-page account-console"
            MobileView={MobileView}
            Title="代理账户"
            Actions={
                <div className="account-page-actions">
                    <Button
                        type="button"
                        onClick={() => SetStudioOpen(true)}>
                        <QrCode aria-hidden="true" />
                        生成账户与二维码
                    </Button>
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
                </div>
            }>
            <div className="access-workspace prism-spread">
                <section
                    role="region"
                    aria-label="账户目录"
                    className={`${MobileView === 'detail' ? 'hidden md:block' : ''} access-directory prism-panel`}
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
                            <div className="prism-options" role="group" aria-label="账户状态筛选">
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
                    className={`${MobileView === 'list' ? 'hidden md:block' : ''} access-detail prism-panel`}>
                    <div className="access-mobile-back md:hidden">
                        <MobileMasterBack Label="返回账户目录" OnClick={ReturnToDirectory} />
                    </div>
                    {Selected && !!SelectedId && !Filtered.some(Item => Item.Id === SelectedId) && (
                        <p className="access-outside-filter" role="status">当前账户不在目录范围内，仍显示所选账户。</p>
                    )}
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
                            Rows={Accounts}
                            Account={Selected}
                            ExactPending={!!SelectedId && Exact.isPending}
                            Tab={Tab}
                            SetTab={Value => SetPanel({ Target, Tab: Value })}
                            Sessions={Sessions}
                            LoadingMore={SessionsQuery.isFetchingNextPage}
                            LoadMore={() => void SessionsQuery.fetchNextPage()}
                            SessionsPending={SessionsQuery.isPending}
                            SessionsError={SessionsQuery.error}
                            SessionsHasMore={SessionsQuery.hasNextPage ?? false}
                            Params={Params}
                            Group={Groups.find(Group => Group.Id === Selected?.GroupId)}
                            RevokeOpen={Selected !== null && RevokeTarget === Selected.Id}
                            SetRevokeOpen={Open => SetRevokeTarget(Open ? (Selected?.Id ?? null) : null)}
                            CloseSessions={CloseSessions}
                            SetCloseSessions={SetCloseSessions}
                            CanRevoke={CanRevoke}
                            Busy={Revoke.isPending}
                            OnRevoke={ExecuteRevoke}
                            Result={Revoke.variables?.Id === Selected?.Id ? Revoke.data : undefined}
                            ResultError={
                                Revoke.variables?.Id === Selected?.Id ? Revoke.error?.message : undefined
                            }
                        />
                    )}
                </section>
                <section className="account-snapshot prism-panel" role="group" aria-label="账户状态汇总">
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
            </div>
            <AccountSubStudio Open={StudioOpen} OnOpenChange={SetStudioOpen} />
        </WorkspacePage>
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
    const GroupNames = useMemo(() => new Map(Input.Groups.map(Value => [Value.Id, Value.Name])), [Input.Groups]);
    return (
        <ul className="access-directory-list" aria-label="账户列表">
            {Input.Rows.map((Account, Index) => {
                const LabelId = `${ListId}-label-${Index}`;
                const AccountId = `${ListId}-account-${Index}`;
                const Group =
                    Account.GroupId === null
                        ? '未分组'
                        : Account.GroupId !== undefined
                          ? (GroupNames.get(Account.GroupId) ?? Account.GroupId)
                          : '未提供';
                const Usage = FormatCount(Account.ActiveSessions);
                const InUse = BigInt(Account.ActiveSessions) > 0n;
                const Status = Account.Revoked ? '已撤销' : InUse ? '使用中' : '未使用';
                return (
                    <li key={Account.Id}>
                        <button
                            type="button"
                            aria-labelledby={`${LabelId} ${AccountId}`}
                            aria-description={`${Group} · ${Usage} 根连接租约 ${Status}`}
                            aria-details={Account.Traffic ? `${AccountId}-traffic` : undefined}
                            aria-pressed={Account.Id === Input.Selected?.Id}
                            onClick={() => Input.OnSelect(Account)}
                            className="access-directory-entry">
                            <IdentityMark Name={Account.Label} Id={Account.Id} />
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
                            {Account.Traffic && <span className="account-directory-traffic" id={`${AccountId}-traffic`}>
                                <span><ArrowUpRight size={12} aria-hidden="true" /><span className="sr-only">累计上行流量 </span>{FormatBytes(Account.Traffic.Up)}</span>
                                <span><ArrowDownLeft size={12} aria-hidden="true" /><span className="sr-only">累计下行流量 </span>{FormatBytes(Account.Traffic.Down)}</span>
                            </span>}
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
        Rows: readonly AccountRecord[];
        Account: AccountRecord | null;
        ExactPending: boolean;
        Tab: string;
        SetTab: (Value: string) => void;
        Sessions: readonly SessionRecord[];
        LoadingMore: boolean;
        LoadMore: () => void;
        SessionsPending: boolean;
        SessionsError: Error | null;
        SessionsHasMore: boolean;
        Params: URLSearchParams;
        Group: GroupRecord | undefined;
        CanRevoke: boolean;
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
    const { Tab, SetTab } = Input;
    const UsageTab = useRef<HTMLButtonElement>(null);
    const PolicyTab = useRef<HTMLButtonElement>(null);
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
    const Events = Account.Traffic?.Events;
    const Errors = Account.Traffic?.Errors;
    const ErrorRate = Events != null && Errors != null && BigInt(Events) > 0n && BigInt(Errors) <= BigInt(Events)
        ? Proportion(BigInt(Errors), BigInt(Events)) : null;
    return (
        <div className="access-inspector">
            <header className="access-inspector-header">
                <IdentityMark Name={Account.Label} Id={Account.Id} />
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
                {!Account.Revoked && Input.CanRevoke && (
                    <DropMenu modal={false}>
                        <DropdownMenuTrigger asChild>
                            <Button
                                ref={ManageTrigger}
                                className="account-manage-trigger"
                                type="button"
                                variant="ghost"
                                size="sm">
                                <span className="max-sm:sr-only">管理账户</span>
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
                <TabsList className="access-tabs">
                    <TabsTrigger className="min-w-max flex-none" value="overview">
                        身份与流量
                    </TabsTrigger>
                    <TabsTrigger ref={UsageTab} className="min-w-max flex-none" value="usage">
                        周期额度
                    </TabsTrigger>
                    <TabsTrigger className="min-w-max flex-none" value="sessions">
                        关联 Session
                    </TabsTrigger>
                    <TabsTrigger ref={PolicyTab} className="min-w-max flex-none" value="policy">
                        策略来源
                    </TabsTrigger>
                </TabsList>
                <TabsContent value="overview" className="access-tab-content account-overview">
                    <section
                        className="account-activity"
                        role="region"
                        aria-label="账户当前活动">
                        <header className="account-activity-heading">
                            <h3 className="account-section-title">当前活动</h3>
                            <NavLink
                                className="account-context-action"
                                to={WithTime(
                                    `/sessions?account=${encodeURIComponent(Account.Id)}`,
                                    Input.Params,
                                )}>
                                查看会话 <ArrowUpRightFromSquare aria-hidden="true" size={13} />
                            </NavLink>
                        </header>
                        <dl className="account-activity-facts">
                            <Fact Label="活跃根连接" Value={FormatCount(Account.ActiveSessions)} />
                            {Account.ActiveStreams != null && (
                                <Fact Label="活动子流" Value={FormatCount(Account.ActiveStreams)} />
                            )}
                            {Account.ActiveConnections != null && Account.ActiveConnections !== Account.ActiveSessions && (
                                <Fact Label="活动连接" Value={FormatCount(Account.ActiveConnections)} />
                            )}
                            {Account.UploadBytesPerSecond != null && (
                                <Fact Label="上行速率" Value={FormatRate(Account.UploadBytesPerSecond)} />
                            )}
                            {Account.DownloadBytesPerSecond != null && (
                                <Fact Label="下行速率" Value={FormatRate(Account.DownloadBytesPerSecond)} />
                            )}
                        </dl>
                    </section>
                    <div className="account-readings">
                        <dl aria-label="账户维度流量计数" className="account-traffic">
                            <div className="account-membership">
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
                                            {Input.Group?.Name ?? Account.GroupId}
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
                                        {ErrorRate && <Fact Label="累计错误占比" Value={ErrorRate} />}
                                    </dl>
                                    {Account.AccountKey && <p className="account-reading-note">周期账本中的已结算量分开计算。</p>}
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
                    <AccountContext Account={Account} Group={Input.Group} Rows={Input.Rows} OpenPolicy={() => {
                        SetTab('policy');
                        PolicyTab.current?.focus();
                    }} />
                </TabsContent>
                <TabsContent value="usage" className="access-tab-content">
                    <AcctUsage key={Account.AccountKey ?? Account.Id} Account={Account} />
                </TabsContent>
                <TabsContent value="sessions" className="access-tab-content">
                    <section className="account-activity" aria-label="账户当前关联 Session">
                        <header className="account-activity-heading">
                            <p className="access-session-preview-scope">
                                {Input.SessionsPending || Input.SessionsError
                                    ? '会话快照'
                                    : `已载入 ${AccountSessions.length} 条关联会话${Input.SessionsHasMore ? '，列表仍有更多分页' : ''}`}
                            </p>
                            <NavLink
                                className="account-context-action"
                                to={WithTime(
                                    `/sessions?account=${encodeURIComponent(Account.Id)}`,
                                    Input.Params,
                                )}>
                                查看会话 <ArrowUpRightFromSquare aria-hidden="true" size={13} />
                            </NavLink>
                        </header>
                        <QueryState
                            Pending={Input.SessionsPending}
                            Error={Input.SessionsError ? new Error(`会话读取失败：${Input.SessionsError.message}`) : null}
                            Label="账户关联 Session"
                            HasData={!Input.SessionsPending && !Input.SessionsError}
                            Children={AccountSessions.length === 0 ? (
                                <EmptyState
                                    Title="当前已载入范围没有关联 Session"
                                    Detail="这里仅展示本次读到的记录。"
                                />
                            ) : (
                                <AccountSessionsTable Rows={AccountSessions} Params={Input.Params} />
                            )}
                        />
                        {Input.SessionsHasMore && !Input.SessionsError && (
                            <Button variant="outline" className="mt-3" disabled={Input.LoadingMore}
                                onClick={Input.LoadMore}>
                                {Input.LoadingMore ? '正在载入…' : '载入更多 Session'}
                            </Button>
                        )}
                    </section>
                </TabsContent>
                <TabsContent value="policy" className="access-tab-content space-y-3">
                    {Policy ? (
                        <>
                            <dl className="divide-y text-sm">
                                {Object.entries(Policy).map(([Name, Value]) => (
                                    <div key={Name} className="grid grid-cols-2 items-center gap-1 py-3 sm:grid-cols-3">
                                        <dt title={Name} className="text-muted-foreground">{PolicyLabels[Name] ?? Name}</dt>
                                        <dd className="text-right font-medium tabular-nums sm:text-left">
                                            {PolicyValue(Name, Value)}
                                        </dd>
                                        <dd className="col-span-2 text-xs text-muted-foreground sm:col-span-1 sm:text-right">
                                            {PolicySource(Account.PolicySources?.[Name], Account.GroupId)}
                                        </dd>
                                    </div>
                                ))}
                            </dl>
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
    const Ratio = Total !== null && Total > 0n && Up != null ? Number(Up) / Number(Total) : null;
    return (
        <div className="account-flow">
            {Total === 0n && <span className="account-empty-flow"><span>合计</span>0 B</span>}
            {Ratio !== null && Total !== null && (
                <ShareRing Shares={[
                    { Key: 'down', Ratio: 1 - Ratio, Color: 'var(--data-blue)' },
                    { Key: 'up', Ratio, Color: 'var(--data-teal)' },
                ]}>
                    <span>合计</span>
                    <strong>{FormatBytes(Total.toString())}</strong>
                </ShareRing>
            )}
            <dl className="account-traffic-directions">
                <div data-direction="down">
                    <dt><ArrowDownLeft aria-hidden="true" />累计下行</dt>
                    <dd><MeasureValue Value={FormatBytes(Down)} /></dd>
                </div>
                <div data-direction="up">
                    <dt><ArrowUpRight aria-hidden="true" />累计上行</dt>
                    <dd><MeasureValue Value={FormatBytes(Up)} /></dd>
                </div>
            </dl>
        </div>
    );
}

function AccountFilterLabel(Value: AccountFilter): string {
    return Value === 'active' ? '有效' : Value === 'revoked' ? '已撤销' : '全部';
}
function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="access-fact">
            <dt>{Input.Label}</dt>
            <dd><MeasureValue Value={Input.Value} /></dd>
        </div>
    );
}
const PolicyLabels: Record<string, string> = {
    max_connections: '连接上限', max_streams: '子流上限', limit_bytes: '周期基础额度',
    upload_bytes_per_second: '上行限速', download_bytes_per_second: '下行限速',
    cycle: '结算周期', utc_offset_minutes: '结算时区', admissions_per_second: '每秒准入上限',
};

function PolicySource(Source: string | undefined, GroupId?: string | null): string {
    if (!Source) return '来源未提供';
    if (Source === 'account') return '账户设置';
    if (Source === 'system') return '系统默认';
    if (Source === 'group' || Source === GroupId) return GroupId ? `继承自用户组 · ${GroupId}` : '用户组设置';
    return Source;
}

function PolicyValue(Name: string, Value: unknown): string {
    const Raw = String(Value);
    if (Name === 'cycle') return ({ day: '每日', week: '每周', month: '每月', none: '不重置' } as Record<string, string>)[Raw] ?? Raw;
    if (Name === 'utc_offset_minutes' && /^-?\d+$/.test(Raw)) {
        const Minutes = Math.abs(Number(Raw));
        return `UTC${Number(Raw) < 0 ? '−' : '+'}${String(Math.floor(Minutes / 60)).padStart(2, '0')}:${String(Minutes % 60).padStart(2, '0')}`;
    }
    if (/^\d+$/.test(Raw)) {
        if (Name === 'limit_bytes') return FormatBytes(Raw);
        if (Name.endsWith('_bytes_per_second')) return FormatRate(Raw);
    }
    return Value === null
        ? '未限制'
        : typeof Value === 'string' || typeof Value === 'number' || typeof Value === 'boolean'
          ? String(Value)
          : JSON.stringify(Value);
}

/** 仅在用户打开关联页签时展示明细，链接携带完整会话身份和账户范围。 */
function AccountSessionsTable(Input: Readonly<{
    Rows: readonly SessionRecord[];
    Params: URLSearchParams;
}>): ReactNode {
    return (
        <Table aria-label="账户关联 Session 摘要"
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
                {Input.Rows.map(Session => {
                    const Target = new URLSearchParams({
                        view: 'list', account: Session.AccountId, session: Session.Id,
                        process: Session.ProcessId, generation: Session.GenerationId,
                        identity_worker: Session.WorkerId, identity_account: Session.AccountId,
                    });
                    return (
                        <TableRow key={Target.toString()}>
                            <TableCell>
                                <NavLink className="account-context-action font-mono"
                                    to={WithTime(`/sessions?${Target}`, Input.Params)}>
                                    {Session.Id}
                                </NavLink>
                                <span className="block text-xs text-muted-foreground">
                                    {Session.Transport.toUpperCase()} / {Session.Protocol}
                                </span>
                            </TableCell>
                            <TableCell>
                                <span className="block font-mono">{Session.WorkerId}</span>
                                <span className="block text-xs text-muted-foreground">
                                    活动任务 {FormatCount(Session.ActiveTasks)}
                                </span>
                            </TableCell>
                            <TableCell className="max-w-56 font-mono">
                                <span className="block truncate" title={Session.SourceAddress}>
                                    {Session.SourceAddress || '来源未提供'}
                                </span>
                                <span className="block truncate" title={Session.Target}>
                                    → {Session.Target || '目标未提供'}
                                </span>
                            </TableCell>
                            <TableCell>
                                <span className="block">上行 {FormatBytes(Session.Traffic?.Up)}</span>
                                <span className="block">下行 {FormatBytes(Session.Traffic?.Down)}</span>
                            </TableCell>
                            <TableCell>
                                <StatusBadge Label={Session.Draining ? '排空中' : Session.Active ? '活动中' : '已结束'} />
                            </TableCell>
                        </TableRow>
                    );
                })}
            </TableBody>
        </Table>
    );
}
