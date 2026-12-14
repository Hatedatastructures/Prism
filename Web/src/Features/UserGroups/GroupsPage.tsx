/** @file 基于 shadcn-admin 账户目录模式重建的用户组页。 */
import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Folder, FolderPlus, Pencil, RefreshCw, Search, UserPlus, UsersRound } from 'lucide-react';
import { NavLink, useSearchParams } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
    DialogTrigger,
} from '@/Components/ui/dialog';
import { Input as TextInput } from '@/Components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/Components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { SearchField } from '../../Components/ResControl';
import {
    EmptyState,
    FormatBytes,
    IdentityMark,
    FormatCount,
    MobileMasterBack,
    WorkspacePage,
    QueryState,
    StatusBadge,
    useMobileMasterFocus,
} from '../../Components/Ui';
import type { AccountRecord, AdminActionResult, GroupRecord, OperationRecord } from '../../Services/DataSource';
import { OperationPresentation } from '../Operations/OpPresent';
import { useAdminInfiniteQuery, useAdminMutation, useBootstrapIdentity } from '../UseOps';
import { SummarizeLoadedMetric } from './GroupView';
import { useGroupOperationSettlement } from './OpSettle';

export default function GroupsPage(): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const QueryClient = useQueryClient();
    const MobileView = Params.get('mobile_view') === 'list'
        ? 'list'
        : Params.has('group') ? 'detail' : 'list';
    const ReturnToDirectory = (): void => {
        const Next = new URLSearchParams(Params);
        Next.set('mobile_view', 'list');
        SetParams(Next, { replace: true });
    };
    useMobileMasterFocus(MobileView);
    const [CreateOpen, SetCreateOpen] = useState(false),
        [RenameOpen, SetRenameOpen] = useState(false),
        [AssignOpen, SetAssignOpen] = useState(false),
        [RemoveOpen, SetRemoveOpen] = useState(false);
    const [NewName, SetNewName] = useState(''),
        [RenameText, SetRenameText] = useState(''),
        [CandidateId, SetCandidateId] = useState(''),
        [RemoveCandidate, SetRemoveCandidate] = useState<AccountRecord | null>(null);
    const [LatestResult, SetLatestResult] = useState<AdminActionResult | undefined>();
    const GroupsQuery = useAdminInfiniteQuery('groups-directory', (Source, Page) => Source.GetGroups(Page));
    const AccountsQuery = useAdminInfiniteQuery('accounts-group-members', (Source, Page) =>
        Source.GetAccounts(Page),
    );
    const Create = useAdminMutation((Source, Name: string) => Source.CreateGroup(Name));
    const Rename = useAdminMutation((Source, Value: Readonly<{ Id: string; Name: string }>) =>
        Source.RenameGroup(Value.Id, Value.Name),
    );
    const Assign = useAdminMutation(
        (Source, Value: Readonly<{ AccountId: string; GroupId: string | null }>) =>
            Source.SetAccountGroup(Value.AccountId, Value.GroupId),
    );
    const Groups = GroupsQuery.data?.pages.flatMap(Page => Page.Items) ?? [],
        Accounts = AccountsQuery.data?.pages.flatMap(Page => Page.Items) ?? [];
    const [DirectorySearch, SetDirectorySearch] = useState('');
    const DirectoryTerm = DirectorySearch.trim().toLocaleLowerCase();
    const VisibleGroups = Groups.filter(Value =>
        `${Value.Name} ${Value.Id}`.toLocaleLowerCase().includes(DirectoryTerm),
    );
    const ShowUnassigned = '未分组账户 没有 group id'.includes(DirectoryTerm);
    const GroupId = Params.get('group') ?? VisibleGroups[0]?.Id ?? (ShowUnassigned ? '__unassigned__' : '');
    const Unassigned = GroupId === '__unassigned__';
    const Selected = Groups.find(Value => Value.Id === GroupId) ?? null;
    const MissingGroup = !!Params.get('group') && !Unassigned && !Selected && GroupsQuery.data !== undefined;
    const Search = Params.get('q') ?? '';
    const Members = useMemo(
        () =>
            Accounts.filter(Value => (Unassigned ? !Value.GroupId : Value.GroupId === GroupId)).filter(
                Value =>
                    !Search ||
                    `${Value.Id} ${Value.Label}`.toLocaleLowerCase().includes(Search.toLocaleLowerCase()),
            ),
        [Accounts, GroupId, Search, Unassigned],
    );
    const Candidate = Accounts.find(Value => Value.Id === CandidateId) ?? null;
    const Result = LatestResult,
        Failure = Create.error ?? Rename.error ?? Assign.error;
    const Settlement = useGroupOperationSettlement(Result);
    const Access = useBootstrapIdentity();
    const Busy = !Access.isSuccess || Access.data.ReadOnly === true || Create.isPending || Rename.isPending || Assign.isPending || Settlement.Pending;
    const OperationId = Result?.OperationId ?? Result?.Operation?.Id;
    const OperationScope = Result?.OperationScope;
    const InitialOperationState = Result?.Status ?? Result?.Operation?.State;
    const CachedOperation =
        OperationId && OperationScope?.ProcessId && OperationScope.Incarnation
            ? QueryClient.getQueryData<OperationRecord>([
                  'operations',
                  'operation-status',
                  OperationScope.ProcessId,
                  OperationScope.Incarnation,
                  OperationId,
              ])
            : undefined;
    const VerifiedOperation =
        !Settlement.Pending &&
        (InitialOperationState == null || InitialOperationState === 'accepted' || InitialOperationState === 'running') &&
        CachedOperation &&
        CachedOperation.Id === OperationId &&
        (CachedOperation.ProcessId == null || CachedOperation.ProcessId === OperationScope?.ProcessId)
            ? CachedOperation
            : undefined;
    const Update = (Key: string, Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value) Next.set(Key, Value);
        else Next.delete(Key);
        SetParams(Next, { replace: Key === 'q' });
    };
    const SelectGroup = (Value: string): void => {
        const Next = new URLSearchParams(Params);
        if (Value !== GroupId) Next.delete('q');
        Next.set('group', Value);
        Next.delete('mobile_view');
        SetParams(Next);
        SetRenameText(Groups.find(Group => Group.Id === Value)?.Name ?? '');
        SetCandidateId('');
    };
    const CreateGroup = async (): Promise<void> => {
        if (NewName.trim().length < 2) return;
        SetLatestResult(undefined);
        const Outcome = await Create.mutateAsync(NewName.trim());
        SetLatestResult(Outcome);
        if (Outcome.Ok) {
            SetNewName('');
            SetCreateOpen(false);
        }
    };
    const RenameGroup = async (): Promise<void> => {
        if (!Selected || RenameText.trim().length < 2) return;
        SetLatestResult(undefined);
        const Outcome = await Rename.mutateAsync({ Id: Selected.Id, Name: RenameText.trim() });
        SetLatestResult(Outcome);
        if (Outcome.Ok) SetRenameOpen(false);
    };
    const MoveCandidate = async (): Promise<void> => {
        if (!Candidate || !Selected) return;
        SetLatestResult(undefined);
        const Outcome = await Assign.mutateAsync({ AccountId: Candidate.Id, GroupId: Selected.Id });
        SetLatestResult(Outcome);
        if (Outcome.Ok) {
            SetCandidateId('');
            SetAssignOpen(false);
        }
    };
    const PrepareRemove = (Value: AccountRecord): void => {
        SetRemoveCandidate(Value);
        SetRemoveOpen(true);
    };
    const Remove = async (): Promise<void> => {
        if (!RemoveCandidate) return;
        SetLatestResult(undefined);
        const Outcome = await Assign.mutateAsync({ AccountId: RemoveCandidate.Id, GroupId: null });
        SetLatestResult(Outcome);
        if (Outcome.Ok) {
            SetRemoveCandidate(null);
            SetRemoveOpen(false);
        }
    };
    const TotalSessions = SummarizeLoadedMetric(Groups.map(Value => Value.ActiveSessions));
    const TotalTraffic = SummarizeLoadedMetric(
        Groups.map(Value =>
            Value.Traffic ? (BigInt(Value.Traffic.Up) + BigInt(Value.Traffic.Down)).toString() : null,
        ),
    );
    return (
        <WorkspacePage
            ClassName="access-page group-console"
            MobileView={MobileView}
            Title="用户组"
            Actions={
                <>
                    <Dialog open={CreateOpen} onOpenChange={SetCreateOpen}>
                        <DialogTrigger asChild>
                            <Button type="button" disabled={Busy}>
                                <FolderPlus aria-hidden="true" />
                                新建用户组
                            </Button>
                        </DialogTrigger>
                        <DialogContent>
                            <DialogHeader>
                                <DialogTitle>新建用户组</DialogTitle>
                                <DialogDescription>
                                    名称创建后可用于分配账户与管理默认策略。
                                </DialogDescription>
                            </DialogHeader>
                            <TextInput
                                value={NewName}
                                maxLength={40}
                                onChange={Event => SetNewName(Event.target.value)}
                                placeholder="输入用户组名称"
                                aria-label="新用户组名称"
                            />
                            <DialogFooter>
                                <Button variant="outline" onClick={() => SetCreateOpen(false)}>
                                    取消
                                </Button>
                                <Button
                                    disabled={Busy || NewName.trim().length < 2}
                                    onClick={() => void CreateGroup()}>
                                    {Create.isPending ? '正在创建…' : '创建用户组'}
                                </Button>
                            </DialogFooter>
                        </DialogContent>
                    </Dialog>
                    <Button
                        type="button"
                        variant="outline"
                        disabled={GroupsQuery.isFetching || AccountsQuery.isFetching}
                        onClick={() =>
                            void Promise.all([
                                GroupsQuery.refetch(),
                                AccountsQuery.refetch(),
                                QueryClient.refetchQueries({ queryKey: ['operations', 'sessions-group-members'], type: 'active' }),
                            ])
                        }>
                        <RefreshCw
                            className={GroupsQuery.isFetching ? 'animate-spin' : ''}
                            aria-hidden="true"
                        />
                        刷新目录
                    </Button>
                </>
            }>
            {MissingGroup && (
                <Alert role="status">
                    <AlertTitle>未在当前已载入范围找到指定组</AlertTitle>
                    <AlertDescription>
                        目标组身份仍保留在地址中；可继续载入目录页以核对它，不会自动改选其他组。
                    </AlertDescription>
                </Alert>
            )}
            <div className="access-workspace prism-spread">
                <section
                    role="region"
                    aria-label="用户组目录"
                    className={`${MobileView === 'detail' ? 'hidden md:block' : ''} access-directory prism-panel`}
                    data-mobile-master-list
                    tabIndex={-1}>
                    <header className="access-directory-header">
                        <h2>用户组目录</h2>
                        <span className="access-directory-count">
                            {GroupsQuery.data ? FormatCount(VisibleGroups.length) : '—'}
                            {!DirectoryTerm && GroupsQuery.hasNextPage ? '+' : ''}
                        </span>
                    </header>
                    <section className="access-toolbar" aria-label="用户组检索">
                        <SearchField
                            Label="搜索用户组"
                            Value={DirectorySearch}
                            OnValueChange={SetDirectorySearch}
                            Placeholder="组名或 Group ID"
                            ClassName="access-toolbar-search"
                        />
                    </section>
                    <QueryState
                        Pending={GroupsQuery.isPending}
                        Error={GroupsQuery.error}
                        Label="用户组目录"
                        HasData={GroupsQuery.data !== undefined}
                        Retry={() => void GroupsQuery.refetch()}
                        Retrying={GroupsQuery.isFetching}
                        Children={
                            <>
                                {VisibleGroups.length > 0 && (
                                    <GroupTable Groups={VisibleGroups} Selected={GroupId} OnSelect={SelectGroup} />
                                )}
                                {ShowUnassigned && (
                                    <button
                                        type="button"
                                        className="access-directory-entry access-unassigned"
                                        aria-pressed={Unassigned}
                                        onClick={() => SelectGroup('__unassigned__')}>
                                        <span className="group-emblem" aria-hidden="true"><Folder /></span>
                                        <span className="access-directory-title">
                                            <span className="access-directory-name">未分组账户</span>
                                            <span className="access-directory-count">
                                                {AccountsQuery.data
                                                    ? FormatCount(Accounts.filter(Value => !Value.GroupId).length)
                                                    : '—'}
                                            </span>
                                        </span>
                                        <span className="access-directory-meta">没有 Group ID</span>
                                    </button>
                                )}
                                {VisibleGroups.length === 0 && !ShowUnassigned && (
                                    <EmptyState
                                        Title="没有匹配的用户组"
                                        Detail="调整搜索词，或继续载入目录以查看其他用户组。"
                                    />
                                )}
                                {GroupsQuery.hasNextPage && (
                                    <div className="access-directory-more">
                                        <Button
                                            variant="outline"
                                            disabled={GroupsQuery.isFetchingNextPage}
                                            onClick={() => void GroupsQuery.fetchNextPage()}>
                                            {GroupsQuery.isFetchingNextPage ? '正在载入…' : '载入更多用户组'}
                                        </Button>
                                    </div>
                                )}
                            </>
                        }
                    />
                </section>
                <section
                    role="region"
                    aria-label="用户组详情"
                    className={`${MobileView === 'list' ? 'hidden md:block' : ''} access-detail prism-panel`}>
                    <div className="access-mobile-back md:hidden">
                        <MobileMasterBack Label="返回分组目录" OnClick={ReturnToDirectory} />
                    </div>
                    {DirectoryTerm && ((Selected && !VisibleGroups.includes(Selected)) || (Unassigned && !ShowUnassigned)) && (
                        <p className="access-outside-filter" role="status">当前组不在目录搜索结果中，仍显示所选组。</p>
                    )}
                    <GroupInspector
                        key={GroupId}
                        Group={Selected}
                        Unassigned={Unassigned}
                        Members={Members}
                        Accounts={Accounts}
                        Search={Search}
                        OnSearch={Value => Update('q', Value)}
                        Busy={Busy}
                        AssignOpen={AssignOpen}
                        SetAssignOpen={SetAssignOpen}
                        Candidate={Candidate}
                        SetCandidate={SetCandidateId}
                        OnAssign={MoveCandidate}
                        OnRemove={PrepareRemove}
                        RenameOpen={RenameOpen}
                        SetRenameOpen={SetRenameOpen}
                        RenameText={RenameText}
                        SetRenameText={SetRenameText}
                        OnRename={RenameGroup}
                    />
                </section>
                <section aria-label="用户组状态汇总" className="access-summary prism-panel">
                    <dl className="access-summary-values">
                        <GroupReading
                            Label="用户组"
                            Value={GroupsQuery.data ? FormatCount(Groups.length) : '—'}
                            Hint={GroupsQuery.hasNextPage ? '目录继续分页' : '当前目录'}
                        />
                        <GroupReading
                            Label="账户"
                            Value={AccountsQuery.data ? FormatCount(Accounts.length) : '—'}
                            Hint="当前已载入账户"
                        />
                        <GroupReading
                            Label="组内根连接"
                            Value={TotalSessions.Total === null ? '未提供' : FormatCount(TotalSessions.Total)}
                            Hint={`已载入组中 ${TotalSessions.Known} / ${TotalSessions.Count} 提供计数`}
                        />
                        <GroupReading
                            Label="组累计流量"
                            Value={TotalTraffic.Total === null ? '未提供' : FormatBytes(TotalTraffic.Total)}
                            Hint={`已载入组中 ${TotalTraffic.Known} / ${TotalTraffic.Count} 提供流量`}
                        />
                    </dl>
                    <p className="access-summary-scope">默认策略按组设置，流量与连接按账户统计。统计仅覆盖已载入的用户组和账户。</p>
                </section>
            </div>
            <Dialog
                open={RemoveOpen}
                onOpenChange={Open => {
                    SetRemoveOpen(Open);
                    if (!Open) SetRemoveCandidate(null);
                }}>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>移出用户组？</DialogTitle>
                        <DialogDescription>
                            {RemoveCandidate
                                ? `将 ${RemoveCandidate.Label} 移出 ${Selected?.Name ?? '当前用户组'}。账户历史流量不删除，但随后不再继承该组的默认策略。`
                                : '确认后移出所选账户。'}
                        </DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => SetRemoveOpen(false)}>
                            取消
                        </Button>
                        <Button
                            variant="destructive"
                            disabled={Busy || !RemoveCandidate}
                            onClick={() => void Remove()}>
                            {Assign.isPending ? '正在移出…' : '确认移出'}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
            {Settlement.Pending && (
                <Alert role="status">
                    <AlertTitle>
                        {Settlement.NeedsReview ? '用户组配置结果尚未核实' : '用户组配置命令正在处理'}
                    </AlertTitle>
                    <AlertDescription>
                        {Settlement.NeedsReview
                            ? '无法确认操作身份或读取匹配的操作状态；变更入口保持锁定。'
                            : '正在核对匹配操作的终态；确认完成前变更入口保持锁定。'}
                    </AlertDescription>
                </Alert>
            )}
            {Failure && (
                <Alert variant="destructive">
                    <AlertTitle>用户组操作尚未确认</AlertTitle>
                    <AlertDescription>{Failure.message}</AlertDescription>
                </Alert>
            )}
            {Result && (
                <ActionResult Value={Result} Pending={Settlement.Pending} Operation={VerifiedOperation} />
            )}
        </WorkspacePage>
    );
}

function GroupTable(
    Input: Readonly<{ Groups: readonly GroupRecord[]; Selected: string; OnSelect: (Value: string) => void }>,
): ReactNode {
    return (
        <ul className="access-directory-list" aria-label="用户组列表">
            {Input.Groups.map(Value => (
                <li key={Value.Id}>
                    <button
                        type="button"
                        aria-pressed={Input.Selected === Value.Id}
                        onClick={() => Input.OnSelect(Value.Id)}
                        className="access-directory-entry">
                        <span className="group-emblem" aria-hidden="true"><UsersRound /></span>
                        <span className="access-directory-name">{Value.Name}</span>
                        <span className="access-directory-id">{Value.Id}</span>
                        <span className="access-directory-meta">
                            {FormatCount(Value.ConfiguredAccountCount)}{' 个账户 · '}{FormatCount(Value.ActiveSessions)} 个根连接
                        </span>
                    </button>
                </li>
            ))}
        </ul>
    );
}

function GroupInspector(
    Input: Readonly<{
        Group: GroupRecord | null;
        Unassigned: boolean;
        Members: readonly AccountRecord[];
        Accounts: readonly AccountRecord[];
        Search: string;
        OnSearch: (Value: string) => void;
        Busy: boolean;
        AssignOpen: boolean;
        SetAssignOpen: (Value: boolean) => void;
        Candidate: AccountRecord | null;
        SetCandidate: (Value: string) => void;
        OnAssign: () => Promise<void>;
        OnRemove: (Value: AccountRecord) => void;
        RenameOpen: boolean;
        SetRenameOpen: (Value: boolean) => void;
        RenameText: string;
        SetRenameText: (Value: string) => void;
        OnRename: () => Promise<void>;
    }>,
): ReactNode {
    const [Tab, SetTab] = useState('members');
    const Sessions = useAdminInfiniteQuery(
        'sessions-group-members', (Source, Page) => Source.GetSessions(Page), [],
        { Enabled: Tab === 'activity' && (Input.Unassigned || !!Input.Group), Refresh: false },
    );
    const Title = Input.Unassigned ? '未分组账户' : (Input.Group?.Name ?? '选择用户组');
    if (!Input.Unassigned && !Input.Group)
        return <EmptyState Title="选择一个用户组" Detail="从目录选择用户组，查看成员与当前可观测连接。" />;
    const MemberIds = new Set(Input.Members.map(Account => Account.Id));
    const MemberSessions = Sessions.data?.pages.flatMap(Page => Page.Items)
        .filter(Value => (Value.Active || Value.Draining) && MemberIds.has(Value.AccountId)).length;
    const Available = Input.Accounts.filter(Value => !Input.Group || Value.GroupId !== Input.Group.Id);
    return (
        <div className="access-inspector">
            <header className="access-inspector-header">
                <div className="access-record-heading">
                    <span className="group-emblem" aria-hidden="true">{Input.Unassigned ? <Folder /> : <UsersRound />}</span>
                    <h2 className="access-object-title">{Title}</h2>
                    <p className="access-identity">
                        {Input.Unassigned ? '没有设置 Group ID 的账户' : `Group ID · ${Input.Group!.Id}`}
                    </p>
                </div>
                {!Input.Unassigned && (
                    <div className="access-inspector-actions">
                        <Dialog open={Input.RenameOpen} onOpenChange={Input.SetRenameOpen}>
                            <DialogTrigger asChild>
                                <Button variant="outline" size="sm" disabled={Input.Busy}>
                                    <Pencil aria-hidden="true" />
                                    改名
                                </Button>
                            </DialogTrigger>
                            <DialogContent>
                                <DialogHeader>
                                    <DialogTitle>重命名 {Input.Group!.Name}</DialogTitle>
                                    <DialogDescription>
                                        只修改当前用户组显示名，不改变成员身份或累计流量。
                                    </DialogDescription>
                                </DialogHeader>
                                <TextInput
                                    value={Input.RenameText}
                                    onChange={Event => Input.SetRenameText(Event.target.value)}
                                    aria-label="新用户组名称"
                                />
                                <DialogFooter>
                                    <Button variant="outline" onClick={() => Input.SetRenameOpen(false)}>
                                        取消
                                    </Button>
                                    <Button
                                        disabled={Input.Busy || Input.RenameText.trim().length < 2}
                                        onClick={() => void Input.OnRename()}>
                                        {Input.Busy ? '正在提交…' : '确认改名'}
                                    </Button>
                                </DialogFooter>
                            </DialogContent>
                        </Dialog>
                        <Dialog open={Input.AssignOpen} onOpenChange={Input.SetAssignOpen}>
                            <DialogTrigger asChild>
                                <Button variant="outline" size="sm" disabled={Input.Busy}>
                                    <UserPlus aria-hidden="true" />
                                    添加账户
                                </Button>
                            </DialogTrigger>
                            <DialogContent>
                                <DialogHeader>
                                    <DialogTitle>添加账户到 {Input.Group!.Name}</DialogTitle>
                                    <DialogDescription>
                                        账户会切换到此用户组；操作不会清空该账户已记录的流量。
                                    </DialogDescription>
                                </DialogHeader>
                                <Select value={Input.Candidate?.Id ?? ''} onValueChange={Input.SetCandidate}>
                                    <SelectTrigger aria-label="选择账户">
                                        <SelectValue placeholder="选择一个账户" />
                                    </SelectTrigger>
                                    <SelectContent>
                                        {Available.map(Value => (
                                            <SelectItem key={Value.Id} value={Value.Id}>
                                                {Value.Label} · {Value.Id}
                                            </SelectItem>
                                        ))}
                                    </SelectContent>
                                </Select>
                                <DialogFooter>
                                    <Button variant="outline" onClick={() => Input.SetAssignOpen(false)}>
                                        取消
                                    </Button>
                                    <Button
                                        disabled={Input.Busy || !Input.Candidate}
                                        onClick={() => void Input.OnAssign()}>
                                        {Input.Busy ? '正在提交…' : '确认分配'}
                                    </Button>
                                </DialogFooter>
                            </DialogContent>
                        </Dialog>
                    </div>
                )}
            </header>
            <Tabs value={Tab} onValueChange={SetTab}>
                <TabsList className="access-tabs">
                    <TabsTrigger className="min-w-max flex-none" value="members">
                        成员 {Input.Members.length}
                    </TabsTrigger>
                    <TabsTrigger className="min-w-max flex-none" value="activity">
                        活动范围
                    </TabsTrigger>
                </TabsList>
                <TabsContent value="members" className="access-tab-content access-overview">
                    <div className="access-members-toolbar">
                        <div className="access-member-search">
                            <Search size={16} aria-hidden="true" />
                            <TextInput
                                aria-label="搜索组内账户"
                                value={Input.Search}
                                onChange={Event => Input.OnSearch(Event.target.value)}
                                placeholder="搜索所选组内的账户"
                            />
                        </div>
                        <p className="access-note">
                            {Input.Group
                                ? `组配置成员 ${FormatCount(Input.Group.ConfiguredAccountCount)}`
                                : '当前已载入的未分组账户'}
                        </p>
                    </div>
                    {Input.Members.length === 0 ? (
                        <EmptyState
                            Title="当前范围没有成员"
                            Detail={Input.Search ? '清除搜索后再试。' : '可从目录外选择账户分配到此用户组。'}
                        />
                    ) : (
                        <Table
                            aria-label="用户组成员"
                            ScrollLabel="用户组成员，可横向滚动"
                            className="access-data-table">
                            <TableHeader>
                                <TableRow>
                                    <TableHead>账户</TableHead>
                                    <TableHead>状态</TableHead>
                                    <TableHead>根连接</TableHead>
                                    <TableHead>累计流量</TableHead>
                                    <TableHead aria-label="账户操作" />
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {Input.Members.map(Value => (
                                    <TableRow key={Value.Id}>
                                        <TableCell>
                                            <div className="access-member-identity">
                                                <IdentityMark Name={Value.Label} Id={Value.Id} />
                                                <NavLink
                                                    className="font-medium underline-offset-4 hover:underline"
                                                    to={`/accounts?account=${encodeURIComponent(Value.Id)}`}>
                                                    {Value.Label}
                                                </NavLink>
                                                <p className="font-mono text-xs text-muted-foreground">
                                                    {Value.Id}
                                                </p>
                                            </div>
                                        </TableCell>
                                        <TableCell>
                                            <StatusBadge
                                                Label={Value.Revoked ? '已撤销' : '有效'}
                                                Tone={Value.Revoked ? 'danger' : 'good'}
                                            />
                                        </TableCell>
                                        <TableCell>{FormatCount(Value.ActiveSessions)}</TableCell>
                                        <TableCell>
                                            ↑ {FormatBytes(Value.Traffic?.Up)}
                                            <br />↓ {FormatBytes(Value.Traffic?.Down)}
                                        </TableCell>
                                        <TableCell>
                                            {!Input.Unassigned && (
                                                <Button
                                                    variant="ghost"
                                                    size="sm"
                                                    disabled={Input.Busy}
                                                    onClick={() => Input.OnRemove(Value)}>
                                                    移出
                                                </Button>
                                            )}
                                        </TableCell>
                                    </TableRow>
                                ))}
                            </TableBody>
                        </Table>
                    )}
                </TabsContent>
                <TabsContent value="activity" className="access-tab-content access-overview">
                    <dl className="access-activity-facts">
                        <Fact Label="当前成员" Value={FormatCount(Input.Members.length)} />
                        <Fact Label="已载入活跃 Session" Value={Sessions.isPending ? '读取中' : Sessions.error ? '读取失败' : FormatCount(MemberSessions)} />
                        <Fact
                            Label="组快照根连接"
                            Value={Input.Group ? FormatCount(Input.Group.ActiveSessions) : '未提供'}
                        />
                        <Fact
                            Label="组累计流量"
                            Value={
                                Input.Group?.Traffic
                                    ? `${FormatBytes(Input.Group.Traffic.Up)} / ${FormatBytes(Input.Group.Traffic.Down)}`
                                    : '未提供'
                            }
                        />
                    </dl>
                    <p className="access-note">
                        成员和 Session 只覆盖当前已经读取的目录页面；历史期间的组归属不由当前接口追溯。
                    </p>
                </TabsContent>
            </Tabs>
        </div>
    );
}

function ActionResult(
    Input: Readonly<{ Value: AdminActionResult; Pending: boolean; Operation: OperationRecord | undefined }>,
): ReactNode {
    const State = Input.Operation?.State ?? Input.Value.Status ?? Input.Value.Operation?.State;
    const Title = Input.Pending
        ? '操作已受理，等待核验'
        : State === 'completed'
          ? '操作已完成'
          : State === 'accepted' || State === 'running'
            ? '操作结果待核验'
            : State
              ? `操作${OperationPresentation(State).Label}`
              : Input.Value.Ok
                ? '操作已完成'
                : '操作结果待核验';
    return (
        <Alert>
            <AlertTitle>{Title}</AlertTitle>
            <AlertDescription>
                {Input.Value.Message}
                {Input.Operation?.Message && Input.Operation.Message !== Input.Value.Message && (
                    <span className="block">{Input.Operation.Message}</span>
                )}
                {Input.Operation?.Failure && <span className="block">{Input.Operation.Failure}</span>}
            </AlertDescription>
        </Alert>
    );
}
function Fact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="min-w-0 border-b py-2">
            <dt className="text-xs text-muted-foreground">{Input.Label}</dt>
            <dd className="mt-1 break-all font-medium">{Input.Value}</dd>
        </div>
    );
}

function GroupReading(Input: Readonly<{ Label: string; Value: string; Hint: string }>): ReactNode {
    return (
        <div className="access-summary-reading">
            <dt>{Input.Label}</dt>
            <dd>{Input.Value}</dd>
            <dd className="access-summary-hint">{Input.Hint}</dd>
        </div>
    );
}
