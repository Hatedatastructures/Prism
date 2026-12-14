import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import {
    Braces, Check, ChevronDown, ChevronUp, Columns2, FileCode2, GitCompareArrows, Maximize2, RotateCcw,
} from 'lucide-react';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import { Card, CardContent } from '@/Components/ui/card';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from '@/Components/ui/dialog';
import { Switch } from '@/Components/ui/switch';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/Components/ui/table';
import { Textarea } from '@/Components/ui/textarea';
import { FormatTime, WorkspacePage } from '../../Components/Ui';
import { ParsePublicConfiguration } from '../../Api/ConfigDoc';
import { FormatJsonDocument } from '../../Api/JsonDoc';
import type { JsonNode } from '../../Api/JsonDoc';
import { OperationScopeChangedError } from '../../Services/DataSource';
import type {
    AdminDataSource,
    BootstrapSnapshot,
    ConfigurationSnapshot,
} from '../../Services/DataSource';
import {
    ClearConfigurationDraft,
    GetConfigurationDraft,
    IsConfigurationDraftFor,
    SetConfigurationDraft,
    useConfigurationDraft,
} from '../../App/CfgDraft';
import type { ConfigurationDraftSource } from '../../App/CfgDraft';
import { useAdminMutation, useAdminQuery, useAdminServices, useBootstrapIdentity } from '../UseOps';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ConfigEdit } from './ConfigEdit';

/** @brief 准备以当前数据源配置为新基线时保存的草稿来源和快照。 */
type ConfigurationRebaseCandidate = Readonly<{
    Baseline: ConfigurationSnapshot;
    Source: ConfigurationDraftSource;
    SourceKey: string;
    DraftUpdatedAt: string;
}>;

/** @brief 一次配置应用请求及其操作跟踪与回读结果。 */
type ConfigurationApplyAttempt = Readonly<{
    Token: number;
    Text: string;
    Generation: string;
    BaselineText: string;
    Source: ConfigurationDraftSource;
    SourceKey: string | null;
    Persist: boolean;
    OperationId: string | null;
    OperationGeneration: string | null;
    ReadbackState: 'not-started' | 'confirmed' | 'mismatch' | 'failed';
    ReadbackGeneration?: string;
    ReadbackText?: string;
}>;

/** @brief 配置差异中单个路径的变更前后值。 */
type ConfigurationFieldChange = Readonly<{
    Path: string;
    Before: string | undefined;
    After: string | undefined;
}>;

let ApplyTokenSequence = 0;
let ActiveApplyToken = 0;

/** @brief 配置应用与回读流程的页面状态。 */
type ConfigurationApplyState =
    | 'idle'
    | 'submitting'
    | 'pending'
    | 'reading'
    | 'completed'
    | 'readback-mismatch'
    | 'readback-failed'
    | 'restart-required'
    | 'unavailable'
    | 'failed'
    | 'outdated';

/** @brief 配置页面中一个工作流步骤及其呈现状态。 */
type ConfigurationWorkflowStep = Readonly<{
    Number: number;
    Title: string;
    State: 'complete' | 'current' | 'waiting' | 'warning' | 'error';
}>;
/** @brief 配置工作区的编辑与审阅视图。 */
type ConfigurationView = 'edit' | 'review';
const WorkflowStateLabels: Record<ConfigurationWorkflowStep['State'], string> = {
    complete: '已完成',
    current: '当前',
    waiting: '待开始',
    warning: '待核对',
    error: '有错误',
};

export default function ConfigPage(): ReactNode {
    const Services = useAdminServices();
    const QueryClient = useQueryClient();
    const Bootstrap = useBootstrapIdentity();
    const CurrentSource = useMemo<ConfigurationDraftSource>(
        () => ({
            Mode: Services.Mode,
            Identity:
                Bootstrap.isSuccess && Bootstrap.data
                    ? {
                          InstanceKey: Bootstrap.data.InstanceKey,
                          ProcessId: Bootstrap.data.ProcessId,
                          Incarnation: Bootstrap.data.Incarnation,
                      }
                    : null,
        }),
        [Services.Mode, Bootstrap.data, Bootstrap.isSuccess],
    );
    const CurrentSourceKey = useMemo(() => ConfigurationSourceKey(CurrentSource), [CurrentSource]);
    const Draft = useConfigurationDraft();
    const DraftIsCurrent = Draft !== null && IsConfigurationDraftFor(Draft, CurrentSource);
    const DraftIsStale = Draft !== null && !DraftIsCurrent;
    const Query = useAdminQuery('configuration', Source => Source.GetConfiguration(), {
        Enabled: CurrentSourceKey !== null,
        Scope: CurrentSourceKey ? [CurrentSourceKey] : [],
    });
    const DraftNeedsAttention =
        !!Draft && (DraftIsStale || CurrentSourceKey === null || Query.data === undefined);
    const Validate = useAdminMutation((Source, Input: Readonly<{ Text: string; Generation: string }>) =>
        Source.ValidateConfiguration(Input.Text, Input.Generation),
    );
    const Apply = useAdminMutation(
        (Source, Input: Readonly<{ Text: string; Persist: boolean; Generation: string }>) =>
            Source.ApplyConfiguration(Input.Text, Input.Persist, Input.Generation),
    );
    const [Baseline, SetBaseline] = useState<ConfigurationSnapshot | null>(null);
    const [BaselineSourceKey, SetBaselineSourceKey] = useState<string | null>(null);
    const [Text, SetText] = useState('');
    const [Validated, SetValidated] = useState<string | null>(null);
    const [ValidationBusy, SetValidationBusy] = useState(false);
    const [Message, SetMessage] = useState('');
    const [DraftMessage, SetDraftMessage] = useState('');
    const [Persist, SetPersist] = useState(false);
    const [ApplyConfirmOpen, SetApplyConfirmOpen] = useState(false);
    const [RebaseConfirmOpen, SetRebaseConfirmOpen] = useState(false);
    const [DiscardConfirmOpen, SetDiscardConfirmOpen] = useState(false);
    const [RebaseCandidate, SetRebaseCandidate] = useState<ConfigurationRebaseCandidate | null>(null);
    const [RebaseBusy, SetRebaseBusy] = useState(false);
    const [ApplyAttempt, SetApplyAttempt] = useState<ConfigurationApplyAttempt | null>(null);
    const [ApplyRequestBusy, SetApplyRequestBusy] = useState(false);
    const [ApplyReadbackSettledId, SetApplyReadbackSettledId] = useState('');
    const [WorkspaceView, SetWorkspaceView] = useState<ConfigurationView>('edit');
    const [WideEditor, SetWideEditor] = useState(false);
    const EditorRegion = useRef<HTMLElement>(null);
    const EditorInput = useRef<HTMLTextAreaElement>(null);
    const DifferenceRegion = useRef<HTMLElement>(null);
    const InspectorRegion = useRef<HTMLElement>(null);
    const PublishAction = useRef<HTMLButtonElement>(null);
    const WorkspaceFocusRequested = useRef(false);
    const ValidationLock = useRef(false);
    const ApplySubmissionLock = useRef(false);
    const ApplySubmissionPhase = useRef<'idle' | 'requesting' | 'awaiting-resolution'>('idle');
    const ApplyAttemptRef = useRef(ApplyAttempt);
    ApplyAttemptRef.current = ApplyAttempt;
    const CurrentSourceKeyRef = useRef(CurrentSourceKey);
    CurrentSourceKeyRef.current = CurrentSourceKey;
    const ApplyDataSourceRef = useRef<Readonly<{ Token: number; Data: AdminDataSource }> | null>(null);
    useLayoutEffect(() => {
        if (!WorkspaceFocusRequested.current) return;
        WorkspaceFocusRequested.current = false;
        if (WorkspaceView === 'edit') FocusWorkspaceRegion(EditorRegion.current, EditorInput.current);
        else FocusWorkspaceRegion(DifferenceRegion.current);
    }, [WorkspaceView]);
    useEffect(() => {
        if (!Query.data || !CurrentSourceKey || BaselineSourceKey === CurrentSourceKey) return;
        if (Draft && DraftIsCurrent) {
            SetBaseline(Draft.Baseline);
            SetText(Draft.Text);
        } else {
            SetBaseline(Query.data);
            SetText(Query.data.Text);
        }
        SetBaselineSourceKey(CurrentSourceKey);
        SetValidated(null);
        SetMessage('');
    }, [Query.data, CurrentSourceKey, BaselineSourceKey, Draft, DraftIsCurrent]);
    const Parsed = useMemo(() => ParsePublicConfiguration(Text), [Text]);
    const Original = useMemo(() => (Baseline ? ParsePublicConfiguration(Baseline.Text) : null), [Baseline]);
    const Changes = useMemo(
        () => (Parsed.Ok && Original?.Ok ? PageConfigurationChanges(Original.Value, Parsed.Value) : []),
        [Parsed, Original],
    );
    const Dirty = Baseline !== null && Text !== Baseline.Text;
    const ValidatedCurrent = Parsed.Ok && Validated === Text;
    const BaselineIsCurrent = CurrentSourceKey !== null && BaselineSourceKey === CurrentSourceKey;
    const CurrentBaseline = BaselineIsCurrent ? Baseline : null;
    useEffect(() => {
        SetRebaseCandidate(null);
    }, [Draft?.UpdatedAt, CurrentSourceKey]);
    const ApplyScope = Apply.data?.OperationScope;
    const ApplyId = Apply.data?.OperationId ?? Apply.data?.Operation?.Id ?? '';
    const ApplyDataSource =
        ApplyAttempt && ApplyDataSourceRef.current?.Token === ApplyAttempt.Token
            ? ApplyDataSourceRef.current.Data
            : null;
    const ApplyStatus = useQuery({
        queryKey: [
            'operations',
            'operation-status',
            ApplyAttempt?.Token,
            ApplyScope?.ProcessId,
            ApplyScope?.Incarnation,
            ApplyId,
        ],
        enabled:
            !!ApplyId &&
            !!ApplyScope &&
            !!ApplyDataSource &&
            ApplyAttempt?.SourceKey === CurrentSourceKey &&
            Apply.data?.Status === 'accepted',
        retry: false,
        queryFn: () => ApplyDataSource!.GetOperationStatus(ApplyId, ApplyScope!),
        refetchInterval: Value =>
            Value.state.error instanceof OperationScopeChangedError
                ? false
                : Value.state.data && !['accepted', 'running'].includes(Value.state.data.State)
                  ? false
                  : 1000,
        refetchIntervalInBackground: false,
    });
    const ApplyReadbackContentMatches = useMemo(() => {
        if (ApplyAttempt?.ReadbackText === undefined) return false;
        return (
            PublicConfigurationsEquivalent(ApplyAttempt.Text, ApplyAttempt.ReadbackText) &&
            CurrentBaseline !== null &&
            Query.data !== undefined &&
            PublicConfigurationsEquivalent(CurrentBaseline.Text, ApplyAttempt.ReadbackText) &&
            PublicConfigurationsEquivalent(Query.data.Text, ApplyAttempt.ReadbackText) &&
            PublicConfigurationsEquivalent(Text, ApplyAttempt.ReadbackText)
        );
    }, [ApplyAttempt?.Text, ApplyAttempt?.ReadbackText, CurrentBaseline?.Text, Query.data?.Text, Text]);
    const ApplyStatusProcessId =
        ApplyStatus.data && 'ProcessId' in ApplyStatus.data ? ApplyStatus.data.ProcessId : undefined;
    const ApplyAttemptOwnsOperation =
        !!ApplyAttempt &&
        !!ApplyId &&
        !!ApplyScope &&
        ApplyAttempt.OperationId === ApplyId &&
        ApplyScope.ProcessId === ApplyAttempt.Source.Identity?.ProcessId &&
        ApplyScope.Incarnation === ApplyAttempt.Source.Identity?.Incarnation;
    const ApplyStatusMatches =
        ApplyAttemptOwnsOperation &&
        ApplyStatus.data?.Id === ApplyId &&
        !ApplyStatus.error &&
        (ApplyStatusProcessId === undefined ||
            ApplyStatusProcessId === null ||
            ApplyStatusProcessId === ApplyScope?.ProcessId);
    const ApplyScopeMatchesCurrent =
        !!ApplyScope &&
        ApplyScope.ProcessId === CurrentSource.Identity?.ProcessId &&
        ApplyScope.Incarnation === CurrentSource.Identity?.Incarnation;
    const ApplyAttemptMatchesDraft =
        ApplyAttempt !== null &&
        ApplyAttempt.SourceKey === CurrentSourceKey &&
        ApplyAttempt.Persist === Persist &&
        (ApplyAttempt.Text === Text || ApplyAttempt.ReadbackText === Text);
    const ApplyAttemptMatchesOperation =
        ApplyAttemptMatchesDraft && ApplyAttemptOwnsOperation && ApplyScopeMatchesCurrent;
    const ApplyOutcomeStatus = ApplyAttemptMatchesOperation
        ? ApplyStatusMatches
            ? ApplyStatus.data?.State
            : Apply.data?.Status
        : undefined;
    const ApplyOwnsMutationResult =
        !!ApplyAttempt && (ApplyAttempt.OperationId ? ApplyAttempt.OperationId === ApplyId : !ApplyId);
    const ApplyStillPending =
        ApplyOwnsMutationResult &&
        (Apply.data?.Status === 'unknown' ||
            Apply.data?.Status === 'interrupted' ||
            (Apply.data?.Status === 'accepted' &&
                (!ApplyStatusMatches ||
                    ['accepted', 'running', 'unknown', 'interrupted'].includes(
                        ApplyStatus.data?.State ?? '',
                    ) ||
                    (!ApplyStatus.data && !!ApplyStatus.error))));
    const ApplyTerminalCompletedForAttempt =
        ApplyAttemptOwnsOperation &&
        (Apply.data?.Status === 'completed' ||
            (ApplyStatusMatches && ApplyStatus.data?.State === 'completed'));
    const ApplyTerminalCompleted = ApplyAttemptMatchesOperation && ApplyTerminalCompletedForAttempt;
    const ApplyOperationGeneration = ApplyStatusMatches
        ? (ApplyStatus.data?.GenerationId ?? ApplyAttempt?.OperationGeneration ?? null)
        : (ApplyAttempt?.OperationGeneration ?? null);
    const ApplyReadbackKey = ApplyAttempt && ApplyId ? `${ApplyAttempt.Token}:${ApplyId}` : '';
    const ApplyReadbackPendingForAttempt =
        ApplyTerminalCompletedForAttempt && ApplyReadbackSettledId !== ApplyReadbackKey;
    const ApplyReadbackPending = ApplyTerminalCompleted && ApplyReadbackPendingForAttempt;
    const ApplyReadbackConfirmed =
        ApplyAttemptMatchesOperation &&
        ApplyAttempt?.ReadbackState === 'confirmed' &&
        ApplyOperationGeneration !== null &&
        ApplyAttempt?.ReadbackGeneration === ApplyOperationGeneration &&
        ApplyReadbackContentMatches &&
        CurrentBaseline?.Generation === ApplyAttempt?.ReadbackGeneration &&
        Query.data?.Generation === ApplyAttempt?.ReadbackGeneration;
    const ApplyReadbackMismatch = ApplyAttemptMatchesOperation && ApplyAttempt?.ReadbackState === 'mismatch';
    const ApplyReadbackFailed = ApplyTerminalCompleted && ApplyAttempt?.ReadbackState === 'failed';
    const ApplyRestartRequired =
        ApplyAttemptMatchesOperation &&
        ApplyOutcomeStatus === 'restart_required' &&
        ApplyAttempt?.Generation === CurrentBaseline?.Generation;
    const ApplyUnavailable =
        ApplyAttemptMatchesOperation &&
        ApplyOutcomeStatus === 'unavailable' &&
        ApplyAttempt?.Generation === CurrentBaseline?.Generation;
    const ApplyFailedForDraft =
        ApplyAttemptMatchesOperation &&
        ApplyAttempt?.Generation === CurrentBaseline?.Generation &&
        (Apply.isError ||
            (!!ApplyOutcomeStatus &&
                ![
                    'accepted',
                    'running',
                    'completed',
                    'unknown',
                    'interrupted',
                    'restart_required',
                    'unavailable',
                ].includes(ApplyOutcomeStatus)));
    const ApplyResultOutdated =
        ApplyTerminalCompleted &&
        !ApplyReadbackConfirmed &&
        !ApplyReadbackMismatch &&
        !ApplyReadbackFailed &&
        (ApplyAttempt?.Generation !== CurrentBaseline?.Generation ||
            Query.data?.Generation !== CurrentBaseline?.Generation ||
            (ApplyAttempt?.ReadbackGeneration !== undefined &&
                ApplyAttempt.ReadbackGeneration !== CurrentBaseline?.Generation));
    const ApplyBusy =
        ApplyAttempt?.SourceKey === CurrentSourceKey &&
        (ApplyRequestBusy || ApplyStillPending || ApplyReadbackPendingForAttempt);
    const ApplyOutstanding = ApplyRequestBusy || ApplyStillPending || ApplyReadbackPendingForAttempt;
    const CanEdit =
        !Bootstrap.data?.ReadOnly && Baseline !== null && BaselineIsCurrent && CurrentSourceKey !== null && !DraftIsStale && !ApplyBusy;
    const CanApply = Dirty && ValidatedCurrent && CanEdit && !ApplyOutstanding;
    const DraftSourceReady =
        Baseline !== null && BaselineIsCurrent && CurrentSourceKey !== null && !DraftIsStale;
    const CanCompare = DraftSourceReady && Parsed.Ok && Original?.Ok === true;
    const LineCount = useMemo(() => Text.split(/\r\n|\r|\n/).length, [Text]);
    const ApplyCompletedCurrent = ApplyReadbackConfirmed;
    const AppliedChanges = useMemo(() => {
        if (!ApplyReadbackConfirmed || !ApplyAttempt?.ReadbackText) return null;
        const Before = ParsePublicConfiguration(ApplyAttempt.BaselineText);
        const After = ParsePublicConfiguration(ApplyAttempt.ReadbackText);
        return Before.Ok && After.Ok ? PageConfigurationChanges(Before.Value, After.Value) : null;
    }, [ApplyReadbackConfirmed, ApplyAttempt]);
    const ApplyPendingForCurrentSource = ApplyAttempt?.SourceKey === CurrentSourceKey && ApplyStillPending;
    const ApplyRequestBusyForCurrentSource = ApplyAttempt?.SourceKey === CurrentSourceKey && ApplyRequestBusy;
    const ApplyWorkflowState: ConfigurationApplyState = ApplyReadbackPending
        ? 'reading'
        : ApplyPendingForCurrentSource
          ? 'pending'
          : ApplyRequestBusyForCurrentSource
            ? 'submitting'
            : ApplyReadbackConfirmed
              ? 'completed'
              : ApplyReadbackMismatch
                ? 'readback-mismatch'
                : ApplyReadbackFailed
                  ? 'readback-failed'
                  : ApplyRestartRequired
                    ? 'restart-required'
                    : ApplyUnavailable
                      ? 'unavailable'
                      : ApplyFailedForDraft
                        ? 'failed'
                        : ApplyResultOutdated
                          ? 'outdated'
                          : 'idle';
    const PublishCapability = Persist ? 'configuration.reload.persist' : 'configuration.reload.apply';
    const PublishCapabilitySupported = Bootstrap.data?.Capabilities.includes(PublishCapability) === true;
    const ApplyPendingForOtherSource =
        ApplyOutstanding && ApplyAttempt !== null && ApplyAttempt.SourceKey !== CurrentSourceKey;
    const ApplyDisabledReason = ApplyPendingForOtherSource
        ? `${DescribeConfigurationSource(ApplyAttempt.Source, ApplyAttempt.Generation)} 的配置操作仍在核实；当前草稿可以继续编辑，新 Apply 会在旧操作完成终态与读回核对后开放。`
        : !Parsed.Ok
          ? '修正 JSON 格式错误后才能应用。'
          : ApplyWorkflowState === 'reading'
            ? '应用操作已完成，正在读取当前配置并核对版本。'
            : ApplyStillPending
              ? 'Apply 已受理或结果未核实；确认真实终态前不能重复应用。'
              : ApplyRequestBusy || Apply.isPending
                ? '配置应用请求正在提交或核实来源，请等待结果。'
                : ApplyReadbackMismatch
                  ? '操作已完成，但当前配置版本或内容与本次提交不一致；核对后重新校验。'
                  : ApplyReadbackFailed
                    ? 'Apply 已完成，但快照读回失败；核对当前实例后重新校验。'
                    : !DraftSourceReady
                      ? CurrentSourceKey === null
                          ? '当前实例身份尚未核实，配置暂不可应用。'
                          : DraftIsStale
                            ? '草稿来自其他来源；先核对来源并重新建立当前草稿。'
                            : '当前配置基线尚未载入或与实例来源不匹配。'
                      : !Dirty
                        ? '草稿与运行配置一致，没有需要应用的变更。'
                        : !ValidatedCurrent
                          ? '请先校验当前这份准确文本；任何编辑都会使校验失效。'
                          : null;
    const ApplyCaution = ApplyReadbackMismatch
        ? '操作已完成，当前配置版本或内容与本次提交不一致，请核对。草稿已保留。'
        : ApplyReadbackFailed
          ? 'Apply 已完成，但快照读回未确认；草稿已保留。'
          : ApplyResultOutdated
            ? '上次 Apply 的完成结果不属于当前 Generation，请核对当前配置。'
            : ApplyRestartRequired
              ? `服务器要求重启后生效${
                    Apply.data?.RestartRequiredFields?.length
                        ? `：${Apply.data.RestartRequiredFields.join('、')}。`
                        : '。'
                }`
              : ApplyUnavailable
                ? '服务端返回 unavailable；这次配置尚未应用。'
                : CurrentBaseline?.Reloadable === false
                  ? '当前 Generation 已关闭热加载；在线应用会由服务端拒绝，请先启用热加载或重启服务。'
                  : Dirty && !PublishCapabilitySupported
                    ? `当前实例未声明 ${PublishCapability} 能力，应用请求可能被服务端拒绝。`
                    : null;
    const ActiveStep = ApplyCompletedCurrent
        ? 0
        : ApplyBusy
          ? 3
          : !DraftSourceReady || !Parsed.Ok
            ? 1
            : Dirty && !ValidatedCurrent
              ? 2
              : ValidatedCurrent || ApplyWorkflowState !== 'idle'
                ? 3
                : 1;
    const WorkflowSteps: readonly ConfigurationWorkflowStep[] = [
        {
            Number: 1,
            Title: '编辑草稿',
            State: ActiveStep !== 1
                ? 'complete'
                : !DraftSourceReady
                  ? 'warning'
                  : !Parsed.Ok
                    ? 'error'
                    : 'current',
        },
        {
            Number: 2,
            Title: '校验草稿',
            State: ApplyCompletedCurrent || (ValidatedCurrent && DraftSourceReady)
                ? 'complete'
                : ActiveStep === 2
                  ? 'current'
                  : 'waiting',
        },
        {
            Number: 3,
            Title: '应用配置',
            State:
                ApplyWorkflowState === 'completed'
                    ? 'complete'
                    : ApplyBusy
                      ? 'current'
                      : ApplyWorkflowState === 'failed'
                        ? 'error'
                        : ApplyWorkflowState !== 'idle' || (ActiveStep === 3 && ApplyCaution)
                          ? 'warning'
                          : ActiveStep === 3
                            ? 'current'
                            : 'waiting',
        },
    ];
    const StepFeedback = ValidationBusy
        ? '正在核对来源并校验当前文本…'
        : ApplyCompletedCurrent
          ? '已应用并核对读回。'
          : ApplyFailedForDraft
            ? '应用未完成，草稿已保留。'
            : ApplyDisabledReason;
    const PolledApplyFeedback = ApplyAttemptMatchesOperation && ApplyStatusMatches && !ApplyTerminalCompleted
        ? ApplyStatus.data?.Message || ApplyStatus.data?.Failure
        : undefined;
    const PublishFeedback = PolledApplyFeedback || Message || (ApplyAttemptMatchesDraft ? Apply.data?.Message : undefined);
    const [HandledApplyId, SetHandledApplyId] = useState('');
    const ClearCurrentApplyAttempt = (): void => {
        if (!ApplyAttempt || ApplyAttempt.SourceKey !== CurrentSourceKey) return;
        if (ActiveApplyToken === ApplyAttempt.Token) ActiveApplyToken = 0;
        if (ApplyDataSourceRef.current?.Token === ApplyAttempt.Token) ApplyDataSourceRef.current = null;
        Apply.reset();
        SetApplyAttempt(null);
        SetApplyReadbackSettledId('');
        SetHandledApplyId('');
    };

    useEffect(() => {
        if (!ApplyId || !ApplyScope || !ApplyTerminalCompletedForAttempt || !ApplyAttempt || !ApplyDataSource)
            return;
        const AttemptToken = ApplyAttempt.Token;
        const ReadbackKey = `${AttemptToken}:${ApplyId}`;
        if (HandledApplyId === ReadbackKey || ApplyReadbackSettledId === ReadbackKey) return;
        const DraftAtCompletion = Draft;
        const AttemptAtCompletion = ApplyAttempt;
        const ReadbackSource = ApplyDataSource;
        const StillOwnsAttempt = (): boolean =>
            ActiveApplyToken === AttemptToken && ApplyAttemptRef.current?.Token === AttemptToken;
        SetHandledApplyId(ReadbackKey);
        void (async () => {
            try {
                if (
                    !AttemptAtCompletion ||
                    AttemptAtCompletion.OperationId !== ApplyId ||
                    !StillOwnsAttempt()
                )
                    return;
                const BeforeRead = await ReadbackSource.GetBootstrap({ Fresh: true });
                if (!StillOwnsAttempt()) return;
                const BeforeSource = ConfigurationSource(AttemptAtCompletion.Source.Mode, BeforeRead);
                if (ConfigurationSourceKey(BeforeSource) !== AttemptAtCompletion.SourceKey) {
                    SetApplyAttempt(Attempt =>
                        Attempt?.Token === AttemptToken ? { ...Attempt, ReadbackState: 'failed' } : Attempt,
                    );
                    if (CurrentSourceKeyRef.current === AttemptAtCompletion.SourceKey) {
                        SetValidated(null);
                        SetMessage('操作已完成，但来源实例已变；旧来源草稿保留为可复制内容。');
                        void Bootstrap.refetch();
                    }
                    return;
                }
                const Snapshot = await ReadbackSource.GetConfiguration();
                if (!StillOwnsAttempt()) return;
                const AfterRead = await ReadbackSource.GetBootstrap({ Fresh: true });
                if (!StillOwnsAttempt()) return;
                const AfterSource = ConfigurationSource(AttemptAtCompletion.Source.Mode, AfterRead);
                if (ConfigurationSourceKey(AfterSource) !== AttemptAtCompletion.SourceKey) {
                    SetApplyAttempt(Attempt =>
                        Attempt?.Token === AttemptToken ? { ...Attempt, ReadbackState: 'failed' } : Attempt,
                    );
                    if (CurrentSourceKeyRef.current === AttemptAtCompletion.SourceKey) {
                        SetValidated(null);
                        SetMessage('操作已完成，但读回期间来源实例变化；草稿保留，请核对当前实例。');
                        void Bootstrap.refetch();
                    }
                    return;
                }
                const SnapshotScope = ConfigurationSourceKey(AfterSource);
                if (SnapshotScope)
                    QueryClient.setQueryData(['operations', 'configuration', SnapshotScope], Snapshot);
                const SnapshotMatchesApply =
                    SnapshotScope === AttemptAtCompletion.SourceKey &&
                    AttemptAtCompletion.OperationId === ApplyId &&
                    ApplyOperationGeneration !== null &&
                    Snapshot.Generation === ApplyOperationGeneration &&
                    PublicConfigurationsEquivalent(AttemptAtCompletion.Text, Snapshot.Text);
                SetApplyAttempt(Attempt =>
                    Attempt?.Token === AttemptToken
                        ? {
                              ...Attempt,
                              ReadbackState: SnapshotMatchesApply ? 'confirmed' : 'mismatch',
                              ReadbackGeneration: Snapshot.Generation,
                              ReadbackText: Snapshot.Text,
                          }
                        : Attempt,
                );
                if (!SnapshotMatchesApply) {
                    if (CurrentSourceKeyRef.current === AttemptAtCompletion.SourceKey) {
                        SetValidated(null);
                        SetMessage('操作已完成，当前配置版本或内容与本次提交不一致，请核对；草稿已保留。');
                    }
                    return;
                }
                if (CurrentSourceKeyRef.current === AttemptAtCompletion.SourceKey) {
                    SetBaseline(Snapshot);
                    SetText(Snapshot.Text);
                    SetBaselineSourceKey(SnapshotScope);
                    SetValidated(null);
                    if (DraftAtCompletion && GetConfigurationDraft() === DraftAtCompletion)
                        ClearConfigurationDraft();
                    SetMessage('操作已完成，目标 Generation 快照与提交 JSON 内容一致。');
                }
            } catch (Failure: unknown) {
                if (!StillOwnsAttempt()) return;
                SetApplyAttempt(Attempt =>
                    Attempt?.Token === AttemptToken ? { ...Attempt, ReadbackState: 'failed' } : Attempt,
                );
                if (CurrentSourceKeyRef.current === AttemptAtCompletion.SourceKey) {
                    SetValidated(null);
                    SetMessage(
                        Failure instanceof Error
                            ? `操作已完成，但配置读回失败：${Failure.message}；草稿已保留。`
                            : '操作已完成，但配置读回失败；草稿已保留。',
                    );
                }
            } finally {
                if (StillOwnsAttempt()) {
                    SetApplyReadbackSettledId(ReadbackKey);
                    ApplySubmissionPhase.current = 'idle';
                    ApplySubmissionLock.current = false;
                    SetApplyRequestBusy(false);
                }
            }
        })();
    }, [
        ApplyId,
        ApplyScope?.ProcessId,
        ApplyScope?.Incarnation,
        ApplyTerminalCompletedForAttempt,
        ApplyAttempt,
        ApplyDataSource,
        ApplyOperationGeneration,
        ApplyReadbackSettledId,
        HandledApplyId,
        Draft,
        Bootstrap.refetch,
        QueryClient,
    ]);

    useEffect(() => {
        if (
            ApplySubmissionPhase.current !== 'awaiting-resolution' ||
            ApplyStillPending ||
            ApplyReadbackPendingForAttempt
        )
            return;
        ApplySubmissionPhase.current = 'idle';
        ApplySubmissionLock.current = false;
        SetApplyRequestBusy(false);
    }, [ApplyStillPending, ApplyReadbackPendingForAttempt, ApplyTerminalCompletedForAttempt]);

    useEffect(() => {
        if (ApplyAttempt && ApplyAttempt.SourceKey !== CurrentSourceKey && !ApplyOutstanding) {
            if (ActiveApplyToken === ApplyAttempt.Token) ActiveApplyToken = 0;
            if (ApplyDataSourceRef.current?.Token === ApplyAttempt.Token) ApplyDataSourceRef.current = null;
            SetApplyAttempt(null);
        }
    }, [ApplyAttempt, CurrentSourceKey, ApplyOutstanding]);

    const UpdateDraftText = (Value: string): void => {
        if (!CanEdit || !Baseline) return;
        if (
            Value !== Baseline.Text &&
            !SetConfigurationDraft({ Text: Value, Baseline, Source: CurrentSource })
        ) {
            SetMessage('草稿来源已变化，已停止保存编辑；请重新核对当前实例。');
            void Bootstrap.refetch();
            return;
        }
        if (Value === Baseline.Text) ClearConfigurationDraft();
        ClearCurrentApplyAttempt();
        SetText(Value);
        SetValidated(null);
        SetMessage('');
        SetDraftMessage('');
    };

    const ValidateDraft = async (): Promise<void> => {
        if (ValidationLock.current || !Parsed.Ok || !Baseline || !CanEdit || !Draft || !DraftIsCurrent || !Dirty)
            return;
        const OwnsDraft = (): boolean =>
            CurrentSourceKeyRef.current === CurrentSourceKey && GetConfigurationDraft() === Draft;
        ValidationLock.current = true;
        SetValidationBusy(true);
        SetMessage('');
        try {
            const Fresh = await Services.Data.GetBootstrap({ Fresh: true });
            if (!OwnsDraft()) return;
            if (ConfigurationSourceKey(ConfigurationSource(Services.Mode, Fresh)) !== CurrentSourceKey) {
                SetMessage('Validate Only 前检测到来源实例变化；草稿保留，没有发送校验。');
                void Bootstrap.refetch();
                return;
            }
            const Result = await Validate.mutateAsync({ Text, Generation: Baseline.Generation });
            if (!OwnsDraft()) return;
            SetValidated(Result.Valid ? Text : null);
            SetMessage(
                Result.Valid
                    ? 'Validate Only 通过；未修改运行配置或配置文件。发布前仍会核对基线 Generation。'
                    : Result.Issues.join('；') || 'Validate Only 未通过。',
            );
        } catch (Failure: unknown) {
            if (OwnsDraft()) {
                SetValidated(null);
                SetMessage(Failure instanceof Error ? Failure.message : '校验请求失败');
            }
        } finally {
            ValidationLock.current = false;
            SetValidationBusy(false);
        }
    };

    const ApplyDraft = async (): Promise<void> => {
        if (ApplySubmissionLock.current || !Baseline || !CanApply || !Draft || !DraftIsCurrent) return;
        const AttemptToken = ++ApplyTokenSequence;
        ActiveApplyToken = AttemptToken;
        ApplyDataSourceRef.current = { Token: AttemptToken, Data: Services.Data };
        ApplySubmissionLock.current = true;
        ApplySubmissionPhase.current = 'requesting';
        SetApplyRequestBusy(true);
        SetApplyReadbackSettledId('');
        Apply.reset();
        SetHandledApplyId('');
        SetApplyAttempt({
            Token: AttemptToken,
            Text,
            Generation: Baseline.Generation,
            BaselineText: Baseline.Text,
            Source: CurrentSource,
            SourceKey: CurrentSourceKey,
            Persist,
            OperationId: null,
            OperationGeneration: null,
            ReadbackState: 'not-started',
        });
        let KeepLocked = false;
        try {
            const Fresh = await Services.Data.GetBootstrap({ Fresh: true });
            if (ActiveApplyToken !== AttemptToken || ApplyAttemptRef.current?.Token !== AttemptToken) return;
            if (
                CurrentSourceKeyRef.current !== CurrentSourceKey ||
                !IsConfigurationDraftFor(Draft, ConfigurationSource(Services.Mode, Fresh))
            ) {
                if (CurrentSourceKeyRef.current === CurrentSourceKey) {
                    SetMessage('应用前检测到来源实例变化；旧来源草稿保留，没有发送 Apply。');
                    void Bootstrap.refetch();
                }
                return;
            }
            const Result = await Apply.mutateAsync({ Text, Persist, Generation: Baseline.Generation });
            const ResultOperationId = Result.OperationId ?? Result.Operation?.Id ?? null;
            const HasOperationScope = !!ResultOperationId && !!Result.OperationScope;
            SetApplyAttempt(Attempt =>
                Attempt &&
                Attempt.Token === AttemptToken &&
                Attempt.Text === Text &&
                Attempt.Generation === Baseline.Generation &&
                Attempt.SourceKey === CurrentSourceKey &&
                Attempt.Persist === Persist
                    ? {
                          ...Attempt,
                          OperationId: ResultOperationId,
                          OperationGeneration: Result.Operation?.GenerationId ?? null,
                      }
                    : Attempt,
            );
            KeepLocked =
                Result.Status === 'accepted' ||
                Result.Status === 'unknown' ||
                Result.Status === 'interrupted' ||
                (Result.Status === 'completed' && HasOperationScope);
            ApplySubmissionPhase.current = KeepLocked ? 'awaiting-resolution' : 'idle';
            if (CurrentSourceKeyRef.current === CurrentSourceKey)
                SetMessage(
                    Result.Status === 'accepted'
                        ? 'Apply 已受理；等待真实终态。草稿在终态确认前保留。'
                        : Result.Message,
                );
            if (Result.Status !== 'completed' && Result.Status !== 'accepted') return;
        } catch (Failure: unknown) {
            if (CurrentSourceKeyRef.current === CurrentSourceKey)
                SetMessage(Failure instanceof Error ? Failure.message : 'Apply 请求失败；草稿已保留。');
        } finally {
            if (!KeepLocked && ActiveApplyToken === AttemptToken) {
                ApplySubmissionPhase.current = 'idle';
                ApplySubmissionLock.current = false;
                SetApplyRequestBusy(false);
            }
        }
    };

    const Restore = (): void => {
        if (!Baseline || !CanEdit) return;
        ClearConfigurationDraft();
        ClearCurrentApplyAttempt();
        SetText(Baseline.Text);
        SetValidated(null);
        SetMessage('已还原为编辑基线。');
        SetDraftMessage('');
    };

    const CopyStaleDraft = async (): Promise<void> => {
        if (!DraftNeedsAttention || !Draft) return;
        try {
            await navigator.clipboard.writeText(Draft.Text);
            SetDraftMessage('保留的草稿已复制。');
        } catch {
            SetDraftMessage('复制不可用；请在只读文本框中手动选择内容。');
        }
    };

    const PrepareStaleDraftAdoption = async (): Promise<void> => {
        if (!DraftIsStale || !Draft || !CurrentSourceKey || ApplyBusy) return;
        const SourceKeyAtStart = CurrentSourceKey;
        SetRebaseBusy(true);
        SetDraftMessage('正在核实目标来源并读取当前配置基线…');
        try {
            const BeforeRead = await Services.Data.GetBootstrap({ Fresh: true });
            const BeforeSource = ConfigurationSource(Services.Mode, BeforeRead);
            if (ConfigurationSourceKey(BeforeSource) !== SourceKeyAtStart) {
                SetRebaseCandidate(null);
                SetDraftMessage('目标实例来源已变化；旧稿保留，没有准备重基线。');
                void Bootstrap.refetch();
                return;
            }
            const FreshBaseline = await Services.Data.GetConfiguration();
            const AfterRead = await Services.Data.GetBootstrap({ Fresh: true });
            const AfterSource = ConfigurationSource(Services.Mode, AfterRead);
            if (ConfigurationSourceKey(AfterSource) !== SourceKeyAtStart) {
                SetRebaseCandidate(null);
                SetDraftMessage('读取配置期间实例来源发生变化；旧稿保留，没有准备重基线。');
                void Bootstrap.refetch();
                return;
            }
            SetRebaseCandidate({
                Baseline: FreshBaseline,
                Source: AfterSource,
                SourceKey: SourceKeyAtStart,
                DraftUpdatedAt: Draft.UpdatedAt,
            });
            SetDraftMessage('已读取目标实例配置；请核对下方来源与 Generation 后确认重基线。');
        } catch (Failure: unknown) {
            SetRebaseCandidate(null);
            SetDraftMessage(
                Failure instanceof Error
                    ? `无法读取目标实例配置：${Failure.message}；旧稿保留。`
                    : '无法读取目标实例配置；旧稿保留。',
            );
        } finally {
            SetRebaseBusy(false);
        }
    };

    const AdoptStaleDraft = async (): Promise<void> => {
        if (!DraftIsStale || !Draft || !RebaseCandidate || !CurrentSourceKey || ApplyBusy) return;
        if (
            Draft.UpdatedAt !== RebaseCandidate.DraftUpdatedAt ||
            RebaseCandidate.SourceKey !== CurrentSourceKey
        ) {
            SetRebaseCandidate(null);
            SetDraftMessage('草稿或目标来源已改变；旧稿保留，请重新读取并确认。');
            return;
        }
        try {
            SetRebaseBusy(true);
            const BeforeRead = await Services.Data.GetBootstrap({ Fresh: true });
            const BeforeSource = ConfigurationSource(Services.Mode, BeforeRead);
            if (ConfigurationSourceKey(BeforeSource) !== RebaseCandidate.SourceKey) {
                SetRebaseCandidate(null);
                SetDraftMessage('目标实例来源已变化；旧稿保留，没有将它复制为当前草稿。');
                void Bootstrap.refetch();
                return;
            }
            const FreshBaseline = await Services.Data.GetConfiguration();
            const AfterRead = await Services.Data.GetBootstrap({ Fresh: true });
            const AfterSource = ConfigurationSource(Services.Mode, AfterRead);
            if (ConfigurationSourceKey(AfterSource) !== RebaseCandidate.SourceKey) {
                SetRebaseCandidate(null);
                SetDraftMessage('读取配置期间实例来源发生变化；旧稿保留，没有重基线。');
                void Bootstrap.refetch();
                return;
            }
            if (
                FreshBaseline.Generation !== RebaseCandidate.Baseline.Generation ||
                FreshBaseline.Text !== RebaseCandidate.Baseline.Text ||
                FreshBaseline.Reloadable !== RebaseCandidate.Baseline.Reloadable
            ) {
                SetRebaseCandidate({ ...RebaseCandidate, Baseline: FreshBaseline, Source: AfterSource });
                SetDraftMessage('目标配置在确认期间已变化；已刷新候选基线，请再次核对新 Generation 并确认。');
                return;
            }
            const OldText = Draft.Text;
            QueryClient.setQueryData(
                ['operations', 'configuration', RebaseCandidate.SourceKey],
                FreshBaseline,
            );
            ClearCurrentApplyAttempt();
            ClearConfigurationDraft();
            SetBaseline(FreshBaseline);
            SetBaselineSourceKey(RebaseCandidate.SourceKey);
            SetText(OldText);
            SetValidated(null);
            SetMessage('');
            SetRebaseCandidate(null);
            if (
                OldText !== FreshBaseline.Text &&
                !SetConfigurationDraft({ Text: OldText, Baseline: FreshBaseline, Source: AfterSource })
            ) {
                SetDraftMessage('无法绑定到当前实例；请复制保留的旧文本，草稿未应用。');
                return;
            }
            SetDraftMessage(
                '旧来源文本已基于刚读取的当前配置重新建立草稿；差异已更新，必须重新 Validate Only。',
            );
        } catch (Failure: unknown) {
            SetDraftMessage(
                Failure instanceof Error
                    ? `无法核实目标来源或读取配置：${Failure.message}；旧稿保留。`
                    : '无法核实目标来源或读取配置；旧稿保留。',
            );
        } finally {
            SetRebaseBusy(false);
        }
    };

    const DiscardStaleDraft = async (): Promise<void> => {
        ClearConfigurationDraft();
        SetDraftMessage('已放弃旧来源草稿。');
    };
    const NavigateWorkspace = (View: ConfigurationView): void => {
        if (View === WorkspaceView) {
            if (View === 'edit') FocusWorkspaceRegion(EditorRegion.current, EditorInput.current);
            else FocusWorkspaceRegion(DifferenceRegion.current);
            return;
        }
        WorkspaceFocusRequested.current = true;
        SetWorkspaceView(View);
    };

    return (
        <WorkspacePage ClassName="configuration-page" Title="配置">
            {DraftNeedsAttention && Draft && (
                <Alert variant="destructive">
                    <AlertTitle>
                        {DraftIsStale ? '存在来自其他来源的未保存草稿' : '未保存草稿暂不可编辑'}
                    </AlertTitle>
                    <AlertDescription className="space-y-4">
                        <p>
                            来源：{DescribeConfigurationSource(Draft.Source, Draft.Baseline.Generation)} ·
                            更新于 {Draft.UpdatedAt}。
                            {DraftIsStale
                                ? '当前来源不匹配，不能直接校验或应用。'
                                : '当前配置基线尚未载入；草稿已保留。'}
                        </p>
                        <Textarea
                            id="stale-configuration-draft"
                            className="min-h-40 bg-background font-mono text-xs"
                            value={Draft.Text}
                            readOnly
                            spellCheck={false}
                            aria-label="旧来源草稿，只读"
                        />
                        <div className="flex flex-wrap gap-2">
                            <Button variant="outline" onClick={() => void CopyStaleDraft()}>
                                复制保留的草稿
                            </Button>
                            {DraftIsStale && !RebaseCandidate && (
                                <Button
                                    variant="outline"
                                    disabled={!CurrentSourceKey || ApplyBusy || RebaseBusy}
                                    onClick={() => void PrepareStaleDraftAdoption()}>
                                    {RebaseBusy ? '读取当前基线…' : '读取当前基线并准备重基线'}
                                </Button>
                            )}
                            {DraftIsStale && RebaseCandidate && (
                                <>
                                    <Button
                                        variant="outline"
                                        disabled={RebaseBusy || ApplyBusy}
                                        onClick={() => void PrepareStaleDraftAdoption()}>
                                        重新读取当前基线
                                    </Button>
                                    <Button
                                        disabled={!CurrentSourceKey || RebaseBusy || ApplyBusy}
                                        onClick={() => SetRebaseConfirmOpen(true)}>
                                        确认以该基线重建
                                    </Button>
                                </>
                            )}
                            <Button
                                variant="destructive"
                                disabled={RebaseBusy || ApplyBusy}
                                onClick={() => SetDiscardConfirmOpen(true)}>
                                放弃旧草稿
                            </Button>
                        </div>
                        {RebaseCandidate && (
                            <p className="text-xs">
                                目标：
                                {DescribeConfigurationSource(
                                    RebaseCandidate.Source,
                                    RebaseCandidate.Baseline.Generation,
                                )}
                            </p>
                        )}
                        {DraftMessage && <p className="text-sm">{DraftMessage}</p>}
                    </AlertDescription>
                </Alert>
            )}
            {CurrentSourceKey === null && (
                <Alert variant="destructive">
                    <AlertTitle>实例来源尚未核实</AlertTitle>
                    <AlertDescription>配置读取和编辑已暂停；重试后再校验或应用。</AlertDescription>
                </Alert>
            )}
            {CurrentBaseline && Query.data && CurrentBaseline.Generation !== Query.data.Generation && (
                <Alert>
                    <AlertTitle>运行配置已更新到 Generation {Query.data.Generation}</AlertTitle>
                    <AlertDescription className="flex flex-wrap items-center gap-3">
                        当前草稿仍基于 {CurrentBaseline.Generation}，提交会进行冲突检查。
                        <Button
                            size="sm"
                            variant="outline"
                            disabled={ApplyBusy}
                            onClick={() => {
                                ClearConfigurationDraft();
                                ClearCurrentApplyAttempt();
                                SetBaseline(Query.data!);
                                SetText(Query.data!.Text);
                                SetBaselineSourceKey(CurrentSourceKey);
                                SetValidated(null);
                                SetMessage('已重新读取当前配置并放弃草稿。');
                            }}>
                            重新读取并放弃草稿
                        </Button>
                    </AlertDescription>
                </Alert>
            )}
            {Query.error && (
                <Alert variant="destructive">
                    <AlertTitle>配置快照不可用</AlertTitle>
                    <AlertDescription className="flex flex-wrap items-center gap-3">
                        {Query.error.message}
                        <Button
                            size="sm"
                            variant="outline"
                            disabled={Bootstrap.isFetching || Query.isFetching}
                            onClick={() => void Promise.all([Bootstrap.refetch(), Query.refetch()])}>
                            重试
                        </Button>
                    </AlertDescription>
                </Alert>
            )}
            {Query.isPending && !CurrentBaseline && (
                <Card>
                    <CardContent className="py-12 text-center text-sm text-muted-foreground">
                        正在读取当前配置快照…
                    </CardContent>
                </Card>
            )}
            {CurrentBaseline && (
                <section
                    className="configuration-workspace prism-spread"
                    aria-label="配置工作区"
                    data-wide={WideEditor}>
                    <div className="configuration-workbench prism-panel">
                        <nav className="configuration-view-navigation" aria-label="配置工作区导航">
                            <div className="prism-options">
                                <Button
                                    variant="ghost"
                                    aria-controls="configuration-editor-panel"
                                    aria-pressed={WorkspaceView === 'edit'}
                                    onClick={() => NavigateWorkspace('edit')}>
                                    <FileCode2 aria-hidden="true" />
                                    编辑草稿
                                </Button>
                                <Button
                                    variant="ghost"
                                    aria-controls="configuration-differences"
                                    aria-pressed={WorkspaceView === 'review'}
                                    onClick={() => NavigateWorkspace('review')}>
                                    <GitCompareArrows aria-hidden="true" />
                                    查看差异
                                    {CanCompare && (
                                        <span className="configuration-change-count" aria-hidden="true">
                                            {(AppliedChanges ?? Changes).length}
                                        </span>
                                    )}
                                </Button>
                            </div>
                            <Button
                                className="configuration-wide-toggle"
                                variant="ghost"
                                type="button"
                                aria-pressed={WideEditor}
                                onClick={() => SetWideEditor(Previous => !Previous)}>
                                {WideEditor ? <Columns2 aria-hidden="true" /> : <Maximize2 aria-hidden="true" />}
                                宽屏编辑
                            </Button>
                            <Button
                                className="configuration-publish-jump"
                                variant="ghost"
                                aria-controls="configuration-inspector"
                                onClick={() => FocusWorkspaceRegion(InspectorRegion.current)}>
                                检查与发布
                            </Button>
                        </nav>
                        <section
                            id="configuration-editor-panel"
                            className="configuration-editor-region"
                            ref={EditorRegion}
                            tabIndex={-1}
                            hidden={WorkspaceView !== 'edit'}
                            aria-label="配置草稿">
                            <header className="configuration-file-header">
                                <div className="configuration-file-name">
                                    <h2><Braces size={17} aria-hidden="true" />Prism.json</h2>
                                    <span className="configuration-draft-state" data-dirty={Dirty}>
                                        {!DraftSourceReady ? '来源待核对' : Dirty ? '未保存草稿' : '与运行配置一致'}
                                    </span>
                                </div>
                                <div className="configuration-file-toolbar" role="group" aria-label="配置编辑工具">
                                    <Button
                                        size="sm"
                                        variant="ghost"
                                        disabled={!CanEdit || !Parsed.Ok}
                                        onClick={() => {
                                            if (Parsed.Ok) UpdateDraftText(FormatJsonDocument(Parsed.Value));
                                        }}>
                                        排版 JSON
                                    </Button>
                                    <Button size="sm" variant="ghost" disabled={!Dirty || !CanEdit} onClick={Restore}>
                                        <RotateCcw aria-hidden="true" />
                                        还原
                                    </Button>
                                </div>
                            </header>
                            <ConfigEdit
                                EditorRef={EditorInput}
                                Value={Text}
                                LineCount={LineCount}
                                ReadOnly={!CanEdit}
                                Invalid={!Parsed.Ok}
                                OnChange={UpdateDraftText}
                            />
                            <div className="configuration-editor-status">
                                <span>{LineCount} 行 · JSON</span>
                                <span>
                                    {CanEdit ? '可编辑' : '只读'}{' · 基线 Generation '}{CurrentBaseline.Generation}
                                </span>
                            </div>
                            {!Parsed.Ok && (
                                <div className="configuration-editor-error">
                                    <Alert id="configuration-json-error" variant="destructive">
                                        <AlertTitle>JSON 格式错误</AlertTitle>
                                        <AlertDescription>{Parsed.Message}</AlertDescription>
                                    </Alert>
                                </div>
                            )}
                        </section>
                        <section
                            id="configuration-differences"
                            className="configuration-differences"
                            aria-labelledby="configuration-difference-title"
                            ref={DifferenceRegion}
                            hidden={WorkspaceView !== 'review'}
                            tabIndex={-1}>
                            <header className="configuration-difference-heading">
                                <div>
                                    <h2 id="configuration-difference-title">
                                        {AppliedChanges ? '已应用差异' : '草稿差异'}
                                    </h2>
                                    {CanCompare && (
                                        <p>
                                            {AppliedChanges
                                                ? `Generation ${ApplyAttempt?.Generation} → Generation ${CurrentBaseline.Generation}`
                                                : `基线 Generation ${CurrentBaseline.Generation} → 当前草稿`}
                                            {' · '}{(AppliedChanges ?? Changes).length} 项字段变更
                                        </p>
                                    )}
                                </div>
                                <Button size="sm" variant="ghost" onClick={() => NavigateWorkspace('edit')}>
                                    返回编辑
                                </Button>
                            </header>
                            {!CanCompare ? (
                                <p className="configuration-empty-difference">
                                    {!Parsed.Ok
                                        ? '草稿格式有误；修正后才能比较。'
                                        : '无法比较：当前来源或公开配置基线未核实。'}
                                </p>
                            ) : (AppliedChanges ?? Changes).length === 0 ? (
                                <p className="configuration-empty-difference">
                                    {AppliedChanges
                                        ? '读回已核对，JSON 字段值无差异。'
                                        : Dirty
                                          ? '草稿文本已修改，JSON 字段值无差异。'
                                          : '暂无字段差异。'}
                                </p>
                            ) : WorkspaceView === 'review' ? (
                                <ConfigurationDifference
                                    key={AppliedChanges ? 'applied' : 'draft'}
                                    Changes={AppliedChanges ?? Changes}
                                    Applied={AppliedChanges !== null}
                                />
                            ) : null}
                        </section>
                    </div>
                    <aside
                        id="configuration-inspector"
                        className="configuration-inspector prism-panel"
                        ref={InspectorRegion}
                        tabIndex={-1}
                        aria-label="发布检查器">
                        <section className="configuration-publish" aria-label="配置应用状态">
                            <header className="configuration-publish-heading">
                                <h2>校验与应用</h2>
                                <span className="configuration-reload-state" data-reloadable={CurrentBaseline.Reloadable}>
                                    {CurrentBaseline.Reloadable ? '可重载' : '需重启'}
                                </span>
                            </header>
                            <ol className="configuration-workflow" aria-label="配置应用流程">
                                {WorkflowSteps.map(Step => (
                                    <li
                                        key={Step.Number}
                                        aria-current={ActiveStep === Step.Number ? 'step' : undefined}
                                        data-state={Step.State}>
                                        <span className="configuration-step-number" aria-hidden="true">
                                            {Step.State === 'complete' ? <Check size={15} /> : Step.Number}
                                        </span>
                                        <strong>{Step.Title}</strong>
                                        <span>{WorkflowStateLabels[Step.State]}</span>
                                    </li>
                                ))}
                            </ol>
                            {ActiveStep === 3 && (
                                <label className="configuration-persist" htmlFor="configuration-persist">
                                    <span className="configuration-persist-copy">
                                        <strong>同时保存到配置文件</strong>
                                        <span>关闭时仅发布运行配置。</span>
                                    </span>
                                    <Switch
                                        id="configuration-persist"
                                        checked={Persist}
                                        disabled={!CanEdit}
                                        onCheckedChange={Value => {
                                            SetPersist(Value);
                                            ClearCurrentApplyAttempt();
                                        }}
                                        aria-label="同时保存到配置文件"
                                    />
                                </label>
                            )}
                            {(ActiveStep === 2 || ActiveStep === 3) && (
                                <Button
                                    ref={PublishAction}
                                    className="configuration-publish-action"
                                    aria-disabled={ActiveStep === 2 ? ValidationBusy : !CanApply}
                                    onClick={() => {
                                        if (ActiveStep === 2) void ValidateDraft();
                                        else if (CanApply) SetApplyConfirmOpen(true);
                                    }}>
                                    {ActiveStep === 2
                                        ? ValidationBusy
                                            ? '校验中…'
                                            : '校验草稿'
                                        : Persist
                                          ? '应用并保存'
                                          : '应用配置'}
                                </Button>
                            )}
                            <p className="configuration-disabled-reason" role="status">
                                {StepFeedback}
                            </p>
                            {ApplyCaution && (
                                <Alert variant="destructive">
                                    <AlertTitle>需要处理</AlertTitle>
                                    <AlertDescription>{ApplyCaution}</AlertDescription>
                                </Alert>
                            )}
                            {PublishFeedback && (
                                <Alert variant={ApplyFailedForDraft ? 'destructive' : 'default'}>
                                    <AlertTitle>操作反馈</AlertTitle>
                                    <AlertDescription>{PublishFeedback}</AlertDescription>
                                </Alert>
                            )}
                            <dl className="configuration-revision" aria-label="校验范围">
                                <div>
                                    <dt>草稿基线</dt>
                                    <dd>Generation {CurrentBaseline.Generation}</dd>
                                </div>
                                <div>
                                    <dt>来源</dt>
                                    <dd>
                                        {Services.Mode === 'demo' ? '演示' : '实时'} · Process {CurrentSource.Identity?.ProcessId}
                                    </dd>
                                </div>
                                {CurrentBaseline.UpdatedAt && (
                                    <div>
                                        <dt>更新时间</dt>
                                        <dd>{FormatTime(CurrentBaseline.UpdatedAt, true)}</dd>
                                    </div>
                                )}
                            </dl>
                            <p className="configuration-baseline-note">
                                已有连接继续持有其所属版本。
                            </p>
                        </section>
                    </aside>
                </section>
            )}
            {!Query.isPending && !CurrentBaseline && !Query.error && (
                <Card>
                    <CardContent className="py-12 text-center">
                        <p className="font-medium">
                            {CurrentSourceKey ? '配置快照未载入' : '实例来源未核实'}
                        </p>
                        <p className="mt-1 text-sm text-muted-foreground">
                            {CurrentSourceKey
                                ? '检查 Operations 服务与配置读取能力。'
                                : '不会把旧来源草稿作为当前配置。'}
                        </p>
                    </CardContent>
                </Card>
            )}
            <Dialog open={RebaseConfirmOpen} onOpenChange={SetRebaseConfirmOpen}>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>按当前来源重建草稿？</DialogTitle>
                        <DialogDescription>
                            {Draft && RebaseCandidate
                                ? `原稿：${DescribeConfigurationSource(Draft.Source, Draft.Baseline.Generation)}。目标：${DescribeConfigurationSource(RebaseCandidate.Source, RebaseCandidate.Baseline.Generation)}。确认时会再次 Fresh 核验来源和 Generation。`
                                : '确认后会重新核验目标配置。'}
                        </DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => SetRebaseConfirmOpen(false)}>
                            取消
                        </Button>
                        <Button
                            disabled={!CurrentSourceKey || RebaseBusy || ApplyBusy}
                            onClick={() => void AdoptStaleDraft().then(() => SetRebaseConfirmOpen(false))}>
                            {RebaseBusy ? '正在核验…' : '确认重建并重新校验'}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
            <Dialog open={DiscardConfirmOpen} onOpenChange={SetDiscardConfirmOpen}>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>放弃旧来源草稿？</DialogTitle>
                        <DialogDescription>这会从内存中删除这份未保存文本，无法恢复。</DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => SetDiscardConfirmOpen(false)}>
                            取消
                        </Button>
                        <Button
                            variant="destructive"
                            disabled={RebaseBusy || ApplyBusy}
                            onClick={() => void DiscardStaleDraft().then(() => SetDiscardConfirmOpen(false))}>
                            确认放弃
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
            <Dialog open={ApplyConfirmOpen} onOpenChange={SetApplyConfirmOpen}>
                <DialogContent
                    onCloseAutoFocus={Event => {
                        Event.preventDefault();
                        (PublishAction.current ?? InspectorRegion.current)?.focus({ preventScroll: true });
                    }}>
                    <DialogHeader>
                        <DialogTitle>{Persist ? '应用并保存配置？' : '应用运行配置？'}</DialogTitle>
                        <DialogDescription>
                            {Persist
                                ? '基线匹配后会应用并保存配置文件；已有连接保持其原有 Generation。'
                                : '只发布运行配置，不会替代磁盘配置；需要重启的字段会被明确返回。'}
                        </DialogDescription>
                    </DialogHeader>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => SetApplyConfirmOpen(false)}>
                            取消
                        </Button>
                        <Button
                            disabled={!CanApply || ApplyRequestBusy || Apply.isPending}
                            onClick={() => void ApplyDraft().then(() => SetApplyConfirmOpen(false))}>
                            {ApplyRequestBusy || Apply.isPending ? '正在发布…' : '确认发布'}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
        </WorkspacePage>
    );
}

function FocusWorkspaceRegion(Region: HTMLElement | null, Target = Region): void {
    Region?.scrollIntoView({ block: 'start' });
    Target?.focus({ preventScroll: true });
}

function ConfigurationDifference(
    Input: Readonly<{ Changes: readonly ConfigurationFieldChange[]; Applied: boolean }>,
): ReactNode {
    const [SelectedPath, SetSelectedPath] = useState<string | null>(null);
    const TableRef = useRef<HTMLTableElement>(null);
    const { Changes } = Input;
    const Index = Math.max(0, Changes.findIndex(Change => Change.Path === SelectedPath));
    const Navigate = (NextIndex: number): void => {
        const Target = Changes[NextIndex];
        if (!Target) return;
        SetSelectedPath(Target.Path);
        const TableElement = TableRef.current;
        const Scroller = TableElement?.parentElement;
        const Row = TableElement?.tBodies[0]?.rows[NextIndex];
        if (Scroller && Row) {
            const HeaderHeight = TableElement.tHead?.offsetHeight ?? 0;
            const Offset = Row.getBoundingClientRect().top - Scroller.getBoundingClientRect().top;
            Scroller.scrollTop += Offset - HeaderHeight;
        }
    };

    return (
        <>
            {Changes.length > 1 && (
                <div className="configuration-difference-navigation" role="group" aria-label="差异导航">
                    <span aria-live="polite">第 {Index + 1} / {Changes.length} 项</span>
                    <Button
                        size="icon-sm"
                        variant="ghost"
                        aria-label="上一处差异"
                        aria-disabled={Index === 0}
                        onClick={() => Navigate(Index - 1)}>
                        <ChevronUp aria-hidden="true" />
                    </Button>
                    <Button
                        size="icon-sm"
                        variant="ghost"
                        aria-label="下一处差异"
                        aria-disabled={Index === Changes.length - 1}
                        onClick={() => Navigate(Index + 1)}>
                        <ChevronDown aria-hidden="true" />
                    </Button>
                </div>
            )}
            <div className="configuration-difference-scroll">
                <Table
                    ref={TableRef}
                    aria-label={Input.Applied ? '已应用配置差异' : '配置变更差异'}
                    ScrollLabel={
                        Input.Applied
                            ? '已应用配置差异，可横向滚动查看之前与之后'
                            : '配置变更差异，可横向滚动查看之前与之后'
                    }>
                    <TableHeader>
                        <TableRow>
                            <TableHead scope="col">JSON 路径</TableHead>
                            <TableHead scope="col">之前</TableHead>
                            <TableHead scope="col">之后</TableHead>
                        </TableRow>
                    </TableHeader>
                    <TableBody>
                        {Changes.map((Change, ChangeIndex) => (
                            <TableRow key={Change.Path} aria-current={ChangeIndex === Index ? 'true' : undefined}>
                                <TableCell>
                                    <code>{Change.Path}</code>
                                </TableCell>
                                <TableCell>
                                    <div className="configuration-before-value" data-absent={Change.Before === undefined}>
                                        <span aria-hidden="true">−</span>
                                        <pre>{Change.Before ?? '未配置'}</pre>
                                    </div>
                                </TableCell>
                                <TableCell>
                                    <div className="configuration-after-value" data-absent={Change.After === undefined}>
                                        <span aria-hidden="true">+</span>
                                        <pre>{Change.After ?? '未配置'}</pre>
                                    </div>
                                </TableCell>
                            </TableRow>
                        ))}
                    </TableBody>
                </Table>
            </div>
        </>
    );
}

function PageConfigurationChanges(Before: JsonNode, After: JsonNode): readonly ConfigurationFieldChange[] {
    const Changes: ConfigurationFieldChange[] = [];
    const Compare = (Path: string, OldValue?: JsonNode, NewValue?: JsonNode): void => {
        if (OldValue?.Raw === NewValue?.Raw) return;
        if (OldValue?.Kind === 'object' && NewValue?.Kind === 'object') {
            const Keys = new Set([...OldValue.Members.keys(), ...NewValue.Members.keys()]);
            for (const Key of Keys) {
                const Suffix = /^[A-Za-z_$][\w$]*$/.test(Key) ? `.${Key}` : `[${JSON.stringify(Key)}]`;
                Compare(Path + Suffix, OldValue.Members.get(Key), NewValue.Members.get(Key));
            }
        } else if (OldValue?.Kind === 'array' && NewValue?.Kind === 'array') {
            const Length = Math.max(OldValue.Elements.length, NewValue.Elements.length);
            for (let Index = 0; Index < Length; ++Index) {
                Compare(`${Path}[${Index}]`, OldValue.Elements[Index], NewValue.Elements[Index]);
            }
        } else {
            Changes.push({
                Path,
                Before: OldValue && FormatJsonDocument(OldValue),
                After: NewValue && FormatJsonDocument(NewValue),
            });
        }
    };
    Compare('$', Before, After);
    return Changes;
}

function PublicConfigurationsEquivalent(SubmittedText: string, ReadbackText: string): boolean {
    const Submitted = ParsePublicConfiguration(SubmittedText);
    const Readback = ParsePublicConfiguration(ReadbackText);
    return Submitted.Ok && Readback.Ok && JsonNodesEquivalent(Submitted.Value, Readback.Value);
}

function JsonNodesEquivalent(Left: JsonNode, Right: JsonNode): boolean {
    if (Left.Kind !== Right.Kind) return false;
    switch (Left.Kind) {
        case 'object':
            if (Right.Kind !== 'object' || Left.Members.size !== Right.Members.size) return false;
            for (const [Name, Value] of Left.Members) {
                const Other = Right.Members.get(Name);
                if (!Other || !JsonNodesEquivalent(Value, Other)) return false;
            }
            return true;
        case 'array':
            return (
                Right.Kind === 'array' &&
                Left.Elements.length === Right.Elements.length &&
                Left.Elements.every((Value, Index) => {
                    const Other = Right.Elements[Index];
                    return Other !== undefined && JsonNodesEquivalent(Value, Other);
                })
            );
        case 'string':
            return Right.Kind === 'string' && Left.Text === Right.Text;
        case 'number':
            return Right.Kind === 'number' && Left.Raw === Right.Raw;
        case 'boolean':
            return Right.Kind === 'boolean' && Left.Raw === Right.Raw;
        case 'null':
            return Right.Kind === 'null';
    }
    return false;
}

function ConfigurationSource(
    Mode: ConfigurationDraftSource['Mode'],
    Bootstrap: BootstrapSnapshot,
): ConfigurationDraftSource {
    return {
        Mode,
        Identity: {
            InstanceKey: Bootstrap.InstanceKey,
            ProcessId: Bootstrap.ProcessId,
            Incarnation: Bootstrap.Incarnation,
        },
    };
}

function ConfigurationSourceKey(Source: ConfigurationDraftSource): string | null {
    const Identity = Source.Identity;
    if (!Identity || !Identity.InstanceKey || !Identity.ProcessId || !Identity.Incarnation) return null;
    return JSON.stringify([Source.Mode, Identity.InstanceKey, Identity.ProcessId, Identity.Incarnation]);
}

function DescribeConfigurationSource(Source: ConfigurationDraftSource, Generation: string): string {
    const Identity = Source.Identity;
    return `${Source.Mode} / Instance ${Identity?.InstanceKey ?? '未核实'} / Process ${Identity?.ProcessId ?? '未核实'} / Incarnation ${Identity?.Incarnation ?? '未核实'} / Generation ${Generation}`;
}
