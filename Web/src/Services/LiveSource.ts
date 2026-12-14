/** @file 从真实管理接口读取快照并提交操作。 */
import { OperationScopeChangedError, WorkerIdentityChangedError } from './DataSource.ts';
import type {
    AdminDataSource,
    AdminActionResult,
    BootstrapReadOptions,
    BootstrapSnapshot,
    ConfigurationSnapshot,
    ConfigurationValidation,
    EventsFilter,
    OperationScope,
    PageRequest,
    SessionIdentity,
    StreamIdentity,
    TaskIdentity,
    HistoryRequest,
    HistoryBatchRequest,
    UsageAdjustment,
    SearchResult,
    CursorPage,
    WorkerIdentity,
} from './DataSource.ts';
import {
    Bool,
    Decimal,
    DecodeBootstrap,
    DecodeMetadata,
    DecodeCommand,
    DecodeOperation,
    DecodePage,
    DecodeTracePage,
    FailureText,
    List,
    RecordValue,
    Text,
} from '../Api/Wire.ts';
import {
    DecodeAccount,
    DecodeEvents,
    DecodeGroup,
    DecodeHistory,
    DecodeIngress,
    DecodeOverview,
    DecodeProtocol,
    DecodeSession,
    DecodeStream,
    DecodeTask,
    DecodeUsage,
    DecodeWorker,
} from '../Api/ResDecode.ts';
import { ParseJsonDocument, FormatJsonDocument } from '../Api/JsonDoc.ts';
import { ChangeConfiguration } from '../Api/ConfigEdit.ts';
import { DecodeMetrics } from '../Api/MetricRead.ts';

/** @brief 保存管理接口操作失败原因和状态码。 */
export class OperationsError extends Error {
    /** @brief 关联的状态码；未提供时为零。 */
    public Status: number;

    /**
     * @brief 创建管理操作错误。
     * @param Message 供调用方处理的错误说明。
     * @param Status 关联的状态码，默认为零。
     */
    public constructor(Message: string, Status = 0) {
        super(Message);
        this.name = 'OperationsError';
        this.Status = Status;
    }
}

/** @brief 可注入的 Fetch 函数，异步返回响应且可能拒绝。 */
type FetchFunction = (Input: RequestInfo | URL, Init?: RequestInit) => Promise<Response>;
/** @brief 真实数据源可注入的 Fetch 函数与超时设置。 */
type ClientOptions = Readonly<{ Fetch?: FetchFunction; TimeoutMs?: number }>;

/** @brief 唯一真实管理边界。凭据仅在当前实例私有内存中，失败不会读取演示数据。 */
export class LiveSource implements AdminDataSource {
    /** @brief 当前实例的命令凭据，只保存在内存中。 */
    #Token = '';
    /** @brief 最近成功应用的实例身份与能力快照。 */
    #Bootstrap: BootstrapSnapshot | null = null;
    /** @brief 普通读取共用的在途实例快照请求。 */
    #PendingBootstrap: Promise<BootstrapSnapshot> | null = null;
    /** 同一只读实例正在进行的身份核验。核验完成后立即失效。 */
    #PendingMetadata: Promise<BootstrapSnapshot> | null = null;
    /** @brief 已发出的实例快照请求序号。 */
    #BootstrapRequestSequence = 0;
    /** @brief 已应用到本地状态的实例快照请求序号。 */
    #AppliedBootstrapSequence = 0;
    /** @brief 发起管理 HTTP 请求的函数。 */
    #Fetch: FetchFunction;
    /** @brief 管理请求的超时时间，以毫秒计。 */
    #TimeoutMs: number;

    /**
     * @brief 创建真实管理数据源。
     * @param Options 可选的请求函数和超时时间。
     */
    public constructor(Options: ClientOptions = {}) {
        this.#Fetch = Options.Fetch ?? fetch.bind(globalThis);
        this.#TimeoutMs = Options.TimeoutMs ?? 20_000;
    }

    /**
     * @brief 获取管理接口的实例身份和能力快照。
     * @param Options Fresh 为 true 时重新向服务端读取。
     * @return 快照的 Promise；读取或解析失败时拒绝。
     */
    public GetBootstrap(Options: BootstrapReadOptions = {}): Promise<BootstrapSnapshot> {
        if (Options.Fresh && this.#Bootstrap) {
            if (!this.#Bootstrap.ReadOnly) return this.FetchBootstrap();
            this.#PendingMetadata ??= this.FetchBootstrap().finally(() => {
                this.#PendingMetadata = null;
            });
            return this.#PendingMetadata;
        }
        if (this.#Bootstrap) {
            return Promise.resolve(this.#Bootstrap);
        }
        if (!Options.Fresh && this.#PendingBootstrap) {
            return this.#PendingBootstrap;
        }
        const Pending = this.FetchBootstrap();
        this.#PendingBootstrap = Pending;
        void Pending.then(
            () => {
                if (this.#PendingBootstrap === Pending) {
                    this.#PendingBootstrap = null;
                }
            },
            () => {
                if (this.#PendingBootstrap === Pending) {
                    this.#PendingBootstrap = null;
                }
            },
        );
        return Pending;
    }

    /**
     * @brief 请求实例身份与能力，并防止较早的响应覆盖较新的快照。
     * @return 可用的实例快照；请求或解析失败时拒绝。
     */
    private async FetchBootstrap(): Promise<BootstrapSnapshot> {
        const RequestSequence = ++this.#BootstrapRequestSequence;
        const Previous = this.#Bootstrap;
        if (Previous?.ReadOnly) {
            const Current = DecodeMetadata((await this.ReadResponse('/Metadata')).Value);
            if (Current.InstanceKey === Previous.InstanceKey && Current.ProcessId === Previous.ProcessId &&
                Current.Incarnation === Previous.Incarnation) {
                return this.ApplyIdentity(Current, '', RequestSequence);
            }
        }
        let Snapshot: BootstrapSnapshot;
        let CommandToken = '';
        try {
            const Value = DecodeBootstrap((await this.ReadResponse('/Bootstrap')).Value);
            CommandToken = Value.CommandToken;
            Snapshot = {
                ApiVersion: Value.ApiVersion,
                InstanceKey: Value.InstanceKey,
                ProcessId: Value.ProcessId,
                Incarnation: Value.Incarnation,
                Capabilities: Value.Capabilities,
            };
        } catch (Failure: unknown) {
            if (!(Failure instanceof OperationsError && Failure.Status === 403)) {
                throw Failure;
            }
            Snapshot = DecodeMetadata((await this.ReadResponse('/Metadata')).Value);
        }
        return this.ApplyIdentity(Snapshot, CommandToken, RequestSequence);
    }

    /** 保留最新的已核实身份，命令令牌只存放在真实数据源内部。 */
    private ApplyIdentity(Snapshot: BootstrapSnapshot, CommandToken: string, RequestSequence: number) {
        if (RequestSequence >= this.#AppliedBootstrapSequence) {
            this.#AppliedBootstrapSequence = RequestSequence;
            this.#Token = CommandToken;
            this.#Bootstrap = Snapshot;
        }
        return RequestSequence < this.#AppliedBootstrapSequence ? (this.#Bootstrap ?? Snapshot) : Snapshot;
    }

    /**
     * @brief 查询管理概览。
     * @return 解码后的概览；请求或解析失败时拒绝。
     */
    public async GetOverview() {
        return DecodeOverview(await this.Query('/Overview'));
    }

    /**
     * @brief 查询当前指标，需要 metrics.read 能力。
     * @return 解码后的指标快照；请求、能力检查或解析失败时拒绝。
     */
    public async GetMetrics() {
        await this.Require('metrics.read');
        return DecodeMetrics(await this.Query('/Metrics'));
    }

    /**
     * @brief 分页查询入口。
     * @param Page 页游标、数量和可选筛选条件。
     * @return 解码后的入口分页；请求或解析失败时拒绝。
     */
    public async GetIngresses(Page: PageRequest) {
        return this.Collection('Ingresses', Page, DecodeIngress);
    }

    /**
     * @brief 分页查询工作线程。
     * @param Page 页游标、数量和可选筛选条件。
     * @return 解码后的工作线程分页；请求或解析失败时拒绝。
     */
    public async GetWorkers(Page: PageRequest) {
        return this.Collection('Workers', Page, DecodeWorker);
    }

    /**
     * @brief 分页查询账户。
     * @param Page 页游标、数量和可选筛选条件。
     * @return 解码后的账户分页；请求或解析失败时拒绝。
     */
    public async GetAccounts(Page: PageRequest) {
        return this.Collection('Accounts', Page, DecodeAccount);
    }

    /**
     * @brief 分页查询用户组。
     * @param Page 页游标、数量和可选筛选条件。
     * @return 解码后的用户组分页；请求或解析失败时拒绝。
     */
    public async GetGroups(Page: PageRequest) {
        return this.Collection('Groups', Page, DecodeGroup);
    }

    /**
     * @brief 分页查询会话。
     * @param Page 页游标、数量和可选筛选条件。
     * @return 解码后的会话分页；请求或解析失败时拒绝。
     */
    public async GetSessions(Page: PageRequest) {
        return this.Collection('Sessions', Page, DecodeSession);
    }

    /**
     * @brief 分页查询协议实例。
     * @param Page 页游标、数量和可选筛选条件。
     * @return 解码后的协议分页；请求或解析失败时拒绝。
     */
    public async GetProtocols(Page: PageRequest) {
        return this.Collection('Protocols', Page, DecodeProtocol);
    }

    /**
     * @brief 在指定实例范围内分页查询操作记录。
     * @param Page 页游标、数量和可选筛选条件。
     * @param Scope 查询前后均须匹配的进程及实例身份。
     * @return 操作记录分页；实例变化、请求或解析失败时拒绝。
     */
    public async GetOperations(Page: PageRequest, Scope: OperationScope) {
        await this.RequireOperationScope(Scope);
        const Value = await this.Collection('Operations', Page, DecodeOperation);
        await this.RequireOperationScope(Scope);
        return Value;
    }

    /**
     * @brief 在指定实例范围内查询单条操作记录。
     * @param Id 操作标识。
     * @param Scope 查询前后均须匹配的进程及实例身份。
     * @return 操作记录；实例变化、请求或解析失败时拒绝。
     */
    public async GetOperationStatus(Id: string, Scope: OperationScope) {
        return (await this.ReadOperation(Id, Scope)).Record;
    }

    /** 核对命令的进程与操作身份，配置校验还需要终态中的字段错误。 */
    private async ReadOperation(Id: string, Scope: OperationScope) {
        await this.RequireOperationScope(Scope);
        const { Value } = await this.ReadResponse(`/Operations/${encodeURIComponent(Id)}`);
        await this.RequireOperationScope(Scope);
        const Record = DecodeOperation(Value);
        if (Record.Id !== Id || (Record.ProcessId != null && Record.ProcessId !== Scope.ProcessId)) {
            throw new OperationsError('操作结果与请求身份不一致', 409);
        }
        return { Record, Value };
    }

    /**
     * @brief 分页查询会话轨迹。
     * @param Identity 目标会话的身份。
     * @param Page 页游标与数量。
     * @return 会话轨迹分页；请求或解析失败时拒绝。
     */
    public async GetSessionTrace(Identity: SessionIdentity, Page: PageRequest) {
        return DecodeTracePage(
            await this.Query(`${this.SessionPath(Identity)}/Trace${this.PageQuery(Page)}`),
        );
    }

    /**
     * @brief 分页查询会话下的流。
     * @param Identity 包含进程、代次和工作线程的会话身份。
     * @param Page 页游标与数量。
     * @return 解码后的流分页；请求或解析失败时拒绝。
     */
    public async GetStreams(Identity: SessionIdentity, Page: PageRequest) {
        return DecodePage(
            await this.Query(
                `${this.SessionPath(Identity)}/Streams${this.PageQuery(Page, {
                    generation: Identity.GenerationId,
                    worker: Identity.WorkerId,
                })}`,
            ),
            DecodeStream,
        );
    }

    /**
     * @brief 分页查询会话下的任务。
     * @param Identity 包含进程、代次和工作线程的会话身份。
     * @param Page 页游标与数量。
     * @return 解码后的任务分页；请求或解析失败时拒绝。
     */
    public async GetTasks(Identity: SessionIdentity, Page: PageRequest) {
        const Path = `/Processes/${encodeURIComponent(Identity.ProcessId)}/Workers/${encodeURIComponent(Identity.WorkerId)}/Sessions/${encodeURIComponent(Identity.Id)}/Tasks`;
        return DecodePage(
            await this.Query(`${Path}${this.PageQuery(Page, { generation: Identity.GenerationId })}`),
            DecodeTask,
        );
    }

    /**
     * @brief 分页查询事件，按实例支持的能力附加筛选条件。
     * @param Page 页游标与数量。
     * @param Filter 可选的事件筛选条件。
     * @return 解码后的事件分页；请求或解析失败时拒绝。
     */
    public async GetEvents(Page: PageRequest, Filter: EventsFilter = {}) {
        const Bootstrap = await this.GetBootstrap();
        const Fields: Record<string, string> = { include_details: 'true' };
        for (const [Key, Value] of Object.entries({
            session_id: Filter.SessionId,
            worker_id: Filter.WorkerId,
            account_id: Filter.AccountId,
            severity: Filter.Severity,
        })) {
            if (Value) {
                Fields[Key] = Value;
            }
        }
        if (Filter.ProcessId && Bootstrap.Capabilities.includes('events.filter.process')) {
            Fields.process_id = Filter.ProcessId;
        }
        if (Filter.GenerationId && Bootstrap.Capabilities.includes('events.filter.generation')) {
            Fields.generation_id = Filter.GenerationId;
        }
        return DecodeEvents(await this.Query(`/Events${this.PageQuery(Page, Fields)}`));
    }

    /**
     * @brief 查询配置快照并保留配置数值的原始 token。
     * @return 包含代次和排版后文本的配置快照；请求或解析失败时拒绝。
     */
    public async GetConfiguration(): Promise<ConfigurationSnapshot> {
        await this.GetBootstrap();
        const { Raw, Value } = await this.ReadResponse('/Configuration');
        this.Unwrap(Value);
        const Parsed = ParseJsonDocument({ Text: Raw, MaxBytes: 4 * 1024 * 1024 });
        const Root = Parsed.Ok && Parsed.Value.Kind === 'object' ? Parsed.Value.Members.get('value') : null;
        if (!Root || Root.Kind !== 'object') {
            throw new Error('配置快照结构无效');
        }
        const Configuration = Root.Members.get('configuration');
        const Generation = Root.Members.get('generation');
        const Reloadable = Root.Members.get('reloadable');
        if (!Configuration || !Generation || Generation.Kind !== 'string' || !Reloadable) {
            throw new Error('配置快照缺少字段');
        }
        return {
            Generation: Generation.Text,
            Reloadable: Bool(JSON.parse(Reloadable.Raw)),
            Text: FormatJsonDocument(Configuration),
            UpdatedAt: '',
        };
    }

    /**
     * @brief 查询指定范围和时间段的历史指标。
     * @param Request 查询范围、时间、指标及最大点数。
     * @param Signal 取消在途窗口读取的可选信号。
     * @return 解码后的历史快照；能力检查、请求或解析失败时拒绝。
     */
    public async GetHistory(Request: HistoryRequest, Signal?: AbortSignal) {
        await this.Require('history.read');
        const Params = new URLSearchParams({
            scope: Request.Scope,
            key: Request.Key,
            from: Request.From,
            to: Request.To,
            metric: Request.Metric ?? 'traffic',
            max_points: String(Math.min(1200, Request.MaxPoints ?? 1200)),
        });
        return DecodeHistory(await this.Query(`/History?${Params}`, Signal));
    }

    /** 资源按请求顺序配对，同一批共享采样时刻。 */
    public async GetHistoryBatch(Request: HistoryBatchRequest, Signal?: AbortSignal) {
        await this.Require('history.batch');
        if (Request.Keys.length < 1 || Request.Keys.length > 6) throw new Error('单次查询应包含 1 至 6 项资源。');
        const Params = new URLSearchParams({
            scope: Request.Scope, from: Request.From, to: Request.To, max_points: String(Request.MaxPoints),
        });
        Request.Keys.forEach((Key, Index) => Params.set(`key${Index}`, Key));
        const Value = RecordValue(await this.Query(`/HistoryBatch?${Params}`, Signal));
        const Rows = List(Value.items);
        if (Rows.length !== Request.Keys.length) throw new Error('历史结果数量与所选资源不符。');
        let BatchGeneration: string | undefined;
        return Rows.map((Input, Position) => {
            const Item = RecordValue(Input);
            const Traffic = DecodeHistory(Item.traffic);
            const Delay = DecodeHistory(Item.recognition_admission);
            const ExpectedKey = Request.Keys[Position]!;
            const RowKey = Item.key == null ? undefined : Text(Item.key);
            if ([Traffic, Delay].some(Series => Series.From !== Request.From || Series.To !== Request.To) ||
                Traffic.SampledAt !== Delay.SampledAt) throw new Error('历史窗口与请求不一致。');
            if ((RowKey !== undefined && RowKey !== ExpectedKey) ||
                (Traffic.Key !== undefined && Traffic.Key !== ExpectedKey) ||
                (Delay.Key !== undefined && Delay.Key !== ExpectedKey)) {
                throw new Error('历史窗口资源标识与请求不一致。');
            }
            const RowGeneration = Item.generation == null ? undefined : Decimal(Item.generation);
            const Generation = RowGeneration ?? Traffic.Generation ?? Delay.Generation;
            if ((Traffic.Generation !== undefined && Delay.Generation !== undefined &&
                    Traffic.Generation !== Delay.Generation) ||
                (RowGeneration !== undefined &&
                    ((Traffic.Generation !== undefined && Traffic.Generation !== RowGeneration) ||
                        (Delay.Generation !== undefined && Delay.Generation !== RowGeneration)))) {
                throw new Error('历史窗口代次不一致。');
            }
            if (Generation !== undefined) {
                if (BatchGeneration === undefined) BatchGeneration = Generation;
                else if (BatchGeneration !== Generation) throw new Error('历史窗口代次不一致。');
            }
            return { Traffic, Delay };
        });
    }

    /**
     * @brief 查询账户当前周期的用量。
     * @param AccountKey 账户键。
     * @return 解码后的用量；能力检查、请求或解析失败时拒绝。
     */
    public async GetAccountUsage(AccountKey: string) {
        await this.Require('accounts.usage.read');
        return DecodeUsage(
            await this.Query(
                `/AccountUsage?${new URLSearchParams({ account_key: AccountKey, cycle: 'current' })}`,
            ),
        );
    }

    /**
     * @brief 搜索管理资源并构造对应页面路径。
     * @param QueryText 搜索文本。
     * @param Signal 可选的请求取消信号。
     * @return 搜索结果；能力检查、请求或返回类型无效时拒绝。
     */
    public async Search(QueryText: string, Signal?: AbortSignal): Promise<readonly SearchResult[]> {
        await this.Require('search.read');
        const Value = await this.Query(
            `/Search?${new URLSearchParams({ q: QueryText, limit: '20' })}`,
            Signal,
        );
        return List(RecordValue(Value).items).map(Input => {
            const Item = RecordValue(Input);
            const Kind = Text(Item.kind);
            const Id = Text(Item.id);
            const Allowed: Record<string, string> = {
                account: '/accounts?account=',
                worker: '/workers?worker=',
                ingress: '/ingresses?ingress=',
                protocol: '/protocols?protocol=',
                group: '/user-groups?group=',
                session: '/sessions?session=',
            };
            const Base = Allowed[Kind];
            if (!Base) {
                throw new Error('搜索返回未知资源类型');
            }
            let Path = `${Base}${encodeURIComponent(Id)}`;
            if (Kind === 'session') {
                const Params = new URLSearchParams({
                    session: Id,
                    process: Text(Item.process),
                    generation: Text(Item.generation),
                    identity_worker: Text(Item.worker),
                });
                if (Item.account) {
                    Params.set('identity_account', Text(Item.account));
                }
                Path = `/sessions?${Params}`;
            }
            return { Id, Kind, Label: Text(Item.label), Detail: Text(Item.detail), Path };
        });
    }

    /**
     * @brief 提交账户用量调整。
     * @param Adjustment 包含账户、版本、调整量和原因的请求。
     * @return 管理操作结果；无法确认请求结果时返回 unknown 状态。
     */
    public async AdjustUsage(Adjustment: UsageAdjustment) {
        await this.Require('accounts.usage.adjust');
        const Start = Date.parse(Adjustment.CycleStart ?? '');
        if (!Adjustment.Scope || !Adjustment.GenerationId || !Number.isSafeInteger(Start) || Start < 0) {
            throw new OperationsError('请刷新账户信息，重新确认实例和账本周期。', 409);
        }
        return this.Command('/UsageAdjustments', {
            account_key: Adjustment.AccountKey,
            generation: Adjustment.GenerationId,
            cycle_start: String(Start),
            revision: Adjustment.Revision,
            kind: Adjustment.Kind,
            bytes: Adjustment.Bytes,
            reason: Adjustment.Reason,
        }, Adjustment.Scope);
    }

    /**
     * @brief 核验实例和工作线程身份后提交非强制排空。
     * @param Worker 要排空的工作线程身份。
     * @return 管理操作结果；身份变化或能力检查失败时拒绝，结果不明时返回 unknown 状态。
     */
    public async DrainWorker(Worker: WorkerIdentity) {
        const Bootstrap = await this.GetBootstrap({ Fresh: true });
        if (!Bootstrap.Capabilities.includes('workers.drain')) {
            throw new OperationsError('当前实例尚未提供此能力：workers.drain', 501);
        }
        if (Bootstrap.ProcessId !== Worker.ProcessId) {
            throw new WorkerIdentityChangedError();
        }
        const Current = await this.Collection(
            'Workers',
            {
                Cursor: '0',
                Limit: 1,
                Id: Worker.Id,
                ProcessId: Worker.ProcessId,
                GenerationId: Worker.GenerationId,
            },
            DecodeWorker,
        );
        const Exact = Current.Items.find(Value => Value.Id === Worker.Id);
        if (
            Current.Items.length !== 1 ||
            Exact?.ProcessId !== Worker.ProcessId ||
            Exact.GenerationId !== Worker.GenerationId
        ) {
            throw new WorkerIdentityChangedError();
        }
        const Confirmed = await this.GetBootstrap({ Fresh: true });
        if (Confirmed.ProcessId !== Bootstrap.ProcessId || Confirmed.Incarnation !== Bootstrap.Incarnation) {
            throw new WorkerIdentityChangedError();
        }
        if (!Confirmed.Capabilities.includes('workers.drain')) {
            throw new OperationsError('当前实例尚未提供此能力：workers.drain', 501);
        }
        const Scope: OperationScope = { ProcessId: Confirmed.ProcessId, Incarnation: Confirmed.Incarnation };
        return this.Command(
            `/Drain?${new URLSearchParams({ worker: Worker.Id, force: 'false' })}`,
            undefined,
            Scope,
        );
    }

    /** 仅允许向已核验的当前进程发送非强制排空。 */
    public async DrainProcess(Scope: OperationScope) {
        await this.Require('process.drain');
        return this.Command('/Drain?force=false', undefined, Scope);
    }

    /**
     * @brief 提交账户撤销操作。
     * @param Id 目标账户标识。
     * @param CloseSessions 是否同时关闭账户会话。
     * @return 管理操作结果；无法确认请求结果时返回 unknown 状态。
     */
    public async RevokeAccount(Id: string, CloseSessions: boolean) {
        await this.Require('accounts.revoke');
        return this.Command(`/Accounts/${encodeURIComponent(Id)}/Revoke?close_sessions=${CloseSessions}`);
    }

    /**
     * @brief 提交会话取消操作。
     * @param Identity 目标会话身份。
     * @return 管理操作结果；无法确认请求结果时返回 unknown 状态。
     */
    public async CancelSession(Identity: SessionIdentity) {
        await this.Require('sessions.cancel');
        return this.Command(`${this.SessionPath(Identity)}/Cancel`);
    }

    /**
     * @brief 提交流重置操作。
     * @param Identity 包含父任务的目标流身份。
     * @return 管理操作结果；缺少父任务时拒绝，结果不明时返回 unknown 状态。
     */
    public async ResetStream(Identity: StreamIdentity) {
        await this.Require('streams.reset');
        if (!Identity.ParentTaskId) {
            throw new Error('缺少父任务身份，不能重置子流');
        }
        const Params = new URLSearchParams({
            generation: Identity.GenerationId,
            worker: Identity.WorkerId,
            parent_task: Identity.ParentTaskId,
            task: Identity.TaskId,
        });
        return this.Command(
            `/Processes/${Identity.ProcessId}/Sessions/${Identity.SessionId}/Streams/${Identity.Id}/Reset?${Params}`,
        );
    }

    /**
     * @brief 提交任务取消操作。
     * @param Identity 目标任务及其所属资源的身份。
     * @return 管理操作结果；无法确认请求结果时返回 unknown 状态。
     */
    public async CancelTask(Identity: TaskIdentity) {
        await this.Require('tasks.cancel');
        const Params = new URLSearchParams({
            generation: Identity.GenerationId,
            stream: Identity.StreamId,
            parent_task: Identity.ParentTaskId ?? '0',
        });
        return this.Command(
            `/Processes/${Identity.ProcessId}/Workers/${Identity.WorkerId}/Sessions/${Identity.SessionId}/Tasks/${Identity.Id}/Cancel?${Params}`,
        );
    }
    /**
     * @brief 按配置基线提交仅校验请求。
     * @param TextValue 待校验的配置文本。
     * @param BaseGeneration 当前配置基线代次；缺失时拒绝。
     * @return 校验状态和问题列表；能力检查或请求失败时拒绝。
     */
    public async ValidateConfiguration(
        TextValue: string,
        BaseGeneration?: string,
    ): Promise<ConfigurationValidation> {
        await this.Require('configuration.reload.validate');
        if (!BaseGeneration) {
            throw new Error('缺少配置基线，请重新读取配置');
        }
        return this.CheckDraft(TextValue, BaseGeneration, await this.GetBootstrap());
    }

    /** 仅轮询已受理的校验请求。遇到未知结果、超时或身份变化时不继续发布。 */
    private async CheckDraft(TextValue: string, Generation: string, Scope: OperationScope): Promise<ConfigurationValidation> {
        const Command = await this.Reload(TextValue, Generation, 'validate_only', Scope);
        const Id = Command.OperationId;
        const Until = Date.now() + this.#TimeoutMs;
        let Result = Command;
        let Interval = 150;
        while (Id && (Result.Status === 'accepted' || Result.Status === 'running')) {
            if (Date.now() + Interval > Until) break;
            await new Promise(Resolve => setTimeout(Resolve, Interval));
            const { Value } = await this.ReadOperation(Id, Scope);
            Result = DecodeCommand(Value);
            Interval = Math.min(1_500, Interval * 2);
        }
        const Issues = Result.ConfigurationIssues?.map(Issue => `${Issue.Path} · ${Issue.Message}`) ?? [];
        if (Result.RestartRequiredFields?.length) {
            Issues.push(`需重启才能应用的字段 · ${Result.RestartRequiredFields.join('、')}`);
        }
        if (Result.Status === 'accepted' || Result.Status === 'running') {
            Issues.push(`配置校验仍在进行，请在操作中心核对${Id ? '操作 ' + Id : '结果'}。`);
        } else if (!Issues.length && Result.Status !== 'completed') {
            Issues.push(Result.Message || Result.Failure || '配置校验未通过。');
        }
        return { Valid: Result.Status === 'completed' && Issues.length === 0, Issues, CheckedAt: new Date().toISOString() };
    }

    /**
     * @brief 按配置基线提交应用或应用并持久化请求。
     * @param TextValue 待应用的配置文本。
     * @param Persist 是否同时持久化配置。
     * @param BaseGeneration 当前配置基线代次；缺失时拒绝。
     * @return 管理操作结果；无法确认请求结果时返回 unknown 状态。
     */
    public async ApplyConfiguration(TextValue: string, Persist: boolean, BaseGeneration?: string) {
        await this.Require(Persist ? 'configuration.reload.persist' : 'configuration.reload.apply');
        if (!BaseGeneration) {
            throw new Error('缺少配置基线，请重新读取配置');
        }
        const Scope = await this.GetBootstrap();
        return this.Reload(TextValue, BaseGeneration, Persist ? 'apply_and_persist' : 'apply', Scope);
    }

    /**
     * @brief 校验并提交创建用户组的配置变更。
     * @param Name 新用户组名称。
     * @return 校验失败或配置操作的结果；读取和请求失败时可能拒绝。
     */
    public async CreateGroup(Name: string) {
        return this.EditConfiguration({ Kind: 'create-group', Name });
    }

    /**
     * @brief 校验并提交用户组改名的配置变更。
     * @param Id 目标用户组标识。
     * @param Name 新用户组名称。
     * @return 校验失败或配置操作的结果；读取和请求失败时可能拒绝。
     */
    public async RenameGroup(Id: string, Name: string) {
        return this.EditConfiguration({ Kind: 'rename-group', Id, Name });
    }

    /**
     * @brief 查找账户并提交其用户组配置变更。
     * @param AccountId 目标账户标识。
     * @param GroupId 目标用户组标识；空值表示移除分组。
     * @return 校验失败或配置操作的结果；账户不存在或请求失败时拒绝。
     */
    public async SetAccountGroup(AccountId: string, GroupId: string | null) {
        const Match = await this.GetAccounts({ Cursor: '0', Limit: 1, Id: AccountId });
        const Account = Match.Items.find(Item => Item.Id === AccountId);
        if (!Account) {
            throw new Error('目标账户已不存在，请刷新');
        }
        return this.EditConfiguration({
            Kind: 'account-group',
            Id: Account.AccountKey ?? Account.Label,
            GroupId,
        });
    }

    /**
     * @brief 读取配置，生成并校验变更后提交持久化请求。
     * @param Change 待应用的结构化配置变更。
     * @return 校验失败或配置操作的结果；读取和请求失败时可能拒绝。
     */
    private async EditConfiguration(
        Change: Parameters<typeof ChangeConfiguration>[1],
    ): Promise<AdminActionResult> {
        await this.Require('configuration.reload.validate');
        await this.Require('configuration.reload.persist');
        const Scope = await this.GetBootstrap();
        const Configuration = await this.GetConfiguration();
        const Updated = ChangeConfiguration(Configuration.Text, Change);
        const Validation = await this.CheckDraft(Updated, Configuration.Generation, Scope);
        if (!Validation.Valid) {
            return { Ok: false, Operation: null, Message: Validation.Issues.join('；'), Status: 'invalid' };
        }
        return this.Reload(Updated, Configuration.Generation, 'apply_and_persist', Scope);
    }

    /**
     * @brief 将有界 JSON 对象和基线代次提交给重载接口。
     * @param TextValue 配置正文。
     * @param Generation 配置基线代次。
     * @param Mode 重载操作模式。
     * @param Scope 提交前必须匹配的当前实例与进程身份。
     * @return 管理操作结果；JSON 无效时拒绝，结果不明时返回 unknown 状态。
     */
    private async Reload(TextValue: string, Generation: string, Mode: string, Scope?: OperationScope) {
        const Parsed = ParseJsonDocument({ Text: TextValue, MaxBytes: 64 * 1024 });
        if (!Parsed.Ok || Parsed.Value.Kind !== 'object') {
            throw new Error('配置 JSON 无效');
        }
        return this.Command(
            '/Reload',
            `{"mode":${JSON.stringify(Mode)},"base_generation":${JSON.stringify(Generation)},"configuration":${Parsed.Value.Raw}}`,
            Scope,
        );
    }

    /**
     * @brief 确认当前实例声明了所需能力。
     * @param Capability 必需的能力名称。
     * @return 能力存在时完成；缺失或读取实例信息失败时拒绝。
     */
    private async Require(Capability: string): Promise<void> {
        const Bootstrap = await this.GetBootstrap();
        if (!Bootstrap.Capabilities.includes(Capability)) {
            throw new OperationsError(`当前实例尚未提供此能力：${Capability}`, 501);
        }
    }

    /**
     * @brief 重新读取实例身份并核对操作范围。
     * @param Scope 预期的进程及实例身份。
     * @return 身份匹配时完成；身份变化或读取失败时拒绝。
     */
    private async RequireOperationScope(Scope: OperationScope): Promise<void> {
        const Current = await this.GetBootstrap({ Fresh: true });
        if (Current.ProcessId !== Scope.ProcessId || Current.Incarnation !== Scope.Incarnation) {
            throw new OperationScopeChangedError();
        }
    }

    /**
     * @brief 请求管理查询并解包响应。
     * @param Path 管理接口路径。
     * @param Signal 可选的请求取消信号。
     * @return 响应中的值；请求、解析或服务端查询失败时拒绝。
     */
    private async Query(Path: string, Signal?: AbortSignal): Promise<unknown> {
        await this.GetBootstrap();
        return this.Unwrap((await this.ReadResponse(Path, Signal)).Value);
    }

    /**
     * @brief 解开管理查询的结果封套。
     * @param Input 已解析的响应。
     * @return 成功响应的值；失败封套或结构无效时抛出错误。
     */
    private Unwrap(Input: unknown): unknown {
        const Result = RecordValue(Input);
        if (Result.status !== 'ok') {
            throw new OperationsError(
                `${typeof Result.message === 'string' ? Result.message : '查询失败'}${FailureText(Result.failure) ? ` · ${FailureText(Result.failure)}` : ''}`,
            );
        }
        return Result.value;
    }

    /**
     * @brief 向指定实例提交操作，并保留无法确认的结果。
     * @param Path 管理接口中的操作路径。
     * @param Body 可选请求正文。
     * @param ExpectedScope 要求匹配的实例身份。
     * @return 操作结果；请求结果无法确认时返回 unknown 状态。
     */
    private async Command(
        Path: string,
        Body?: unknown,
        ExpectedScope?: OperationScope,
    ): Promise<AdminActionResult> {
        const Bootstrap = await this.GetBootstrap({ Fresh: true });
        if (
            ExpectedScope &&
            (Bootstrap.ProcessId !== ExpectedScope.ProcessId ||
                Bootstrap.Incarnation !== ExpectedScope.Incarnation)
        ) {
            throw new WorkerIdentityChangedError();
        }
        const Scope: OperationScope = { ProcessId: Bootstrap.ProcessId, Incarnation: Bootstrap.Incarnation };
        if (!this.#Token) {
            throw new OperationsError('当前实例未公开命令令牌，请启用 ExposeBootstrapToken 后再执行管理命令', 403);
        }
        const RequestId = crypto.randomUUID();
        const Headers: Record<string, string> = {
            Authorization: `Bearer ${this.#Token}`,
            'Idempotency-Key': RequestId,
            'X-Prism-Incarnation': Bootstrap.Incarnation,
        };
        if (Body !== undefined) {
            Headers['Content-Type'] = 'application/json';
        }
        try {
            const { Value } = await this.ReadResponse(Path, undefined, {
                method: 'POST',
                headers: Headers,
                ...(Body === undefined
                    ? {}
                    : { body: typeof Body === 'string' ? Body : JSON.stringify(Body) }),
            });
            return { ...DecodeCommand(Value), OperationScope: Scope };
        } catch (Failure: unknown) {
            if (Failure instanceof OperationsError && Failure.Status !== 0) {
                throw Failure;
            }
            return {
                Ok: false,
                Status: 'unknown',
                Operation: null,
                OperationId: null,
                Message: '请求结果未确认。请按目标与时间核对操作记录，确认前不要重复发送。',
                LocalAttemptId: RequestId,
                OperationScope: Scope,
            };
        }
    }

    /**
     * @brief 在超时和取消约束下请求管理接口，并检查响应状态及 JSON 格式。
     * @param Path 管理接口路径，不包含 Operations 前缀。
     * @param Signal 可选的外部取消信号。
     * @param Init 可选的请求方法、头和正文。
     * @return 原始响应及解析结果；请求、状态、长度或 JSON 检查失败时拒绝。
     */
    private async ReadResponse(Path: string, Signal?: AbortSignal, Init: RequestInit = {}) {
        const Controller = new AbortController();
        const Timer = setTimeout(() => Controller.abort(), this.#TimeoutMs);
        const Abort = (): void => Controller.abort();
        Signal?.addEventListener('abort', Abort, { once: true });
        if (Signal?.aborted) {
            Controller.abort();
        }
        try {
            const Response = await this.#Fetch(`/Operations${Path}`, {
                cache: 'no-store',
                credentials: 'same-origin',
                ...Init,
                signal: Controller.signal,
            });
            const Raw = await Response.text();
            if (Raw.length > 4 * 1024 * 1024) {
                throw new OperationsError('管理响应超过大小预算', Response.status);
            }
            let Parsed: unknown;
            try {
                Parsed = JSON.parse(Raw);
            } catch {
                throw new OperationsError(
                    '管理接口返回非 JSON 响应，请检查本机 Operations 服务',
                    Response.status,
                );
            }
            const Value = RecordValue(Parsed);
            if (!Response.ok && !(Init.method === 'POST' && typeof Value.status === 'string')) {
                if (MatchesTerminalResponse(Path, Value, Response.status)) return { Raw, Value };
                if (Response.status === 403 && Path !== '/Bootstrap') {
                    this.#Bootstrap = null;
                    this.#Token = '';
                }
                throw new OperationsError(
                    `HTTP ${Response.status} · ${typeof Value.message === 'string' ? Value.message : typeof Value.error === 'string' ? Value.error : '管理请求失败'}`,
                    Response.status,
                );
            }
            return { Raw, Value };
        } catch (Failure: unknown) {
            if (Failure instanceof OperationsError) {
                throw Failure;
            }
            throw new OperationsError(
                Controller.signal.aborted ? '管理请求已取消或超时' : '无法连接本机 Operations 服务',
            );
        } finally {
            clearTimeout(Timer);
            Signal?.removeEventListener('abort', Abort);
        }
    }

    /**
     * @brief 构造包含进程和会话标识的接口路径。
     * @param Identity 目标会话身份。
     * @return 路径中的身份字段经过 URL 编码的会话路径。
     */
    private SessionPath(Identity: SessionIdentity): string {
        return `/Processes/${encodeURIComponent(Identity.ProcessId)}/Sessions/${encodeURIComponent(Identity.Id)}`;
    }

    /**
     * @brief 查询资源分页，并按服务端能力决定是否附加筛选条件。
     * @tparam Value 单条资源解码后的类型。
     * @param Path 资源集合路径。
     * @param Page 页游标、数量和可选筛选条件。
     * @param Decode 单条资源的解码函数。
     * @return 解码后的分页；请求或解析失败时拒绝。
     */
    private async Collection<Value>(
        Path: string,
        Page: PageRequest,
        Decode: (Input: unknown) => Value,
    ): Promise<CursorPage<Value>> {
        const Bootstrap = await this.GetBootstrap();
        const Supported = Bootstrap.Capabilities.includes(`${Path.toLowerCase()}.filter`);
        return DecodePage(await this.Query(`/${Path}${this.PageQuery(Page, {}, Supported)}`), Decode);
    }

    /**
     * @brief 构造分页查询参数并限制单页数量。
     * @param Page 页游标、数量和可选筛选条件。
     * @param Extra 始终附加的额外查询参数。
     * @param FiltersSupported 是否附加服务端筛选条件。
     * @return 以问号开头的 URL 查询字符串。
     */
    private PageQuery(
        Page: PageRequest,
        Extra: Readonly<Record<string, string>> = {},
        FiltersSupported = false,
    ): string {
        const Params = new URLSearchParams({
            cursor: Page.Cursor,
            limit: String(Math.max(1, Math.min(200, Page.Limit))),
            ...Extra,
        });
        if (Page.Id) {
            Params.set('id', Page.Id);
        }
        if (FiltersSupported) {
            for (const [Key, Value] of Object.entries({
                q: Page.Query,
                state: Page.State,
                worker_id: Page.WorkerId,
                account_id: Page.AccountId,
                protocol: Page.Protocol,
                group_id: Page.GroupId,
                process_id: Page.ProcessId,
                generation_id: Page.GenerationId,
                sort: Page.Sort,
            })) {
                if (Value && Value !== 'all') {
                    Params.set(Key, Value);
                }
            }
        }
        return `?${Params}`;
    }
}

/** 只接收目标操作自身的结构化失败结果。传输错误、未知操作和权限错误仍由请求边界处理。 */
function MatchesTerminalResponse(Path: string, Value: Record<string, unknown>, Code: number): boolean {
    const Id = /^\/Operations\/([1-9]\d*)$/.exec(Path)?.[1];
    if (!Id || Value.operation !== Id || typeof Value.status !== 'string') return false;
    const Http: Readonly<Record<string, number>> = {
        rejected: 400, invalid: 400, conflict: 409, blocked: 409, restart_required: 409,
        failed: 500, unavailable: 503, timed_out: 504,
    };
    return Http[Value.status] === Code;
}
