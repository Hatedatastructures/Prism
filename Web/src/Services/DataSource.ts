/** @brief 运行健康状态，包括未知、健康、退化、不健康和排空。 */
export type HealthState = 'unknown' | 'healthy' | 'degraded' | 'unhealthy' | 'draining';
/** @brief 工作线程的运行、排空或离线状态。 */
export type WorkerState = 'running' | 'draining' | 'offline';
/** @brief 事件的严重级别。 */
export type EventSeverity = 'debug' | 'info' | 'warning' | 'error';
/** @brief 任务的执行和终结状态。 */
export type TaskStatus = 'pending' | 'running' | 'succeeded' | 'failed' | 'canceled' | 'quarantined';
/** @brief 管理操作状态；已受理不等于完成，unknown 表示结果未确认。 */
export type OperationStatus =
    | 'accepted'
    | 'running'
    | 'completed'
    | 'rejected'
    | 'unavailable'
    | 'failed'
    | 'timed_out'
    | 'blocked'
    | 'restart_required'
    | 'conflict'
    | 'invalid'
    | 'unknown'
    | 'interrupted';

/** @brief 真实 Operations 数值按十进制文本保真；number 仅供保留的旧演示样本使用。 */
export type UInt64Value = string | number;
/** @brief 对象的上、下行流量及可选事件计数。 */
export type TrafficValue = Readonly<{
    /** @brief 上行字节数。 */
    Up: UInt64Value;
    /** @brief 下行字节数。 */
    Down: UInt64Value;
    /** @brief 事件计数。 */
    Events?: UInt64Value;
    /** @brief 错误计数。 */
    Errors?: UInt64Value;
}>;
/** @brief 包含事件和错误计数的流量统计。 */
export type MetricsTraffic = TrafficValue & Readonly<{ /** @brief 事件计数。 */ Events: UInt64Value; /** @brief 错误计数。 */ Errors: UInt64Value }>;
/** @brief 带采样时间的流量统计。 */
export type TrafficSample = Readonly<{ /** @brief 流量样本的采样时间。 */ Time: string; /** @brief 该对象的流量统计。 */ Traffic: MetricsTraffic }>;
/** @brief 按名称及可选归属汇总的毫秒延迟统计。 */
export type LatencySummary = Readonly<{
    /** @brief 显示名称。 */
    Name: string;
    /** @brief 该统计是否可用。 */
    Available: boolean;
    /** @brief 样本数量。 */
    SampleCount: UInt64Value;
    /** @brief 第 50 百分位延迟，单位为毫秒。 */
    P50Ms: string | null;
    /** @brief 第 95 百分位延迟，单位为毫秒。 */
    P95Ms: string | null;
    /** @brief 第 99 百分位延迟，单位为毫秒。 */
    P99Ms: string | null;
    /** @brief 最大延迟，单位为毫秒。 */
    MaxMs: string | null;
    /** @brief 关联的工作线程标识。 */
    WorkerId: string | null;
    /** @brief 关联的协议名称。 */
    Protocol: string | null;
}>;
/** @brief 一组内存分配统计及其覆盖范围。 */
export type MemoryAllocationSnapshot = Readonly<{
    /** @brief 该统计是否可用。 */
    Available: boolean;
    /** @brief 当前分配字节数。 */
    CurrentBytes: UInt64Value | null;
    /** @brief 峰值分配字节数。 */
    PeakBytes: UInt64Value | null;
    /** @brief 分配次数。 */
    AllocationCount: UInt64Value | null;
    /** @brief 释放次数。 */
    ReleaseCount: UInt64Value | null;
    /** @brief 统计覆盖范围的说明。 */
    Coverage: string;
}>;
/** @brief 工作线程及其内存分配统计。 */
export type WorkerAllocationSnapshot = Readonly<{ /** @brief 关联的工作线程标识。 */ WorkerId: string; /** @brief 该工作线程的分配统计。 */ Allocation: MemoryAllocationSnapshot }>;
/** @brief 按会话、流和任务区分的退休失败计数。 */
export type FailureCounts = Readonly<{ /** @brief 会话退休失败次数。 */ Sessions: UInt64Value; /** @brief 流退休失败次数。 */ Streams: UInt64Value; /** @brief 任务退休失败次数。 */ Tasks: UInt64Value }>;
/** @brief 配置代次身份和生命周期字段；当前 Web 数据源未使用该类型。 */
export type GenerationSnapshot = Readonly<{
    /** @brief 配置代次标识。 */
    Id: string;
    /** @brief 创建时间。 */
    CreatedAt: string;
    /** @brief 是否为活动代次。 */
    Active: boolean;
    /** @brief 是否正在退休。 */
    Retiring: boolean;
    /** @brief 代次的健康状态。 */
    Health: HealthState;
}>;
/** @brief 健康字段及退休失败计数的值模型；当前 Web 数据源未使用该类型。 */
export type HealthSnapshot = Readonly<{
    /** @brief 健康状态。 */
    Status: HealthState;
    /** @brief 检查或采样时间。 */
    CheckedAt: string;
    /** @brief 健康快照中的 Active 数值；Web 数据源未定义其统计口径。 */
    Active: UInt64Value;
    /** @brief 健康快照中的 Errors 数值；Web 数据源未定义其统计口径。 */
    Errors: UInt64Value;
    /** @brief 健康快照中的 Ready 数值；Web 数据源未定义其统计口径。 */
    Ready: UInt64Value;
    /** @brief TCP 是否就绪。 */
    TcpReady: boolean;
    /** @brief UDP 是否就绪。 */
    UdpReady: boolean;
    /** @brief QUIC 是否就绪。 */
    QuicReady: boolean;
    /** @brief UDP 套接字是否就绪。 */
    UdpSocketReady: boolean;
    /** @brief QUIC 套接字是否就绪。 */
    QuicSocketReady: boolean;
    /** @brief QUIC 握手是否就绪。 */
    QuicHandshakeReady: boolean;
    /** @brief QUIC 协议是否就绪。 */
    QuicProtocolReady: boolean;
    /** @brief 按资源类别统计的退休失败次数。 */
    RetirementFailures: FailureCounts;
}>;
/** @brief 观测事件入队、消费、丢弃和聚合失败计数。 */
export type ObservationCounts = Readonly<{
    /** @brief 已接收入队的观测数。 */
    Accepted: UInt64Value;
    /** @brief 已消费的观测数。 */
    Consumed: UInt64Value;
    /** @brief 丢弃的数量。 */
    Dropped: UInt64Value;
    /** @brief 观测聚合失败次数。 */
    AggregationFailures: UInt64Value;
}>;
/** @brief 识别准入延迟的微秒样本及聚合统计。 */
export type RecognitionLatency = Readonly<{
    /** @brief 被测量的阶段边界。 */
    Boundary: 'recognition_admission';
    /** @brief 样本使用的时间单位。 */
    Unit: 'microseconds';
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 当前延迟统计是否就绪。 */
    Ready: boolean;
    /** @brief 样本数量。 */
    SampleCount: UInt64Value;
    /** @brief 已写入的追踪样本数。 */
    TracerWritten: UInt64Value;
    /** @brief 丢弃的追踪样本数。 */
    TracerDropped: UInt64Value;
    /** @brief 超出直方图范围的样本数。 */
    HistogramRangeExceeded: UInt64Value;
    /** @brief 近期延迟样本，单位为微秒。 */
    RecentUs: readonly UInt64Value[];
    /** @brief 第 50 百分位延迟，单位为微秒。 */
    P50Us: UInt64Value | null;
    /** @brief 第 95 百分位延迟，单位为微秒。 */
    P95Us: UInt64Value | null;
    /** @brief 第 99 百分位延迟，单位为微秒。 */
    P99Us: UInt64Value | null;
    /** @brief 观察到的最大延迟，单位为微秒。 */
    MaxObservedUs: UInt64Value | null;
}>;
/** @brief 进程当前代次的流量、观测和识别延迟指标。 */
export type MetricsSnapshot = Readonly<{
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 检查或采样时间。 */
    CheckedAt: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 该对象的流量统计。 */
    Traffic: MetricsTraffic;
    /** @brief 观测事件的计数。 */
    Observations: ObservationCounts &
        Readonly<{
            /** @brief 识别准入延迟观测的入队丢弃数。 */
            RecognitionLatencyQueueDrops: UInt64Value;
            /** @brief 识别准入延迟观测的聚合失败数。 */
            RecognitionLatencyAggregationFailures: UInt64Value;
        }>;
    /** @brief 识别准入阶段的延迟统计。 */
    RecognitionLatency: RecognitionLatency;
    /** @brief 采样间隔，单位为毫秒。 */
    SampleIntervalMs: UInt64Value;
    /** @brief 随快照提供的历史流量样本。 */
    History: readonly TrafficSample[];
    /** @brief 是否有可读取的历史流量样本。 */
    HistoryReady: boolean;
    /** @brief 按资源类别统计的退休失败次数。 */
    RetirementFailures: FailureCounts;
}>;
/** @brief 工作线程的身份、运行状态及调度统计。 */
export type WorkerRecord = Readonly<{
    /** @brief 工作线程标识。 */
    Id: string;
    /** @brief 工作线程显示名称。 */
    Name: string;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 工作线程的运行状态。 */
    State: WorkerState;
    /** @brief 报告的健康状态。 */
    Health: HealthState;
    /** @brief 工作线程是否运行。 */
    Running: boolean;
    /** @brief 工作线程是否接收新工作。 */
    Accepting: boolean;
    /** @brief 活动任务数量。 */
    ActiveTasks: UInt64Value;
    /** @brief 工作线程占用单个逻辑核的百分比，缺少连续采样时为空。 */
    LoadPercent: number | null;
    /** @brief 丢弃的事件数量。 */
    DroppedEvents: UInt64Value;
    /** @brief 单列的聚合失败计数，接口未提供时为空。 */
    AggregationFailures?: UInt64Value | null;
    /** @brief 该对象的流量统计。 */
    Traffic: TrafficValue | null;
    /** @brief 队列当前深度。 */
    QueueDepth: UInt64Value;
    /** @brief 队列容量。 */
    QueueCapacity: UInt64Value;
    /** @brief 已启动任务数。 */
    StartedTasks: UInt64Value;
    /** @brief 已完成任务数。 */
    CompletedTasks: UInt64Value;
    /** @brief 已取消任务数。 */
    CancelledTasks: UInt64Value;
    /** @brief 已受理的派发数。 */
    DispatchAccepted: UInt64Value;
    /** @brief 因队列已满拒绝的派发数。 */
    DispatchFull: UInt64Value;
    /** @brief 因关闭拒绝的派发数。 */
    DispatchClosed: UInt64Value;
    /** @brief 因工作线程不可用拒绝的派发数。 */
    DispatchUnavailable: UInt64Value;
    /** @brief 因代次不匹配拒绝的派发数。 */
    DispatchGenerationRejected: UInt64Value;
    /** @brief 已执行命令数。 */
    CommandsExecuted: UInt64Value;
    /** @brief 执行失败的命令数。 */
    CommandsFailed: UInt64Value;
}>;
/** @brief 定位并核验工作线程的进程、代次和线程身份。 */
export type WorkerIdentity = Pick<WorkerRecord, 'Id' | 'ProcessId' | 'GenerationId'>;
/** @brief 会话任务的身份、状态、时间和失败信息。 */
export type TaskRecord = Readonly<{
    /** @brief 任务标识。 */
    Id: string;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 关联的工作线程标识。 */
    WorkerId: string;
    /** @brief 关联的会话标识。 */
    SessionId: string;
    /** @brief 关联的流标识。 */
    StreamId: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 关联的父任务标识，可为空。 */
    ParentTaskId: string | null;
    /** @brief 任务执行状态。 */
    Status: TaskStatus;
    /** @brief 开始时间。 */
    StartedAt: string | null;
    /** @brief 完成时间，可为空。 */
    CompletedAt: string | null;
    /** @brief 是否已请求取消。 */
    CancelRequested: boolean;
    /** @brief 当前是否允许取消。 */
    Cancellable: boolean;
    /** @brief 任务排空是否受阻。 */
    DrainBlocked: boolean;
    /** @brief 关联的失败信息，可为空。 */
    Failure: string | null;
    /** @brief 排空失败信息，可为空。 */
    DrainFailure: string | null;
}>;
/** @brief 会话内协议流及其父子任务身份和状态。 */
export type StreamRecord = Readonly<{
    /** @brief 流标识。 */
    Id: string;
    /** @brief 关联的任务标识。 */
    TaskId: string;
    /** @brief 关联的父任务标识，可为空。 */
    ParentTaskId: string | null;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 关联的会话标识。 */
    SessionId: string;
    /** @brief 关联的账户标识。 */
    AccountId: string;
    /** @brief 关联的工作线程标识。 */
    WorkerId: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 该对象的流量统计。 */
    Traffic: TrafficValue | null;
    /** @brief 关联的协议名称。 */
    Protocol: string;
    /** @brief 流处于活动还是排空状态。 */
    State: 'active' | 'draining';
}>;
/** @brief 会话身份、连接信息、统计和随附子资源。 */
export type SessionRecord = Readonly<{
    /** @brief 会话标识。 */
    Id: string;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 关联的工作线程标识。 */
    WorkerId: string;
    /** @brief 关联的账户标识。 */
    AccountId: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 该对象的流量统计。 */
    Traffic: TrafficValue | null;
    /** @brief 开始时间。 */
    StartedAt: string;
    /** @brief 接入数据面报告的身份标识。 */
    Identity: string;
    /** @brief 连接来源地址。 */
    SourceAddress: string;
    /** @brief 使用的传输类型。 */
    Transport: string;
    /** @brief 会话使用的协议名称。 */
    Protocol: string;
    /** @brief 连接或操作的目标。 */
    Target: string;
    /** @brief 会话是否活动。 */
    Active: boolean;
    /** @brief 是否正在排空。 */
    Draining: boolean;
    /** @brief 活动任务数量。 */
    ActiveTasks: UInt64Value | null;
    /** @brief 会话已发布可查询的子流目录，未报告时由查询结果决定。 */
    StreamsAvailable?: boolean;
    /** @brief 随会话记录携带的流列表；真实来源另行分页查询。 */
    Streams: readonly StreamRecord[];
    /** @brief 随会话记录携带的任务列表；真实来源另行分页查询。 */
    Tasks: readonly TaskRecord[];
}>;
/** @brief 定位会话及核验其进程、工作线程、账户和代次的身份。 */
export type SessionIdentity = Pick<
    SessionRecord,
    'Id' | 'ProcessId' | 'WorkerId' | 'AccountId' | 'GenerationId'
>;
/** @brief 定位流并核验其会话、代次和父子任务的身份。 */
export type StreamIdentity = Pick<
    StreamRecord,
    'Id' | 'TaskId' | 'ParentTaskId' | 'ProcessId' | 'SessionId' | 'AccountId' | 'WorkerId' | 'GenerationId'
>;
/** @brief 定位任务并核验其会话、流和父任务的身份。 */
export type TaskIdentity = Pick<
    TaskRecord,
    'Id' | 'ProcessId' | 'WorkerId' | 'SessionId' | 'StreamId' | 'GenerationId' | 'ParentTaskId'
>;
/** @brief 账户身份、分组、策略及运行统计。 */
export type AccountRecord = Readonly<{
    /** @brief 账户标识。 */
    Id: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 显示标签。 */
    Label: string;
    /** @brief 账户是否已撤销。 */
    Revoked: boolean;
    /** @brief 活动会话数。 */
    ActiveSessions: UInt64Value;
    /** @brief 该对象的流量统计。 */
    Traffic: TrafficValue | null;
    /** @brief 关联的用户组标识。 */
    GroupId?: string | null;
    /** @brief 可选的账户键，用于额度等操作。 */
    AccountKey?: string;
    /** @brief 账户的有效策略。 */
    EffectivePolicy?: EffectivePolicy | null;
    /** @brief 策略字段到来源的映射。 */
    PolicySources?: Readonly<Record<string, string>>;
    /** @brief 活动连接数。 */
    ActiveConnections?: UInt64Value | null;
    /** @brief 活动流数量。 */
    ActiveStreams?: UInt64Value | null;
    /** @brief 上行速率，单位为字节每秒。 */
    UploadBytesPerSecond?: UInt64Value | null;
    /** @brief 下行速率，单位为字节每秒。 */
    DownloadBytesPerSecond?: UInt64Value | null;
}>;
/** @brief 带资源关联身份的管理事件。 */
export type EventRecord = Readonly<{
    /** @brief 事件记录标识。 */
    Id: string;
    /** @brief 序号。 */
    Sequence: UInt64Value;
    /** @brief 事件时间。 */
    Time: string;
    /** @brief 关联请求的标识。 */
    CorrelationId: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 关联的工作线程标识。 */
    WorkerId: string | null;
    /** @brief 关联的账户标识。 */
    AccountId: string | null;
    /** @brief 关联的会话标识。 */
    SessionId: string | null;
    /** @brief 关联的流标识。 */
    StreamId: string | null;
    /** @brief 关联的任务标识。 */
    TaskId: string | null;
    /** @brief 关联的父任务标识，可为空。 */
    ParentTaskId: string | null;
    /** @brief 关联的操作标识。 */
    OperationId: string | null;
    /** @brief 事件严重级别。 */
    Severity: EventSeverity;
    /** @brief 事件类型。 */
    Kind: string;
    /** @brief 事件所属资源范围。 */
    Scope: 'process' | 'worker' | 'account' | 'session' | 'stream' | 'task';
    /** @brief 面向调用者的说明。 */
    Message: string;
    /** @brief 附加详情。 */
    Detail: string;
    /** @brief 是否为终态事件。 */
    Terminal: boolean;
    /** @brief 事件详情是否被截断。 */
    Truncated: boolean;
}>;
/** @brief 事件流中丢失序号范围的首尾。 */
export type LostRange = Readonly<{ /** @brief 范围起始序号。 */ First: UInt64Value; /** @brief 范围结束序号。 */ Last: UInt64Value }>;
/** @brief 事件分页及游标、丢失和覆盖统计。 */
export type EventPage = Readonly<{
    /** @brief 当前页面中的事件记录。 */
    Items: readonly EventRecord[];
    /** @brief 读取后续页面使用的游标。 */
    NextCursor: string;
    /** @brief 是否仍有后续页面。 */
    HasMore: boolean;
    /** @brief 当前最早可用的游标。 */
    EarliestCursor: string;
    /** @brief 是否报告丢失。 */
    Lost: boolean;
    /** @brief 丢失的序号范围。 */
    LostRanges: readonly LostRange[];
    /** @brief 事件丢弃数量。 */
    Dropped: UInt64Value;
    /** @brief 丢弃的终态事件数。 */
    TerminalDropped: UInt64Value;
    /** @brief 被覆盖的条目数量。 */
    Overwritten: UInt64Value;
    /** @brief 数据源是否报告支持严重级别筛选。 */
    SeverityFilterSupported: boolean;
}>;
/** @brief 管理操作的状态、结果与关联资源身份。 */
export type OperationRecord = Readonly<{
    /** @brief 管理操作标识。 */
    Id: string;
    /** @brief 操作名称。 */
    Name: string;
    /** @brief 连接或操作的目标。 */
    Target: string;
    /** @brief 管理操作状态。 */
    State: OperationStatus;
    /** @brief 开始时间。 */
    StartedAt: string | null;
    /** @brief 更新时间。 */
    UpdatedAt?: string | null;
    /** @brief 面向调用者的说明。 */
    Message: string;
    /** @brief 关联请求的标识。 */
    CorrelationId: string;
    /** @brief 关联的配置代次标识。 */
    GenerationId: string | null;
    /** @brief 关联的失败信息，可为空。 */
    Failure: string | null;
    /** @brief 所属进程标识。 */
    ProcessId?: string | null;
    /** @brief 关联的工作线程标识。 */
    WorkerId?: string | null;
    /** @brief 关联的账户标识。 */
    AccountId?: string | null;
    /** @brief 关联的会话标识。 */
    SessionId?: string | null;
    /** @brief 关联的流标识。 */
    StreamId?: string | null;
    /** @brief 关联的任务标识。 */
    TaskId?: string | null;
    /** @brief 关联的父任务标识，可为空。 */
    ParentTaskId?: string | null;
}>;
/** @brief 分页、排序和可选资源筛选条件；具体支持项由数据源决定。 */
export type PageRequest = Readonly<{
    /** @brief 分页起始游标。 */
    Cursor: string;
    /** @brief 请求的页面大小。 */
    Limit: number;
    /** @brief 可选的资源标识筛选条件。 */
    Id?: string;
    /** @brief 可选的文本筛选条件。 */
    Query?: string;
    /** @brief 可选的状态筛选条件。 */
    State?: string;
    /** @brief 可选的工作线程筛选条件。 */
    WorkerId?: string;
    /** @brief 可选的账户筛选条件。 */
    AccountId?: string;
    /** @brief 可选的协议筛选条件。 */
    Protocol?: string;
    /** @brief 可选的用户组筛选条件。 */
    GroupId?: string;
    /** @brief 可选的进程筛选条件。 */
    ProcessId?: string;
    /** @brief 可选的代次筛选条件。 */
    GenerationId?: string;
    /** @brief 可选排序条件，由数据源解释。 */
    Sort?: string;
}>;
/**
 * @brief 游标分页结果及是否还有后续页面。
 * @template Value 分页条目的类型。
 */
export type CursorPage<Value> = Readonly<{
    /** @brief 当前页面包含的条目。 */
    Items: readonly Value[];
    /** @brief 读取后续页面使用的游标。 */
    NextCursor: string;
    /** @brief 是否仍有后续页面。 */
    HasMore: boolean;
}>;

/** @brief 监听入口的配置、运行状态及绑定能力。 */
export type IngressRecord = Readonly<{
    /** @brief 监听入口标识。 */
    Id: string;
    /** @brief 使用的传输类型。 */
    Transport: string;
    /** @brief 配置的监听地址。 */
    ConfiguredAddress: string;
    /** @brief 实际绑定地址，可为空。 */
    BoundAddress: string | null;
    /** @brief 是否就绪。 */
    Ready: boolean;
    /** @brief 活动连接数。 */
    ActiveConnections: UInt64Value | null;
    /** @brief 协议列表。 */
    Protocols: readonly string[];
    /** @brief 载体名称列表。 */
    Carriers: readonly string[];
    /** @brief 预期的入口状态。 */
    ExpectedState?: string;
    /** @brief 观测到的入口状态。 */
    ActualState?: string;
    /** @brief 原因说明。 */
    Reason?: string;
    /** @brief 当前状态的起始时间。 */
    StateSince?: string | null;
}>;
/** @brief 用户组的账户、会话和流量统计。 */
export type GroupRecord = Readonly<{
    /** @brief 用户组标识。 */
    Id: string;
    /** @brief 显示名称。 */
    Name: string;
    /** @brief 配置的账户数。 */
    ConfiguredAccountCount: UInt64Value;
    /** @brief 活动账户数。 */
    ActiveAccountCount: UInt64Value;
    /** @brief 活动会话数。 */
    ActiveSessions: UInt64Value | null;
    /** @brief 该对象的流量统计。 */
    Traffic: MetricsTraffic | null;
}>;
/** @brief 会话轨迹中的一个阶段及其关联资源。 */
export type SessionTraceSpan = Readonly<{
    /** @brief 轨迹段标识。 */
    SpanId: string;
    /** @brief 父轨迹段标识，可为空。 */
    ParentSpanId: string | null;
    /** @brief 轨迹序号。 */
    Sequence: UInt64Value;
    /** @brief 轨迹阶段名称。 */
    Name: string;
    /** @brief 轨迹段开始时间。 */
    StartTime: string;
    /** @brief 轨迹段时长，单位为毫秒。 */
    DurationMs: UInt64Value | null;
    /** @brief 轨迹阶段报告的状态。 */
    Status: string;
    /** @brief 关联的会话标识。 */
    SessionId: string;
    /** @brief 关联的工作线程标识。 */
    WorkerId: string | null;
    /** @brief 关联的账户标识。 */
    AccountId: string | null;
    /** @brief 关联的任务标识。 */
    TaskId: string | null;
    /** @brief 关联的父任务标识，可为空。 */
    ParentTaskId: string | null;
    /** @brief 关联的流标识。 */
    StreamId: string | null;
    /** @brief 轨迹段附加的键值属性。 */
    Attributes: Readonly<Record<string, string | boolean | null>>;
}>;
/** @brief 事件筛选条件；进程和代次筛选取决于数据源和能力。 */
export type EventsFilter = Readonly<{
    /** @brief 可选的会话筛选条件。 */
    SessionId?: string;
    /** @brief 可选的工作线程筛选条件。 */
    WorkerId?: string;
    /** @brief 可选的账户筛选条件。 */
    AccountId?: string;
    /** @brief 可选的严重级别筛选条件。 */
    Severity?: EventSeverity;
    /** @brief 可选的进程筛选条件；支持情况由数据源决定。 */
    ProcessId?: string;
    /** @brief 可选的代次筛选条件；支持情况由数据源决定。 */
    GenerationId?: string;
}>;
/** @brief 管理操作的返回状态、记录和可选诊断。 */
export type DemoActionResult = Readonly<{
    /** @brief 操作结果中的成功标志；需结合 Status 判断是否完成。 */
    Ok: boolean;
    /** @brief 关联的操作记录，可为空。 */
    Operation: OperationRecord | null;
    /** @brief 面向调用者的说明。 */
    Message: string;
    /** @brief 返回的操作状态；unknown 表示结果未确认。 */
    Status?: OperationStatus;
    /** @brief 返回的失败说明，可为空。 */
    Failure?: string | null;
    /** @brief 关联的操作标识，可为空。 */
    OperationId?: string | null;
    /** @brief 结果未确认时用于标识本地尝试的编号。 */
    LocalAttemptId?: string;
    /** @brief 操作记录所属的进程及实例身份。 */
    OperationScope?: OperationScope;
    /** @brief 配置问题列表。 */
    ConfigurationIssues?: readonly ConfigurationIssue[];
    /** @brief 需要重启才能生效的配置字段。 */
    RestartRequiredFields?: readonly string[];
}>;
/** @brief 真实和演示数据源共用的管理操作结果。 */
export type AdminActionResult = DemoActionResult;
/** @brief 配置校验或应用时报告的问题。 */
export type ConfigurationIssue = Readonly<{ /** @brief 问题代码。 */ Code: string; /** @brief 产生问题的配置路径。 */ Path: string; /** @brief 问题说明。 */ Message: string }>;
/** @brief 配置文本、基线代次及可重载状态。 */
export type ConfigurationSnapshot = Readonly<{
    /** @brief 配置基线代次。 */
    Generation: string;
    /** @brief 配置是否可重载。 */
    Reloadable: boolean;
    /** @brief 配置文本。 */
    Text: string;
    /** @brief 快照中的更新时间；数据源可返回空字符串。 */
    UpdatedAt: string;
}>;
/** @brief 管理来源的实例身份与已声明能力。 */
export type BootstrapSnapshot = Readonly<{
    /** @brief 管理接口版本。 */
    ApiVersion: string;
    /** @brief 实例键。 */
    InstanceKey: string;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 进程实例代次标识。 */
    Incarnation: string;
    /** @brief 实例声明的能力列表。 */
    Capabilities: readonly string[];
    /** @brief 仅取得公开元数据，本客户端不能提交管理命令。 */
    ReadOnly?: boolean;
}>;
/** @brief 读取实例快照时使用的可选条件。 */
export type BootstrapReadOptions = Readonly<{ /** @brief 是否请求重新读取实例快照。 */ Fresh?: boolean }>;
/** @brief 限定操作查询所属进程和实例代次的身份。 */
export type OperationScope = Pick<BootstrapSnapshot, 'ProcessId' | 'Incarnation'>;
/** @brief 管理操作的来源实例已改变，不能继续查询原实例的记录。 */
export class OperationScopeChangedError extends Error {
    public readonly Code = 'operation-scope-changed';
    public readonly Status = 409;
    public constructor() {
        super('来源实例已变，未查询同号记录');
        this.name = 'OperationScopeChangedError';
    }
}
/** @brief Worker 身份已改变，不能对旧身份发送排空请求。 */
export class WorkerIdentityChangedError extends Error {
    public readonly Code = 'worker-identity-changed';
    public readonly Status = 409;
    public constructor() {
        super('Worker 当前身份已变，未发送排空请求');
        this.name = 'WorkerIdentityChangedError';
    }
}
/** @brief 按字段保存的账户有效策略。 */
export type EffectivePolicy = Readonly<Record<string, unknown>>;
/** @brief 账户当前周期的额度、用量和账本状态。 */
export type AccountUsage = Readonly<{
    /** @brief 账户键。 */
    AccountKey: string;
    /** @brief 账本修订标识。 */
    Revision: string;
    /** @brief 额度周期起始时间。 */
    CycleStart: string;
    /** @brief 额度周期结束时间，可为空。 */
    CycleEnd: string | null;
    /** @brief 额度上限，单位为字节；可为空。 */
    LimitBytes: string | null;
    /** @brief 已结算用量，单位为字节。 */
    SettledBytes: string;
    /** 本周期已追加的授权字节数，已计入总额。 */
    AdditionalBytes?: string;
    /** @brief 已预留用量，单位为字节。 */
    ReservedBytes: string;
    /** @brief 尚未确认的占额，单位为字节。 */
    UncertainBytes: string;
    /** @brief 剩余额度，单位为字节；可为空。 */
    RemainingBytes: string | null;
    /** @brief 超额用量，单位为字节。 */
    OverageBytes: string;
    /** @brief 该统计是否可用。 */
    Available: boolean;
    /** @brief 关联的失败信息，可为空。 */
    Failure: string | null;
}>;
/** @brief 基于账本修订提交的账户额度调整。 */
export type UsageAdjustment = Readonly<{
    /** 真实管理命令须核对实例、配置代次和周期起点。 */
    Scope?: OperationScope;
    GenerationId?: string;
    CycleStart?: string;
    /** @brief 账户键。 */
    AccountKey: string;
    /** @brief 账本修订标识。 */
    Revision: string;
    /** @brief 调整类型：增加额度或释放未确认占额。 */
    Kind: 'add_allowance' | 'release_uncertain';
    /** @brief 调整数量，单位为字节。 */
    Bytes: string;
    /** @brief 调整原因。 */
    Reason: string;
}>;
/** @brief 历史指标所属资源范围。 */
export type HistoryScope =
    | 'process'
    | 'worker'
    | 'account'
    | 'group'
    | 'ingress'
    | 'protocol_type'
    | 'protocol_instance';
/** @brief 历史查询支持的流量或延迟指标类别。 */
export type HistoryMetric = 'traffic' | 'recognition_admission' | 'dns_resolution' | 'tcp_connect';
/** @brief 按资源、时间范围和指标读取历史的条件。 */
export type HistoryRequest = Readonly<{
    /** @brief 历史指标所属资源范围。 */
    Scope: HistoryScope;
    /** @brief 历史查询的资源键。 */
    Key: string;
    /** @brief 查询或缺口的起始时间。 */
    From: string;
    /** @brief 查询或缺口的结束时间。 */
    To: string;
    /** @brief 请求的最大数据点数量。 */
    MaxPoints?: number;
    /** @brief 所查询的指标类别。 */
    Metric?: HistoryMetric;
}>;
export type HistoryBatchRequest = Readonly<{
    Scope: HistoryScope;
    Keys: readonly string[];
    From: string;
    To: string;
    MaxPoints: number;
}>;

export type HistoryPair = Readonly<{
    Traffic: HistorySnapshot;
    Delay: HistorySnapshot;
}>;

/** @brief 一个历史时间点的流量、活动量或延迟样本。 */
export type HistoryPoint = Readonly<{
    /** 实际采样毫秒数。未提供时使用该窗口的分辨率。 */
    ObservedMs?: string;
    /** @brief 采样或事件时间。 */
    Time: string;
    /** @brief 该时间点的上行字节数，可为空。 */
    UpBytes: string | null;
    /** @brief 该时间点的下行字节数，可为空。 */
    DownBytes: string | null;
    /** @brief 该时间点的活动数量，可为空。 */
    Active: string | null;
    /** @brief 第 50 百分位延迟，单位为微秒。 */
    P50Us: string | null;
    /** @brief 第 95 百分位延迟，单位为微秒。 */
    P95Us: string | null;
    /** @brief 第 99 百分位延迟，单位为微秒。 */
    P99Us: string | null;
    /** @brief 样本数量。 */
    SampleCount: string;
    /** @brief 数据质量说明。 */
    Quality: string;
}>;
/** @brief 历史查询的时间范围、覆盖信息、缺口和数据点。 */
export type HistorySnapshot = Readonly<{
    /** @brief 生成该窗口时对应的配置代次标识，缺省时省略。 */
    Generation?: string;
    /** @brief 响应归属的持久资源标识，缺省时省略。 */
    Key?: string;
    /** @brief 快照采样时间。 */
    SampledAt: string;
    /** @brief 查询或缺口的起始时间。 */
    From: string;
    /** @brief 查询或缺口的结束时间。 */
    To: string;
    /** @brief 历史点分辨率，单位为毫秒。 */
    ResolutionMs: string;
    /** @brief 统计覆盖范围的说明。 */
    Coverage: string;
    /** @brief 历史数据的缺口列表。 */
    Gaps: readonly Readonly<{ /** @brief 查询或缺口的起始时间。 */ From: string; /** @brief 查询或缺口的结束时间。 */ To: string; /** @brief 缺口原因。 */ Reason: string }>[];
    /** @brief 时间范围内返回的历史数据点。 */
    Items: readonly HistoryPoint[];
}>;
/** @brief 管理资源搜索结果及其页面路径。 */
export type SearchResult = Readonly<{
    /** @brief 匹配资源的标识。 */
    Id: string;
    /** @brief 匹配资源的类型。 */
    Kind: string;
    /** @brief 搜索结果的显示标签。 */
    Label: string;
    /** @brief 跳转到资源页面的路径。 */
    Path: string;
    /** @brief 搜索结果的附加说明。 */
    Detail: string;
}>;
/** @brief 会话轨迹分页以及可选的游标丢失统计。 */
export type TracePage = CursorPage<SessionTraceSpan> &
    Readonly<{
        /** @brief 是否报告轨迹数据丢失。 */
        Lost: boolean;
        /** @brief 各工作线程对应的轨迹游标。 */
        Cursors: readonly Readonly<{ /** @brief 关联的工作线程标识。 */ WorkerId: string; /** @brief 对应工作线程的轨迹游标序号。 */ Sequence: string }>[];
        /** @brief 各工作线程报告的丢失统计。 */
        Loss: readonly Readonly<{
            /** @brief 关联的工作线程标识。 */
            WorkerId: string;
            /** @brief 被覆盖的条目数量。 */
            Overwritten: string;
            /** @brief 自请求游标后丢失的数量。 */
            LostSinceCursor: string;
            /** @brief 并发读取时跳过的数量。 */
            ConcurrentReadSkips: string;
        }>[];
    }>;
/** @brief 配置校验状态、问题列表和校验时间。 */
export type ConfigurationValidation = Readonly<{
    /** @brief 配置是否通过校验。 */
    Valid: boolean;
    /** @brief 校验问题说明列表。 */
    Issues: readonly string[];
    /** @brief 检查或采样时间。 */
    CheckedAt: string;
}>;
/** @brief 管理概览中的进程、健康、资源与指标快照。 */
export type OverviewSnapshot = Readonly<{
    /** @brief 快照采样时间。 */
    SampledAt: string;
    /** @brief 采样间隔，单位为毫秒。 */
    SampleIntervalMs: UInt64Value;
    /** @brief 进程身份、配置代次与阶段。 */
    Process: Readonly<{ /** @brief 进程标识。 */ Id: string; /** @brief 关联的配置代次标识。 */ GenerationId: string; /** @brief 进程阶段。 */ Phase: string }>;
    /** @brief 进程健康和就绪状态。 */
    Health: Readonly<{
        /** @brief 进程健康状态。 */
        Status: HealthState;
        /** @brief 检查或采样时间。 */
        CheckedAt: string;
        /** @brief 是否就绪。 */
        Ready: boolean;
        /** @brief TCP 是否就绪。 */
        TcpReady: boolean;
        /** @brief UDP 是否就绪。 */
        UdpReady: boolean;
        /** @brief UDP 套接字是否就绪。 */
        UdpSocketReady: boolean;
        /** @brief QUIC 是否就绪。 */
        QuicReady: boolean;
        /** @brief QUIC 套接字是否就绪。 */
        QuicSocketReady: boolean;
        /** @brief QUIC 握手是否就绪。 */
        QuicHandshakeReady: boolean;
        /** @brief QUIC 协议是否就绪。 */
        QuicProtocolReady: boolean;
        /** @brief 健康快照报告的活动数量。 */
        Active: UInt64Value;
        /** @brief 健康快照报告的错误数量。 */
        Errors: UInt64Value;
    }>;
    /** @brief 账户、连接和工作线程数量。 */
    Counts: Readonly<{
        /** @brief 配置的账户数量。 */
        ConfiguredAccounts: UInt64Value;
        /** @brief 活动账户数量。 */
        ActiveAccounts: UInt64Value;
        /** @brief 未分组账户数量。 */
        UngroupedAccounts: UInt64Value;
        /** @brief TCP 会话数量。 */
        TcpSessions: UInt64Value;
        /** @brief UDP 连接数量。 */
        UdpConnections: UInt64Value | null;
        /** @brief QUIC 连接数量。 */
        QuicConnections: UInt64Value | null;
        /** @brief 工作线程总数。 */
        WorkersTotal: UInt64Value;
        /** @brief 可接收新工作的线程数。 */
        WorkersAccepting: UInt64Value;
    }>;
    /** @brief 流量统计及速率。 */
    Traffic: Readonly<{
        /** @brief 该统计是否可用。 */
        Available: boolean;
        /** @brief 上行字节数。 */
        UpBytes: UInt64Value | null;
        /** @brief 下行字节数。 */
        DownBytes: UInt64Value | null;
        /** @brief 事件计数。 */
        Events: UInt64Value | null;
        /** @brief 错误计数。 */
        Errors: UInt64Value | null;
        /** @brief 上行速率，单位为字节每秒。 */
        UpBytesPerSecond: UInt64Value | null;
        /** @brief 下行速率，单位为字节每秒。 */
        DownBytesPerSecond: UInt64Value | null;
    }>;
    /** @brief 识别准入和各阶段的延迟汇总。 */
    Latency: Readonly<{
        /** @brief 识别准入阶段的延迟统计。 */
        RecognitionAdmission: Readonly<{
            /** @brief 该统计是否可用。 */
            Available: boolean;
            /** @brief 样本数量。 */
            SampleCount: UInt64Value;
            /** @brief 第 50 百分位延迟，单位为毫秒。 */
            P50Ms: string | null;
            /** @brief 第 95 百分位延迟，单位为毫秒。 */
            P95Ms: string | null;
            /** @brief 第 99 百分位延迟，单位为毫秒。 */
            P99Ms: string | null;
            /** @brief 最大延迟，单位为毫秒。 */
            MaxMs: string | null;
        }>;
        /** @brief 按阶段划分的延迟统计。 */
        Stages: readonly Readonly<{
            /** @brief 延迟阶段名称。 */
            Name: string;
            /** @brief 该统计是否可用。 */
            Available: boolean;
            /** @brief 样本数量。 */
            SampleCount: UInt64Value;
            /** @brief 第 50 百分位延迟，单位为毫秒。 */
            P50Ms: string | null;
            /** @brief 第 95 百分位延迟，单位为毫秒。 */
            P95Ms: string | null;
            /** @brief 第 99 百分位延迟，单位为毫秒。 */
            P99Ms: string | null;
            /** @brief 最大延迟，单位为毫秒。 */
            MaxMs: string | null;
            /** @brief 关联的工作线程标识。 */
            WorkerId: string | null;
            /** @brief 关联的协议名称。 */
            Protocol: string | null;
        }>[];
    }>;
    /** @brief 进程及工作线程的内存统计。 */
    Memory: Readonly<{
        /** @brief 进程内存统计是否可用。 */
        ProcessAvailable: boolean;
        /** @brief 进程常驻内存字节数。 */
        ProcessRssBytes: UInt64Value | null;
        /** @brief 进程峰值常驻内存字节数。 */
        ProcessPeakRssBytes: UInt64Value | null;
        /** @brief 工作集字节数。 */
        WorkingSetBytes: UInt64Value | null;
        /** @brief 共享字节池统计。 */
        BytePool: Readonly<{
            /** @brief 字节池统计是否可用。 */
            Available: boolean;
            /** @brief 已使用的字节数。 */
            UsedBytes: UInt64Value | null;
            /** @brief 字节池容量，单位为字节。 */
            CapacityBytes: UInt64Value | null;
            /** @brief 可用块数量。 */
            AvailableBlocks: UInt64Value | null;
            /** @brief 单块大小，单位为字节。 */
            BlockSize: UInt64Value | null;
            /** @brief 峰值使用字节数。 */
            PeakUsedBytes: UInt64Value | null;
            /** @brief 分配次数。 */
            AllocationCount: UInt64Value | null;
            /** @brief 释放次数。 */
            ReleaseCount: UInt64Value | null;
        }>;
        /** @brief 进程级分配统计。 */
        Allocations: MemoryAllocationSnapshot;
        /** @brief 各工作线程的分配统计。 */
        WorkerAllocations: readonly WorkerAllocationSnapshot[];
    }>;
    /** @brief 观测事件的计数。 */
    Observations: ObservationCounts;
    /** @brief 随快照提供的历史流量样本。 */
    History: readonly TrafficSample[];
    /** @brief 协议类型或实例的统计列表。 */
    Protocols: readonly ProtocolRecord[];
}>;

/** @brief 协议类型或实例的绑定、活动量及统计。 */
export type ProtocolRecord = Readonly<{
    /** @brief 协议记录标识。 */
    Id: string;
    /** @brief 协议名称。 */
    Name: string;
    /** @brief 配置的协议绑定数量。 */
    ConfiguredBindings: UInt64Value;
    /** @brief 活动会话数。 */
    ActiveSessions: UInt64Value | null;
    /** @brief 该对象的流量统计。 */
    Traffic: MetricsTraffic | null;
    /** @brief 延迟统计。 */
    Latency: LatencySummary | null;
    /** @brief 统计覆盖范围的说明。 */
    Coverage: string;
    /** @brief 记录对应协议类型还是实例。 */
    Kind?: 'type' | 'instance';
    /** @brief 协议类型键；可选。 */
    TypeKey?: string;
}>;

/** @brief 定义管理页面使用的查询、分页和操作入口。 */
export interface AdminDataSource {
    /**
     * @brief 读取管理实例身份和能力快照。
     * @param Options 可选读取条件；Fresh 请求重新读取。
     * @returns 实例身份和能力快照。
     * @throws 真实来源读取或解析失败时 Promise 拒绝。
     */
    GetBootstrap(Options?: BootstrapReadOptions): Promise<BootstrapSnapshot>;
    /**
     * @brief 可选：分页读取协议记录。
     * @param Page 页游标、数量及可选筛选条件。
     * @returns 协议记录分页。
     * @throws 请求或响应解析失败时 Promise 拒绝。
     */
    GetProtocols?(Page: PageRequest): Promise<CursorPage<ProtocolRecord>>;
    /**
     * @brief 可选：读取指定资源和时间范围的历史指标。
     * @param Request 资源、时间范围及可选指标条件。
     * @param Signal 取消当前历史查询的可选信号。
     * @returns 历史数据点、覆盖信息和缺口。
     * @throws 能力核验、请求或解析失败时 Promise 拒绝。
     */
    GetHistory?(Request: HistoryRequest, Signal?: AbortSignal): Promise<HistorySnapshot>;
    /** 批量读取同一类资源，响应按输入键顺序排列。 */
    GetHistoryBatch?(Request: HistoryBatchRequest, Signal?: AbortSignal): Promise<readonly HistoryPair[]>;
    /**
     * @brief 可选：读取账户当前周期用量。
     * @param AccountKey 目标账户键。
     * @returns 账户额度与用量快照。
     * @throws 账户不存在、能力核验或读取失败时 Promise 拒绝。
     */
    GetAccountUsage?(AccountKey: string): Promise<AccountUsage>;
    /**
     * @brief 可选：提交账户额度调整。
     * @param Adjustment 账户键、账本修订、调整类型、字节数和原因。
     * @returns 管理操作结果；可能被拒绝或处于未确认状态。
     * @throws 能力核验、实例读取或服务端 HTTP 错误时 Promise 拒绝。
     */
    AdjustUsage?(Adjustment: UsageAdjustment): Promise<AdminActionResult>;
    /**
     * @brief 可选：搜索管理资源。
     * @param Query 搜索文本。
     * @param Signal 可选的取消信号。
     * @returns 匹配的资源及页面路径列表。
     * @throws 取消、能力核验、请求或解析失败时 Promise 拒绝。
     */
    Search?(Query: string, Signal?: AbortSignal): Promise<readonly SearchResult[]>;
    /**
     * @brief 读取管理概览。
     * @returns 进程、健康、资源和指标概览。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetOverview(): Promise<OverviewSnapshot>;
    /**
     * @brief 读取当前指标快照。
     * @returns 流量、观测、退休失败及识别延迟指标。
     * @throws 能力核验、请求或解析失败时 Promise 拒绝。
     */
    GetMetrics(): Promise<MetricsSnapshot>;
    /**
     * @brief 分页读取监听入口。
     * @param Page 页游标、数量及可选筛选条件。
     * @returns 入口记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetIngresses(Page: PageRequest): Promise<CursorPage<IngressRecord>>;
    /**
     * @brief 分页读取工作线程。
     * @param Page 页游标、数量及可选筛选条件。
     * @returns 工作线程记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetWorkers(Page: PageRequest): Promise<CursorPage<WorkerRecord>>;
    /**
     * @brief 分页读取账户。
     * @param Page 页游标、数量及可选筛选条件。
     * @returns 账户记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetAccounts(Page: PageRequest): Promise<CursorPage<AccountRecord>>;
    /**
     * @brief 分页读取用户组。
     * @param Page 页游标、数量及可选筛选条件。
     * @returns 用户组记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetGroups(Page: PageRequest): Promise<CursorPage<GroupRecord>>;
    /**
     * @brief 提交创建用户组的配置变更。
     * @param Name 新用户组名称。
     * @returns 校验失败或管理操作结果；受理不代表完成。
     * @throws 配置读取、能力核验或请求失败时 Promise 拒绝。
     */
    CreateGroup(Name: string): Promise<AdminActionResult>;
    /**
     * @brief 提交用户组重命名的配置变更。
     * @param Id 目标用户组标识。
     * @param Name 新的用户组名称。
     * @returns 校验失败或管理操作结果；受理不代表完成。
     * @throws 配置读取、能力核验或请求失败时 Promise 拒绝。
     */
    RenameGroup(Id: string, Name: string): Promise<AdminActionResult>;
    /**
     * @brief 提交账户分组变更。
     * @param AccountId 目标账户标识。
     * @param GroupId 目标用户组标识；null 表示移除分组。
     * @returns 校验失败或管理操作结果；受理不代表完成。
     * @throws 账户查询、配置读取或请求失败时 Promise 拒绝。
     */
    SetAccountGroup(AccountId: string, GroupId: string | null): Promise<AdminActionResult>;
    /**
     * @brief 分页读取会话。
     * @param Page 页游标、数量及可选筛选条件。
     * @returns 会话记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetSessions(Page: PageRequest): Promise<CursorPage<SessionRecord>>;
    /**
     * @brief 分页读取指定会话的轨迹。
     * @param Identity 目标会话身份。
     * @param Page 页游标和数量。
     * @returns 轨迹分页；可附带游标和丢失统计。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetSessionTrace(
        Identity: SessionIdentity,
        Page: PageRequest,
    ): Promise<CursorPage<SessionTraceSpan> & Partial<Omit<TracePage, keyof CursorPage<SessionTraceSpan>>>>;
    /**
     * @brief 分页读取指定会话的流。
     * @param Identity 目标会话身份。
     * @param Page 页游标和数量。
     * @returns 会话流记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetStreams(Identity: SessionIdentity, Page: PageRequest): Promise<CursorPage<StreamRecord>>;
    /**
     * @brief 分页读取指定会话的任务。
     * @param Identity 目标会话身份。
     * @param Page 页游标和数量。
     * @returns 会话任务记录分页。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetTasks(Identity: SessionIdentity, Page: PageRequest): Promise<CursorPage<TaskRecord>>;
    /**
     * @brief 分页读取事件。
     * @param Page 页游标和数量。
     * @param Filter 可选筛选条件；进程和代次筛选取决于数据源及能力。
     * @returns 事件分页及丢失统计。
     * @throws 请求或解析失败时 Promise 拒绝。
     */
    GetEvents(Page: PageRequest, Filter?: EventsFilter): Promise<EventPage>;
    /**
     * @brief 读取配置快照。
     * @returns 配置文本、基线代次及可重载状态。
     * @throws 请求、配置解析或响应结构无效时 Promise 拒绝。
     */
    GetConfiguration(): Promise<ConfigurationSnapshot>;
    /**
     * @brief 在指定实例范围内分页读取操作。
     * @param Page 页游标、数量及可选筛选条件。
     * @param Scope 须匹配的进程和实例身份。
     * @returns 操作记录分页。
     * @throws 实例身份变化、请求或解析失败时 Promise 拒绝。
     */
    GetOperations(Page: PageRequest, Scope: OperationScope): Promise<CursorPage<OperationRecord>>;
    /**
     * @brief 在指定实例范围内读取操作状态。
     * @param Id 目标操作标识。
     * @param Scope 须匹配的进程和实例身份。
     * @returns 对应操作记录。
     * @throws 实例身份变化、记录不存在或读取失败时 Promise 拒绝。
     */
    GetOperationStatus(Id: string, Scope: OperationScope): Promise<OperationRecord>;
    /**
     * @brief 核验工作线程身份并提交非强制排空请求。
     * @param Worker 目标工作线程的进程、代次和线程身份。
     * @returns 管理操作结果；受理不代表排空完成，结果可能未确认。
     * @throws 身份变化、能力核验或服务端 HTTP 错误时 Promise 拒绝。
     */
    DrainWorker(Worker: WorkerIdentity): Promise<AdminActionResult>;
    /** 请求指定运行实例停止接收新任务并排空退出。 */
    DrainProcess?(Scope: OperationScope): Promise<AdminActionResult>;
    /**
     * @brief 提交账户撤销请求。
     * @param Id 目标账户标识。
     * @param CloseSessions 是否同时请求关闭该账户的现有会话。
     * @returns 管理操作结果；受理不代表关联会话已关闭，结果可能未确认。
     * @throws 能力核验、实例读取或服务端 HTTP 错误时 Promise 拒绝。
     */
    RevokeAccount(Id: string, CloseSessions: boolean): Promise<AdminActionResult>;
    /**
     * @brief 提交会话取消请求。
     * @param Identity 目标会话身份。
     * @returns 管理操作结果；受理不代表会话已退出，结果可能未确认。
     * @throws 能力核验、实例读取或服务端 HTTP 错误时 Promise 拒绝。
     */
    CancelSession(Identity: SessionIdentity): Promise<AdminActionResult>;
    /**
     * @brief 提交会话流重置请求。
     * @param Identity 目标流及其父子任务身份。
     * @returns 管理操作结果；受理不代表流已退休，结果可能未确认。
     * @throws 缺少父任务、能力核验或服务端 HTTP 错误时 Promise 拒绝。
     */
    ResetStream(Identity: StreamIdentity): Promise<AdminActionResult>;
    /**
     * @brief 提交任务取消请求。
     * @param Identity 目标任务及所属资源身份。
     * @returns 管理操作结果；受理不代表任务已退出，结果可能未确认。
     * @throws 能力核验、实例读取或服务端 HTTP 错误时 Promise 拒绝。
     */
    CancelTask(Identity: TaskIdentity): Promise<AdminActionResult>;
    /**
     * @brief 按配置基线校验文本。
     * @param Text 待校验的配置文本。
     * @param BaseGeneration 配置基线代次；真实来源要求提供。
     * @returns 校验状态与问题；Valid 为 false 不一定表示已完成校验。
     * @throws 真实来源缺少基线、能力核验或请求失败时 Promise 拒绝。
     */
    ValidateConfiguration(Text: string, BaseGeneration?: string): Promise<ConfigurationValidation>;
    /**
     * @brief 提交配置应用或应用并持久化请求。
     * @param Text 待应用的配置文本。
     * @param Persist 是否同时请求持久化。
     * @param BaseGeneration 配置基线代次；真实来源要求提供。
     * @returns 管理操作结果；受理不代表应用完成，结果可能未确认。
     * @throws 基线缺失、配置解析、能力核验或服务端 HTTP 错误时 Promise 拒绝。
     */
    ApplyConfiguration(Text: string, Persist: boolean, BaseGeneration?: string): Promise<AdminActionResult>;
}
