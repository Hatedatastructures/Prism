/** @file 验证和解码管理接口的数据字段。 */
import type {
    AdminActionResult,
    BootstrapSnapshot,
    CursorPage,
    OperationRecord,
    OperationStatus,
    TracePage,
} from '../Services/DataSource.ts';
import { TraceStageLabel } from './TraceId.ts';

/** @brief 管理接口返回的对象记录。 */
export type WireRecord = Record<string, unknown>;

/**
 * @brief 读取对象字段。
 * @param Value 待检查的接口数据。
 * @return 对象记录；输入不是对象时抛出错误。
 */
/** @note null 和数组会被拒绝；其他非数组对象按记录使用。 */
export function RecordValue(Value: unknown): WireRecord {
    if (!Value || typeof Value !== 'object' || Array.isArray(Value)) {
        throw new Error('管理接口返回了无效对象');
    }
    return Value as WireRecord;
}

/**
 * @brief 读取文本字段。
 * @param Value 待检查的接口数据。
 * @return 文本值；输入不是字符串时抛出错误。
 */
export function Text(Value: unknown): string {
    if (typeof Value !== 'string') {
        throw new Error('管理接口文本字段不符合合同');
    }
    return Value;
}

/**
 * @brief 读取可缺省的文本字段。
 * @param Value 待检查的接口数据。
 * @return 文本值；缺省时返回 null，类型无效时抛出错误。
 */
export function NullableText(Value: unknown): string | null {
    return Value === undefined || Value === null ? null : Text(Value);
}

/**
 * @brief 读取无符号 64 位整数字段。
 * @param Value 待检查的十进制文本。
 * @return 未经浮点转换的原文本；格式或范围无效时抛出错误。
 */
/** @note 只接受 0 或无前导零的十进制数字文本，上限为 2 的 64 次方减 1。 */
export function Decimal(Value: unknown): string {
    if (typeof Value !== 'string' || !/^(0|[1-9]\d*)$/.test(Value) || BigInt(Value) > 18446744073709551615n) {
        throw new Error('64 位值必须是合法的无符号十进制文本');
    }
    return Value;
}

/**
 * @brief 读取可缺省的无符号 64 位整数字段。
 * @param Value 待检查的接口数据。
 * @return 原十进制文本；缺省时返回 null，无效时抛出错误。
 */
export function NullableDecimal(Value: unknown): string | null {
    return Value === null || Value === undefined ? null : Decimal(Value);
}

/**
 * @brief 读取可缺省的资源标识。
 * @param Value 待检查的接口数据。
 * @return 非零十进制标识；缺省或为零时返回 null，无效时抛出错误。
 */
export function OptionalId(Value: unknown): string | null {
    const Id = NullableDecimal(Value);
    return Id === '0' ? null : Id;
}

/**
 * @brief 读取布尔字段。
 * @param Value 待检查的接口数据。
 * @return 布尔值；输入不是布尔值时抛出错误。
 */
export function Bool(Value: unknown): boolean {
    if (typeof Value !== 'boolean') {
        throw new Error('管理接口布尔字段不符合合同');
    }
    return Value;
}

/**
 * @brief 读取列表字段。
 * @param Value 待检查的接口数据。
 * @return 原列表；输入不是数组时抛出错误。
 */
export function List(Value: unknown): unknown[] {
    if (!Array.isArray(Value)) {
        throw new Error('管理接口列表字段不符合合同');
    }
    return Value;
}

/**
 * @brief 读取错误说明。
 * @param Value 错误对象，也可缺省。
 * @return 错误码及可用的原生错误信息；缺省时返回 null，字段无效时抛出错误。
 */
/** @note native_category 为真值时附加类别和字符串化的 native_value，不验证后者类型。 */
export function FailureText(Value: unknown): string | null {
    if (Value === undefined || Value === null) {
        return null;
    }
    const Item = RecordValue(Value);
    return `${Text(Item.code)}${Item.native_category ? ` (${Text(Item.native_category)}:${String(Item.native_value)})` : ''}`;
}

function DecodeCommonIdentity(Value: unknown): {
    Item: Record<string, unknown>;
    Snapshot: BootstrapSnapshot;
} {
    const Item = RecordValue(Value);
    if (Item.api_version !== '2') {
        throw new Error('Operations API 版本不匹配，需要版本 2');
    }
    if (typeof Item.instance_key !== 'string' || !Item.instance_key.trim()) {
        throw new Error('Bootstrap instance_key 字段无效');
    }
    if (typeof Item.process_incarnation !== 'string' || !/^[0-9a-f]{32}$/i.test(Item.process_incarnation)) {
        throw new Error('Bootstrap process_incarnation 字段无效');
    }
    return {
        Item,
        Snapshot: {
            ApiVersion: '2',
            InstanceKey: Text(Item.instance_key),
            ProcessId: Decimal(Item.process_id),
            Incarnation: Text(Item.process_incarnation),
            Capabilities: List(Item.capabilities).map(Text),
        },
    };
}

/**
 * @brief 解码不含命令凭据的管理接口实例身份与能力。
 * @param Value 服务端返回的原始数据。
 * @return 已验证的实例身份与能力快照；必需字段无效时抛出错误。
 */
export function DecodeMetadata(Value: unknown): BootstrapSnapshot {
    return { ...DecodeCommonIdentity(Value).Snapshot, ReadOnly: true };
}

/**
 * @brief 解码管理接口的启动身份。
 * @param Value 服务端返回的原始数据。
 * @return 已验证的实例身份、能力和命令凭据；必需字段无效时抛出错误。
 */
/** @note 仅接受 API 版本 2；实例键须含非空白字符，进程实例标识和命令令牌分别为 32 和 64 个十六进制字符。 */
export function DecodeBootstrap(Value: unknown): BootstrapSnapshot &
    Readonly<{
        CommandToken: string;
    }> {
    const { Item, Snapshot } = DecodeCommonIdentity(Value);
    if (typeof Item.command_token !== 'string' || !/^[0-9a-f]{64}$/i.test(Item.command_token)) {
        throw new Error('Bootstrap command_token 字段无效');
    }
    return {
        ...Snapshot,
        CommandToken: Text(Item.command_token),
    };
}

/**
 * @brief 解码游标分页结果。
 * @tparam Value 解码后的项目类型。
 * @param Input 服务端返回的分页数据。
 * @param Decode 解码单个项目的函数。
 * @return 分页项目和下一游标；字段或项目无效时抛出错误。
 */
/** @note 按输入顺序解码条目，不校验 next_cursor 与 has_more 之间的关系。 */
export function DecodePage<Value>(Input: unknown, Decode: (Item: unknown) => Value): CursorPage<Value> {
    const Page = RecordValue(Input);
    return {
        Items: List(Page.items).map(Decode),
        NextCursor: Text(Page.next_cursor),
        HasMore: Bool(Page.has_more),
    };
}

/**
 * @brief 解码追踪分页结果。
 * @param Input 服务端返回的原始数据。
 * @return 追踪项目、游标和缺失信息；必需字段无效时抛出错误。
 */
/** @note 属性中的 null、字符串和布尔值原样保留，其余值通过 String 转为文本。 */
export function DecodeTracePage(Input: unknown): TracePage {
    const Page = RecordValue(Input);
    return {
        ...DecodePage(Page, Value => {
            const Item = RecordValue(Value);
            const Attributes = RecordValue(Item.attributes);
            return {
                SpanId: Text(Item.span_id),
                ParentSpanId: NullableText(Item.parent_span_id),
                Sequence: Decimal(Item.sequence),
                Name: TraceStageLabel(Text(Item.name)),
                StartTime: Text(Item.start_time),
                DurationMs: NullableDecimal(Item.duration_ms),
                Status: Text(Item.status),
                SessionId: Decimal(Item.session),
                WorkerId: NullableDecimal(Item.worker),
                AccountId: NullableDecimal(Item.account),
                TaskId: NullableDecimal(Item.task),
                ParentTaskId: NullableDecimal(Item.parent_task),
                StreamId: NullableDecimal(Item.stream),
                Attributes: Object.fromEntries(
                    Object.entries(Attributes).map(([Key, Value]) => [
                        Key,
                        Value === null || typeof Value === 'string' || typeof Value === 'boolean'
                            ? Value
                            : String(Value),
                    ]),
                ),
            };
        }),
        Lost: Bool(Page.lost),
        Cursors: List(Page.cursors).map(Value => {
            const Item = RecordValue(Value);
            return {
                WorkerId: Decimal(Item.worker_id),
                Sequence: Decimal(Item.sequence),
            };
        }),
        Loss: List(Page.lost_ranges).map(Value => {
            const Item = RecordValue(Value);
            return {
                WorkerId: Decimal(Item.worker_id),
                Overwritten: Decimal(Item.overwritten),
                LostSinceCursor: Decimal(Item.lost_since_cursor),
                ConcurrentReadSkips: Decimal(Item.concurrent_read_skips),
            };
        }),
    };
}
/** @brief 操作记录和命令结果共同接受的状态值。 */
const OperationStates: readonly string[] = [
    'accepted',
    'running',
    'completed',
    'rejected',
    'unavailable',
    'failed',
    'timed_out',
    'blocked',
    'restart_required',
    'conflict',
    'invalid',
    'interrupted',
];
/**
 * @brief 解码操作记录。
 * @param Input 服务端返回的原始数据。
 * @return 操作记录；必需字段或状态无效时抛出错误。
 */
/** @note 目标按 task、stream、session、worker、account、process 顺序选择；选中的值须为文本。 */
export function DecodeOperation(Input: unknown): OperationRecord {
    const Item = RecordValue(Input);
    const State = Text(Item.status);
    if (!OperationStates.includes(State)) {
        throw new Error('操作状态不符合合同');
    }
    const Command = NullableText(Item.command) ?? '管理命令';
    const TargetScope = [
        ['task', 'Task'],
        ['stream', 'Stream'],
        ['session', 'Session'],
        ['worker', 'Worker'],
        ['account', '账户'],
        ['process', '进程'],
    ].find(
        ([Key]) => Key !== undefined && Item[Key] !== undefined && Item[Key] !== null && Item[Key] !== '0',
    );
    const Target = TargetScope?.[0] ? `${TargetScope[1]} ${Text(Item[TargetScope[0]])}` : '进程';
    return {
        Id: Decimal(Item.id ?? Item.operation),
        Name: Command,
        Target,
        State: State as OperationStatus,
        StartedAt: NullableText(Item.accepted_at),
        UpdatedAt: NullableText(Item.updated_at),
        Message: NullableText(Item.message) ?? '',
        CorrelationId: NullableDecimal(Item.correlation) ?? '',
        GenerationId: NullableDecimal(Item.generation),
        Failure: FailureText(Item.failure),
        ProcessId: OptionalId(Item.process),
        WorkerId: OptionalId(Item.worker),
        AccountId: OptionalId(Item.account),
        SessionId: OptionalId(Item.session),
        StreamId: OptionalId(Item.stream),
        TaskId: OptionalId(Item.task),
        ParentTaskId: OptionalId(Item.parent_task),
    };
}

/**
 * @brief 解码管理命令结果。
 * @param Input 服务端返回的原始数据。
 * @return 命令结果；必需字段或状态无效时抛出错误。
 */
/** @note operation 为真值且不为字符串 0 时，从同一对象解码操作；仅 accepted 或 completed 的 Ok 为 true。 */
export function DecodeCommand(Input: unknown): AdminActionResult {
    const Item = RecordValue(Input);
    const Operation = Item.operation && Item.operation !== '0' ? DecodeOperation(Item) : null;
    const State = Text(Item.status);
    if (!OperationStates.includes(State)) {
        throw new Error('操作状态不符合合同');
    }
    return {
        Ok: State === 'accepted' || State === 'completed',
        Status: State as OperationStatus,
        Operation,
        OperationId: Operation?.Id ?? null,
        Message: NullableText(Item.message) ?? State,
        Failure: FailureText(Item.failure),
        ConfigurationIssues: Item.configuration_issues
            ? List(Item.configuration_issues).map(Value => {
                  const Issue = RecordValue(Value);
                  return {
                      Code: Text(Issue.code),
                      Path: Text(Issue.path),
                      Message: Text(Issue.message),
                  };
              })
            : [],
        RestartRequiredFields: Item.restart_required_fields
            ? List(Item.restart_required_fields).map(Text)
            : [],
    };
}
