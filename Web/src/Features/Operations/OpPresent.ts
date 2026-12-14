import type { Tone } from '../../Components/Ui';
import type { OperationRecord } from '../../Services/DataSource';

const ActionNames = new Map([
    ['configuration_validate', '校验配置'],
    ['configuration_apply', '发布运行配置'],
    ['configuration_persist', '发布并保存配置'],
    ['process_drain', '排空进程'],
    ['worker_drain', '排空工作线程'],
    ['account_revoke', '撤销账户'],
    ['session_cancel', '取消连接'],
    ['stream_reset', '重置子流'],
    ['task_cancel', '取消任务'],
]);

/** 保留未知命令的原名，方便按服务端记录排查。 */
export function OperationTitle(Name: string): string {
    return ActionNames.get(Name) ?? Name;
}

/** @brief 管理操作状态的展示文案和色调。 */
type Presentation = Readonly<{ Label: string; Tone: Tone }>;

/** @brief 操作进度与结果的唯一呈现映射；只有完成状态表示成功。 */
const Presentations: Readonly<Record<OperationRecord['State'], Presentation>> = {
    accepted: { Label: '已接收', Tone: 'neutral' },
    running: { Label: '等待终态', Tone: 'neutral' },
    completed: { Label: '已完成', Tone: 'good' },
    rejected: { Label: '已拒绝', Tone: 'danger' },
    unavailable: { Label: '不可用', Tone: 'warning' },
    failed: { Label: '失败', Tone: 'danger' },
    timed_out: { Label: '超时', Tone: 'warning' },
    blocked: { Label: '受阻', Tone: 'warning' },
    restart_required: { Label: '需重启', Tone: 'warning' },
    conflict: { Label: '版本冲突', Tone: 'warning' },
    invalid: { Label: '无效请求', Tone: 'danger' },
    unknown: { Label: '结果未知', Tone: 'neutral' },
    interrupted: { Label: '中断待核对', Tone: 'warning' },
};

/** @brief 按原始状态选择文案和颜色，不根据翻译文本推断执行结果。 */
export function OperationPresentation(State: OperationRecord['State']): Presentation {
    return Presentations[State];
}

/** 详情响应只补充结果，操作名、目标和受理时间以同一实例的操作目录为准。 */
export function OperationDetail(Selected: OperationRecord | null, Current?: OperationRecord): OperationRecord | null {
    if (!Selected || !Current || Current.Id !== Selected.Id) return Selected;
    const Fields = ['ProcessId', 'GenerationId', 'WorkerId', 'AccountId', 'SessionId', 'StreamId',
        'TaskId', 'ParentTaskId'] as const;
    if (Fields.some(Key => Selected[Key] && Current[Key] && Selected[Key] !== Current[Key])) return Selected;
    const Pending = (Value: OperationRecord) => ['accepted', 'running'].includes(Value.State);
    if (Pending(Current) && !Pending(Selected)) return Selected;
    return {
        ...Selected,
        State: Current.State,
        Message: Current.Message || Selected.Message,
        Failure: Current.Failure ?? Selected.Failure,
        StartedAt: Current.StartedAt ?? Selected.StartedAt,
        UpdatedAt: Current.UpdatedAt ?? Selected.UpdatedAt ?? null,
        CorrelationId: Selected.CorrelationId || Current.CorrelationId,
        GenerationId: Current.GenerationId ?? Selected.GenerationId,
        ProcessId: Current.ProcessId ?? Selected.ProcessId ?? null,
        WorkerId: Current.WorkerId ?? Selected.WorkerId ?? null,
        AccountId: Current.AccountId ?? Selected.AccountId ?? null,
        SessionId: Current.SessionId ?? Selected.SessionId ?? null,
        StreamId: Current.StreamId ?? Selected.StreamId ?? null,
        TaskId: Current.TaskId ?? Selected.TaskId ?? null,
        ParentTaskId: Current.ParentTaskId ?? Selected.ParentTaskId ?? null,
    };
}
