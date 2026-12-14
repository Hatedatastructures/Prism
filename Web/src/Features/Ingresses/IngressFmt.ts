import type { IngressRecord } from '../../Services/DataSource.ts';

/** @brief 入口配置行及其是否代表当前传输运行态的标志。 */
export type IngressRuntimeRow = Readonly<{
    Value: IngressRecord;
    HasRuntimeState: boolean;
}>;

/** @brief 入口行的状态文案、色调与绑定描述。 */
export type IngressRowPresentation = Readonly<{
    Label: string;
    Tone: 'good' | 'neutral';
    Binding: string;
}>;

/** @brief TCP 逐个 listener 上报；UDP 与 QUIC 分别只有首条配置行带运行状态。 */
export function PresentIngressRows(Rows: readonly IngressRecord[]): readonly IngressRuntimeRow[] {
    const SeenTransports = new Set<string>();
    return Rows.map(Value => {
        const Transport = Value.Transport.toLowerCase();
        const HasRuntimeState = Transport === 'tcp' || !SeenTransports.has(Transport);
        SeenTransports.add(Transport);
        return { Value, HasRuntimeState };
    });
}

/** @brief 保留 listener 行的原始 ready 值，不为后续配置占位行制造故障状态。 */
export function DecideIngressRowPresentation(
    Row: IngressRecord,
    HasRuntimeState: boolean,
): IngressRowPresentation {
    if (Row.ExpectedState === 'draining') {
        return { Label: '计划排空', Tone: 'neutral', Binding: BindingOf(Row, HasRuntimeState) };
    }
    if (Row.ExpectedState === 'disabled') {
        return { Label: '已停用', Tone: 'neutral', Binding: BindingOf(Row, HasRuntimeState) };
    }
    return {
        Label: HasRuntimeState ? (Row.Ready ? '运行态报告就绪' : '运行态报告未就绪') : '未单独观测',
        Tone: HasRuntimeState && Row.Ready ? 'good' : 'neutral',
        Binding: BindingOf(Row, HasRuntimeState),
    };
}

function BindingOf(Row: IngressRecord, HasRuntimeState: boolean): string {
    return Row.BoundAddress !== null
        ? `当前绑定 ${Row.BoundAddress}`
        : HasRuntimeState
          ? '当前无绑定地址'
          : '绑定状态未单独采集';
}

/** 服务端在地址末尾追加端口，实际绑定可能与配置的动态端口不同。 */
export function PortNumber(Row: IngressRecord): string {
    return /:(\d+)$/.exec(Row.BoundAddress ?? Row.ConfiguredAddress)?.[1] ?? '';
}

/** 监听清单只有协议类型，没有配置身份。重复声明不重复计入同一个监听项。 */
export function ListenersByType(Rows: readonly IngressRecord[]) {
    return GroupListeners(PresentIngressRows(Rows));
}

/** 先标记运行态再筛选，避免把第二条 UDP 配置当作运行态首项。 */
export function GroupListeners(Rows: readonly IngressRuntimeRow[]) {
    const MapByType = new Map<string, IngressRuntimeRow[]>();
    for (const Row of Rows) {
        for (const Name of new Set(Row.Value.Protocols.map(Value => Value.toLowerCase()))) {
            if (!Name) continue;
            const Current = MapByType.get(Name);
            if (Current) Current.push(Row);
            else MapByType.set(Name, [Row]);
        }
    }
    return MapByType;
}

/** 最近的有效样本仅用于说明覆盖情况，不回填当前读数。 */
export function PortPeaks(Points: readonly Readonly<{ Time: number; Up: number | null; Down: number | null }>[]) {
    let Up: number | null = null;
    let Down: number | null = null;
    let Last: number | null = null;
    let Missing = false;
    for (const Point of Points) {
        if (Point.Up !== null) Up = Up === null ? Point.Up : Math.max(Up, Point.Up);
        if (Point.Down !== null) Down = Down === null ? Point.Down : Math.max(Down, Point.Down);
        if (Point.Up !== null || Point.Down !== null) Last = Point.Time;
        if (Point.Up === null || Point.Down === null) Missing = true;
    }
    return { Up, Down, Last, Missing };
}
