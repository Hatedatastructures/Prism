/** @brief 时间序列采样点须包含的时间坐标。 */
export type TimeSeriesPoint = Readonly<{ Time: number }>;

/** @brief 按时间选择最近的采样点；等距时保留左侧点，避免悬浮在缺口边缘跳动。 */
export function NearestTimeIndex(Times: readonly number[], Target: number): number {
    if (Times.length === 0) return -1;
    if (!Number.isFinite(Target)) return -1;
    if (Target <= (Times[0] ?? 0)) return 0;
    if (Target >= (Times[Times.length - 1] ?? 0)) return Times.length - 1;
    let Low = 0;
    let High = Times.length - 1;
    while (Low < High) {
        const Middle = Math.floor((Low + High) / 2);
        if ((Times[Middle] ?? 0) < Target) Low = Middle + 1;
        else High = Middle;
    }
    const Before = Low - 1;
    return Target - (Times[Before] ?? 0) > (Times[Low] ?? 0) - Target ? Low : Before;
}

/** @brief 按时间顺序切分有限值，缺测不连接、不补零。 */
export function FiniteTimeSegments<Point extends TimeSeriesPoint>(
    Points: readonly Point[],
    Value: (Point: Point) => number | null,
): readonly (readonly Point[])[] {
    const Segments: Point[][] = [];
    let Current: Point[] = [];
    for (const Point of Points) {
        const CurrentValue = Value(Point);
        if (CurrentValue !== null && Number.isFinite(CurrentValue)) {
            Current.push(Point);
        } else if (Current.length > 0) {
            Segments.push(Current);
            Current = [];
        }
    }
    if (Current.length > 0) Segments.push(Current);
    return Segments;
}

/** @brief 生成从零开始的整齐线性刻度，保证包含最大值。 */
export function LinearTicks(Max: number, TargetCount = 4): readonly number[] {
    const SafeMax = Number.isFinite(Max) && Max > 0 ? Max : 1;
    const RawStep = SafeMax / Math.max(1, TargetCount);
    const Magnitude = 10 ** Math.floor(Math.log10(RawStep));
    const Normalized = RawStep / Magnitude;
    const Step =
        (Normalized <= 1 ? 1 : Normalized <= 2 ? 2 : Normalized <= 2.5 ? 2.5 : Normalized <= 5 ? 5 : 10) *
        Magnitude;
    const Top = Math.ceil(SafeMax / Step) * Step;
    const Ticks: number[] = [];
    for (let Index = 0; Index * Step <= Top + Step * 0.001; Index += 1) Ticks.push(Index * Step);
    return Ticks;
}

/** @brief 数量轴使用等距整数刻度，低计数时不产生被舍入为同名的标签。 */
export function IntegerTicks(Max: number): readonly number[] {
    const SafeMax = Number.isFinite(Max) && Max > 0 ? Math.ceil(Max) : 1;
    const Step = Math.max(1, Math.ceil(LinearTicks(SafeMax)[1] ?? 1));
    return Array.from({ length: Math.ceil(SafeMax / Step) + 1 }, (_, Index) => Index * Step);
}

/** @brief 为实际采样选择轴标签，按绘图宽度换算的时间间距避开重叠。 */
export function TimeTickIndices(
    Times: readonly number[],
    TargetCount: number,
    MinimumGap: number,
): readonly number[] {
    if (Times.length === 0) return [];
    const Last = Times.length - 1;
    const Start = Times[0]!;
    const End = Times[Last]!;
    if (Last === 0 || End - Start < MinimumGap * 2) return [Last];

    // 两端的标签向图内对齐，中间标签居中。
    const EdgeGap = MinimumGap * 1.5;
    const Indices = [0];
    let Previous = Start;
    for (let Tick = 1; Tick < TargetCount - 1; Tick += 1) {
        const Target = Start + ((End - Start) * Tick) / (TargetCount - 1);
        const Index = NearestTimeIndex(Times, Target);
        const Time = Times[Index];
        const LeftGap = Indices.length === 1 ? EdgeGap : MinimumGap;
        if (Time === undefined || Time - Previous < LeftGap || End - Time < EdgeGap) continue;
        Indices.push(Index);
        Previous = Time;
    }
    Indices.push(Last);
    return Indices;
}
