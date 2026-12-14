/** @file 同一批历史数据沿时间对照，不改变累计量、快照或查询范围。 */
import { useMemo, useState } from 'react';
import { Clock3, RotateCcw } from 'lucide-react';
import { HistoryTimeLabels, NearestTimeIndex, SampleIndex } from '../../Components/SeriesMath';
import type { HistoryReading } from '../HistPanel';
import type { WindowBatch } from '../WindowBatch';

function Track(Reading: HistoryReading) {
    const Times = Reading.Data.map(Point => Point.Time);
    const Snapshot = Reading.Value;
    return {
        Times,
        At(Time: number | null) {
            if (!Snapshot || Reading.Error) return undefined;
            if (Time === null) return Reading.Data.at(-1);
            const Index = SampleIndex(Times, Time, Number(Snapshot.ResolutionMs), Snapshot.Gaps);
            return Index === null ? undefined : Reading.Data[Index];
        },
    };
}

function Tracks(Rows: WindowBatch['Rows']) {
    const Timeline = new Set<number>();
    const Series = Array.from(Rows, ([Id, Row]) => {
        const Traffic = Track(Row.Traffic);
        const Delay = Track(Row.Delay);
        for (const Time of Traffic.Times) Timeline.add(Time);
        for (const Time of Delay.Times) Timeline.add(Time);
        return { Id, Traffic, Delay };
    });
    return { Times: [...Timeline].sort((A, B) => A - B), Series };
}

function SamplesAt(Series: ReturnType<typeof Tracks>['Series'], Time: number | null) {
    return new Map(Series.map(({ Id, Traffic, Delay }) =>
        [Id, { Rates: Traffic.At(Time), Latency: Delay.At(Time) }] as const));
}

/** 手动选择用绝对时间保存。滚动窗口更新时保持原时刻，换范围或采样移出窗口后回到最新。 */
export function useProtocolCursor(History: WindowBatch) {
    const [Hover, SetHover] = useState<{ Rows: WindowBatch['Rows']; Time: number } | null>(null);
    const [Pin, SetPin] = useState<{ Key: string; Time: number } | null>(null);
    const { Times, Series } = useMemo(() => Tracks(History.Rows), [History.Rows]);
    const [Start, End] = History.Domain;
    const Fixed = Pin && Pin.Key === History.RangeKey && Pin.Time >= Start && Pin.Time <= End && Times.length > 1
        ? Pin.Time : null;
    // 指针移过曲线时仅预览读数，不让正在对照的行随速率和延迟重新排序。
    const Time = Fixed ?? (Hover?.Rows === History.Rows ? Hover.Time : null);
    const Ranking = useMemo(() => SamplesAt(Series, Fixed), [Series, Fixed]);
    const Samples = useMemo(() => Time === Fixed ? Ranking : SamplesAt(Series, Time), [Ranking, Series, Time, Fixed]);
    function Preview(Fraction: number | null) {
        if (Fraction === null) { SetHover(null); return; }
        if (Fixed !== null || Times.length < 2) return;
        const Next = Times[NearestTimeIndex(Times, Start + Fraction * (End - Start))];
        if (Next !== undefined && Next !== Time) SetHover({ Rows: History.Rows, Time: Next });
    }
    // 预留完整时间的宽度。跨日预览时工具栏不能换行把曲线移出指针。
    const Reading = Times.length > 1 ? HistoryTimeLabels([{ Time: Start }, { Time: End }]).FormatTime(Time ?? Start) : '';
    const Stamp = Time === null ? '最新窗口' : Reading;
    const Clear = () => { SetPin(null); SetHover(null); };
    const Control = Times.length > 1 && (
        <div className="protocol-cursor" data-reading={Time !== null} role="group" aria-label="协议窗口对照">
            <Clock3 size={15} aria-hidden="true" />
            <span data-measure={Reading}>{Stamp}</span>
            <input className="prism-sample-slider" type="range" min={0} max={Times.length - 1}
                aria-label="对照采样时刻" aria-valuetext={Stamp}
                value={Time === null ? Times.length - 1 : NearestTimeIndex(Times, Time)}
                onKeyDown={Event => { if (Event.key === 'Escape') Clear(); }}
                onChange={Event => {
                    SetHover(null);
                    const Index = Event.currentTarget.valueAsNumber;
                    SetPin(Index === Times.length - 1 ? null : { Key: History.RangeKey, Time: Times[Index]! });
                }} />
            <button type="button" aria-label="回到最新窗口" title="回到最新窗口" aria-disabled={Fixed === null}
                onClick={Clear}><RotateCcw size={14} aria-hidden="true" /></button>
        </div>
    );
    const Fraction = Time === null || End <= Start ? null : (Time - Start) / (End - Start);
    return { Control, Fraction, Samples, Ranking, Preview };
}

export type ProtocolCursor = ReturnType<typeof useProtocolCursor>;
