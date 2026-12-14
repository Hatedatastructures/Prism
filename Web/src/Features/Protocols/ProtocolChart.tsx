/** @file 在所有协议间共享时间和速率刻度，用线型和采样点区分两个方向。 */
import { memo, useId, useMemo } from 'react';
import { FiniteTimeSegments, HistoryTimeLabels } from '../../Components/SeriesMath';
import type { HistoryReading } from '../HistPanel';
import type { WindowBatch } from '../WindowBatch';
import type { ProtocolCursor } from './ProtocolCursor';

const Width = 152, Height = 44, Padding = 2;
const PlotWidth = Width - 2 * Padding;
const PlotX = (Fraction: number) => Padding + Fraction * PlotWidth;
const PlotY = (Value: number, Scale: WindowBatch['Scale']) =>
    41 - Value / Math.max(1, Scale.Down, Scale.Up) * 38;

/** 两个方向使用共同的时间与高度，原始数据存在空点时分段绘制。 */
const RatePreview = memo(function RatePreview({ Value, Domain, Scale }: Readonly<{
    Value: HistoryReading;
    Domain: WindowBatch['Domain'];
    Scale: WindowBatch['Scale'];
}>) {
    const Id = useId().replace(/:/g, '');
    const [Start, End] = Domain;
    return (
        <svg aria-hidden="true" viewBox={`0 0 ${Width} ${Height}`} preserveAspectRatio="none" className="protocol-spark">
            <defs>
                <linearGradient id={Id} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0" stopColor="currentColor" stopOpacity=".24" />
                    <stop offset="1" stopColor="currentColor" stopOpacity=".025" />
                </linearGradient>
            </defs>
            <path d="M2,4H150 M2,22H150 M2,41H150" stroke="var(--line-strong)" strokeWidth=".8"
                strokeDasharray="2 5" vectorEffect="non-scaling-stroke" />
            {(['Down', 'Up'] as const).map(Direction => (
                <g key={Direction} className={Direction === 'Down' ? 'is-down' : 'is-up'}>
                    {FiniteTimeSegments(Value.Data, Point => Point[Direction]).map((Segment, Index) => {
                        const Points = Segment.map(Point => ({
                            X: Start === End ? Width / 2 : PlotX((Point.Time - Start) / (End - Start)),
                            Y: PlotY(Point[Direction]!, Scale),
                        }));
                        const Path = 'M' + Points.map(Point => `${Point.X.toFixed(2)},${Point.Y.toFixed(2)}`).join('L');
                        const Last = Points.at(-1)!;
                        return <g key={Index}>
                            {Direction === 'Down' && <path fill={`url(#${Id})`} d={`${Path} L${Last.X} 44 L${Points[0]!.X} 44 Z`} />}
                            <path d={Path} fill="none" stroke="currentColor" vectorEffect="non-scaling-stroke"
                                strokeWidth={Direction === 'Down' ? 2 : 1.45} strokeLinejoin="round" strokeLinecap="round"
                                strokeDasharray={Direction === 'Up' ? '4 3' : undefined} />
                            {Points.length === 1 && <circle cx={Last.X} cy={Last.Y} r={1.4} fill="currentColor" />}
                        </g>;
                    })}
                </g>
            ))}
        </svg>
    );
});

/** 指针、键盘读数和折线共用坐标。只有存在对应方向样本时才画圆点。 */
export function ProtocolChart({ History, Cursor, Traffic, Rates }: Readonly<{
    History: WindowBatch;
    Cursor: ProtocolCursor;
    Traffic: HistoryReading | undefined;
    Rates: HistoryReading['Data'][number] | undefined;
}>) {
    const [Start, End] = History.Domain;
    const HasRates = useMemo(() => Traffic && !Traffic.Error &&
        Traffic.Data.some(Item => Item.Down !== null || Item.Up !== null), [Traffic]);
    const Times = useMemo(() => {
        if (!HasRates || Start >= End) return [];
        const Label = HistoryTimeLabels([{ Time: Start }, { Time: End }]).FormatAxisTime;
        const Ticks = [0, .25, .5, .75, 1].map(Part => Label(Start + Part * (End - Start)));
        return new Set(Ticks).size === Ticks.length ? Ticks : [Label(Start), Label(End)];
    }, [HasRates, Start, End]);
    if (!Traffic || !HasRates) return <div className="protocol-preview">
        <span className="protocol-no-rate">{History.Pending && !History.Invalid ? '读取中' : '—'}</span>
    </div>;
    return (
        <div className="protocol-preview">
            <div className="protocol-plot"
                onPointerMove={Event => {
                    if (!Times.length || Event.pointerType !== 'mouse' || Event.buttons) return;
                    const Box = Event.currentTarget.getBoundingClientRect();
                    Cursor.Preview(((Event.clientX - Box.left) / Box.width * Width - Padding) / PlotWidth);
                }}
                onPointerCancel={() => Cursor.Preview(null)} onPointerLeave={() => Cursor.Preview(null)}>
                <RatePreview Value={Traffic} Domain={History.Domain} Scale={History.Scale} />
                {Times.length > 0 && Cursor.Fraction !== null && (
                    <i aria-hidden="true" style={{ left: `${PlotX(Cursor.Fraction) / Width * 100}%` }} />
                )}
                {Times.length > 0 && Cursor.Fraction !== null && Rates && (['Down', 'Up'] as const).map(Direction =>
                    Rates[Direction] !== null && <span key={Direction} data-direction={Direction} aria-hidden="true" style={{
                        left: `${PlotX((Rates.Time - Start) / (End - Start)) / Width * 100}%`,
                        top: `${PlotY(Rates[Direction]!, History.Scale) / Height * 100}%`,
                    }} />)}
            </div>
            {Times.length > 0 && <div className="protocol-time" aria-hidden="true">
                {Times.map((Label, Index) => <span key={Index}>{Label}</span>)}
            </div>}
        </div>
    );
}
