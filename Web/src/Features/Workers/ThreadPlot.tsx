/** @file 线程 CPU 趋势复用诊断抽屉的线程查询，不额外轮询。 */
import { useEffect, useRef, useState } from 'react';
import { TimeChart } from '../../Components/TimeChart';
import { FormatTime } from '../../Components/Ui';
import { AppendThreadSample, type ThreadSample, type ThreadSamples } from './ThreadSamples';

export function useThreadSamples(Scope: string | null, Received: number, Cpu: number | null) {
    const [History, SetHistory] = useState<ThreadSamples | null>(null);
    const LastReceived = useRef(0);
    useEffect(() => {
        if (!Scope || !Received) {
            LastReceived.current = 0;
            SetHistory(null);
            return;
        }
        // 实例信息先更新时，旧的线程响应不能用新身份再记一次。
        if (LastReceived.current === Received) return;
        LastReceived.current = Received;
        SetHistory(Previous => AppendThreadSample(Previous, Scope, { Time: Received, Cpu }));
    }, [Scope, Received, Cpu]);
    return History?.Scope === Scope ? History.Points : [];
}

const Percent = (Value: number) => `${Value.toLocaleString('zh-CN', { maximumFractionDigits: 2 })}%`;
const Series = [{
    Key: 'cpu', Label: '线程 CPU', Color: 'var(--work-channel)', Area: true,
    Value: (Point: ThreadSample) => Point.Cpu, Format: Percent,
}];

export function ThreadPlot({ Points, Demo }: Readonly<{ Points: readonly ThreadSample[]; Demo: boolean }>) {
    const Values = Points.flatMap(Point => Point.Cpu === null ? [] : [Point.Cpu]);
    return (
        <section className="thread-plot" aria-label="线程 CPU 采样">
            <header>
                <h3>最近一分钟</h3>
                <span>{Values.length} 个有效读数{Values.length > 0 && ` · 最高 ${Percent(Math.max(...Values))}`}</span>
            </header>
            {Values.length >= 2 ? (
                <div className="h-44">
                    <TimeChart Points={Points} Series={Series} MinimumAxisMax={100} AriaLabel="线程 CPU 占用，按快照接收时间排列"
                        FormatTime={Time => FormatTime(new Date(Time).toISOString())} FormatAxis={Percent} />
                </div>
            ) : (
                <p role="status">{!Values.length ? '尚无有效的线程 CPU 读数。'
                    : Demo ? '已记录一次演示读数，点「刷新快照」继续采样。'
                        : '等待下一次有效采样。'}</p>
            )}
            <p>仅保留当前线程诊断打开期间的快照，时间为本页接收时间。100% 对应一个逻辑核。</p>
        </section>
    );
}
