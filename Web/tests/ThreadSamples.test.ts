import assert from 'node:assert/strict';
import test from 'node:test';
import { AppendThreadSample, type ThreadSamples } from '../src/Features/Workers/ThreadSamples.ts';

test('线程 CPU 序列保留零值和空点，重复响应不计为新读数', () => {
    const First = AppendThreadSample(null, 'a', { Time: 1000, Cpu: 0 });
    assert.equal(AppendThreadSample(First, 'a', { Time: 1000, Cpu: 7 }), First);
    const Gap = AppendThreadSample(First, 'a', { Time: 6000, Cpu: null });
    const After = AppendThreadSample(Gap, 'a', { Time: 11000, Cpu: 38.15 });
    assert.deepEqual(After.Points.map(Item => Item.Cpu), [0, null, 38.15]);
});

test('线程身份切换、时间回退或停采超过两轮后重新建立序列', () => {
    const First = AppendThreadSample(null, 'a', { Time: 5000, Cpu: 17 });
    for (const [Scope, Time] of [['b', 6000], ['a', 4999], ['a', 15001]] as const) {
        const Next = AppendThreadSample(First, Scope, { Time, Cpu: 34 });
        assert.deepEqual(Next, { Scope, Points: [{ Time, Cpu: 34 }] });
    }
    assert.equal(AppendThreadSample(First, 'a', { Time: 15000, Cpu: 17 }).Points.length, 2);
});

test('线程 CPU 仅保留最近一分钟，连续刷新有数量上限', () => {
    let Result: ThreadSamples | null = null;
    for (let Time = 0; Time <= 90000; Time += 5000) {
        Result = AppendThreadSample(Result, 'a', { Time, Cpu: 12 });
    }
    assert.equal(Result?.Points[0]?.Time, 30000);
    for (let Time = 90001; Time <= 90200; Time++) {
        Result = AppendThreadSample(Result, 'a', { Time, Cpu: 34 });
    }
    assert.equal(Result?.Points.length, 120);
    assert.equal(Result?.Points.at(-1)?.Time, 90200);
});
