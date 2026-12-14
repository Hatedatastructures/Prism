import assert from 'node:assert/strict';
import test from 'node:test';
import { FiniteTimeSegments, HistoryTimeLabels, IntegerTicks, SampleIndex, TimeTickIndices } from '../src/Components/SeriesMath.ts';

test('跨协议对照时只匹配同一窗口的读数，缺口和窗口边界不借相邻样本', () => {
    const Times = [1000, 2000, 4000];
    const Gap = [{ From: new Date(2001).toISOString(), To: new Date(3800).toISOString() }];
    assert.equal(SampleIndex(Times, 1000, 0, Gap), 0);
    assert.equal(SampleIndex(Times, 1499, 1000, Gap), 0);
    assert.equal(SampleIndex(Times, 1500, 1000, Gap), null);
    assert.equal(SampleIndex(Times, 1501, 1000, Gap), 1);
    assert.equal(SampleIndex(Times, 2001, 1000, Gap), null);
    assert.equal(SampleIndex(Times, 3799, 1000, Gap), null);
    assert.equal(SampleIndex(Times, 3800, 1000, Gap), 2);
    assert.equal(SampleIndex([], 1000, 1000, []), null);
    assert.equal(SampleIndex(Times, Number.NaN, 1000, []), null);
});

test('count axes retain zero and low peaks without duplicate labels', () => {
    assert.deepEqual(IntegerTicks(0), [0, 1]);
    assert.deepEqual(IntegerTicks(1), [0, 1]);
    assert.deepEqual(IntegerTicks(2), [0, 1, 2]);
});

test('count axes keep whole-number spacing and include their peak', () => {
    for (const Peak of [3, 7, 9, 27, 249, 2_486, 1_000_000]) {
        const Ticks = IntegerTicks(Peak);
        assert.equal(Ticks[0], 0);
        assert.ok(Ticks.at(-1)! >= Peak);
        assert.ok(Ticks.length <= 6);
        assert.equal(new Set(Ticks).size, Ticks.length);
        assert.ok(Ticks.every(Number.isInteger));
        assert.ok(Ticks.slice(1).every((Value, Index) => Value - Ticks[Index]! === Ticks[1]));
    }
});

test('time labels fit when manual refresh puts samples close to either end', () => {
    const Times = [0, 200, 2_500, 4_800, 5_000];
    assert.deepEqual(TimeTickIndices(Times, 5, 700), [0, 2, 4]);
    assert.deepEqual(TimeTickIndices([0, 200, 5_000], 5, 700), [0, 2]);
    assert.deepEqual(TimeTickIndices(Times, 2, 2_600), [4]);
    assert.deepEqual(TimeTickIndices([], 5, 700), []);
});

test('跨日历史图的相同时刻使用不同日期，悬浮读数保留年月日和秒', () => {
    const Times = [
        new Date(2026, 11, 15, 10, 35, 27).getTime(),
        new Date(2026, 11, 30, 10, 35, 27).getTime(),
        new Date(2027, 0, 14, 10, 35, 27).getTime(),
    ];
    const Labels = HistoryTimeLabels(Times.map(Time => ({ Time })));
    assert.deepEqual(Times.map(Labels.FormatAxisTime), ['12/15', '12/30', '01/14']);
    assert.equal(Labels.FormatTime(Times[2]!), '2027/01/14 10:35:27');
});

test('历史短窗口保留秒或分，自定义跨日区间能区分同名时刻', () => {
    const Time = new Date(2026, 3, 8, 14, 20, 9).getTime();
    const Window = (Ms: number) => HistoryTimeLabels([{ Time }, { Time: Time + Ms }]);
    assert.equal(Window(45_000).FormatAxisTime(Time), '14:20:09');
    assert.equal(Window(900_000).FormatAxisTime(Time), '14:20');
    const Days = Window(172_800_000);
    assert.equal(Days.FormatAxisTime(Time), '04/08 14:20');
    assert.equal(Days.FormatAxisTime(Time + 86_400_000), '04/09 14:20');
});

test('traffic lines and areas split at unavailable samples', () => {
    const Points = [8, 6, null, 4, 8].map((Rate, Index) => ({ Time: Index * 2, Rate }));
    assert.deepEqual(FiniteTimeSegments(Points, Point => Point.Rate), [Points.slice(0, 2), Points.slice(3)]);
});

test('traffic segments preserve genuine zero values and isolated readings', () => {
    const Points = [
        { Time: 0, Rate: 0 },
        { Time: 2, Rate: 0 },
        { Time: 3, Rate: null },
        { Time: 5, Rate: 5 },
    ];
    assert.deepEqual(FiniteTimeSegments(Points, Point => Point.Rate), [Points.slice(0, 2), Points.slice(3)]);
});
