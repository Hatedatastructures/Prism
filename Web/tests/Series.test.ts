import assert from 'node:assert/strict';
import test from 'node:test';
import { FiniteTimeSegments, IntegerTicks, TimeTickIndices } from '../src/Components/SeriesMath.ts';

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
