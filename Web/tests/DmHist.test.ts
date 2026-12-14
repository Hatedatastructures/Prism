import assert from 'node:assert/strict';
import test from 'node:test';
import { DemoHistory } from '../src/Services/DemoHist.ts';
import { HistoryChartPoints } from '../src/Api/Analysis.ts';

test('所有演示历史计数保持 UInt64 文本，账户/Worker/协议分析可转换', () => {
    for (const Scope of [
        'process',
        'worker',
        'account',
        'group',
        'ingress',
        'protocol_type',
        'protocol_instance',
    ] as const) {
        for (const Metric of ['traffic', 'recognition_admission', 'active'] as const) {
            const History = DemoHistory({
                Scope,
                Key: 'acct-northstar',
                Metric,
                From: '2026-10-16T00:00:00Z',
                To: '2026-10-16T00:15:00Z',
            });
            if (Metric === 'active') {
                assert.match(History.Coverage, /窗口有效载荷/);
                assert.ok(History.Items.every(Point => Point.Active === null));
            }
            if (Metric === 'recognition_admission') assert.match(History.Coverage, /延迟样本/);
            for (const Point of History.Items)
                for (const Field of [
                    'UpBytes',
                    'DownBytes',
                    'Active',
                    'P50Us',
                    'P95Us',
                    'P99Us',
                    'SampleCount',
                ] as const) {
                    assert.ok(Point[Field] === null || /^(0|[1-9]\d*)$/.test(Point[Field]));
                }
            assert.equal(
                HistoryChartPoints(History.Items, History.ResolutionMs).length,
                History.Items.length,
            );
        }
    }
});

test('演示协议在每个窗口独立变化，上下行分别加回进程字节数', () => {
    for (const Duration of [900_000, 3_600_000, 7 * 86_400_000]) {
        const End = Date.parse('2026-10-16T00:15:00Z');
        const History = (Key?: string) => DemoHistory({
            Scope: Key ? 'protocol_type' : 'process', Key: Key ?? '', Metric: 'traffic',
            From: new Date(End - Duration).toISOString(), To: new Date(End).toISOString(), MaxPoints: 180,
        }, End).Items;
        const Total = History();
        const Groups = ['2', '3', '4', '5'].map(Key => History(Key));
        assert.deepEqual(Groups[2], History('vless'));
        for (const Direction of ['UpBytes', 'DownBytes'] as const) {
            for (const [Index, Point] of Total.entries()) {
                const Parts = Groups.map(Items => Number(Items[Index]![Direction]));
                assert.ok(Parts.every(Size => Number.isSafeInteger(Size) && Size >= 0));
                assert.equal(Parts.reduce((Sum, Size) => Sum + Size, 0), Number(Point[Direction]));
            }
            for (const Items of Groups) {
                const Shares = Items.map((Point, Index) => Number(Point[Direction]) / Number(Total[Index]![Direction]));
                assert.ok(Math.max(...Shares) - Math.min(...Shares) > .01);
            }
        }
    }
});
