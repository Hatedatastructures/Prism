import assert from 'node:assert/strict';
import test from 'node:test';
import { DemoSource } from '../src/Services/DemoSource.ts';
import {
    BuildSnapshotTrafficSeries, Increase, PerSecond, Proportion, RecentActivity,
} from '../src/Features/Overview/Activity.ts';
import {
    AppendWorkerFrame, DispatchIssues, HighestQueue, PreviewWorkers, ReadMonitorSample, WindowReadings, WorkerReadings,
} from '../src/Features/Overview/Monitor.ts';
import type { WorkerFrame } from '../src/Features/Overview/Monitor.ts';
import type { WorkerRecord } from '../src/Services/DataSource.ts';

const Source = new DemoSource();
const Snapshot = await Source.GetOverview();
const Identity = await Source.GetBootstrap();
const Page = await Source.GetWorkers({ Cursor: '0', Limit: 50 });

function Point(Time: number, Events: string | number, Errors: string | number = 0) {
    return { Time: new Date(Time).toISOString(), Traffic: { Up: 0, Down: 0, Events, Errors } };
}
function Sample(...History: ReturnType<typeof Point>[]) {
    return { ...Snapshot, SampleIntervalMs: 1000, SampledAt: History.at(-1)!.Time, History };
}

test('快照活动会话为零也能看到期间完成的传输和错误', () => {
    const Data = Sample(Point(0, 1312, 2), Point(1000, 1510, 4), Point(2100, 1732, 5));
    const Empty = { ...Data, Counts: { ...Snapshot.Counts, TcpSessions: 0 } };
    const Window = RecentActivity(Empty);
    assert.deepEqual(Window, { Completed: 420n, Errors: 3n, DurationMs: 2100, End: 2100 });
    assert.equal(PerSecond(Window!.Completed, Window!.DurationMs), '200');
    assert.equal(Proportion(Window!.Errors, Window!.Completed), '0.71%');
});

test('仅使用最后 60 秒内的连续整段采样，不跨越回退、缺口和非法计数', () => {
    const Series = Array.from({ length: 101 }, (_, Index) => Point(Index * 1000, Index * 9, Index));
    assert.deepEqual(RecentActivity(Sample(...Series)),
        { Completed: 540n, Errors: 60n, DurationMs: 60_000, End: 100_000 });
    for (const Invalid of [
        Point(1000, 20), Point(2000, 0), Point(3000, 0), Point(-1000, 0),
        Point(1000, 0, 3), Point(1000, 'invalid'), Point(1000, -2), Point(1000, 9, 0),
    ]) {
        const Data = Sample(Point(0, 0), Invalid, Point(2000, 10, 2), Point(3000, 12, 3));
        assert.deepEqual(RecentActivity(Data), { Completed: 2n, Errors: 1n, DurationMs: 1000, End: 3000 });
    }
});

test('缺少统计、新鲜样本不足或时间倒序时不显示伪零值', () => {
    const Data = Sample(Point(0, 0), Point(1000, 1));
    assert.equal(RecentActivity(Sample(Point(0, 1))), null);
    assert.equal(RecentActivity({ ...Data, Traffic: { ...Data.Traffic, Available: false } }), null);
    assert.equal(RecentActivity({ ...Data, SampleIntervalMs: 0 }), null);
    assert.equal(RecentActivity({ ...Data, SampledAt: new Date(3001).toISOString() }), null);
    assert.equal(RecentActivity({ ...Data, SampledAt: new Date(900).toISOString() }), null);
    assert.equal(RecentActivity(Sample(Point(1000, 1), Point(1000, 2))), null);
    assert.equal(RecentActivity(Sample(Point(1000, 1), Point(1100, 2, 2))), null);
    assert.equal(RecentActivity(Sample(Point(0, 7), Point(1000, 7)))?.Completed, 0n);
    assert.equal(Proportion(0n, 0n), '—');
    assert.equal(Proportion(0n, 1n), '0%');
    assert.equal(Proportion(1n, 100000n), '<0.01%');
    assert.equal(Proportion(99999n, 100000n), '>99.99%');
});

test('超过安全整数的累计量先求差，无法精确读取的数值标为不可用', () => {
    assert.equal(Increase('18446744073709551614', '18446744073709551615'), 1n);
    assert.equal(Increase(1, 0), null);
    assert.equal(Increase(1, Number.MAX_SAFE_INTEGER + 1), null);
    assert.equal(Increase('', '2'), null);
    assert.equal(Increase('0x10', '24'), null);
});

function Frame(Items: readonly WorkerRecord[], Time = 5000): WorkerFrame {
    return { Page: { ...Page, Items }, Identity, ReceivedAt: Time };
}
const One = Page.Items[0]!;
const Two = Page.Items[1]!;
const Overview = { Process: Snapshot.Process, Counts: { ...Snapshot.Counts, WorkersTotal: '2' } };
const Start = Frame([One, Two], 0);

test('按完整线程身份求差，分开统计遇满和其他派发拒绝', () => {
    const Current = Frame([
        { ...Two, DispatchAccepted: Number(Two.DispatchAccepted) + 3,
            Traffic: { Up: Number(Two.Traffic!.Up) + 10, Down: Number(Two.Traffic!.Down) + 20 } },
        { ...One, DispatchFull: 7, DispatchClosed: 5, DispatchUnavailable: 2,
            DispatchGenerationRejected: 2, Traffic: { Up: One.Traffic!.Up, Down: Number(One.Traffic!.Down) + 70 } },
    ]);
    const Result = WorkerReadings(Current, Start, Overview)!;
    assert.equal(Result.Elapsed, 5000);
    assert.equal(Result.Total, 100n);
    assert.equal(Result.Rows[0]!.Accepted, 3n);
    assert.equal(Result.Rows[0]!.Bytes, 30n);
    assert.equal(Result.Rows[1]!.Full, 7n);
    assert.equal(Result.Rows[1]!.Rejected, 5n);
    assert.equal(Result.Rows[1]!.Bytes, 70n);
    assert.equal(Result.Rows[1]!.Failed, 0n);
});

test('刷新过快、暂停过久或实例、代次及线程集合变化后重建基线', () => {
    const Next = Frame([One, Two]);
    for (const Previous of [
        { ...Start, Identity: { ...Identity, Incarnation: 'different' } },
        { ...Start, Identity: { ...Identity, InstanceKey: 'different' } },
        Frame([{ ...One, GenerationId: 'old' }, Two], 0),
        Frame([One], 0), Frame([One, Two], 4900), Frame([One, Two], -10001), Next,
    ]) {
        const Result = WorkerReadings(Next, Previous, Overview)!;
        assert.equal(Result.Elapsed, null);
        assert.equal(Result.Rows[0]!.Accepted, BigInt(One.DispatchAccepted));
    }
    assert.equal(WorkerReadings(Frame([One, One]), Start, Overview), null);
    assert.equal(WorkerReadings(Frame([{ ...One, ProcessId: 'old' }, Two]), Start, Overview), null);
    assert.equal(WorkerReadings(Frame([{ ...One, GenerationId: 'old' }, Two]), Start, Overview), null);
});

test('部分清单、缺测、计数回退不算全体线程流量占比，真实零流量可辨认', () => {
    const Complete = Frame([One, Two]);
    for (const Next of [
        { ...Complete, Page: { ...Complete.Page, HasMore: true } },
        Frame([One]), Frame([One, { ...Two, Traffic: null }]),
        Frame([One, { ...Two, Traffic: { Up: 1, Down: 3 } }]),
    ]) assert.equal(WorkerReadings(Next, Start, Overview)!.Total, null);
    assert.equal(WorkerReadings(Complete, Start, Overview)!.Total, 0n);
    assert.equal(WorkerReadings(Frame([{ ...One, DispatchFull: 1 }, Two]), Frame([
        { ...One, DispatchFull: 2 }, Two,
    ], 0), Overview)!.Rows[0]!.Full, null);
});

test('最满队列按使用率比较，零容量不参与', () => {
    assert.equal(HighestQueue([One, { ...Two, QueueCapacity: 20 }])?.Id, Two.Id);
    assert.equal(HighestQueue([{ ...One, QueueCapacity: 0 }]), null);
    assert.equal(HighestQueue([]), null);
});

test('概览不会只看前六个编号，末尾线程积压、遇满或流量最高时可直接定位', () => {
    const Rows = Array.from({ length: 16 }, (_, Index) => ({
        Worker: { ...One, Id: String(Index), QueueDepth: Index === 15 ? 512 : 1 },
        Accepted: 0n, Full: Index === 13 ? 1n : 0n, Failed: 0n, Rejected: 0n, Lost: 0n,
        Bytes: Index === 11 ? 10000n : 100n,
    }));
    const Ids = PreviewWorkers(Rows, 6, '9').map(Row => Row.Worker.Id);
    assert.deepEqual(Ids, ['0', '1', '9', '11', '13', '15']);
});

test('队列已恢复仍保留近期遇满，超过连续窗口后自然退出统计', () => {
    let History: readonly WorkerFrame[] = [Start];
    const Cleared = { ...One, DispatchFull: 22, QueueDepth: 0 };
    for (let Index = 1; Index <= 12; ++Index) {
        History = AppendWorkerFrame(History, Frame([Cleared, Two], Index * 5000), Overview);
    }
    const Result = WindowReadings(History, Overview);
    assert.equal(Result!.Rows[0]!.Worker.QueueDepth, 0);
    assert.deepEqual(DispatchIssues(Result), { Full: 22n, Rejected: 0n, Failed: 0n, Elapsed: 60_000 });
    History = AppendWorkerFrame(History, Frame([Cleared, Two], 65_000), Overview);
    assert.equal(DispatchIssues(WindowReadings(History, Overview))!.Full, 0n);
    assert.equal(History.length, 13);
    assert.equal(AppendWorkerFrame(History, Frame([Cleared, Two], 90_000), Overview).length, 1);
    assert.equal(AppendWorkerFrame(History, Frame([One, Two], 70_000), Overview).length, 1);
    assert.deepEqual(AppendWorkerFrame(History, null, Overview), []);
    assert.equal(DispatchIssues(WorkerReadings(Frame([One]), Frame([One], 0), Overview)), null);
});

test('采样前后核对实例，线程和资源接口可以独立失败', async () => {
    let Count = 0;
    const Read = {
        GetBootstrap: async () => Identity,
        GetOverview: async () => Snapshot,
        GetWorkers: async () => Page,
    };
    const NoWorkers = await ReadMonitorSample({ ...Read, GetWorkers: async () => { throw new Error('workers'); } });
    assert.equal(NoWorkers.WorkerError?.message, 'workers');
    assert.equal(NoWorkers.Resource.Data, Snapshot);
    const NoOverview = await ReadMonitorSample({ ...Read, GetOverview: async () => { throw new Error('overview'); } });
    assert.equal(NoOverview.Resource.Error?.message, 'overview');
    assert.equal(NoOverview.Frame?.Page, Page);
    await assert.rejects(ReadMonitorSample({
        ...Read, GetBootstrap: async () => ({ ...Identity, Incarnation: String(Count++) }),
    }), /实例已变化/);
});

test('快照流量回退曲线超过两倍采样间隔时插入空断点，不跨长缺口连线', () => {
    const Make = (Seconds: number, Bytes: number) => ({
        Time: new Date(Seconds * 1000).toISOString(),
        Traffic: { Up: Bytes, Down: Bytes * 2, Events: 0, Errors: 0 },
    });
    const Samples = [Make(0, 0), Make(1, 10), Make(11, 110), Make(12, 120)];
    const WithGap = BuildSnapshotTrafficSeries(Samples, 2000);
    assert.equal(WithGap.length, 3);
    assert.equal(WithGap[0]!.Up, 10);
    assert.equal(WithGap[0]!.Down, 20);
    assert.equal(WithGap[1]!.Up, null);
    assert.equal(WithGap[1]!.Down, null);
    assert.equal(WithGap[2]!.Up, 10);
    assert.equal(WithGap[2]!.Down, 20);
});
