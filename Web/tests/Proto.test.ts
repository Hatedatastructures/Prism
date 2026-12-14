import assert from 'node:assert/strict';
import test from 'node:test';
import type { ProtocolRecord } from '../src/Services/DataSource.ts';
import { ProtocolActivity, ProtocolVolumes, SummarizeProtocols } from '../src/Features/Protocols/ProtoInfo.ts';

test('连接摘要保留零值，重复配置按类型展示一次，冲突计数可识别', () => {
    const Activity = ProtocolActivity([
        Row('a', 'vless', '0'), Row('b', 'VLESS', '0'),
        Row('c', 'trojan', '5'), Row('d', 'trojan', '2'),
    ]);
    assert.equal(Activity.length, 2);
    assert.equal(Activity[0]?.Count, 0n);
    assert.equal(Activity[0]?.Conflict, false);
    assert.equal(Activity[1]?.Conflict, true);
});

function Row(
    Id: string,
    Name: string,
    ActiveSessions: string | null,
    Kind?: 'type' | 'instance',
): ProtocolRecord {
    return {
        Id,
        Name,
        ActiveSessions,
        Kind,
        ConfiguredBindings: '1',
        Traffic: null,
        Latency: null,
        Coverage: '',
    };
}

test('同类型的多条配置只累计一次，缺测类型明确标为部分统计', () => {
    assert.deepEqual(
        SummarizeProtocols([Row('a', 'vless', '7'), Row('b', 'VLESS', '7'), Row('c', 'tuic', null)], false),
        { Types: 2, Active: '7', Partial: true },
    );
});

test('同类型计数冲突时不展示可能错误的总数', () => {
    assert.equal(SummarizeProtocols([Row('a', 'vless', '7'), Row('b', 'vless', '8')], false).Active, null);
});

test('显式实例不加入类型统计，分页中说明统计未完整', () => {
    assert.deepEqual(
        SummarizeProtocols([Row('a', 'vless', '0', 'type'), Row('b', 'vless', '5', 'instance')], true),
        { Types: 1, Active: '0', Partial: true },
    );
    assert.deepEqual(SummarizeProtocols([Row('b', 'vless', '5', 'instance')], false), {
        Types: 0,
        Active: null,
        Partial: true,
    });
});

function WithBytes(Id: string, Name: string, Up: string, Down: string, Kind?: 'type' | 'instance'): ProtocolRecord {
    return { ...Row(Id, Name, '0', Kind), Traffic: { Up, Down, Errors: '0', Events: '0' } };
}

test('同类型共享的流量只计一次，累加到安全整数以外仍然精确', () => {
    const High = '18446744073709551615';
    const Result = ProtocolVolumes([
        WithBytes('one', 'vless', High, '1'), WithBytes('two', 'VLESS', High, '1'),
        WithBytes('three', 'tuic', '1', '2'), WithBytes('idle', 'trojan', '0', '0'),
    ], false);
    assert.equal(Result.Total, 18446744073709551619n);
    assert.equal(Result.Partial, false);
    assert.deepEqual(Result.Visible.map(Part => Part.Bytes), [18446744073709551616n, 3n, 0n]);
});

test('同名配置上行和下行互相冲突时排除该类型，缺测不能补零', () => {
    const One = WithBytes('a', 'tuic', '40', '2');
    const Conflict = WithBytes('b', 'tuic', '2', '40');
    const Absent = Row('unknown', 'vless', null);
    const Idle = WithBytes('idle', 'trojan', '0', '0');
    const Result = ProtocolVolumes([One, Conflict, Absent, Idle], false);
    assert.equal(Result.Total, 0n);
    assert.equal(Result.Partial, true);
    assert.deepEqual(Result.Visible.map(Part => Part.Key), ['trojan']);
    assert.equal(ProtocolVolumes([Absent, One, Conflict], false).Total, null);
    assert.equal(ProtocolVolumes([Absent, WithBytes('x', 'VLESS', '0', '0')], false).Total, null);
    assert.equal(ProtocolVolumes([One, { ...One, Id: 'a2', Traffic: null }], false).Total, null);
});

test('显式类型和配置实例分开，更多类型合并到其他后可核对合计', () => {
    const Rows = Array.from({ length: 7 }, (_, N) => WithBytes(String(N), 'p' + N, '1', String(N), 'type'));
    const Instance = WithBytes('east', 'p0', '100', '200', 'instance');
    const Result = ProtocolVolumes([Instance, ...Rows], false);
    assert.equal(Result.Total, 28n);
    assert.equal(Result.Partial, false);
    assert.deepEqual(Result.Visible.map(Part => [Part.Name, Part.Bytes]), [
        ['p6', 7n], ['p5', 6n], ['p4', 5n], ['p3', 4n], ['其他', 6n],
    ]);
    assert.deepEqual(Result.Visible.at(-1)?.Keys, ['p0', 'p1', 'p2']);
    assert.deepEqual(Result.Visible[0]?.Keys, ['p6']);
    assert.equal(ProtocolVolumes([Instance], false).Total, null);
    assert.equal(ProtocolVolumes([Instance], false).Partial, true);
    assert.equal(ProtocolVolumes(Rows, true).Partial, true);
});
