/** @file 平铺读数需要区分真实零值、缺测、同类型共享计数和代次。 */
import assert from 'node:assert/strict';
import test from 'node:test';
import { AccountLimits, AccountPortion } from '../src/Features/Accounts/AcctFacts.ts';
import { GroupListeners, ListenersByType, PortNumber, PortPeaks, PresentIngressRows } from '../src/Features/Ingresses/IngressFmt.ts';
import { ProtocolReadings } from '../src/Features/Protocols/ProtoInfo.ts';
import type { AccountRecord, IngressRecord, ProtocolRecord } from '../src/Services/DataSource.ts';

const Account: AccountRecord = {
    Id: 'a', GenerationId: '7', Label: 'east', Revoked: false, ActiveSessions: '3',
    Traffic: { Up: '9007199254740993', Down: '5' },
};
const Peer: AccountRecord = {
    ...Account, Id: 'b', Label: 'west', ActiveSessions: '0', Revoked: true, Traffic: { Up: 4, Down: 0 },
};

test('账户占比只比较同代目录，保留已撤销账户的累计量与精确大整数', () => {
    const Rows = [Account, Peer, { ...Account, GenerationId: '8', ActiveSessions: 20 }];
    assert.deepEqual(AccountPortion(Rows, Account), {
        Count: 2, Roots: 3n, Totals: { Up: 9007199254740997n, Down: 5n },
    });
    assert.deepEqual(AccountPortion([Account, { ...Peer, Traffic: null }], Account), {
        Count: 2, Roots: 3n, Totals: null,
    });
    assert.equal(AccountPortion([Account, Peer, { ...Peer }], Peer), null);
    assert.equal(AccountPortion([Account, { ...Peer, GenerationId: '8' }], Account), null);
    assert.equal(AccountPortion([Account, Peer], { ...Peer, Id: 'unlisted' }), null);
});

test('账户限制只展示有约定的字段和精确的无符号整数，保留零和未限制', () => {
    assert.deepEqual(AccountLimits(undefined), []);
    assert.deepEqual(AccountLimits({
        max_connections: '18446744073709551615', max_streams: null, upload_bytes_per_second: 0,
        download_bytes_per_second: '18446744073709551616', unrecognized: '200',
    }).map(Entry => [Entry.Field, Entry.Value]), [
        ['max_connections', '18446744073709551615'], ['max_streams', null], ['upload_bytes_per_second', '0'],
    ]);
    for (const Raw of [-1, 1.1, NaN, Infinity, false, [], {}, Number.MAX_SAFE_INTEGER + 1, '01', '', '2e5', '0x20']) {
        assert.deepEqual(AccountLimits({ max_connections: Raw }), []);
    }
});

const Ingress: IngressRecord = {
    Id: 'v6', Transport: 'udp', ConfiguredAddress: '[::1]:0', BoundAddress: '[::1]:1443',
    Ready: true, ActiveConnections: null, Carriers: ['udp'], Protocols: ['VLESS', 'vless'],
};

test('端口跟随实际绑定，按类型筛选仍保留第二个非独立观测的 UDP 监听项', () => {
    const Rows = [Ingress, { ...Ingress, Id: 'other', BoundAddress: null, Protocols: ['socks5', 'vless'] }];
    assert.equal(PortNumber(Ingress), '1443');
    assert.equal(PortNumber(Rows[1]!), '0');
    assert.equal(PortNumber({ ...Ingress, BoundAddress: null, ConfiguredAddress: 'local' }), '');
    const ByType = ListenersByType(Rows);
    assert.deepEqual(ByType.get('vless')?.map(Row => Row.Value.Id), ['v6', 'other']);
    assert.equal(ByType.get('socks5')?.[0]?.HasRuntimeState, false);
    const Filtered = GroupListeners(PresentIngressRows(Rows).slice(1));
    assert.equal(Filtered.get('vless')?.[0]?.HasRuntimeState, false);
});

test('端口峰值按方向计算，末尾缺测保留末个有效时间且不把缺测当零', () => {
    assert.deepEqual(PortPeaks([]), { Up: null, Down: null, Last: null, Missing: false });
    assert.deepEqual(PortPeaks([{ Time: 0, Up: 0, Down: 0 }]), { Up: 0, Down: 0, Last: 0, Missing: false });
    assert.deepEqual(PortPeaks([{ Time: 0, Up: null, Down: null }]), {
        Up: null, Down: null, Last: null, Missing: true,
    });
    assert.deepEqual(PortPeaks([
        { Time: 1, Up: 0, Down: 43 }, { Time: 2, Up: 21, Down: 19 },
        { Time: 3, Up: 5, Down: null }, { Time: 4, Up: null, Down: null },
    ]), { Up: 21, Down: 43, Last: 3, Missing: true });
});

const Protocol: ProtocolRecord = {
    Id: '1', Name: 'VLESS', ConfiguredBindings: '1', ActiveSessions: '19',
    Traffic: { Up: '42', Down: '0', Events: 0, Errors: 0 }, Coverage: '', Latency: null,
};

test('按协议名关联入口时共享计数只用一次，拒绝冲突值与同名不同类型', () => {
    const Other = { ...Protocol, Id: '2', Name: 'vless' };
    const Total = { Active: 19n, Up: 42n, Down: 0n };
    assert.deepEqual(ProtocolReadings([Protocol, Other]).get('vless'), Total);
    assert.deepEqual(ProtocolReadings([Protocol, { ...Other, ActiveSessions: '3' }]).get('vless'), { ...Total, Active: null });
    assert.deepEqual(ProtocolReadings([Protocol, { ...Other, Traffic: null }]).get('vless'),
        { Active: 19n, Up: null, Down: null });
    assert.deepEqual(ProtocolReadings([{ ...Protocol, Kind: 'type' },
        { ...Other, Kind: 'instance', ActiveSessions: 3 }]).get('vless'), Total);
    assert.equal(ProtocolReadings([{ ...Protocol, TypeKey: 'x' }, { ...Other, TypeKey: 'y' }]).get('vless'), null);
});
