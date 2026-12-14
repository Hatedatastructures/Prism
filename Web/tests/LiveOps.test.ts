import assert from 'node:assert/strict';
import test from 'node:test';
import { HistoryChartPoints } from '../src/Api/Analysis.ts';
import { DecodeAccount, DecodeWorker } from '../src/Api/ResDecode.ts';
import { DecodeOperation } from '../src/Api/Wire.ts';
import { OperationDetail, OperationTitle } from '../src/Features/Operations/OpPresent.ts';
import { LiveSource, OperationsError } from '../src/Services/LiveSource.ts';

const Incarnation = 'd'.repeat(32);
const Scope = { ProcessId: '7', Incarnation };
const Instance = {
    api_version: '2', process_id: '7', instance_key: 'fixture', process_incarnation: Incarnation,
    capabilities: ['operations.read', 'operations.status', 'history.read', 'history.batch', 'accounts.usage.adjust',
        'accounts.usage.read', 'process.drain'],
};
const Writable = { ...Instance, command_token: 'a'.repeat(64) };
const From = '2026-12-01T00:00:00.000Z';
const To = '2026-12-01T00:15:00.000Z';
const Ok = (value: unknown) => Response.json({ status: 'ok', value });

test('只读实例只探测一次 Bootstrap，并发刷新复用 Metadata 且不发出写请求', async () => {
    const Paths: string[] = [];
    const Source = new LiveSource({ Fetch: async (Path, Options) => {
        const Url = String(Path);
        Paths.push(Url);
        assert.notEqual(Options?.method, 'POST');
        if (Url.endsWith('/Bootstrap')) return Response.json({}, { status: 403 });
        assert.ok(Url.endsWith('/Metadata'));
        return Response.json(Instance);
    } });
    assert.equal((await Source.GetBootstrap()).ReadOnly, true);
    await Promise.all(Array.from({ length: 7 }, () => Source.GetBootstrap({ Fresh: true })));
    assert.equal(Paths.filter(Path => Path.endsWith('/Bootstrap')).length, 1);
    assert.equal(Paths.filter(Path => Path.endsWith('/Metadata')).length, 2);
    await assert.rejects(Source.DrainProcess(Scope), (ErrorValue: unknown) =>
        ErrorValue instanceof OperationsError && ErrorValue.Status === 403);
    assert.equal(Paths.filter(Path => Path.includes('Drain')).length, 0);
});

test('读取命令自身的非成功终态，未知编号、另一操作或错误状态码不能冒充结果', async () => {
    const Cases = [
        ['rejected', 400], ['invalid', 400], ['blocked', 409], ['conflict', 409],
        ['restart_required', 409], ['failed', 500], ['unavailable', 503], ['timed_out', 504],
    ] as const;
    for (const [State, Code] of Cases) {
        const Source = new LiveSource({ Fetch: async Path => {
            if (String(Path).endsWith('/Bootstrap')) return Response.json(Writable);
            return Response.json({ operation: '4', status: State, process: '7' }, { status: Code });
        } });
        assert.equal((await Source.GetOperationStatus('4', Scope)).State, State);
        await assert.rejects(Source.GetOperationStatus('5', Scope), OperationsError);
    }
    for (const Value of [{ status: 'invalid', operation: '0' }, { status: 'blocked', operation: '4' }]) {
        const Source = new LiveSource({ Fetch: async Path => String(Path).endsWith('/Bootstrap')
            ? Response.json(Writable) : Response.json(Value, { status: 400 }) });
        await assert.rejects(Source.GetOperationStatus('4', Scope), OperationsError);
    }
});

test('命令详情保留目录时间、相关资源与名称，旧回复不能覆盖终态', () => {
    const Row = DecodeOperation({ id: '14', status: 'accepted', command: 'worker_drain', process: '7',
        worker: '2', generation: '11', accepted_at: From, updated_at: To, correlation: '91' });
    const Reply = DecodeOperation({ status: 'failed', operation: '14', message: 'busy', correlation: '99' });
    const Updated = OperationDetail(Row, Reply)!;
    assert.deepEqual(Updated, { ...Row, State: 'failed', Message: 'busy' });
    assert.equal(OperationDetail(Updated, Row), Updated);
    assert.equal(OperationDetail(Row, { ...Reply, Id: '15' }), Row);
    assert.equal(OperationDetail(Row, { ...Reply, WorkerId: '3' }), Row);
});

test('批量历史按位置保留编码后的端口名、窗口及部分采样时长', async () => {
    const Requests: URL[] = [];
    const Source = new LiveSource({ Fetch: async Path => {
        if (String(Path).endsWith('/Bootstrap')) return Response.json(Writable);
        Requests.push(new URL(String(Path), 'http://localhost'));
        const Series = { sampled_at: To, from: From, to: To, resolution_ms: '5000', gaps: [], coverage: 'window' };
        return Ok({ items: [100, 300].map(Bytes => ({
            traffic: { ...Series, items: [{ time: From, up_bytes: String(Bytes), down_bytes: '0',
                observed_ms: '2000', sample_count: '0' }] },
            recognition_admission: { ...Series, items: [] },
        })) });
    } });
    const Select = { Scope: 'ingress', Keys: ['上游 + 1', 'tcp-main'], MaxPoints: 180, From, To } as const;
    const Pairs = await Source.GetHistoryBatch(Select);
    assert.equal(Requests.length, 1);
    assert.equal(Requests[0]!.searchParams.get('key0'), Select.Keys[0]);
    assert.equal(Requests[0]!.searchParams.get('key1'), Select.Keys[1]);
    assert.deepEqual(Pairs.map(({ Traffic }) => HistoryChartPoints(Traffic.Items, Traffic.ResolutionMs)[0]!.Up),
        [50, 150]);
    assert.equal(Pairs[0]!.Delay.Items.length, 0);
    await assert.rejects(Source.GetHistoryBatch({ ...Select, Keys: ['only'] }), /数量/);
    await assert.rejects(Source.GetHistoryBatch({ ...Select, Keys: Array(7).fill('x') }), /6/);
    await assert.rejects(Source.GetHistoryBatch({ ...Select, To: '2026-12-01T00:20:00.000Z' }), /窗口/);
});

test('Worker CPU 有界，丢弃与聚合失败分列，账户限速与实测速率分列', () => {
    const Worker = { id: '1', process: '7', generation: '10', running: true, accepting: true,
        active_tasks: '2', dropped_events: '3', aggregation_failures: '5', health: { status: 'healthy' },
        queue: { capacity: '5', depth: '1' }, tasks: { started: '4', completed: '2', cancelled: '0' },
        dispatch: { accepted: '8', full: '0', closed: '0', unavailable: '0', generation_rejected: '0' },
        commands: { executed: '2', failed: '1' }, traffic: null };
    assert.equal(DecodeWorker(Worker).LoadPercent, null);
    const Value = DecodeWorker({ ...Worker, cpu_basis_points: '2718' });
    assert.equal(Value.LoadPercent, 27.18);
    assert.equal(Value.DroppedEvents, '3');
    assert.equal(Value.AggregationFailures, '5');
    assert.throws(() => DecodeWorker({ ...Worker, cpu_basis_points: '10001' }), /CPU/);
    const Account = DecodeAccount({ id: '3', account_key: 'key', label: 'user', generation: '10',
        revoked: false, traffic: null, active_sessions: '1', active_streams: '2',
        effective_policy: { upload_bytes_per_second: '32768' },
        policy_sources: { upload_bytes_per_second: 'group' }, upload_bytes_per_second: '16384' });
    assert.equal(Account.ActiveStreams, '2');
    assert.equal(Account.UploadBytesPerSecond, '16384');
    assert.equal(Account.EffectivePolicy?.upload_bytes_per_second, '32768');
    assert.equal(Account.PolicySources?.upload_bytes_per_second, 'group');
});

test('额度调整与进程排空必须核对实例，未知结果不自动重发', async () => {
    let Sent = 0;
    const Source = new LiveSource({ Fetch: async (Path, Options) => {
        if (String(Path).endsWith('/Bootstrap')) return Response.json(Writable);
        Sent++;
        assert.equal(Options?.method, 'POST');
        if (String(Path).endsWith('/UsageAdjustments')) {
            const Body = JSON.parse(String(Options?.body));
            assert.equal(Body.generation, '11');
            assert.equal(Body.cycle_start, String(Date.parse(From)));
            assert.equal(Body.revision, '14');
            assert.equal(Body.bytes, '4096');
            assert.ok(new Headers(Options?.headers).get('Idempotency-Key'));
            return Response.json({ status: 'completed', operation: '0' });
        }
        assert.equal(String(Path), '/Operations/Drain?force=false');
        throw new Error('lost reply');
    } });
    const Form = { AccountKey: 'key', GenerationId: '11', CycleStart: From, Scope, Revision: '14',
        Bytes: '4096', Kind: 'add_allowance', Reason: 'test' } as const;
    await assert.rejects(Source.AdjustUsage({ ...Form, CycleStart: 'invalid' }), /账本周期/);
    await assert.rejects(Source.DrainProcess({ ...Scope, Incarnation: 'f'.repeat(32) }));
    assert.equal(Sent, 0);
    assert.equal((await Source.AdjustUsage(Form)).Status, 'completed');
    assert.equal((await Source.DrainProcess(Scope)).Status, 'unknown');
    assert.equal(Sent, 2);
});

test('异步配置校验完成后才提交一次发布，保持原基线和配置正文', async () => {
    const Writes: string[] = [];
    let Checks = 0;
    const Source = new LiveSource({ Fetch: async (Input, Request) => {
        const Path = String(Input);
        if (Path.endsWith('/Bootstrap')) return Response.json({ ...Writable, capabilities: [
            'configuration.reload.validate', 'configuration.reload.persist', 'configuration.read',
        ] });
        if (Path.endsWith('/Configuration')) return Ok({
            configuration: { AccountGroups: [{ Id: 'one', Name: '原组' }] },
            reloadable: true, generation: '11',
        });
        if (Path.endsWith('/Operations/23')) {
            Checks++;
            assert.deepEqual(Writes, ['validate_only']);
            return Response.json({ operation: '23', process: '7', status: ['accepted', 'running', 'completed'][Checks - 1] });
        }
        assert.equal(Path, '/Operations/Reload');
        assert.equal(Request?.method, 'POST');
        const Body = JSON.parse(String(Request?.body));
        assert.equal(Body.base_generation, '11');
        assert.equal(Body.configuration.AccountGroups[0].Name, '新组');
        Writes.push(Body.mode);
        return Response.json({ operation: Writes.length === 1 ? '23' : '24', status: 'accepted' }, { status: 202 });
    } });
    const Reply = await Source.RenameGroup('one', '新组');
    assert.equal(Checks, 3);
    assert.deepEqual(Writes, ['validate_only', 'apply_and_persist']);
    assert.equal(Reply.OperationId, '24');
    assert.equal(OperationTitle('configuration_validate'), '校验配置');
    assert.equal(OperationTitle('configuration_apply'), '发布运行配置');
    assert.equal(OperationTitle('configuration_persist'), '发布并保存配置');
    assert.equal(OperationTitle('process_drain'), '排空进程');
    assert.equal(OperationTitle('other'), 'other');
});

test('校验被拒、超时或实例切换时不会发布或重发校验', async () => {
    for (const Mode of ['invalid', 'timeout', 'changed']) {
        let Posts = 0;
        const Source = new LiveSource({ TimeoutMs: Mode === 'timeout' ? 100 : 2000, Fetch: async (Input, Request) => {
            const Path = String(Input);
            if (Path.endsWith('/Bootstrap')) return Response.json({
                ...Writable, capabilities: ['configuration.reload.validate', 'configuration.reload.persist'],
                process_incarnation: Posts && Mode === 'changed' ? 'e'.repeat(32) : Incarnation,
            });
            if (Path.endsWith('/Configuration')) return Ok({
                configuration: { AccountGroups: [] }, reloadable: true, generation: '11',
            });
            if (Request?.method === 'POST') {
                Posts++;
                assert.equal(JSON.parse(String(Request.body)).mode, 'validate_only');
                return Response.json({ operation: '9', status: 'accepted' }, { status: 202 });
            }
            assert.equal(Path, '/Operations/Operations/9');
            assert.equal(Mode, 'invalid');
            return Response.json({ operation: '9', status: 'invalid', configuration_issues: [
                { path: 'AccountGroups', code: 'invalid', message: '组名重复' },
            ] }, { status: 400 });
        } });
        if (Mode === 'changed') {
            await assert.rejects(Source.CreateGroup('临时组'), { name: 'OperationScopeChangedError' });
        } else {
            const Reply = await Source.CreateGroup('临时组');
            assert.equal(Reply.Ok, false);
            assert.match(Reply.Message, Mode === 'invalid' ? /AccountGroups.*组名重复/ : /操作 9/);
        }
        assert.equal(Posts, 1);
    }
});

test('批量历史校验资源键与配置代次，防错配与跨代次混拼', async () => {
    const BaseSeries = { sampled_at: To, from: From, to: To, resolution_ms: '5000', gaps: [], coverage: 'window', items: [] };
    const Select = { Scope: 'ingress', Keys: ['in-a', 'in-b'], MaxPoints: 180, From, To } as const;

    const ValidSource = new LiveSource({ Fetch: async Path => {
        if (String(Path).endsWith('/Bootstrap')) return Response.json(Writable);
        return Ok({ items: Select.Keys.map(Key => ({
            key: Key, generation: '12',
            traffic: { ...BaseSeries, key: Key, generation: '12' },
            recognition_admission: { ...BaseSeries, key: Key, generation: '12' },
        })) });
    } });
    const ValidPairs = await ValidSource.GetHistoryBatch(Select);
    assert.equal(ValidPairs[0]!.Traffic.Generation, '12');
    assert.equal(ValidPairs[0]!.Traffic.Key, 'in-a');
    assert.equal(ValidPairs[1]!.Delay.Key, 'in-b');

    const BadKeySource = new LiveSource({ Fetch: async Path => {
        if (String(Path).endsWith('/Bootstrap')) return Response.json(Writable);
        return Ok({ items: [
            { key: 'in-b', generation: '12', traffic: { ...BaseSeries, key: 'in-b', generation: '12' },
                recognition_admission: { ...BaseSeries, key: 'in-b', generation: '12' } },
            { key: 'in-a', generation: '12', traffic: { ...BaseSeries, key: 'in-a', generation: '12' },
                recognition_admission: { ...BaseSeries, key: 'in-a', generation: '12' } },
        ] });
    } });
    await assert.rejects(BadKeySource.GetHistoryBatch(Select), /资源标识/);

    const SplitGenSource = new LiveSource({ Fetch: async Path => {
        if (String(Path).endsWith('/Bootstrap')) return Response.json(Writable);
        return Ok({ items: [
            { key: 'in-a', generation: '12', traffic: { ...BaseSeries, key: 'in-a', generation: '12' },
                recognition_admission: { ...BaseSeries, key: 'in-a', generation: '12' } },
            { key: 'in-b', generation: '13', traffic: { ...BaseSeries, key: 'in-b', generation: '13' },
                recognition_admission: { ...BaseSeries, key: 'in-b', generation: '13' } },
        ] });
    } });
    await assert.rejects(SplitGenSource.GetHistoryBatch(Select), /代次/);
});
