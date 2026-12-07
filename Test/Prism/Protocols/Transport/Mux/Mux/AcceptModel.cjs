// One session executor, a FIFO of admitted stream IDs, and a one-slot wakeup channel.
// Each caller runs its check-and-receive without another session action in between.
const assert = require('node:assert/strict');

function explore(waiters, opens, { reset = false, broadcast = true } = {}) {
    const seen = new Set();
    const active = new Set();
    let terminals = 0;

    function walk(state, trace) {
        const key = JSON.stringify(state);
        assert(!active.has(key), 'a cycle could postpone completion indefinitely');
        if (seen.has(key)) return;
        seen.add(key);
        active.add(key);

        const { calls, queue, issued, buffered, closed } = state;
        const delivered = calls.filter(Number.isInteger).sort((a, b) => a - b);
        const admitted = Array.from({ length: issued }, (_, i) => 2 * i + 1);
        assert.deepEqual([...delivered, ...queue], admitted, 'OPEN lost, duplicated or consumed out of order');
        const next = [];
        const move = (event, change) => next.push([event, { ...state, ...change }]);
        const wake = (change, event, all) => {
            const waiting = calls.flatMap((c, i) => c === 'waiting' ? [i] : []);
            if (all) move(event, { ...change, calls: calls.map(c => c === 'waiting' ? 'ready' : c), buffered: false });
            else if (!waiting.length) move(event, { ...change, buffered: true });
            else for (const i of waiting) move(`${event} wakes ${i}`, { ...change, calls: calls.with(i, 'ready') });
        };
        if (issued < opens) {
            const id = 2 * issued + 1;
            wake({ issued: issued + 1, queue: [...queue, id] }, `OPEN ${id}`, false);
        }
        // The wire property waits for every expected ID before initiating close.
        if (!closed && issued === opens && queue.length === 0) wake({ closed: true }, 'close', broadcast);
        for (const [i, call] of calls.entries()) {
            if (call !== 'ready') continue;
            if (queue.length) {
                assert.equal(queue[0], 2 * delivered.length + 1, 'next delivery must be the oldest admitted OPEN');
                move(`accept ${i} takes ${queue[0]}`, { calls: calls.with(i, queue[0]), queue: queue.slice(1) });
            }
            else if (closed) move(`accept ${i} sees close`, { calls: calls.with(i, 'empty') });
            else if (reset) {
                const afterReset = calls.map(c => c === 'waiting' ? 'error' : c);
                move(`accept ${i} resets channel and waits`, { calls: afterReset.with(i, 'waiting'), buffered: false });
            } else if (buffered) move(`accept ${i} consumes wake`, { buffered: false });
            else move(`accept ${i} waits`, { calls: calls.with(i, 'waiting') });
        }
        if (calls.includes('error')) return { reason: 'unrequested cancellation', trace };
        if (!next.length) {
            if (calls.includes('waiting')) return { reason: 'stranded waiter', trace };
            assert(closed);
            assert.equal(delivered.length, opens);
            assert.equal(calls.filter(c => c === 'empty').length, waiters - opens);
            ++terminals;
        }
        for (const [event, child] of next) {
            const witness = walk(child, [...trace, event]);
            if (witness) return witness;
        }
        active.delete(key);
    }

    const calls = Array(waiters).fill('ready');
    const witness = walk({ calls, queue: [], issued: 0, buffered: false, closed: false }, []);
    return { witness, states: seen.size, terminals };
}

let states = 0;
let terminals = 0;
for (let waiters = 0; waiters <= 4; ++waiters) {
    for (let opens = 0; opens <= waiters; ++opens) {
        const result = explore(waiters, opens);
        assert.equal(result.witness, undefined);
        assert(result.terminals > 0);
        states += result.states;
        terminals += result.terminals;
    }
}
console.log(`${states} states, ${terminals} terminal states across 15 waiter/OPEN counts`);
for (const [mutation, expected] of [[{ reset: true }, 'unrequested cancellation'], [{ broadcast: false }, 'stranded waiter']]) {
    const { witness } = explore(2, 0, mutation);
    assert.equal(witness?.reason, expected);
    console.log(`${witness.reason}: ${witness.trace.join(' -> ')}`);
}
