// At the earliest possible join, the FIFO has delivered the first N sends.
// Its capacity is at least N, so none of these sends can be lost to a full queue.
const assert = require('node:assert/strict');

function checkPrefixes(lanes, bodySends) {
    const prefix = [];
    const phases = Array(lanes).fill('running');
    let joins = 0;
    let unsafe = 0;
    let duplicateWitness;

    function step() {
        if (prefix.length === lanes) {
            ++joins;
            if (phases.some(phase => phase !== 'done')) {
                ++unsafe;
                const senders = new Set(prefix.map(([lane]) => lane));
                if (!duplicateWitness && senders.size < lanes) duplicateWitness = prefix.slice();
            }
            return;
        }
        for (let lane = 0; lane < lanes; ++lane) {
            const prior = phases[lane];
            if (prior === 'done') continue;
            function send(event, phase) {
                phases[lane] = phase;
                prefix.push([lane, event]);
                step();
                prefix.pop();
                phases[lane] = prior;
            }
            if (bodySends && prior === 'running') send('body', 'returned');
            // An exception may bypass the final statement of the coroutine body.
            // With a single sender, both success and failure take this transition.
            send('callback', 'done');
        }
    }
    step();
    return { joins, unsafe, duplicateWitness };
}

// Spawn can stop after a prefix of the requested 1, 2 or 4 lanes.
let total = 0;
let orders = 1;
for (let lanes = 0; lanes <= 4; ++lanes) {
    if (lanes > 0) orders *= lanes;
    const result = checkPrefixes(lanes, false);
    assert.equal(result.joins, orders);
    assert.equal(result.unsafe, 0);
    total += result.joins;
}
const old = checkPrefixes(2, true);
assert.deepEqual(old.duplicateWitness, [[0, 'body'], [0, 'callback']]);
console.log(`${total} callback-only join orders verified for 0..4 spawned lanes`);
console.log('Two senders: lane 0 body, lane 0 callback; coordinator joins while lane 1 is running');
