// Check each labelled theorem and concrete witnesses against Z3's answers.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { init } = require('z3-solver');

async function main() {
    const model = fs.readFileSync(process.argv[2] ?? path.join(__dirname, 'RingModel.smt2'), 'utf8');
    const labels = [...model.matchAll(/^\(echo "([^"]+)"\)$/gm)].map(match => match[1]);
    const witness = 'witness: capacity 2 reservation 1; terminal, terminal, ordinary';
    assert.equal(labels.at(-1), witness);
    const reopening = 'witness: completed at 9 then accepted at 1 reopens the operation';
    const reuse = 'witness: replacing a borrowed slot changes the materialized operation ID';
    const witnesses = new Set([witness, reopening, reuse]);
    for (const label of witnesses) assert(labels.includes(label));
    assert.equal(labels.length, 38, 'expected 35 proof obligations and three witnesses');
    assert.equal(new Set(labels).size, labels.length, 'duplicate obligation label');

    const { Z3, em } = await init();
    const config = Z3.mk_config();
    const context = Z3.mk_context(config);
    Z3.del_config(config);
    try {
        const output = await Z3.eval_smtlib2_string(context, model);
        process.stdout.write(output);
        assert.doesNotMatch(output, /\(error|^unknown$/m);
        const expected = labels.flatMap(label => [label, witnesses.has(label) ? 'sat' : 'unsat']);
        const answers = output.trim().split(/\r?\n/);
        assert.deepEqual(answers.slice(0, expected.length), expected);
        const values = answers.slice(expected.length).join(' ').replace(/\s+/g, ' ');
        assert.equal(values, '((o1 0) (t1 1) (o2 0) (t2 2) (o3 1) (t3 1))');
    } finally {
        Z3.del_context(context);
        em.PThread.terminateAllThreads();
    }
}

main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
});
