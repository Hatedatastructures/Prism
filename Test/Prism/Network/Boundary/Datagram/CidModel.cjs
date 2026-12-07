// Check the serial CID index against set membership and longest eligible prefix.
// Run with Node and the same z3-solver package used by CheckRing.cjs.
'use strict';
const assert = require('node:assert/strict');
const {init} = require('z3-solver');

const commands = ['(set-logic QF_UFLIA)'];
const answers = [];
function check(name, answer, formula) {
    commands.push(`(echo "${name}")`, '(push)', `(assert ${formula})`, '(check-sat)', '(pop)');
    answers.push(name, answer);
}

// Pick any length class q. Its cardinality is all other members plus this key,
// if present. Other members do not change in a single-key operation. A count
// fits size_t because it is bounded by the size of the representable set.
commands.push(`
(declare-const q Int)
(declare-const keyLen Int)
(declare-const others Int)
(declare-const present Bool)
(declare-const allocOK Bool)
(assert (and (<= 1 q) (<= q 20) (>= others 0) (>= keyLen 0)))
(define-fun valid () Bool (and (<= 1 keyLen) (<= keyLen 20)))
(assert (=> present valid))
(define-fun classCount ((member Bool)) Int
  (+ others (ite (and member (= q keyLen)) 1 0)))
(define-fun before () Int (classCount present))
(define-fun inserted () Bool (and valid (not present) allocOK))
(define-fun erased () Bool (and valid present))
(define-fun afterInsert () Int (+ before (ite (and inserted (= q keyLen)) 1 0)))
(define-fun afterErase () Int (- before (ite (and erased (= q keyLen)) 1 0)))`);
check('empty registry has zero count', 'unsat', '(and (= others 0) (not present) (distinct before 0))');
check('insert preserves class cardinality', 'unsat', '(distinct afterInsert (classCount (or present inserted)))');
check('erase preserves class cardinality', 'unsat', '(distinct afterErase (classCount (and present (not erased))))');
check('duplicate, invalid or failed insert preserves count', 'unsat', '(and (or present (not valid) (not allocOK)) (distinct afterInsert before))');
check('absent erase is a no-op', 'unsat', '(and (not present) (distinct afterErase before))');
check('erase cannot underflow', 'unsat', '(< afterErase 0)');
check('erasing last member removes its length', 'unsat', '(and erased (= q keyLen) (= others 0) (> afterErase 0))');
check('erasing one sibling keeps its length', 'unsat', '(and erased (= q keyLen) (> others 0) (<= afterErase 0))');

// hit(i) means exact membership of this payload's i-byte prefix. A true hit
// requires a nonempty length class. Unrelated keys may populate a miss class.
commands.push('(declare-const suffix Int)', '(assert (>= suffix 0))',
    '(declare-fun hit (Int) Bool)', '(declare-fun countAt (Int) Int)');
const longer = [], eligible = [];
let pick = '0';
for (let i = 1; i <= 20; ++i) {
    commands.push(`(assert (>= (countAt ${i}) 0))`, `(assert (=> (hit ${i}) (> (countAt ${i}) 0)))`);
    const match = `(and (<= ${i} suffix) (hit ${i}))`;
    eligible.push(match);
    longer.push(`(and ${match} (> ${i} winner))`);
    pick = `(ite (and (> (countAt ${i}) 0) ${match}) ${i} ${pick})`;
}
commands.push(`(define-fun winner () Int ${pick})`);
check('nonzero result is an exact available prefix', 'unsat', '(and (> winner 0) (or (> winner suffix) (not (hit winner))))');
check('no eligible prefix is longer than the result', 'unsat', `(or ${longer.join(' ')})`);
check('no eligible prefix returns zero', 'unsat', `(and (not (or ${eligible.join(' ')})) (distinct winner 0))`);
// An occupied length alone cannot authorize a route. A single other key of
// length one suffices, even when the payload has at least one CID byte.
check('occupied length can still miss', 'sat', '(and (= suffix 1) (= (countAt 1) 1) (not (hit 1)) (= winner 0))');

async function main() {
    const {Z3, em} = await init();
    const config = Z3.mk_config();
    const ctx = Z3.mk_context(config);
    Z3.del_config(config);
    try {
        const output = await Z3.eval_smtlib2_string(ctx, commands.join('\n'));
        process.stdout.write(output);
        assert.deepEqual(output.trim().split(/\r?\n/), answers);
    } finally {
        Z3.del_context(ctx);
        em.PThread.terminateAllThreads();
    }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
