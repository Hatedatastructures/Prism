import assert from 'node:assert/strict';
import test from 'node:test';
import { ParseConditionalElse } from '../StyleCond.mjs';
import { LoadPrismCppParser } from '../CppParser.mjs';

const { parser } = await LoadPrismCppParser();
test.after(() => parser.delete());

const makeSource = (windowsBody, otherBody) => `auto Run() -> void {
#ifdef _WIN32
    if (true) { ${windowsBody} }
    else
#endif
        ${otherBody}
}
`;

test('conditional else parses both platform branches', () => {
  const result = ParseConditionalElse(parser, makeSource('Win();', 'Other();'));
  assert.ok(result);
  assert.equal(result.recoveries.length, 1);
  result.tree.delete();
});

test('conditional else does not hide errors in either branch', () => {
  assert.equal(ParseConditionalElse(parser, makeSource('Win(;', 'Other();')), null);
  assert.equal(ParseConditionalElse(parser, makeSource('Win();', 'Other(;')), null);
});
