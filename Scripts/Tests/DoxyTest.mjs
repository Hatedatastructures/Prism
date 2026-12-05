import assert from 'node:assert/strict';
import test from 'node:test';
import { FindDoxygenDetailsProblems, ReadChangedRanges } from '../CheckDoxy.mjs';
import { LoadPrismCppParser } from '../CppParser.mjs';

const { parser } = await LoadPrismCppParser();
test.after(() => parser.delete());

function Inspect(source, ranges) {
  const tree = parser.parse(source);
  try {
    return FindDoxygenDetailsProblems(tree, ranges);
  } finally {
    tree.delete();
  }
}

test('counts punctuation and multiline details up to the next section', () => {
  const source = [
    '/** @details ' + '字'.repeat(24) + '。 */',
    'class AtLimit {};',
    '/** @details ' + '字'.repeat(12),
    ' * ' + '字'.repeat(13) + '。',
    ' * @note ' + '字'.repeat(40),
    ' */',
    'class OverLimit {};',
  ].join('\n');
  assert.deepEqual(Inspect(source), [{ line: 3, length: 26, limit: 25 }]);
});

test('counts line documentation, inline labels, and backslash details', () => {
  const source = [
    '/// \\details ' + '字'.repeat(12) + ' @p Name',
    '/// ' + '字'.repeat(11),
    '/// @return ' + '字'.repeat(40),
    'int Value();',
  ].join('\n');
  assert.deepEqual(Inspect(source), [{ line: 1, length: 27, limit: 25 }]);
});

test('aggregates leading and trailing blocks for one declaration', () => {
  const source = [
    'struct View {',
    '    /** @details ' + '字'.repeat(13) + ' */',
    '    int Value; /**< @details ' + '字'.repeat(13) + ' */',
    '};',
  ].join('\n');
  assert.deepEqual(Inspect(source, [{ start: 3, count: 1 }]), [{ line: 2, length: 26, limit: 25 }]);
  assert.deepEqual(Inspect(source, [{ start: 4, count: 1 }]), []);
});

test('checks deletion inside a comment and skips legacy comments elsewhere', () => {
  const source = [
    '/** @details ' + '字'.repeat(13),
    ' * ' + '字'.repeat(13),
    ' */',
    'class View {};',
  ].join('\n');
  assert.deepEqual(Inspect(source, [{ start: 1, count: 0 }]), [{ line: 1, length: 26, limit: 25 }]);
  assert.deepEqual(Inspect(source, [{ start: 4, count: 1 }]), []);
});

test('leaves existing details out of scope when only another tag changes', () => {
  const source = [
    '/** @brief View',
    ' * @details ' + '字'.repeat(26),
    ' * @note Keep the buffer alive',
    ' */',
    'class View {};',
  ].join('\n');
  assert.deepEqual(Inspect(source, [{ start: 1, count: 1 }, { start: 3, count: 1 }]), []);
  assert.deepEqual(Inspect(source, [{ start: 2, count: 1 }]), [{ line: 2, length: 26, limit: 25 }]);
  const lineComments = '/// @details ' + '字'.repeat(26) + '\n/// @note Keep alive\nint Read();';
  assert.deepEqual(Inspect(lineComments, [{ start: 2, count: 1 }]), []);
});

test('ignores ordinary comments and comment-like characters in raw strings', () => {
  const source = [
    '// @details ' + '字'.repeat(26),
    'auto Text = R"prism(/** @details ' + '字'.repeat(26) + ' */)prism";',
  ].join('\n');
  assert.deepEqual(Inspect(source), []);
});

test('reads changed lines across file names, renames, and deleted lines', () => {
  const patch = [
    'diff --git a/Old.hpp b/Renamed.hpp',
    'similarity index 100%',
    'rename from Old.hpp',
    'rename to Renamed.hpp',
    'diff --git a/Test/Case.hpp b/Test/Case.hpp',
    '--- a/Test/Case.hpp',
    '+++ b/Test/Case.hpp',
    '@@ -25,2 +24,0 @@',
    '-removed',
    '-removed',
    '@@ -32 +30 @@',
    '-comment before edit',
    '+++ source line, not a file header',
    'diff --git a/Test/Now.hpp "b/Test/A \\"Quoted\\".hpp"',
    '--- a/Test/Now.hpp',
    '+++ "b/Test/A \\"Quoted\\".hpp"',
    '@@ -4 +4 @@',
    '+update',
    'diff --git a/Removed.hpp b/Removed.hpp',
    '--- a/Removed.hpp',
    '+++ /dev/null',
    '@@ -1 +0,0 @@',
    '-removed',
  ].join('\n');
  assert.deepEqual([...ReadChangedRanges(patch)], [
    ['Test/Case.hpp', [{ start: 24, count: 0 }, { start: 30, count: 1 }]],
    ['Test/A "Quoted".hpp', [{ start: 4, count: 1 }]],
  ]);
});
