import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';
import { ParseConditionalElse } from '../PrismStyleConditional.mjs';

const require = createRequire(import.meta.url);
const search = [process.cwd()];
if (process.env.APPDATA) search.push(path.join(process.env.APPDATA, 'npm'));
const shim = require.resolve('@colbymchenry/codegraph/package.json', { paths: search });
const runtimeRequire = createRequire(shim);
const bundle = runtimeRequire.resolve(`@colbymchenry/codegraph-${process.platform}-${process.arch}/package.json`);
const runtime = path.join(path.dirname(bundle), 'lib');
const { Parser, Language } = require(path.join(runtime, 'node_modules/web-tree-sitter/tree-sitter.cjs'));
await Parser.init();
const language = await Language.load(path.join(runtime, 'dist/extraction/wasm/tree-sitter-cpp.wasm'));
const parser = new Parser();
parser.setLanguage(language);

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
