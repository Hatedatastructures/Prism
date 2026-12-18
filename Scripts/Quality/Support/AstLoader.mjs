import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

function LocateParser(explicitDirectory) {
  if (explicitDirectory) return path.resolve(explicitDirectory);
  const search = [process.cwd()];
  if (process.env.APPDATA) search.push(path.join(process.env.APPDATA, 'npm'));
  const shim = require.resolve('@colbymchenry/codegraph/package.json', { paths: search });
  const runtimeRequire = createRequire(shim);
  const bundle = runtimeRequire.resolve('@colbymchenry/codegraph-' + process.platform + '-' + process.arch + '/package.json');
  return path.join(path.dirname(bundle), 'lib');
}

export async function LoadPrismCppParser(explicitDirectory) {
  const parserLib = LocateParser(explicitDirectory);
  const { Parser, Language } = require(path.join(parserLib, 'node_modules/web-tree-sitter/tree-sitter.cjs'));
  await Parser.init();
  const language = await Language.load(path.join(parserLib, 'dist/extraction/wasm/tree-sitter-cpp.wasm'));
  const parser = new Parser();
  parser.setLanguage(language);
  return { parser, parserLib };
}
