import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { LoadPrismCppParser } from './Support/AstLoader.mjs';

const SourceRoots = ['Include/Prism', 'Src/Prism', 'Test/Prism', 'Test/Performance', 'Test/Stress', 'Test/TestSupport'];
const DetailsLimit = 25;
const StandaloneCommands = new Set([
  'file', 'page', 'mainpage', 'namespace', 'class', 'struct', 'union', 'enum', 'fn',
  'var', 'def', 'defgroup', 'addtogroup', 'weakgroup',
]);
const SectionCommands = new Set([
  ...StandaloneCommands, 'brief', 'details', 'param', 'tparam', 'return', 'returns', 'retval',
  'note', 'remark', 'remarks', 'warning', 'attention', 'pre', 'post', 'throws', 'throw',
  'exception', 'see', 'sa', 'par', 'since', 'deprecated', 'todo', 'bug', 'author',
]);
const Commands = /(?<!\S)[@\\]([A-Za-z]+)\b/g;

function IsSource(file) {
  return /\.(?:hpp|cpp)$/.test(file);
}

export function ReadChangedRanges(patch) {
  const files = new Map();
  let ranges;
  let inHeader = false;
  for (const line of patch.split('\n')) {
    if (line.startsWith('diff --git ')) {
      ranges = undefined;
      inHeader = true;
    } else if (inHeader && line.startsWith('+++ ')) {
      const original = line.slice(4).split('\t', 1)[0];
      const target = original.startsWith('"') ? JSON.parse(original) : original;
      if (target === '/dev/null') continue;
      if (!target.startsWith('b/')) throw new Error('Unexpected Git diff path: ' + target);
      const file = target.slice(2);
      if (IsSource(file)) {
        ranges = [];
        files.set(file, ranges);
      }
    } else {
      const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (hunk) {
        inHeader = false;
        if (ranges) ranges.push({ start: Number(hunk[1]), count: Number(hunk[2] ?? 1) });
      }
    }
  }
  return files;
}

function ReadComment(node) {
  if (node?.type !== 'comment') return undefined;
  const prefix = /^\/(?:\*[*!]|\/[\/!])(<)?/.exec(node.text);
  if (!prefix) return undefined;
  const block = node.text[1] === '*';
  const text = node.text.slice(prefix[0].length, block ? -2 : undefined);
  return { block, trailing: Boolean(prefix[1]), text: block ? text.replace(/^[ \t]*\*[ \t]?/gm, '') : text };
}

function CountCharacters(text) {
  return [...text.replace(/\s/gu, '')].length;
}

function LineAt(text, offset, start) {
  return start + text.slice(0, offset).split('\n').length - 1;
}

function DetailsSpan(text, first, pastLast, start) {
  const last = first + text.slice(first, pastLast).trimEnd().length - 1;
  return { start: LineAt(text, first, start), end: LineAt(text, last, start) };
}

function ReadDetails(text, start) {
  const spans = [];
  let detailsStart;
  let sectionStart = 0;
  let length = 0;
  let standalone = false;
  for (const command of text.matchAll(Commands)) {
    if (detailsStart !== undefined) length += CountCharacters(text.slice(sectionStart, command.index));
    const name = command[1];
    if (StandaloneCommands.has(name)) standalone = true;
    if (SectionCommands.has(name)) {
      if (detailsStart !== undefined) spans.push(DetailsSpan(text, detailsStart, command.index, start));
      detailsStart = name === 'details' ? command.index : undefined;
    }
    sectionStart = command.index + command[0].length;
  }
  if (detailsStart !== undefined) {
    length += CountCharacters(text.slice(sectionStart));
    spans.push(DetailsSpan(text, detailsStart, text.length, start));
  }
  return { length, spans, standalone };
}

function FindDeclaration(edge, trailing) {
  const sibling = trailing ? 'previousNamedSibling' : 'nextNamedSibling';
  let node = edge[sibling];
  while (node?.type === 'comment') node = node[sibling];
  return node;
}

function TouchesDetails(ranges, start, end) {
  if (ranges === null) return true;
  return ranges.some(range => range.count === 0
    ? start <= range.start && range.start < end
    : range.start <= end && range.start + range.count > start);
}

export function FindDoxygenDetailsProblems(tree, ranges = null) {
  const groups = new Map();
  const handled = new Set();
  const stack = [tree.rootNode];
  while (stack.length > 0) {
    const node = stack.pop();
    if (node.type !== 'comment') {
      stack.push(...node.namedChildren.reverse());
      continue;
    }
    if (handled.has(node.startIndex)) continue;
    const first = ReadComment(node);
    if (!first) continue;
    let last = node;
    const parts = [first.text];
    if (!first.block) {
      for (let next = last.nextNamedSibling; next; next = last.nextNamedSibling) {
        const part = ReadComment(next);
        if (!part || part.block || part.trailing !== first.trailing ||
            next.startPosition.row !== last.endPosition.row + 1) break;
        handled.add(next.startIndex);
        parts.push(part.text);
        last = next;
      }
    }
    const start = node.startPosition.row + 1;
    const details = ReadDetails(parts.join('\n'), start);
    const declaration = details.standalone ? undefined : FindDeclaration(first.trailing ? node : last, first.trailing);
    const key = declaration?.startIndex ?? node.startIndex;
    const group = groups.get(key) ?? { length: 0, line: undefined, touched: false };
    group.length += details.length;
    group.line ??= details.spans[0]?.start;
    group.touched ||= details.spans.some(span => TouchesDetails(ranges, span.start, span.end));
    groups.set(key, group);
  }
  return [...groups.values()]
    .filter(group => group.touched && group.length > DetailsLimit)
    .map(({ line, length }) => ({ line, length, limit: DetailsLimit }));
}

function Git(args) {
  return execFileSync('git', args, {
    cwd: path.resolve(import.meta.dirname, '..', '..'),
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
}

async function Main() {
  const { values } = parseArgs({ options: {
    base: { type: 'string', default: 'HEAD' },
    'parser-lib': { type: 'string' },
  } });
  const base = Git(['rev-parse', '--verify', '--end-of-options', values.base + '^{commit}']).trim();
  const patch = Git(['-c', 'core.quotePath=false', 'diff', '--unified=0', '--no-color',
    '--no-ext-diff', '--no-textconv', '--find-renames', '--src-prefix=a/', '--dst-prefix=b/',
    base, '--', ...SourceRoots]);
  const changed = ReadChangedRanges(patch);
  const untracked = Git(['ls-files', '--others', '--exclude-standard', '-z', '--', ...SourceRoots]);
  for (const file of untracked.split('\0').filter(IsSource)) changed.set(file, null);
  const files = [...changed].filter(([, ranges]) => ranges === null || ranges.length > 0);
  let problems = 0;
  if (files.length > 0) {
    const { parser } = await LoadPrismCppParser(values['parser-lib']);
    try {
      for (const [file, ranges] of files) {
        const source = readFileSync(path.resolve(import.meta.dirname, '..', '..', file), 'utf8');
        const tree = parser.parse(source);
        if (!tree) throw new Error('Could not parse ' + file);
        try {
          for (const { line, length, limit } of FindDoxygenDetailsProblems(tree, ranges)) {
            console.error(file + ':' + line + ' @details 正文 ' + length + ' 字，上限 ' + limit + ' 字');
            problems++;
          }
        } finally {
          tree.delete();
        }
      }
    } finally {
      parser.delete();
    }
  }
  console.log('Checked Doxygen @details in ' + files.length + ' changed source files. Violations: ' + problems);
  process.exitCode = problems > 0 ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await Main();
}
