/** CoroutineAudit.mjs - detached 协程资源所有权审计
 *
 * 扫描所有 net::co_spawn + net::detached 的完整调用表达式，检测：
 *   DANGEROUS：捕获 session 裸引用/指针、frame_arena.get() 等 L3 资源
 *   REVIEW   ：其他 detached 协程，需人工确认捕获列表或 operation helper
 *
 * 用法：node Scripts/Quality/CoroutineAudit.mjs [source_dir]
 * 默认同时扫描 Include/Prism 与 Src/Prism；传入 source_dir 时只扫描该目录。
 * 退出码：0 = 无 DANGEROUS，1 = 发现 DANGEROUS，2 = 参数或目录错误
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const Args = process.argv.slice(2);
if (Args.length > 1) {
  console.error('用法：node Scripts/Quality/CoroutineAudit.mjs [source_dir]');
  process.exit(2);
}

const RepoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SourceDirs = Args.length === 1
  ? [Args[0]]
  : [path.join(RepoRoot, 'Include', 'Prism'), path.join(RepoRoot, 'Src', 'Prism')];

function CollectCppFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) CollectCppFiles(full, acc);
    else if (entry.name.endsWith('.cpp') || entry.name.endsWith('.hpp')) acc.push(full);
  }
  return acc;
}

const AbsSourceDirs = [];
const AllFiles = [];
for (const dir of SourceDirs) {
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    console.error(`错误：源目录不存在：${dir}`);
    process.exit(2);
  }
  const abs = path.resolve(dir);
  const found = CollectCppFiles(abs);
  if (found.length === 0) {
    console.error(`错误：源目录不包含 .cpp 或 .hpp 文件：${abs}`);
    process.exit(2);
  }
  AbsSourceDirs.push(abs);
  AllFiles.push(...found);
}
AllFiles.sort();

const DangerousPattern = /session\s*[&*]|&\s*session\b|frame_arena\.get|ctx\.inbound\s*[&]|&\s*ctx\.inbound\b|ctx\.outbound\s*[&]|&\s*ctx\.outbound\b|&\s*ctx\.session\b/;
const DetachedPattern = /(net|Net|boost::asio)::detached/;
const DetachedBoundedPattern = /(?:^|[^A-Za-z0-9_])((?:net|Net|boost::asio)::detached)(?:[^A-Za-z0-9_]|$)/;
const SpawnPattern = /(net|Net|boost::asio)::co_spawn/;
const SpawnHeadPattern = /^(?:net|Net|boost::asio)::co_spawn\s*\(/;
const OperationHelpersPattern = /(?:^|::)(RunOperation|MaintenanceLoop|ServerCoroutine|server_coro[0-9]*|SessionOperation|EchoMemory|TcpEchoServer|writer)$/;

const CandidateFiles = AllFiles.filter((file) => SpawnPattern.test(fs.readFileSync(file, 'utf8')));
if (CandidateFiles.length === 0) {
  console.log('✓ 未发现任何 net::co_spawn 调用');
  process.exit(0);
}

console.log('=== Prism detached 协程审计 ===');
console.log(`扫描根目录：${SourceDirs.join(' ')}`);
console.log('');

function CountChar(text, ch) {
  let count = 0;
  for (let i = 0; i < text.length; ++i) {
    if (text[i] === ch) ++count;
  }
  return count;
}

function ExtractSpawnCalls(content) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const calls = [];
  const results = [];
  let inBlockComment = false;
  let quote = '';
  let escaped = false;

  const appendToActive = (text) => {
    for (const c of calls) {
      if (c.active) c.expr += text;
    }
  };

  for (let lineIdx = 0; lineIdx < lines.length; ++lineIdx) {
    const line = lines[lineIdx];
    const lineNo = lineIdx + 1;
    let pos = 0;
    while (pos < line.length) {
      const ch = line[pos];
      if (inBlockComment) {
        if (line.slice(pos, pos + 2) === '*/') {
          appendToActive('*/');
          inBlockComment = false;
          pos += 2;
        } else {
          appendToActive(ch);
          pos += 1;
        }
        continue;
      }
      if (quote) {
        appendToActive(ch);
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = '';
        pos += 1;
        continue;
      }
      if (line.slice(pos, pos + 2) === '//') {
        appendToActive(line.slice(pos));
        break;
      }
      if (line.slice(pos, pos + 2) === '/*') {
        appendToActive('/*');
        inBlockComment = true;
        pos += 2;
        continue;
      }
      if (ch === '"' || ch === "'") {
        appendToActive(ch);
        quote = ch;
        pos += 1;
        continue;
      }
      const rest = line.slice(pos);
      const spawnMatch = rest.match(SpawnHeadPattern);
      if (spawnMatch) {
        const token = spawnMatch[0];
        const delta = CountChar(token, '(') - CountChar(token, ')');
        for (const c of calls) {
          if (c.active) {
            c.expr += token;
            c.depth += delta;
          }
        }
        calls.push({ active: true, startLine: lineNo, depth: 1, expr: token });
        pos += token.length;
        continue;
      }
      appendToActive(ch);
      if (ch === '(') {
        for (const c of calls) {
          if (c.active) c.depth += 1;
        }
      } else if (ch === ')') {
        for (const c of calls) {
          if (c.active) c.depth -= 1;
        }
        for (let i = calls.length - 1; i >= 0; --i) {
          if (calls[i].active && calls[i].depth === 0) {
            if (DetachedBoundedPattern.test(calls[i].expr)) {
              results.push({
                line: calls[i].startLine,
                expression: calls[i].expr.replace(/[\t\r\n ]+/g, ' '),
              });
            }
            calls[i].active = false;
          }
        }
      }
      pos += 1;
    }
  }
  return results;
}

function SplitSpawnArguments(expression) {
  const open = expression.indexOf('(');
  if (open === -1) return null;
  let parens = 1;
  let brackets = 0;
  let braces = 0;
  let quote = '';
  let escaped = false;
  const args = [''];
  for (let i = open + 1; i < expression.length; ++i) {
    const ch = expression[i];
    if (quote) {
      args[args.length - 1] += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      args[args.length - 1] += ch;
      continue;
    }
    if (ch === '(') parens += 1;
    else if (ch === ')') {
      parens -= 1;
      if (parens === 0) break;
    } else if (ch === '[') brackets += 1;
    else if (ch === ']') brackets -= 1;
    else if (ch === '{') braces += 1;
    else if (ch === '}') braces -= 1;

    if (ch === ',' && parens === 1 && brackets === 0 && braces === 0) {
      args.push('');
      continue;
    }
    args[args.length - 1] += ch;
  }
  return {
    operation: (args[1] || '').trim(),
    completion: (args[2] || '').trim(),
  };
}

const DangerLines = [];
const ReviewLines = [];

for (const file of CandidateFiles) {
  const relative = path.relative(RepoRoot, file);
  const isInsideRepo = relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
  const relPath = (isInsideRepo ? relative : file).split(path.sep).join('/');
  const content = fs.readFileSync(file, 'utf8');
  for (const { line, expression } of ExtractSpawnCalls(content)) {
    const split = SplitSpawnArguments(expression);
    if (!split || !split.completion || !DetachedPattern.test(split.completion)) continue;

    const lambdaMatch = split.operation.match(/^\s*(\[[^\]]*\])/);
    if (lambdaMatch) {
      const lambda = lambdaMatch[1];
      if (DangerousPattern.test(lambda)) {
        DangerLines.push(`❌ DANGEROUS ${relPath}:${line}\n   capture: ${lambda}\n   建议：改为 shared_ptr 捕获或值拷贝，详见 Docs/Standards/Ownership.md\n`);
      } else {
        ReviewLines.push(`⚠ REVIEW    ${relPath}:${line}\n   capture: ${lambda}\n`);
      }
    } else {
      const helperName = split.operation.split('(')[0].replace(/\s+/g, '');
      const helperLabel = OperationHelpersPattern.test(helperName)
        ? 'configured operation helper'
        : 'operation helper';
      if (DangerousPattern.test(split.operation)) {
        DangerLines.push(`❌ DANGEROUS ${relPath}:${line}\n   ${helperLabel}: ${split.operation}\n   建议：依据 Prism owner 和生命周期规则修复，详见 Docs/Standards/Ownership.md\n`);
      } else {
        ReviewLines.push(`⚠ REVIEW    ${relPath}:${line}\n   ${helperLabel}: ${split.operation}\n`);
      }
    }
  }
}

for (const block of DangerLines) console.log(block);
for (const block of ReviewLines) console.log(block);

console.log('=== 审计结果 ===');
console.log(`DANGEROUS: ${DangerLines.length}`);
console.log(`REVIEW:    ${ReviewLines.length}`);
console.log('');

if (DangerLines.length > 0) {
  console.log(`❌ 发现 ${DangerLines.length} 处危险 detached 协程捕获，请修复后重试`);
  console.log('   参考 Docs/Standards/Ownership.md 中的 owner 与关闭规则');
  process.exit(1);
}

console.log('✓ 审计通过：未发现 DANGEROUS 捕获');
console.log('  REVIEW 项需人工确认捕获所有权、executor 与关闭/drain 顺序');
