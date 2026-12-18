/** SourceContracts.mjs - Prism 正式源码结构与模块方向门禁；不构建、不改写仓库。
 *  Usage: node Scripts/Architecture/SourceContracts.mjs [--repo-root <path>]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const DefaultRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const { values, positionals } = parseArgs({
  options: { 'repo-root': { type: 'string' } },
  allowPositionals: true,
});
const RepoRoot = path.resolve(values['repo-root'] || positionals[0] || DefaultRoot);

const ProductionRoots = [
  path.join(RepoRoot, 'Include', 'Prism'),
  path.join(RepoRoot, 'Src', 'Prism'),
];
const TestLayoutRoots = ['Test/Prism', 'Test/Performance'];
const SourceExtensions = new Set(['.hpp', '.h', '.cpp', '.cc', '.cxx']);
const ImplExtensions = new Set(['.cpp', '.cc', '.cxx']);
const Problems = [];

function WalkAllFiles(directory, acc = []) {
  if (!fs.existsSync(directory) || !fs.statSync(directory).isDirectory()) return acc;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) WalkAllFiles(full, acc);
    else acc.push(full);
  }
  return acc;
}

function ReadLines(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  if (raw.length === 0) return [];
  const normalized = raw.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

function ResolveExactCasePath(rootDir, relativePath) {
  const parts = relativePath.split('/').filter(Boolean);
  let current = rootDir;
  const resolved = [];
  for (const part of parts) {
    if (!fs.existsSync(current) || !fs.statSync(current).isDirectory()) return null;
    const entries = fs.readdirSync(current);
    const exact = entries.find((e) => e === part);
    const ci = exact ?? entries.find((e) => e.toLowerCase() === part.toLowerCase());
    if (!ci) return null;
    resolved.push(ci);
    current = path.join(current, ci);
  }
  if (!fs.existsSync(current) || !fs.statSync(current).isFile()) return null;
  return resolved.join('/');
}

const ProductionFiles = [];
for (const root of ProductionRoots) {
  for (const file of WalkAllFiles(root)) {
    if (SourceExtensions.has(path.extname(file).toLowerCase())) {
      ProductionFiles.push(file);
    }
  }
}

const Headers = ProductionFiles.filter((f) => path.extname(f).toLowerCase() === '.hpp');
const Implementations = ProductionFiles.filter((f) => ImplExtensions.has(path.extname(f).toLowerCase()));

// Case-insensitive map: lower(LogicalPath) -> { logical, relative }
const FilePaths = new Map();
for (const prodFile of ProductionFiles) {
  const relative = path.relative(RepoRoot, prodFile).split(path.sep).join('/');
  const logical = relative.replace(/^(?:Include|Src)\//, '');
  const key = logical.toLowerCase();
  if (FilePaths.has(key)) {
    throw new Error(`Production include path has duplicate public/private owners: ${logical}`);
  }
  FilePaths.set(key, { logical, relative });
}

const Consumers = [...ProductionFiles];
for (const testRoot of [...TestLayoutRoots, 'Test/Experiments/Prism']) {
  const testPath = path.join(RepoRoot, testRoot);
  for (const file of WalkAllFiles(testPath)) {
    if (SourceExtensions.has(path.extname(file).toLowerCase())) {
      Consumers.push(file);
    }
  }
}

const RetiredIncludes = [
  'Prism/Runtime/Contract/DataPlane.hpp',
  'Prism/Runtime/Contract/Handler.hpp',
  'Prism/Composition/Adapters/TypedResult.hpp',
  'Prism/Composition/Adapters/DataPlane.hpp',
  'Prism/Composition/Adapters/ProtocolAdapter.hpp',
  'Prism/Composition/Adapters/DatagramService.hpp',
  'Prism/Composition/Adapters/Socks5Factory.hpp',
  'Prism/Composition/UdpService.hpp',
  'Prism/Composition/UdpServiceLogging.hpp',
  'Prism/Composition/Settings/Json.hpp',
  'Prism/Composition/Settings/Loader.hpp',
  'Prism/Runtime/Front/UdpFront.hpp',
  'Prism/Runtime/Front/QuicFront.hpp',
  'Prism/Foundation/Utility/Account/Directory.hpp',
  'Prism/Foundation/Utility/Account/Authenticator.hpp',
  'Prism/Foundation/Utility/Coroutine/Registry.hpp',
  'Prism/Foundation/Memory/CowMap.hpp',
  'Prism/Composition/Builtin/Builtin.hpp',
  'Prism/Lifecycle/Task/IdSet.hpp',
  'Prism/Boundary/Datagram/Association.hpp',
  'Prism/Net/UdpRelay.hpp',
  'Prism/Transport/Stream.hpp',
  'Prism/Transport/StreamAlgorithms.hpp',
  'Prism/Transport/NativeStreamRetirement.hpp',
  'Prism/Transport/Pad.hpp',
  'Prism/Transport/PadPolicy.hpp',
];
const RetiredIncludeSet = new Set(RetiredIncludes.map((p) => p.toLowerCase()));
const RetiredDirRegex = /^Prism\/(Ingress|Runtime\/(Front|Middleware)|Composition\/Api|Scheduler|Net\/Route|Net\/Outbound|Transport\/Pad)\//i;

for (const retiredPath of RetiredIncludes) {
  if (FilePaths.has(retiredPath.toLowerCase())) {
    Problems.push(`已要求退役的生产源码仍存在: ${retiredPath}`);
  }
}
for (const { logical } of FilePaths.values()) {
  if (RetiredDirRegex.test(logical) && SourceExtensions.has(path.extname(logical).toLowerCase())) {
    Problems.push(`已要求退役的生产目录仍公开源码: ${logical}`);
  }
}

for (const consumer of Consumers) {
  const relative = path.relative(RepoRoot, consumer).split(path.sep).join('/');
  const logicalRelative = relative.replace(/^(?:Include|Src)\//, '');
  const ext = path.extname(consumer).toLowerCase();
  const lines = ReadLines(consumer);
  if (logicalRelative.startsWith('Prism/') && ext === '.hpp' && lines.length > 600) {
    Problems.push(`${relative}: ${lines.length} 行超过 600`);
  }
  for (let index = 0; index < lines.length; ++index) {
    const match = lines[index].match(/^\s*#\s*include\s*[<"](Prism\/[^>"]+)[>"]/i);
    if (!match) continue;
    const inc = match[1];
    const position = `${relative}:${index + 1}`;
    let resolvedTestRelative = null;
    if (relative.startsWith('Test/')) {
      const exactTest = ResolveExactCasePath(RepoRoot, `Test/${inc}`);
      if (exactTest) {
        resolvedTestRelative = exactTest.slice('Test/'.length);
      }
    }
    const found = FilePaths.get(inc.toLowerCase());
    if (resolvedTestRelative) {
      if (resolvedTestRelative !== inc) {
        Problems.push(`${position} include大小写与测试文件路径不一致: ${inc} -> ${resolvedTestRelative}`);
      }
    } else if (!found) {
      Problems.push(`${position} 引用不存在的生产文件 ${inc}`);
    } else if (found.logical !== inc) {
      Problems.push(`${position} include大小写与真实路径不一致: ${inc} -> ${found.relative}`);
    } else if (relative.startsWith('Include/Prism/') && found.relative.startsWith('Src/Prism/')) {
      Problems.push(`${position} 公共头依赖 Src 私有头 ${inc}`);
    }

    if (RetiredIncludeSet.has(inc.toLowerCase()) || RetiredDirRegex.test(inc)) {
      Problems.push(`${position} 仍引用已要求退役的接口 ${inc}`);
    }
    if (/^Prism\/Protocols\//i.test(logicalRelative) && /^Prism\/(Application|Runtime)\//i.test(inc)) {
      Problems.push(`${position} 协议反向依赖 ${inc}`);
    }
    if (/^Prism\/Contracts\//i.test(logicalRelative) && /^Prism\/(Application|Runtime|Network\/Boundary|Protocols)\//i.test(inc)) {
      Problems.push(`${position} 中立合同依赖实现 ${inc}`);
    }
    if (
      /^Prism\/Runtime\//i.test(logicalRelative) &&
      (/^Prism\/Application\//i.test(inc) || /^Prism\/Protocols\/(?!Common\/|Transport\/Quic\/)/i.test(inc))
    ) {
      Problems.push(`${position} Runtime 依赖协议/装配实现 ${inc}`);
    }
    if (
      /^Prism\/Network\/Boundary\//i.test(logicalRelative) &&
      (/^Prism\/Application\//i.test(inc) || /^Prism\/Protocols\/(?!Common\/|Transport\/Quic\/)/i.test(inc))
    ) {
      Problems.push(`${position} Boundary 依赖协议/装配实现 ${inc}`);
    }
  }
}

const TestLayoutFiles = [];
for (const testRoot of TestLayoutRoots) {
  TestLayoutFiles.push(...WalkAllFiles(path.join(RepoRoot, testRoot)));
}

for (const testFile of TestLayoutFiles) {
  const testRelative = path.relative(RepoRoot, testFile).split(path.sep).join('/');
  const fileName = path.basename(testFile);
  const ext = path.extname(fileName);
  const extLower = ext.toLowerCase();
  const isGoReferenceTree = testRelative.startsWith('Test/Prism/Integration/Go/');
  if (!isGoReferenceTree) {
    const parts = testRelative.split('/');
    for (let i = 0; i < parts.length - 1; ++i) {
      if (!/^[A-Z][A-Za-z0-9]*$/.test(parts[i])) {
        Problems.push(`${testRelative} 目录未使用 PascalCase: ${parts[i]}`);
      }
    }
    let stem = fileName.slice(0, ext.length > 0 ? -ext.length : fileName.length);
    if (ext === '.go') {
      stem = stem.replace(/(?:_(?:windows|other))?(?:_test)?$/, '');
    }
    const isTrafficFixture = /^Test\/Prism\/CMake\/Fixtures\/TrafficBoundary\/[A-Z][A-Za-z0-9]*\.(?:h|c)\.txt$/.test(testRelative);
    if (fileName !== 'CMakeLists.txt' && !isTrafficFixture && !/^[A-Z][A-Za-z0-9]*$/.test(stem)) {
      Problems.push(`${testRelative} 文件名未使用 PascalCase`);
    }
  }
  if (SourceExtensions.has(extLower)) {
    const lines = ReadLines(testFile);
    if (lines.length > 800) {
      Problems.push(`${testRelative}: ${lines.length} 行超过测试文件 800 行上限`);
    }
    if (extLower === '.h' || extLower === '.cc' || extLower === '.cxx') {
      Problems.push(`${testRelative} 测试实现只使用 CPP，共享封装只使用 HPP`);
    }
    if (extLower === '.hpp') {
      const text = fs.readFileSync(testFile, 'utf8');
      if (/^\s*(?:TEST|TEST_F|TEST_P|TYPED_TEST|TYPED_TEST_P)\s*\(/m.test(text)) {
        Problems.push(`${testRelative} 将 GoogleTest 用例正文放入共享 HPP`);
      }
    }
  }
}

if (Problems.length > 0) {
  for (const p of Problems) console.log(p);
  console.log(`Prism contract gate FAILED: ${Problems.length} 个源码问题`);
  process.exit(1);
}

console.log(
  `Prism contract gate passed: ${Headers.length} headers, ${Implementations.length} production implementations, ${Consumers.length} source consumers; public/private includes, direction, exact path case, retired interfaces and ${TestLayoutFiles.length} test layout files checked`
);
