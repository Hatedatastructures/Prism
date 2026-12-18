/** HeaderOwnership.mjs - Prism Include/Src HPP ownership gate.
 *  Usage: node Scripts/Architecture/HeaderOwnership.mjs [--repo-root <path>]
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

const IncludeRoot = path.join(RepoRoot, 'Include', 'Prism');
const SourceRoot = path.join(RepoRoot, 'Src', 'Prism');
const TestSupportDir = path.join(RepoRoot, 'Test', 'TestSupport');
const ExperimentDir = path.join(RepoRoot, 'Test', 'Experiments', 'Prism');
const ProductionCmakeRoot = path.join(RepoRoot, 'Src', 'Prism');
const TestSupportCmake = path.join(TestSupportDir, 'CMakeLists.txt');
const RequiredPaths = [IncludeRoot, SourceRoot, TestSupportDir, ProductionCmakeRoot, TestSupportCmake];

function AssertExactPathCase(targetPath) {
  const fullPath = path.resolve(targetPath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Required path not found: ${fullPath}`);
  }
  const parsed = path.parse(fullPath);
  let current = parsed.root;
  const relative = fullPath.slice(parsed.root.length).replace(/^[\\/]+/, '');
  for (const component of relative.split(/[\\/]+/)) {
    if (!component) continue;
    const entries = fs.readdirSync(current);
    if (!entries.includes(component)) {
      throw new Error(`Path case mismatch: requested '${fullPath}', missing exact entry '${component}' in '${current}'`);
    }
    current = path.join(current, component);
  }
}

for (const required of RequiredPaths) {
  AssertExactPathCase(required);
}

function ToRepoRelative(token, baseDirectory) {
  let value = token.replace(/^["']|["']$/g, '');
  value = value.replaceAll('${PROJECT_SOURCE_DIR}/', `${RepoRoot}/`);
  value = value.replaceAll('${CMAKE_SOURCE_DIR}/', `${RepoRoot}/`);
  value = value.replaceAll('${CMAKE_CURRENT_SOURCE_DIR}/', `${baseDirectory}/`);
  const resolved = path.isAbsolute(value) ? path.resolve(value) : path.resolve(baseDirectory, value);
  return path.relative(RepoRoot, resolved).split(path.sep).join('/');
}

function MatchTokens(text) {
  return [...text.matchAll(/"[^"]*"|\S+/g)].map((m) => m[0].replace(/^["']|["']$/g, ''));
}

function CollectProductionHeaderRegistrations(cmakeFile) {
  const text = fs.readFileSync(cmakeFile, 'utf8');
  const directory = path.dirname(cmakeFile);
  const variables = new Map();
  for (const match of text.matchAll(/\bset\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*([\s\S]*?)\)/gi)) {
    const name = match[1];
    const items = MatchTokens(match[2]).filter((v) => /\.hpp$/i.test(v));
    if (items.length > 0) {
      variables.set(name, items);
    }
  }

  const registrations = [];
  for (const match of text.matchAll(/PrismAdd(?:Interface|Static)Target\s*\(([\s\S]*?)\)/gi)) {
    const tokens = MatchTokens(match[1]);
    if (tokens.length < 1) continue;
    const target = tokens[0];
    let section = '';
    for (const token of tokens.slice(1)) {
      if (token === 'HEADERS' || token === 'PRIVATE_HEADERS' || token === 'SOURCES') {
        section = token;
        continue;
      }
      if (section !== 'HEADERS' && section !== 'PRIVATE_HEADERS') continue;
      const varMatch = token.match(/^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/);
      if (varMatch) {
        const expandedList = variables.get(varMatch[1]) || [];
        for (const expanded of expandedList) {
          if (/\.hpp$/i.test(expanded)) {
            registrations.push({ target, path: ToRepoRelative(expanded, directory) });
          }
        }
        continue;
      }
      if (/\.hpp$/i.test(token)) {
        registrations.push({ target, path: ToRepoRelative(token, directory) });
      }
    }
  }
  return registrations;
}

function CollectLegacyTargetSources(cmakeFile) {
  const registrations = [];
  const directory = path.dirname(cmakeFile);
  const text = fs.readFileSync(cmakeFile, 'utf8').replace(/^[ \t]*#.*$/gm, '');
  for (const match of text.matchAll(/\btarget_sources\s*\(\s*([A-Za-z][A-Za-z0-9_]*)\s+(?:INTERFACE|PUBLIC|PRIVATE)\s+([\s\S]*?)\)/gi)) {
    const target = match[1];
    for (const token of MatchTokens(match[2])) {
      if (!/\.hpp$/i.test(token)) continue;
      registrations.push({ target, path: ToRepoRelative(token, directory) });
    }
  }
  return registrations;
}

function WalkFiles(directory, predicate, acc = []) {
  if (!fs.existsSync(directory) || !fs.statSync(directory).isDirectory()) return acc;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      WalkFiles(full, predicate, acc);
    } else if (predicate(entry.name)) {
      acc.push(full);
    }
  }
  return acc;
}

const DiskFileSet = new Set();
for (const root of [IncludeRoot, SourceRoot, TestSupportDir, ExperimentDir]) {
  for (const file of WalkFiles(root, (name) => name.toLowerCase().endsWith('.hpp'))) {
    DiskFileSet.add(path.relative(RepoRoot, file).split(path.sep).join('/'));
  }
}
const DiskFiles = [...DiskFileSet].sort();

const Registrations = [];
for (const cmakeFile of WalkFiles(ProductionCmakeRoot, (name) => name === 'CMakeLists.txt')) {
  Registrations.push(...CollectProductionHeaderRegistrations(cmakeFile));
}
Registrations.push(...CollectLegacyTargetSources(TestSupportCmake));
if (fs.existsSync(ExperimentDir) && fs.statSync(ExperimentDir).isDirectory()) {
  for (const cmakeFile of WalkFiles(ExperimentDir, (name) => name === 'CMakeLists.txt')) {
    Registrations.push(...CollectLegacyTargetSources(cmakeFile));
  }
}

const AllowedTargetPattern = /^(Prism[A-Za-z0-9]*|TestSupport|Experimental[A-Za-z0-9]*)$/;
const Problems = [];

const UnknownTargets = Registrations.filter((r) => !AllowedTargetPattern.test(r.target));
if (UnknownTargets.length > 0) {
  Problems.push('UNKNOWN TARGET (header registered on a non-module target):');
  for (const item of UnknownTargets) Problems.push(`  ${item.target}: ${item.path}`);
}

const OwnerMap = new Map();
for (const reg of Registrations) {
  const list = OwnerMap.get(reg.path) || [];
  list.push(reg.target);
  OwnerMap.set(reg.path, list);
}

const OwnedExactlyOnce = new Set();
for (const [headerPath, owners] of OwnerMap.entries()) {
  if (owners.length === 1) OwnedExactlyOnce.add(headerPath);
}

const Missing = DiskFiles.filter((file) => !OwnedExactlyOnce.has(file));
if (Missing.length > 0) {
  Problems.push('MISSING OR NOT UNIQUELY OWNED (on disk but not registered exactly once):');
  for (const file of Missing) Problems.push(`  ${file}`);
}

const Stale = [...OwnerMap.keys()].sort().filter((entry) => !DiskFileSet.has(entry));
if (Stale.length > 0) {
  Problems.push('STALE (registered but missing on disk):');
  for (const entry of Stale) Problems.push(`  ${entry}`);
}

const Duplicates = [...OwnerMap.entries()].filter(([, owners]) => owners.length > 1);
if (Duplicates.length > 0) {
  Problems.push('DUPLICATE (registered more than once):');
  for (const [headerPath, owners] of Duplicates) {
    Problems.push(`  ${owners.length}x ${headerPath} [${owners.join(', ')}]`);
  }
}

if (Problems.length > 0) {
  for (const line of Problems) console.log(line);
  console.log(`Prism Include/Src ownership gate FAILED: ${Problems.length} issue(s)`);
  process.exit(1);
}

console.log(
  `Prism Include/Src ownership gate passed: ${DiskFiles.length} headers, each registered exactly once; public headers, private headers, TestSupport, and experiment headers checked`
);
