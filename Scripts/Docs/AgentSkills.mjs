/** AgentSkills.mjs - 校验 .agents/skills 与 .claude/skills 清单、frontmatter、路径引用与退役技能名。
 *  Usage: node Scripts/Docs/AgentSkills.mjs [--repo-root <path>]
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
const RepositoryRoot = path.resolve(values['repo-root'] || positionals[0] || DefaultRoot);

// 权威层：`.agents/skills` 是跨代理标准位置；适配层：`.claude/skills` 只是指向权威层的薄入口壳。
const AuthoritativeRoot = path.join(RepositoryRoot, '.agents', 'skills');
const AdapterRoot = path.join(RepositoryRoot, '.claude', 'skills');

const ExpectedNames = [
  'async-audit',
  'crypto-audit',
  'debug-cpp',
  'error-leak-audit',
  'map-config',
  'memory-audit',
  'parse-proxylog',
  'prism-coding-style',
  'prism-doxygen-style',
  'protocol-handler',
  'recognition-audit',
  'test-workflow',
  'transport-audit',
];

const RetiredSkillNames = [
  'analyze-module',
  'audit-memory',
  'co-lifecycle-audit',
  'concurrency-audit',
  'coroutine-audit',
  'dpi-audit',
  'enforce-coding',
  'error-chain-audit',
  'leak-audit',
  'mux-audit',
  'pool-audit',
  'probe-audit',
  'replay-audit',
  'review-test',
  'traffic-audit',
  'tunnel-audit',
  'write-test',
];

const ForbiddenPatterns = [
  /benchmarks\//,
  /handshake\/recognition/,
  /session::diversion/,
  /fault::code/,
  /exception::deviant/,
  /src\/configuration\.json/,
  /H:\/wiki/,
  /src\/project/,
  /pipeline\/protocols/,
  /forward_add_test/,
  /scaffold_harness_docs\.py/,
  /pre-exec-cleanup/,
  /AddProductionTest/,
  /AddPreviewTest/,
  /AddContractTest/,
  /Test\/TestSupport\/Preview\//,
];

const AdapterMaxLines = 20;
const Failures = [];

function EscapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function GetFrontmatterField(content, field) {
  const re = new RegExp(`^${EscapeRegex(field)}:\\s*(.+?)\\s*$`, 'm');
  const match = content.match(re);
  return match ? match[1] : null;
}

function GetSkillNames(root) {
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) return [];
  return fs
    .readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && fs.existsSync(path.join(root, entry.name, 'SKILL.md')))
    .map((entry) => entry.name)
    .sort();
}

function WalkFiles(root, acc = []) {
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) return acc;
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) WalkFiles(full, acc);
    else acc.push(full);
  }
  return acc;
}

function CheckPathReferences(content, skillFile) {
  const re = /`((?:Include|Src|Test|Scripts|Docs|logs)\/[^`\r\n]+)`/g;
  for (const match of content.matchAll(re)) {
    const ref = match[1];
    if (/[<>*?]/.test(ref) || /\$\{/.test(ref)) continue;
    const relativePath = ref.replace(/#.*$/, '').replace(/:\d+(?:-\d+)?$/, '');
    const candidate = path.join(RepositoryRoot, relativePath);
    if (!fs.existsSync(candidate)) {
      Failures.push(`Missing skill path reference '${ref}': ${skillFile}`);
    }
  }
}

if (!fs.existsSync(AuthoritativeRoot) || !fs.statSync(AuthoritativeRoot).isDirectory()) {
  Failures.push(`Missing authoritative skill root: ${AuthoritativeRoot}`);
}

const AuthoritativeNames = GetSkillNames(AuthoritativeRoot);
const ExpectedSorted = [...ExpectedNames].sort();
const ExpectedSet = new Set(ExpectedSorted);
const AuthSet = new Set(AuthoritativeNames);

for (const name of ExpectedSorted) {
  if (!AuthSet.has(name)) Failures.push(`Missing authoritative skill directory: ${name}`);
}
for (const name of AuthoritativeNames) {
  if (!ExpectedSet.has(name)) Failures.push(`Unexpected authoritative skill directory: ${name}`);
}

if (fs.existsSync(AuthoritativeRoot) && fs.statSync(AuthoritativeRoot).isDirectory()) {
  for (const entry of fs.readdirSync(AuthoritativeRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const skillFile = path.join(AuthoritativeRoot, entry.name, 'SKILL.md');
    if (!fs.existsSync(skillFile) || !fs.statSync(skillFile).isFile()) {
      Failures.push(`Missing SKILL.md: ${entry.name}`);
      continue;
    }
    const content = fs.readFileSync(skillFile, 'utf8');
    if (!/^---\s*\r?\n[\s\S]*?^---\s*\r?\n/m.test(content)) {
      Failures.push(`Missing frontmatter: ${skillFile}`);
    }
    const skillName = GetFrontmatterField(content, 'name');
    if (!skillName) {
      Failures.push(`Invalid or missing skill name: ${skillFile}`);
    } else if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(skillName)) {
      Failures.push(`Skill name must be lowercase kebab-case: ${skillFile}`);
    } else if (skillName !== entry.name) {
      Failures.push(`Directory/name mismatch: ${skillFile}`);
    }
    if (!/^description:\s*\S+/m.test(content)) {
      Failures.push(`Missing description: ${skillFile}`);
    }
    for (const pattern of ForbiddenPatterns) {
      if (pattern.test(content)) {
        Failures.push(`Stale or forbidden reference '${pattern.source}': ${skillFile}`);
      }
    }
    for (const retired of RetiredSkillNames) {
      const re = new RegExp(`(?<![a-z0-9-])${EscapeRegex(retired)}(?![a-z0-9-])`);
      if (re.test(content)) {
        Failures.push(`Retired skill reference '${retired}': ${skillFile}`);
      }
    }
    CheckPathReferences(content, skillFile);
  }
}

for (const file of WalkFiles(AuthoritativeRoot)) {
  if (path.basename(file) !== 'SKILL.md') {
    Failures.push(`Untracked authoritative skill support file: ${file}`);
  }
  if (path.extname(file).toLowerCase() === '.py') {
    Failures.push(`Python skill file is not allowed: ${file}`);
  }
}

const AdapterNames = GetSkillNames(AdapterRoot);
const AdapterSet = new Set(AdapterNames);
for (const name of AuthoritativeNames) {
  if (!AdapterSet.has(name)) Failures.push(`Missing Claude adapter skill directory: ${name}`);
}
for (const name of AdapterNames) {
  if (!AuthSet.has(name)) Failures.push(`Unexpected Claude adapter skill directory: ${name}`);
}

for (const name of AdapterNames) {
  const adapterFile = path.join(AdapterRoot, name, 'SKILL.md');
  const authoritativeFile = path.join(AuthoritativeRoot, name, 'SKILL.md');
  if (!fs.existsSync(adapterFile) || !fs.existsSync(authoritativeFile)) continue;

  const adapterContent = fs.readFileSync(adapterFile, 'utf8');
  const authoritativeContent = fs.readFileSync(authoritativeFile, 'utf8');

  for (const field of ['name', 'description']) {
    const adapterVal = GetFrontmatterField(adapterContent, field);
    const authVal = GetFrontmatterField(authoritativeContent, field);
    if (adapterVal !== authVal) {
      Failures.push(`Claude adapter frontmatter '${field}' drifted from authoritative copy: ${name}`);
    }
  }

  const pointer = `.agents/skills/${name}/SKILL.md`;
  if (!adapterContent.includes(pointer)) {
    Failures.push(`Claude adapter does not point at the authoritative copy: ${name}`);
  }

  const adapterLines = adapterContent.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n').length;
  if (adapterLines > AdapterMaxLines) {
    Failures.push(`Claude adapter is too long (${adapterLines} > ${AdapterMaxLines}): ${name}`);
  }

  for (const pattern of ForbiddenPatterns) {
    if (pattern.test(adapterContent)) {
      Failures.push(`Stale or forbidden reference '${pattern.source}': ${adapterFile}`);
    }
  }
  CheckPathReferences(adapterContent, adapterFile);
}

for (const file of WalkFiles(AdapterRoot)) {
  if (path.basename(file) !== 'SKILL.md') {
    Failures.push(`Untracked Claude adapter support file: ${file}`);
  }
}

for (const rulesFile of [path.join(RepositoryRoot, 'AGENTS.md'), path.join(RepositoryRoot, 'CLAUDE.md')]) {
  if (!fs.existsSync(rulesFile) || !fs.statSync(rulesFile).isFile()) continue;
  const content = fs.readFileSync(rulesFile, 'utf8');
  const refs = new Set([...content.matchAll(/\.agents[\\/]skills[\\/]([a-z0-9-]+)/g)].map((m) => m[1]));
  for (const ref of [...refs].sort()) {
    if (!ExpectedSet.has(ref)) {
      Failures.push(`Unknown authoritative skill reference '${ref}': ${rulesFile}`);
    }
  }
}

if (Failures.length > 0) {
  for (const failure of Failures) console.log(`FAIL: ${failure}`);
  process.exit(1);
}

console.log(`OK: ${ExpectedNames.length} authoritative skills + ${AdapterNames.length} Claude adapters validated`);
