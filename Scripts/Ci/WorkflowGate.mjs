/** WorkflowGate.mjs - lightweight GitHub workflow and embedded-shell gate.
 *  Usage: node Scripts/Ci/WorkflowGate.mjs [--workflow-path <path>]
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const DefaultRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const { values, positionals } = parseArgs({
  options: { 'workflow-path': { type: 'string' } },
  allowPositionals: true,
});
const WorkflowPath = path.resolve(
  values['workflow-path'] || positionals[0] || path.join(DefaultRoot, '.github', 'workflows', 'build.yml')
);

if (!fs.existsSync(WorkflowPath) || !fs.statSync(WorkflowPath).isFile()) {
  console.error(`Workflow not found: ${WorkflowPath}`);
  process.exit(1);
}

const RawText = fs.readFileSync(WorkflowPath, 'utf8').replace(/\r\n/g, '\n');
const Lines = RawText.endsWith('\n') ? RawText.slice(0, -1).split('\n') : RawText.split('\n');
const WorkflowText = Lines.join('\n');
const Problems = [];

for (const job of ['build-windows', 'build-linux', 'build-linux-asan', 'build-macos']) {
  const hasJob = new RegExp(`^  ${job}:\\s*$`, 'm').test(WorkflowText);
  const needsGate = new RegExp(`^  ${job}:\\s*\\n\\s+needs:\\s+gate\\s*$`, 'm').test(WorkflowText);
  if (hasJob && !needsGate) {
    Problems.push(`${job} must declare needs: gate`);
  }
}

for (const match of WorkflowText.matchAll(/^\s+- name:\s+Run Tests\s*\n([\s\S]*?)(?=^\s+- name:|^\s{2}\w|(?![\s\S]))/gm)) {
  if (!/--no-tests=error/.test(match[1])) {
    Problems.push('Run Tests must pass --no-tests=error');
  }
}

const GetIndent = (line) => line.length - line.trimStart().length;

function ExtractRunBlock(runLineIndex) {
  const runIndent = GetIndent(Lines[runLineIndex]);
  const content = [];
  let end = runLineIndex;
  for (let i = runLineIndex + 1; i < Lines.length; ++i) {
    const raw = Lines[i];
    if (raw.trim().length > 0 && GetIndent(raw) <= runIndent) break;
    end = i;
    if (raw.trim().length === 0) {
      content.push('');
      continue;
    }
    const contentIndent = Math.min(raw.length, runIndent + 2);
    content.push(raw.slice(contentIndent));
  }
  return { start: runLineIndex, end, indent: runIndent, script: content.join('\n') };
}

const StepNames = new Map();
const RunBlocks = [];

for (let i = 0; i < Lines.length; ++i) {
  const line = Lines[i];
  const nameMatch = line.match(/^\s*-\s+name:\s*(.+?)\s*$/);
  if (nameMatch) {
    StepNames.set(i, nameMatch[1]);
    continue;
  }
  if (/^\s*run:\s*\|\s*$/.test(line)) {
    const block = ExtractRunBlock(i);
    let step = '';
    for (let s = i - 1; s >= 0; --s) {
      if (StepNames.has(s)) {
        step = StepNames.get(s);
        break;
      }
    }
    RunBlocks.push({ block, step });
    continue;
  }
  if (/^\s*run:\s*[^|].*$/.test(line)) {
    const runIndent = GetIndent(line);
    for (let next = i + 1; next < Lines.length; ++next) {
      if (Lines[next].trim().length === 0) continue;
      const trimmed = Lines[next].trim();
      if (GetIndent(Lines[next]) > runIndent && (trimmed === '}' || trimmed === 'fi')) {
        Problems.push(`Line ${next + 1}: shell terminator '${trimmed}' is outside the preceding run block`);
      }
      break;
    }
  }
}

if (RunBlocks.length === 0) {
  Problems.push('No literal run blocks found');
}

const IsCi = /^(1|true)$/i.test(process.env.CI || '');

function ValidatePowerShellBlock(step, script) {
  const probe = spawnSync('pwsh', ['-NoProfile', '-Command', 'exit 0'], { stdio: 'ignore' });
  if (probe.error || probe.status !== 0) {
    const message = `${step} PowerShell validation unavailable: pwsh is not executable`;
    if (IsCi) Problems.push(message);
    else console.warn(`Warning: ${message}; skipped for this local run`);
    return;
  }
  const checker = [
    '$Script = [Console]::In.ReadToEnd()',
    '$Tokens = $null; $Errors = $null',
    '[void][System.Management.Automation.Language.Parser]::ParseInput($Script, [ref]$Tokens, [ref]$Errors)',
    'if ($Errors.Count -gt 0) { [Console]::Error.WriteLine($Errors[0].Message); exit 1 }',
  ].join('; ');
  const res = spawnSync('pwsh', ['-NoProfile', '-Command', checker], { input: script, encoding: 'utf8' });
  if (res.status !== 0) {
    Problems.push(`${step} PowerShell parse failed: ${(res.stderr || '').trim() || `exit ${res.status}`}`);
  }
}

function ValidateBashBlock(step, script) {
  let command = 'bash';
  let args = ['-n'];
  let ok = false;
  const direct = spawnSync('bash', ['-c', 'exit 0'], { stdio: 'ignore' });
  if (!direct.error && direct.status === 0) {
    ok = true;
  } else if (process.platform === 'win32') {
    const wsl = spawnSync('wsl.exe', ['--exec', 'bash', '-c', 'exit 0'], { stdio: 'ignore' });
    if (!wsl.error && wsl.status === 0) {
      command = 'wsl.exe';
      args = ['--exec', 'bash', '-n'];
      ok = true;
    }
  }
  if (!ok) {
    const message = `${step} Bash validation unavailable: bash is not executable`;
    if (IsCi) Problems.push(message);
    else console.warn(`Warning: ${message}; skipped for this local run`);
    return;
  }
  const res = spawnSync(command, args, { input: script, encoding: 'utf8' });
  if (res.status !== 0) {
    Problems.push(`${step} Bash parse failed with exit code ${res.status}`);
  }
}

for (const { block, step } of RunBlocks) {
  if (step === 'Run Tests' && block.script.trim().length === 0) {
    Problems.push('Run Tests has an empty literal run block');
    continue;
  }
  if (step === 'Run Tests') {
    if (/^\s*if\s*\([^\r\n]*\)\s*\{/m.test(block.script)) {
      ValidatePowerShellBlock(step, block.script);
    }
    if (/^\s*if\s+\[/m.test(block.script)) {
      ValidateBashBlock(step, block.script);
    }
  }
}

const StepIndentSet = new Set(
  Lines.filter((l) => /^\s*-\s+name:/.test(l)).map((l) => GetIndent(l))
);
if (StepIndentSet.size > 1) {
  Problems.push(`Workflow step indentation is inconsistent: ${[...StepIndentSet].sort((a, b) => a - b).join(', ')}`);
}

if (Problems.length > 0) {
  console.log('Workflow gate FAILED:');
  for (const p of Problems) console.log(`  ${p}`);
  process.exit(1);
}

console.log(`Workflow gate passed: ${RunBlocks.length} literal run blocks checked`);
