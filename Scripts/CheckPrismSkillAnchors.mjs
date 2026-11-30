/**
 * CheckPrismSkillAnchors.mjs — 只读门禁：校验技能文件里声明的代码锚点与当前源码一致。
 *
 * 动机：技能正文写的是"哪个文件、哪个符号、哪个词表"。源码一重构，技能就会悄悄过期，
 * 代理按旧描述去找东西会直接扑空。本门禁把技能里声明的锚点与真实源码逐项比对，
 * 源码变了而技能没改就报错——防止文档与代码脱节。
 *
 * 用法：node Scripts/CheckPrismSkillAnchors.mjs [--full]
 *
 * 技能里的锚点声明格式（HTML 注释，不影响渲染）：
 *
 *   <!-- prism-anchor:<id>
 *   type=<path-set|dir-set|symbol-set|literal-list>
 *   key=value
 *   -->
 *   声明值, 逗号或换行分隔
 *   <!-- /prism-anchor -->
 */
import fs from "node:fs";
import path from "node:path";

const repoRoot = process.cwd();
const skillsRoot = path.join(repoRoot, ".agents", "skills");
const full = process.argv.includes("--full");

const BLOCK = /<!--\s*prism-anchor:([a-z0-9-]+)\s*\r?\n([\s\S]*?)\r?\n-->\s*\r?\n([\s\S]*?)<!--\s*\/prism-anchor\s*-->/g;

function parseDirectives(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^([a-z0-9-]+)\s*=\s*(.+)$/.exec(line.trim());
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}

function parseDeclared(text) {
  return text.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
}

// 存在性必须逐段大小写精确：Windows 上 fs.existsSync 对大小写不敏感，
// 「Test/prism/」这种错拼会被误判成存在，Linux CI 与编译器则直接找不到。
function existsExact(rel, kind) {
  let cur = ".";
  for (const seg of rel.split("/")) {
    let entries = null;
    try { entries = fs.readdirSync(cur); } catch { return false; }
    if (!entries.includes(seg)) return false;
    cur = path.join(cur, seg);
  }
  try {
    const st = fs.statSync(cur);
    return kind === "dir" ? st.isDirectory() : st.isFile();
  } catch { return false; }
}

function findFunctionBody(source, fnName) {
  let from = 0;
  while (true) {
    const idx = source.indexOf(fnName, from);
    if (idx < 0) return null;
    const brace = source.indexOf("{", idx);
    const semi = source.indexOf(";", idx);
    if (brace < 0 || (semi >= 0 && semi < brace)) { from = idx + fnName.length; continue; }
    let depth = 0;
    let inString = false;
    let inChar = false;
    let escaped = false;
    for (let i = brace; i < source.length; i++) {
      const ch = source[i];
      if (escaped) { escaped = false; continue; }
      if (inString) { if (ch === "\\") escaped = true; else if (ch === '"') inString = false; continue; }
      if (inChar) { if (ch === "\\") escaped = true; else if (ch === "'") inChar = false; continue; }
      if (ch === '"') { inString = true; continue; }
      if (ch === "'") { inChar = true; continue; }
      if (ch === "{") depth++;
      else if (ch === "}") { depth--; if (depth === 0) return source.slice(brace, i + 1); }
    }
    return null;
  }
}

const EXTRACTORS = {
  "function-strings": (source, directives) => {
    const fn = directives.function;
    if (!fn) return null;
    const body = findFunctionBody(source, fn);
    if (body === null) return null;
    return [...body.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
  },
  "field-key-names": (source) =>
    [...source.matchAll(/inline constexpr FieldKey<\w+>\s+(\w+)\{\};/g)].map((m) => m[1]),
  "class-names": (source) =>
    [...source.matchAll(/^\s*(?:class|struct)\s+(?:final\s+)?(\w+)/gm)].map((m) => m[1]),
};

const findings = [];
const counts = { pathSet: 0, dirSet: 0, symbolSet: 0, literalList: 0 };
let skillsScanned = 0;
let anchorsChecked = 0;

function fail(kind, skill, id, message) {
  findings.push({ kind, skill, id, message });
}

function compareLists(expected, actual, kind, skill, id, label) {
  if (expected.length === actual.length && expected.every((v, i) => v === actual[i])) return true;
  const missing = expected.filter((v) => !actual.includes(v));
  const extra = actual.filter((v) => !expected.includes(v));
  const orderOnly = missing.length === 0 && extra.length === 0;
  fail(kind, skill, id, orderOnly
    ? `${label}顺序不一致：声明 ${expected.join(",")}；源码 ${actual.join(",")}`
    : `${label}与源码不一致：声明缺少 [${missing.join(",")}]；源码多出 [${extra.join(",")}]`);
  return false;
}

if (!fs.existsSync(skillsRoot)) {
  console.error(`缺少技能根目录: ${skillsRoot}`);
  process.exit(1);
}

for (const dir of fs.readdirSync(skillsRoot, { withFileTypes: true })) {
  if (!dir.isDirectory()) continue;
  const skillFile = path.join(skillsRoot, dir.name, "SKILL.md");
  if (!fs.existsSync(skillFile)) continue;
  skillsScanned++;

  const content = fs.readFileSync(skillFile, "utf8");
  const ids = new Set();
  let skillAnchors = 0;

  for (const match of content.matchAll(BLOCK)) {
    const [, id, directiveText, valueText] = match;
    skillAnchors++;
    anchorsChecked++;
    const directives = parseDirectives(directiveText);
    const declared = parseDeclared(valueText);
    const type = directives.type;

    if (ids.has(id)) {
      fail("duplicate-anchor", dir.name, id, "同一技能内锚点 id 重复");
    }
    ids.add(id);

    if (!declared.length) {
      fail("empty-anchor", dir.name, id, "锚点没有声明值");
      continue;
    }

    if (type === "path-set") {
      counts.pathSet++;
      for (const p of declared) {
        // 尾斜杠表示目录，其余按文件判定；两者都必须逐段大小写精确。
        const kind = p.endsWith("/") ? "dir" : "file";
        const rel = p.endsWith("/") ? p.replace(/\/+$/, "") : p;
        if (!existsExact(rel, kind)) fail("path-missing", dir.name, id, `路径不存在或大小写不符: ${p}`);
      }
      continue;
    }

    if (type === "dir-set") {
      counts.dirSet++;
      const parent = directives.parent;
      if (!parent || !existsExact(parent, "dir")) {
        fail("dir-parent-missing", dir.name, id, `父目录不存在: ${parent}`);
        continue;
      }
      const excludes = (directives.exclude ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      const actual = fs.readdirSync(path.join(repoRoot, parent), { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name)
        .filter((n) => !excludes.some((x) => n.toLowerCase().includes(x)))
        .sort();
      compareLists([...declared].sort(), actual, "dir-set", dir.name, id, "子目录集合");
      continue;
    }

    if (type === "symbol-set") {
      counts.symbolSet++;
      const sources = (directives.source ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      const missingSources = sources.filter((s) => !existsExact(s, "file"));
      if (missingSources.length) {
        fail("source-missing", dir.name, id, `源文件不存在或大小写不符: ${missingSources.join(",")}`);
        continue;
      }
      const texts = sources.map((s) => fs.readFileSync(path.join(repoRoot, s), "utf8"));
      for (const symbol of declared) {
        const found = texts.some((t) => new RegExp(`\\b${symbol.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(t));
        if (!found) fail("symbol-missing", dir.name, id, `符号在任何源文件中都不存在: ${symbol}`);
      }
      continue;
    }

    if (type === "literal-list") {
      counts.literalList++;
      const source = directives.source;
      const extract = directives.extract;
      if (!source || !existsExact(source, "file")) {
        fail("source-missing", dir.name, id, `源文件不存在或大小写不符: ${source}`);
        continue;
      }
      const extractor = EXTRACTORS[extract];
      if (!extractor) {
        fail("unknown-extractor", dir.name, id, `未登记的提取器: ${extract}`);
        continue;
      }
      const actual = extractor(fs.readFileSync(path.join(repoRoot, source), "utf8"), directives);
      if (actual === null) {
        fail("extract-failed", dir.name, id, `无法从 ${source} 提取 ${extract}`);
        continue;
      }
      compareLists(declared, actual, "literal-list", dir.name, id, "词表");
      continue;
    }

    fail("unknown-type", dir.name, id, `未登记的锚点类型: ${type}`);
  }

  if (skillAnchors === 0) {
    fail("no-anchor", dir.name, "-", "技能没有声明任何代码锚点，无法保证与源码同步");
  }
}

const summary = {
  skillsScanned,
  anchorsChecked,
  ...counts,
  failures: findings.length,
};
console.log(JSON.stringify(summary, null, 2));

const shown = full ? findings : findings.slice(0, 40);
for (const f of shown) {
  console.log(`  [${f.kind}] ${f.skill}:${f.id}\n      ${f.message}`);
}
if (!full && findings.length > 40) console.log(`  （还有 ${findings.length - 40} 条，用 --full 展开）`);

process.exit(findings.length === 0 ? 0 : 1);
