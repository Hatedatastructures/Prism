/** @brief 创建已登记范围的源码快照，并用 --diff 比较文件变化。 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const root = process.cwd();
const SNAP_DIR = ".cache/source-snapshots";
const rel = (p) => path.relative(root, p).split(path.sep).join("/");

const SCOPES = [
  ["Include/Prism", /\.(hpp|h|cpp|cxx|cc)$/i],
  ["Src/Prism", /\.(hpp|h|cpp|cxx|cc)$/i],
  ["Test/Prism", /\.(hpp|cpp)$/i],
  ["Scripts", /^(?:Check.*|SrcSnap|.*Test)\.(?:mjs|ps1)$/i],
];
const EXTRA = [
  "Src/Prism/CMakeLists.txt",
  "Src/Prism/CMake/Boundary.cmake",
  "Src/Prism/CMake/Targets.cmake",
  "Src/Prism/CMake/PrismLinks.cmake",
  "CMakeLists.txt",
  "Test/CMakeLists.txt",
  "Test/Prism/CMakeLists.txt",
  "Include/Prism/Application/Configuration/Prism.json",
];

/**
 * @brief 递归收集文件名匹配的路径。
 * @param dir 要遍历的目录。
 * @param re 匹配文件名的表达式。
 * @param acc 接收结果的数组。
 * @return 追加匹配路径后的结果数组。
 */
function walk(dir, re, acc) {
  if (!fs.existsSync(dir)) {
    return acc;
  }
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      walk(p, re, acc);
    } else if (re.test(e.name)) {
      acc.push(p);
    }
  }
  return acc;
}

/**
 * @brief 收集范围内的文件及额外登记的文件。
 * @return 去重并按相对路径排序的文件路径。
 */
function collect() {
  const files = new Set();
  for (const [scope, re] of SCOPES) {
    for (const f of walk(path.join(root, scope), re, [])) {
      files.add(f);
    }
  }
  for (const e of EXTRA) {
    const p = path.join(root, e);
    if (fs.existsSync(p)) {
      files.add(p);
    }
  }
  return [...files].sort((a, b) => rel(a).localeCompare(rel(b)));
}

/**
 * @brief 计算文件内容及整份清单的摘要。
 * @return 带采集时间、根目录和文件信息的清单。
 */
const manifest = () => {
  const entries = {};
  for (const f of collect()) {
    const buf = fs.readFileSync(f);
    entries[rel(f)] = {
      sha256: crypto.createHash("sha256").update(buf).digest("hex"),
      bytes: buf.length,
      lines: buf.toString("utf8").split("\n").length,
    };
  }
  // 按路径与摘要排序，避免遍历顺序影响聚合摘要。
  const aggregate = crypto.createHash("sha256")
    .update(Object.entries(entries).map(([k, v]) => k + "=" + v.sha256).sort().join("\n"))
    .digest("hex");
  return {
    capturedAt: new Date().toISOString(),
    root,
    aggregate,
    fileCount: Object.keys(entries).length,
    entries,
  };
};

const args = process.argv.slice(2);
const diffIdx = args.indexOf("--diff");

if (diffIdx === -1) {
  const m = manifest();
  fs.mkdirSync(path.join(root, SNAP_DIR), { recursive: true });
  const stamp = m.capturedAt.replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const out = path.join(root, SNAP_DIR, `snapshot-${stamp}.json`);
  fs.writeFileSync(out, JSON.stringify(m, null, 2));
  console.log(JSON.stringify({
    capturedAt: m.capturedAt,
    fileCount: m.fileCount,
    aggregate: m.aggregate,
    written: rel(out),
  }, null, 1));
  process.exit(0);
}

const prevPath = args[diffIdx + 1];
const prev = JSON.parse(fs.readFileSync(
  path.isAbsolute(prevPath) ? prevPath : path.join(root, prevPath),
  "utf8",
));
const cur = manifest();
const added = [];
const removed = [];
const changed = [];
for (const [p, v] of Object.entries(cur.entries)) {
  const o = prev.entries[p];
  if (!o) {
    added.push(p);
  } else if (o.sha256 !== v.sha256) {
    changed.push(`${p}  ${o.sha256.slice(0, 12)} → ${v.sha256.slice(0, 12)}`);
  }
}
for (const p of Object.keys(prev.entries)) {
  if (!cur.entries[p]) {
    removed.push(p);
  }
}
console.log(JSON.stringify({
  baselineCapturedAt: prev.capturedAt,
  currentCapturedAt: cur.capturedAt,
  baselineAggregate: prev.aggregate,
  currentAggregate: cur.aggregate,
  counts: {
    changed: changed.length,
    added: added.length,
    removed: removed.length,
    files: cur.fileCount,
  },
  changed,
  added,
  removed,
}, null, 1));
process.exit(changed.length + added.length + removed.length === 0 ? 0 : 1);
