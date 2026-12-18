/**
 * Prism 本地账户自动生成与二维码订阅网页工作台（仅监听 127.0.0.1，零外部依赖）。
 * 由 `node Scripts/AccountSub.mjs --web` 或双击 `Scripts/AccountSub.cmd` 启动。
 */
import {spawn} from 'node:child_process';
import {createHash, randomBytes, timingSafeEqual} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {isIPv4} from 'node:net';
import {dirname, join, resolve} from 'node:path';
import {
    CreateQrPng,
    CycleKindMap,
    DetectDefaultConfig,
    FindLocalPrivateInterface,
    FindQrDirectory,
    GenerateAccountEntry,
    HashHex,
    LifetimeMs,
    LoadExistingAccount,
    NetworkId,
    PickPrimaryUri,
    RandomRoute,
    RepoRoot,
    ResolveServerHost,
    SynthesizeSubscription,
    WriteFileAtomic,
} from './AccountSub.mjs';

function OpenBrowser(Url) {
    try {
        if (process.platform === 'win32') {
            spawn('cmd', ['/c', 'start', '', Url], {detached: true, stdio: 'ignore'}).unref();
        } else if (process.platform === 'darwin') {
            spawn('open', [Url], {detached: true, stdio: 'ignore'}).unref();
        } else {
            spawn('xdg-open', [Url], {detached: true, stdio: 'ignore'}).unref();
        }
    } catch {
        // 忽略无图形界面环境下打开浏览器失败
    }
}

function ReadBody(Request, Limit = 64 * 1024) {
    return new Promise((Resolve, Reject) => {
        const Chunks = [];
        let Total = 0;
        Request.on('data', Chunk => {
            Total += Chunk.length;
            if (Total > Limit) {
                Reject(new Error('请求正文过大'));
                Request.destroy();
                return;
            }
            Chunks.push(Chunk);
        });
        Request.on('end', () => Resolve(Buffer.concat(Chunks).toString('utf8')));
        Request.on('error', Reject);
    });
}

function SendJson(Response, Status, Payload) {
    const Body = Buffer.from(JSON.stringify(Payload), 'utf8');
    Response.writeHead(Status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Length': Body.length,
    });
    Response.end(Body);
}

function RenderStudioHtml(Token) {
    return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Prism 账户与二维码订阅工作台</title>
<style>
:root {
  --canvas: #f6f8fa; --surface: #ffffff; --subtle: #f6f8fa;
  --ink: #1f2328; --ink-soft: #3d444d; --muted: #59636e;
  --line: #d1d9e0; --accent: #0969da; --accent-hover: #0550ae; --on-accent: #ffffff;
  --good: #1a7f37; --good-bg: #dafbe1; --warn: #9a6700; --warn-bg: #fff8c5;
  --danger: #cf222e; --danger-bg: #ffebe9;
  --mono: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace;
  --sans: "Inter", "Noto Sans SC", "Microsoft YaHei UI", system-ui, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root[data-theme="auto"] {
    --canvas: #0d1117; --surface: #151b23; --subtle: #1c232d;
    --ink: #f0f6fc; --ink-soft: #c9d1d9; --muted: #9198a1;
    --line: #30363e; --accent: #4493f8; --accent-hover: #79c0ff; --on-accent: #0d1117;
    --good: #3fb950; --good-bg: #193125; --warn: #d29922; --warn-bg: #2d2b1f;
    --danger: #f85149; --danger-bg: #2c2026;
  }
}
:root[data-theme="dark"] {
  --canvas: #0d1117; --surface: #151b23; --subtle: #1c232d;
  --ink: #f0f6fc; --ink-soft: #c9d1d9; --muted: #9198a1;
  --line: #30363e; --accent: #4493f8; --accent-hover: #79c0ff; --on-accent: #0d1117;
  --good: #3fb950; --good-bg: #193125; --warn: #d29922; --warn-bg: #2d2b1f;
  --danger: #f85149; --danger-bg: #2c2026;
}
* { box-sizing: border-box; }
body {
  margin: 0; font-family: var(--sans); background: var(--canvas); color: var(--ink);
  font-size: 14px; line-height: 1.5;
}
.wrap { max-width: 1220px; margin: 0 auto; padding: 20px 18px 36px; }
header.top {
  display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
  padding-bottom: 16px; border-bottom: 1px solid var(--line); margin-bottom: 18px;
}
header.top h1 { margin: 0; font-size: 20px; font-weight: 650; letter-spacing: -0.02em; }
.meta-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 6px; font-size: 12px; color: var(--muted); }
.pill {
  display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px;
  border-radius: 999px; border: 1px solid var(--line); background: var(--surface); color: var(--ink-soft);
}
.grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 18px; align-items: start; }
@media (min-width: 960px) { .grid { grid-template-columns: 380px minmax(0, 1fr); } }
.card {
  background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 16px;
}
.card h2 { margin: 0 0 12px; font-size: 15px; font-weight: 620; }
.field { display: grid; gap: 5px; margin-bottom: 11px; }
.field label { font-size: 12px; font-weight: 560; color: var(--ink-soft); }
input[type="text"], input[type="number"], select, textarea {
  width: 100%; padding: 8px 10px; border: 1px solid var(--line); border-radius: 8px;
  background: var(--surface); color: var(--ink); font: inherit;
}
textarea.code {
  min-height: 220px; font-family: var(--mono); font-size: 12px; white-space: pre; resize: vertical;
}
.row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.check {
  display: flex; align-items: center; gap: 8px; padding: 8px 10px; border: 1px solid var(--line);
  border-radius: 8px; background: var(--subtle); margin-bottom: 8px; cursor: pointer; font-size: 13px;
}
button {
  appearance: none; border: 1px solid var(--line); background: var(--surface); color: var(--ink);
  padding: 8px 13px; border-radius: 8px; font: inherit; font-weight: 560; cursor: pointer;
}
button:hover { border-color: var(--accent); }
button.primary { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
button.primary:hover { background: var(--accent-hover); }
button.danger { background: var(--danger-bg); color: var(--danger); border-color: var(--danger); }
button:disabled { opacity: 0.55; cursor: not-allowed; }
.acct-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.acct-chip {
  padding: 4px 10px; border-radius: 999px; font-size: 12px; background: var(--subtle);
}
.tabs { display: flex; gap: 6px; flex-wrap: wrap; border-bottom: 1px solid var(--line); padding-bottom: 10px; margin-bottom: 14px; }
.tab-btn[aria-selected="true"] { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
.qr-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
.qr-box {
  display: grid; gap: 10px; justify-items: center; text-align: center;
  padding: 16px; border: 1px solid var(--line); border-radius: 10px; background: var(--subtle);
}
.qr-img-wrap {
  background: #ffffff; padding: 10px; border-radius: 10px; border: 1px solid var(--line);
}
.qr-img-wrap img { display: block; width: 220px; height: 220px; image-rendering: pixelated; }
.notice { padding: 9px 12px; border-radius: 8px; font-size: 12px; margin-top: 10px; }
.notice.ok { background: var(--good-bg); color: var(--good); }
.notice.warn { background: var(--warn-bg); color: var(--warn); }
.notice.err { background: var(--danger-bg); color: var(--danger); }
.hidden { display: none !important; }
details { border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; margin: 10px 0; background: var(--subtle); }
summary { cursor: pointer; font-weight: 600; font-size: 13px; }
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div>
      <h1>Prism 账户自动生成与二维码订阅工作台</h1>
      <div class="meta-bar" id="metaBar">正在加载本地 Prism 配置…</div>
    </div>
    <div class="row">
      <button type="button" id="btnRefresh">刷新配置</button>
      <button type="button" id="btnTheme">切换深浅色</button>
    </div>
  </header>

  <div class="grid">
    <section class="card">
      <h2>新建账户 / 导出已有账户</h2>
      <div class="field">
        <label for="fId">新账户 ID（留空自动生成 user-日期-随机码）</label>
        <input id="fId" type="text" placeholder="例如 alice（留空自动生成）" autocomplete="off" />
      </div>
      <div class="field">
        <label for="fServer">客户端节点地址（IP 或域名）</label>
        <input id="fServer" type="text" placeholder="192.168.x.x 或 proxy.example.com" />
      </div>
      <div class="row2">
        <div class="field">
          <label for="fGroup">所属用户组</label>
          <select id="fGroup"></select>
        </div>
        <div class="field">
          <label for="fSecretMode">凭据存储模式</label>
          <select id="fSecretMode">
            <option value="inline">内联写入配置 JSON</option>
            <option value="env">SecretRef + 环境变量</option>
          </select>
        </div>
      </div>

      <label class="check"><input id="fWrite" type="checkbox" checked />直接原子写回本地 Prism 配置文件</label>
      <label class="check"><input id="fBackup" type="checkbox" />写回前保留 .bak 备份文件</label>
      <label class="check"><input id="fWithMux" type="checkbox" />包含多路复用节点（H2Mux / Yamux / Smux）</label>
      <label class="check"><input id="fBindQuic" type="checkbox" />切换单账户 QUIC（Hysteria2 / TUIC）归属到本账户</label>

      <details>
        <summary>限额策略（可选，写入 Prism Account.Policy）</summary>
        <div class="row2" style="margin-top:10px">
          <div class="field"><label for="fConns">并发连接上限</label><input id="fConns" type="number" min="0" placeholder="不限" /></div>
          <div class="field"><label for="fStreams">并发子流上限</label><input id="fStreams" type="number" min="0" placeholder="不限" /></div>
          <div class="field"><label for="fTraffic">周期流量（GiB）</label><input id="fTraffic" type="number" min="0" step="0.1" placeholder="例如 100" /></div>
          <div class="field">
            <label for="fCycle">结算周期</label>
            <select id="fCycle">
              <option value="">继承组配置</option>
              <option value="month">按月（UTC+8）</option>
              <option value="week">按周（UTC+8）</option>
              <option value="day">按日（UTC+8）</option>
              <option value="none">不重置</option>
            </select>
          </div>
          <div class="field"><label for="fUp">上传限速（Mbps）</label><input id="fUp" type="number" min="0" step="0.1" placeholder="不限" /></div>
          <div class="field"><label for="fDown">下载限速（Mbps）</label><input id="fDown" type="number" min="0" step="0.1" placeholder="不限" /></div>
        </div>
      </details>

      <div class="row" style="margin-top:12px">
        <button type="button" class="primary" id="btnCreate" style="flex:1">一键创建账户并生成订阅二维码</button>
      </div>
      <div id="formErr" class="notice err hidden"></div>

      <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--line)">
        <div style="font-size:12px;color:var(--muted);font-weight:600">点击已有账户可直接重新导出订阅（不改配置）：</div>
        <div class="acct-list" id="existingAccounts"></div>
      </div>
    </section>

    <section class="card" id="resultCard">
      <div id="emptyHint" style="padding:36px 12px;text-align:center;color:var(--muted)">
        点击左侧「一键创建账户并生成订阅二维码」或点击已有账户，立即生成 Mihomo 订阅、通用链接与可扫描二维码。
      </div>

      <div id="resultBody" class="hidden">
        <div class="row" style="justify-content:space-between;margin-bottom:10px">
          <div>
            <h2 id="resTitle" style="margin:0"></h2>
            <div id="resSub" style="font-size:12px;color:var(--muted);margin-top:3px"></div>
          </div>
        </div>

        <div id="resNotices"></div>

        <div class="tabs" role="tablist" style="margin-top:12px">
          <button type="button" class="tab-btn" data-tab="qr" aria-selected="true">二维码与局域网扫码</button>
          <button type="button" class="tab-btn" data-tab="yaml" aria-selected="false">Mihomo YAML</button>
          <button type="button" class="tab-btn" data-tab="links" aria-selected="false">通用链接 / Base64</button>
          <button type="button" class="tab-btn" data-tab="account" aria-selected="false">账户 JSON / 环境变量</button>
        </div>

        <div data-panel="qr">
          <div class="qr-grid">
            <div class="qr-box">
              <strong>局域网一次性整套订阅二维码</strong>
              <div style="font-size:12px;color:var(--muted)">仅限本机同 /24 网段下载 1 次，15 分钟自动失效</div>
              <div class="row" style="justify-content:center">
                <button type="button" class="primary" id="btnShareYaml">开启 Mihomo 扫码</button>
                <button type="button" id="btnShareB64">开启 Base64 扫码</button>
                <button type="button" class="danger hidden" id="btnStopShare">停止分享</button>
              </div>
              <div id="lanQrWrap" class="qr-img-wrap hidden"><img id="lanQrImg" alt="局域网订阅二维码" /></div>
              <div id="lanStatus" style="font-size:12px;color:var(--muted)">尚未开启局域网分享（点击上方按钮即开）</div>
            </div>

            <div class="qr-box">
              <strong>离线单节点二维码（无需开端口）</strong>
              <select id="fNodeSelect" style="max-width:260px"></select>
              <div id="nodeQrWrap" class="qr-img-wrap hidden"><img id="nodeQrImg" alt="单节点二维码" /></div>
              <div class="row" style="justify-content:center">
                <button type="button" id="btnCopyNodeUri">复制节点链接</button>
                <button type="button" id="btnDownloadNodePng">下载节点 PNG</button>
              </div>
            </div>
          </div>
        </div>

        <div data-panel="yaml" class="hidden">
          <div class="row" style="margin-bottom:8px">
            <button type="button" class="primary" id="btnDownloadYaml">下载 Client.yaml</button>
            <button type="button" id="btnCopyYaml">复制 YAML</button>
          </div>
          <textarea id="outYaml" class="code" readonly></textarea>
        </div>

        <div data-panel="links" class="hidden">
          <div class="row" style="margin-bottom:8px">
            <button type="button" id="btnCopyLinks">复制全部节点链接</button>
            <button type="button" id="btnCopyB64">复制 Base64 订阅</button>
            <button type="button" id="btnDownloadLinks">下载 Links.txt</button>
          </div>
          <textarea id="outLinks" class="code" style="min-height:150px" readonly></textarea>
          <div style="margin:10px 0 6px;font-size:12px;color:var(--muted)">Base64 通用订阅（v2rayN / Shadowrocket）：</div>
          <textarea id="outB64" class="code" style="min-height:110px" readonly></textarea>
        </div>

        <div data-panel="account" class="hidden">
          <div class="row" style="margin-bottom:8px">
            <button type="button" id="btnCopyAcct">复制账户 JSON</button>
          </div>
          <textarea id="outAcct" class="code" readonly></textarea>
        </div>
      </div>
    </section>
  </div>
</div>

<script>
const TOKEN = ${JSON.stringify(Token)};
let CurrentResult = null;
let SharePoll = null;
let ThemeMode = 'auto';
document.documentElement.dataset.theme = ThemeMode;

async function Api(Path, Method = 'GET', Body = null) {
  const Headers = {'X-Prism-Studio-Token': TOKEN};
  if (Body !== null) Headers['Content-Type'] = 'application/json';
  const Resp = await fetch(Path, {method: Method, headers: Headers, body: Body !== null ? JSON.stringify(Body) : undefined});
  const Data = await Resp.json().catch(() => ({error: '响应解析失败'}));
  if (!Resp.ok) throw new Error(Data.error || ('HTTP ' + Resp.status));
  return Data;
}

function DownloadText(Name, Content, Mime = 'text/plain;charset=utf-8') {
  const BlobVal = new Blob([Content], {type: Mime});
  const Url = URL.createObjectURL(BlobVal);
  const A = document.createElement('a');
  A.href = Url; A.download = Name; document.body.appendChild(A); A.click(); A.remove();
  URL.revokeObjectURL(Url);
}

async function Copy(Text, Btn) {
  await navigator.clipboard.writeText(Text);
  const Orig = Btn.textContent;
  Btn.textContent = '已复制';
  setTimeout(() => { Btn.textContent = Orig; }, 1400);
}

async function LoadInfo() {
  const Info = await Api('/api/info');
  const Meta = document.getElementById('metaBar');
  Meta.innerHTML = '';
  const AddPill = Text => { const S = document.createElement('span'); S.className = 'pill'; S.textContent = Text; Meta.appendChild(S); };
  AddPill('配置: ' + Info.configPath);
  AddPill('协议: ' + (Info.protocols.join(', ') || '无'));
  AddPill('私网网卡: ' + (Info.lanAddress || '未检测到'));
  if (!document.getElementById('fServer').value) {
    document.getElementById('fServer').value = Info.defaultServer;
  }
  const GroupSel = document.getElementById('fGroup');
  const PrevGroup = GroupSel.value;
  GroupSel.innerHTML = '<option value="">未分组</option>';
  for (const G of Info.groups) {
    const Opt = document.createElement('option');
    Opt.value = G.Id; Opt.textContent = G.Name + ' (' + G.Id + ')';
    GroupSel.appendChild(Opt);
  }
  if (PrevGroup && Info.groups.some(G => G.Id === PrevGroup)) GroupSel.value = PrevGroup;
  else if (Info.groups[0]) GroupSel.value = Info.groups[0].Id;

  const AcctBox = document.getElementById('existingAccounts');
  AcctBox.innerHTML = '';
  for (const Id of Info.accounts) {
    const B = document.createElement('button');
    B.type = 'button'; B.className = 'acct-chip'; B.textContent = Id;
    B.onclick = () => ExportExisting(Id);
    AcctBox.appendChild(B);
  }
}

function ShowError(Msg) {
  const El = document.getElementById('formErr');
  if (!Msg) { El.classList.add('hidden'); El.textContent = ''; return; }
  El.textContent = Msg; El.classList.remove('hidden');
}

async function RenderNodeQr() {
  if (!CurrentResult || !CurrentResult.shareEntries.length) {
    document.getElementById('nodeQrWrap').classList.add('hidden');
    return;
  }
  const Idx = Number(document.getElementById('fNodeSelect').value) || 0;
  const Entry = CurrentResult.shareEntries[Idx] || CurrentResult.shareEntries[0];
  const Data = await Api('/api/qr', 'POST', {text: Entry.uri});
  document.getElementById('nodeQrImg').src = Data.dataUrl;
  document.getElementById('nodeQrWrap').classList.remove('hidden');
}

async function ApplyResult(Res) {
  CurrentResult = Res;
  document.getElementById('emptyHint').classList.add('hidden');
  document.getElementById('resultBody').classList.remove('hidden');
  document.getElementById('resTitle').textContent = (Res.exported ? '已导出账户: ' : '已创建账户: ') + Res.accountId;
  document.getElementById('resSub').textContent =
    '节点地址 ' + Res.serverHost + ' · ' + Res.nodeCount + ' 个 Mihomo 节点 · ' +
    Res.shareEntries.length + ' 条通用链接 · 目录: ' + Res.outDir;

  const Notices = document.getElementById('resNotices');
  Notices.innerHTML = '';
  if (Res.writtenConfig) {
    const D = document.createElement('div');
    D.className = 'notice ok';
    D.textContent = '已原子写入配置: ' + Res.writtenConfig + '（热重载或重启 Prism 后立即生效）';
    Notices.appendChild(D);
  }
  for (const W of Res.warnings || []) {
    const D = document.createElement('div');
    D.className = 'notice warn'; D.textContent = W;
    Notices.appendChild(D);
  }

  document.getElementById('outYaml').value = Res.yamlText;
  document.getElementById('outLinks').value = Res.linksText;
  document.getElementById('outB64').value = Res.base64Text;
  document.getElementById('outAcct').value = Res.accountSummaryJson;

  const Sel = document.getElementById('fNodeSelect');
  Sel.innerHTML = '';
  Res.shareEntries.forEach((Item, Idx) => {
    const Opt = document.createElement('option');
    Opt.value = String(Idx);
    Opt.textContent = Item.name + ' (' + Item.type.toUpperCase() + ')';
    Sel.appendChild(Opt);
  });
  await RenderNodeQr();
  await LoadInfo();
}

async function CreateAccount() {
  ShowError('');
  const Btn = document.getElementById('btnCreate');
  Btn.disabled = true;
  try {
    const Payload = {
      id: document.getElementById('fId').value.trim() || null,
      server: document.getElementById('fServer').value.trim() || null,
      group: document.getElementById('fGroup').value || null,
      secretMode: document.getElementById('fSecretMode').value,
      writeConfig: document.getElementById('fWrite').checked,
      backup: document.getElementById('fBackup').checked,
      withMux: document.getElementById('fWithMux').checked,
      bindQuic: document.getElementById('fBindQuic').checked,
      maxConns: document.getElementById('fConns').value,
      maxStreams: document.getElementById('fStreams').value,
      trafficGb: document.getElementById('fTraffic').value,
      upMbps: document.getElementById('fUp').value,
      downMbps: document.getElementById('fDown').value,
      cycle: document.getElementById('fCycle').value || null,
    };
    const Res = await Api('/api/create', 'POST', Payload);
    document.getElementById('fId').value = '';
    await ApplyResult(Res);
  } catch (Err) {
    ShowError(Err.message);
  } finally {
    Btn.disabled = false;
  }
}

async function ExportExisting(AccountId) {
  ShowError('');
  try {
    const Res = await Api('/api/export', 'POST', {
      accountId: AccountId,
      server: document.getElementById('fServer').value.trim() || null,
      withMux: document.getElementById('fWithMux').checked,
    });
    await ApplyResult(Res);
  } catch (Err) {
    ShowError(Err.message);
  }
}

async function StartLanShare(Format) {
  if (!CurrentResult) return;
  ShowError('');
  try {
    const Res = await Api('/api/share/start', 'POST', {
      accountId: CurrentResult.accountId,
      format: Format,
    });
    document.getElementById('lanQrImg').src = Res.qrDataUrl;
    document.getElementById('lanQrWrap').classList.remove('hidden');
    document.getElementById('btnStopShare').classList.remove('hidden');
    document.getElementById('lanStatus').textContent =
      '正在监听 ' + Res.authority + '（' + (Format === 'base64' ? 'Base64 订阅' : 'Mihomo YAML') + '），等待手机扫码导入…';
    if (SharePoll) clearInterval(SharePoll);
    SharePoll = setInterval(async () => {
      try {
        const St = await Api('/api/share/status');
        if (!St.active) {
          clearInterval(SharePoll); SharePoll = null;
          document.getElementById('btnStopShare').classList.add('hidden');
          document.getElementById('lanStatus').textContent = St.message;
        }
      } catch {}
    }, 1500);
  } catch (Err) {
    ShowError(Err.message);
  }
}

async function StopLanShare() {
  try {
    await Api('/api/share/stop', 'POST', {});
    if (SharePoll) { clearInterval(SharePoll); SharePoll = null; }
    document.getElementById('btnStopShare').classList.add('hidden');
    document.getElementById('lanStatus').textContent = '已手动停止局域网分享。';
  } catch (Err) {
    ShowError(Err.message);
  }
}

document.querySelectorAll('.tab-btn').forEach(Btn => {
  Btn.onclick = () => {
    const Target = Btn.dataset.tab;
    document.querySelectorAll('.tab-btn').forEach(B => B.setAttribute('aria-selected', String(B === Btn)));
    document.querySelectorAll('[data-panel]').forEach(P => P.classList.toggle('hidden', P.dataset.panel !== Target));
  };
});
document.getElementById('btnCreate').onclick = CreateAccount;
document.getElementById('btnRefresh').onclick = () => LoadInfo().catch(E => ShowError(E.message));
document.getElementById('btnTheme').onclick = () => {
  ThemeMode = ThemeMode === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = ThemeMode;
};
document.getElementById('fNodeSelect').onchange = () => RenderNodeQr().catch(E => ShowError(E.message));
document.getElementById('btnShareYaml').onclick = () => StartLanShare('yaml');
document.getElementById('btnShareB64').onclick = () => StartLanShare('base64');
document.getElementById('btnStopShare').onclick = StopLanShare;
document.getElementById('btnDownloadYaml').onclick = () =>
  CurrentResult && DownloadText('Client-' + CurrentResult.accountId + '.yaml', CurrentResult.yamlText, 'application/yaml;charset=utf-8');
document.getElementById('btnCopyYaml').onclick = E => CurrentResult && Copy(CurrentResult.yamlText, E.target);
document.getElementById('btnCopyLinks').onclick = E => CurrentResult && Copy(CurrentResult.linksText, E.target);
document.getElementById('btnCopyB64').onclick = E => CurrentResult && Copy(CurrentResult.base64Text, E.target);
document.getElementById('btnDownloadLinks').onclick = () =>
  CurrentResult && DownloadText('Links-' + CurrentResult.accountId + '.txt', CurrentResult.linksText);
document.getElementById('btnCopyAcct').onclick = E => CurrentResult && Copy(CurrentResult.accountSummaryJson, E.target);
document.getElementById('btnCopyNodeUri').onclick = E => {
  if (!CurrentResult || !CurrentResult.shareEntries.length) return;
  const Entry = CurrentResult.shareEntries[Number(document.getElementById('fNodeSelect').value) || 0];
  if (Entry) Copy(Entry.uri, E.target);
};
document.getElementById('btnDownloadNodePng').onclick = () => {
  const Src = document.getElementById('nodeQrImg').src;
  if (!Src || !CurrentResult) return;
  const A = document.createElement('a');
  A.href = Src; A.download = CurrentResult.accountId + '-NodeQr.png';
  document.body.appendChild(A); A.click(); A.remove();
};

LoadInfo().catch(E => ShowError(E.message));
</script>
</body>
</html>`;
}

function ParseOptionalNum(Raw, AllowFloat) {
    if (Raw === undefined || Raw === null || String(Raw).trim() === '') return null;
    const Value = Number(Raw);
    if (!Number.isFinite(Value) || Value < 0 || (!AllowFloat && !Number.isInteger(Value))) {
        throw new Error(`限额参数无效: ${Raw}`);
    }
    return Value;
}

export async function StartWebStudio(CliOptions) {
    const ConfigPath = resolve(CliOptions.config ?? DetectDefaultConfig());
    if (!existsSync(ConfigPath)) {
        throw new Error(`找不到配置文件: ${ConfigPath}`);
    }
    const QrDirectory = FindQrDirectory();
    const CsrfToken = randomBytes(24).toString('base64url');
    const CsrfBytes = Buffer.from(CsrfToken, 'utf8');
    const HtmlPage = Buffer.from(RenderStudioHtml(CsrfToken), 'utf8');

    // 保存已生成产物供局域网一次性分享读取（避免从任意磁盘路径读取）
    const GeneratedStore = new Map();
    let ActiveLanShare = null;
    let LastLanMessage = '尚未开启局域网分享。';

    const StopActiveLan = Reason => {
        if (!ActiveLanShare) return;
        const Target = ActiveLanShare;
        ActiveLanShare = null;
        LastLanMessage = Reason;
        if (Target.timer) clearTimeout(Target.timer);
        Target.buffer.fill(0);
        try {
            Target.server.close();
            Target.server.closeAllConnections();
        } catch {
            // 忽略关闭异常
        }
    };

    const LaunchLanShare = (AccountId, Format) => {
        const Record = GeneratedStore.get(AccountId);
        if (!Record) throw new Error('请先生成或导出该账户的订阅');
        const Device = FindLocalPrivateInterface(Record.serverHost) ?? FindLocalPrivateInterface(null);
        if (!Device) throw new Error('本机未找到可用的私网 IPv4 网卡，无法开启局域网扫码');

        StopActiveLan('已切换新的局域网分享。');

        const UseBase64 = Format === 'base64';
        const FileName = UseBase64 ? `Prism-${AccountId}.txt` : `Prism-${AccountId}.yaml`;
        const ContentType = UseBase64 ? 'text/plain; charset=utf-8' : 'application/yaml; charset=utf-8';
        const ProfileBuffer = Buffer.from(UseBase64 ? Record.base64Text : Record.yamlText, 'utf8');
        const Route = RandomRoute(FileName);
        const Digest = Buffer.from(HashHex(Route), 'hex');
        const LocalNetwork = NetworkId(Device.address, Device.netmask);

        return new Promise((Resolve, Reject) => {
            let Claimed = false;
            let Authority = '';
            const LanServer = createServer({maxHeaderSize: 4096, requestTimeout: 5000, headersTimeout: 5000},
                (Request, Response) => {
                    const Peer = Request.socket.remoteAddress ?? '';
                    const ReqPath = Buffer.from(Request.url ?? '');
                    Response.setHeader('Connection', 'close');
                    Response.setHeader('Cache-Control', 'no-store');
                    if (Claimed || !isIPv4(Peer) || NetworkId(Peer, Device.netmask) !== LocalNetwork ||
                        Request.headers.host !== Authority || Request.headers.forwarded ||
                        Request.headers['x-forwarded-for'] || !['GET', 'HEAD'].includes(Request.method) ||
                        !timingSafeEqual(createHash('sha256').update(ReqPath).digest(), Digest)) {
                        Response.writeHead(404).end();
                        return;
                    }
                    Response.setHeader('Content-Type', ContentType);
                    Response.setHeader('Content-Disposition', `attachment; filename="${FileName}"`);
                    Response.setHeader('Profile-Update-Interval', '24');
                    if (Record.userInfo) Response.setHeader('Subscription-Userinfo', Record.userInfo);
                    Response.setHeader('Content-Length', ProfileBuffer.length);
                    if (Request.method === 'HEAD') {
                        Response.end();
                        return;
                    }
                    Claimed = true;
                    Response.once('finish', () => {
                        StopActiveLan('订阅已送出并自动关闭一次性分享。');
                    });
                    Response.once('close', () => {
                        if (!Response.writableFinished) Claimed = false;
                    });
                    Response.end(ProfileBuffer);
                });

            LanServer.maxConnections = 8;
            LanServer.maxRequestsPerSocket = 1;
            LanServer.setTimeout(8000, Socket => Socket.destroy());
            LanServer.once('error', ErrorValue => {
                ProfileBuffer.fill(0);
                Reject(ErrorValue);
            });
            LanServer.listen(0, Device.address, () => {
                Authority = `${Device.address}:${LanServer.address().port}`;
                const Url = `http://${Authority}${Route}`;
                const QrPng = CreateQrPng(Url, QrDirectory);
                const Timer = setTimeout(() => {
                    StopActiveLan('局域网分享已到期（15 分钟），自动关闭。');
                }, LifetimeMs);
                Timer.unref();
                ActiveLanShare = {server: LanServer, buffer: ProfileBuffer, timer: Timer, authority: Authority};
                LastLanMessage = `正在监听 ${Authority}，等待扫码下载…`;
                Resolve({
                    authority: Authority,
                    qrDataUrl: 'data:image/png;base64,' + QrPng.toString('base64'),
                });
            });
        });
    };

    const PersistAndBuild = (Config, AccountBundle, ServerHost, WithMux, WrittenConfigPath, Exported) => {
        const AccountId = AccountBundle.Account.Id;
        const Sub = SynthesizeSubscription(Config, AccountBundle, ServerHost, {withMux: WithMux});
        const OutDir = resolve(CliOptions.outDir ?? join(RepoRoot, 'build', 'Accounts', AccountId));
        mkdirSync(OutDir, {recursive: true});

        const LinksText = Sub.shareEntries.map(Item => Item.uri).join('\n') + (Sub.shareEntries.length ? '\n' : '');
        const Base64Text = Buffer.from(LinksText, 'utf8').toString('base64') + '\n';
        const YamlPath = join(OutDir, 'Client.yaml');
        const LinksPath = join(OutDir, 'Links.txt');
        const Base64Path = join(OutDir, 'SubBase64.txt');
        const AccountJsonPath = join(OutDir, 'Account.json');

        WriteFileAtomic(YamlPath, Sub.yamlText, 0o600);
        WriteFileAtomic(LinksPath, LinksText, 0o600);
        WriteFileAtomic(Base64Path, Base64Text, 0o600);

        const Primary = PickPrimaryUri(Sub.shareEntries, null);
        if (Primary) {
            WriteFileAtomic(join(OutDir, 'NodeQr.png'), CreateQrPng(Primary.uri, QrDirectory), 0o600);
        }

        const Summary = {
            CreatedAt: new Date().toISOString(),
            SourceConfig: ConfigPath,
            UpdatedConfig: WrittenConfigPath,
            Server: ServerHost,
            Account: AccountBundle.Account,
            EnvSecrets: AccountBundle.EnvSecrets,
            NodeCount: Sub.proxies.length,
            ShareUriCount: Sub.shareEntries.length,
        };
        const SummaryJson = JSON.stringify(Summary, null, 2) + '\n';
        WriteFileAtomic(AccountJsonPath, SummaryJson, 0o600);

        const TrafficLimit = AccountBundle.Account.Policy?.TrafficBytes?.Mode === 'Finite'
            ? AccountBundle.Account.Policy.TrafficBytes.Value
            : null;
        const UserInfo = TrafficLimit ? `upload=0; download=0; total=${TrafficLimit}` : '';

        const Result = {
            exported: Exported,
            accountId: AccountId,
            serverHost: ServerHost,
            outDir: OutDir,
            writtenConfig: WrittenConfigPath,
            nodeCount: Sub.proxies.length,
            shareEntries: Sub.shareEntries,
            yamlText: Sub.yamlText,
            linksText: LinksText,
            base64Text: Base64Text,
            accountSummaryJson: SummaryJson,
            warnings: Sub.warnings,
            userInfo: UserInfo,
        };
        GeneratedStore.set(AccountId, Result);
        return Result;
    };

    let WebAuthority = '';
    const WebServer = createServer({maxHeaderSize: 8192, requestTimeout: 10000, headersTimeout: 10000},
        async (Request, Response) => {
            try {
                const Peer = Request.socket.remoteAddress ?? '';
                if ((Peer !== '127.0.0.1' && Peer !== '::ffff:127.0.0.1') ||
                    Request.headers.host !== WebAuthority) {
                    Response.writeHead(403).end('Forbidden');
                    return;
                }
                const Origin = Request.headers.origin;
                if (Origin && Origin !== `http://${WebAuthority}`) {
                    Response.writeHead(403).end('Forbidden Origin');
                    return;
                }

                const Url = Request.url ?? '/';
                if (Request.method === 'GET' && (Url === '/' || Url === '/index.html')) {
                    Response.writeHead(200, {
                        'Content-Type': 'text/html; charset=utf-8',
                        'Cache-Control': 'no-store',
                        'Content-Length': HtmlPage.length,
                    });
                    Response.end(HtmlPage);
                    return;
                }

                if (!Url.startsWith('/api/')) {
                    Response.writeHead(404).end('Not Found');
                    return;
                }

                const HeaderToken = Buffer.from(String(Request.headers['x-prism-studio-token'] ?? ''), 'utf8');
                if (HeaderToken.length !== CsrfBytes.length || !timingSafeEqual(HeaderToken, CsrfBytes)) {
                    SendJson(Response, 403, {error: '无效会话令牌'});
                    return;
                }

                if (Request.method === 'GET' && Url === '/api/info') {
                    const Config = JSON.parse(readFileSync(ConfigPath, 'utf8'));
                    const Lan = FindLocalPrivateInterface(null);
                    SendJson(Response, 200, {
                        configPath: ConfigPath,
                        lanAddress: Lan?.address ?? null,
                        defaultServer: ResolveServerHost(Config, CliOptions.server),
                        protocols: (Config.Protocols ?? []).map(Item => Item.Builtin || Item.Name),
                        groups: (Config.AccountGroups ?? []).map(Item => ({Id: Item.Id, Name: Item.Name || Item.Id})),
                        accounts: (Config.Accounts ?? []).map(Item => Item.Id),
                    });
                    return;
                }

                if (Request.method === 'GET' && Url === '/api/share/status') {
                    SendJson(Response, 200, {
                        active: Boolean(ActiveLanShare),
                        authority: ActiveLanShare?.authority ?? null,
                        message: LastLanMessage,
                    });
                    return;
                }

                if (Request.method === 'POST' && Url === '/api/qr') {
                    const Payload = JSON.parse(await ReadBody(Request));
                    if (!Payload?.text || typeof Payload.text !== 'string') {
                        SendJson(Response, 400, {error: '缺少二维码内容'});
                        return;
                    }
                    const Png = CreateQrPng(Payload.text, QrDirectory);
                    SendJson(Response, 200, {dataUrl: 'data:image/png;base64,' + Png.toString('base64')});
                    return;
                }

                if (Request.method === 'POST' && Url === '/api/create') {
                    const Body = JSON.parse(await ReadBody(Request));
                    const Config = JSON.parse(readFileSync(ConfigPath, 'utf8'));
                    if (!Array.isArray(Config.Accounts)) Config.Accounts = [];
                    const CycleRaw = Body.cycle ? String(Body.cycle).toLowerCase() : null;
                    const Options = {
                        id: Body.id ? String(Body.id).trim() : null,
                        group: Body.group ? String(Body.group) : null,
                        secretMode: Body.secretMode === 'env' ? 'env' : 'inline',
                        bindQuic: Boolean(Body.bindQuic),
                        withMux: Boolean(Body.withMux),
                        maxConns: ParseOptionalNum(Body.maxConns, false),
                        maxStreams: ParseOptionalNum(Body.maxStreams, false),
                        trafficGb: ParseOptionalNum(Body.trafficGb, true),
                        upMbps: ParseOptionalNum(Body.upMbps, true),
                        downMbps: ParseOptionalNum(Body.downMbps, true),
                        admissions: null,
                        cycle: CycleRaw ? (CycleKindMap[CycleRaw] ?? null) : null,
                    };
                    const Bundle = GenerateAccountEntry(Config, Options);
                    let WrittenPath = null;
                    if (Body.writeConfig !== false) {
                        Config.Accounts.push(Bundle.Account);
                        const TargetPath = resolve(CliOptions.outConfig ?? ConfigPath);
                        mkdirSync(dirname(TargetPath), {recursive: true});
                        if (Body.backup && existsSync(TargetPath)) {
                            WriteFileAtomic(TargetPath + '.bak', readFileSync(TargetPath), 0o600);
                        }
                        WriteFileAtomic(TargetPath, JSON.stringify(Config, null, 2) + '\n', 0o600);
                        WrittenPath = TargetPath;
                    }
                    const ServerHost = ResolveServerHost(Config, Body.server || CliOptions.server);
                    const Result = PersistAndBuild(Config, Bundle, ServerHost, Options.withMux, WrittenPath, false);
                    SendJson(Response, 200, Result);
                    return;
                }

                if (Request.method === 'POST' && Url === '/api/export') {
                    const Body = JSON.parse(await ReadBody(Request));
                    const Config = JSON.parse(readFileSync(ConfigPath, 'utf8'));
                    const Bundle = LoadExistingAccount(Config, String(Body.accountId ?? ''));
                    const ServerHost = ResolveServerHost(Config, Body.server || CliOptions.server);
                    const Result = PersistAndBuild(Config, Bundle, ServerHost, Boolean(Body.withMux), null, true);
                    SendJson(Response, 200, Result);
                    return;
                }

                if (Request.method === 'POST' && Url === '/api/share/start') {
                    const Body = JSON.parse(await ReadBody(Request));
                    const Started = await LaunchLanShare(String(Body.accountId ?? ''), Body.format === 'base64' ? 'base64' : 'yaml');
                    SendJson(Response, 200, Started);
                    return;
                }

                if (Request.method === 'POST' && Url === '/api/share/stop') {
                    StopActiveLan('已手动停止局域网分享。');
                    SendJson(Response, 200, {stopped: true});
                    return;
                }

                SendJson(Response, 404, {error: '未知接口'});
            } catch (ErrorValue) {
                SendJson(Response, 400, {error: ErrorValue?.message ?? String(ErrorValue)});
            }
        });

    const Shutdown = () => {
        StopActiveLan('工作台已关闭。');
        WebServer.close();
        WebServer.closeAllConnections();
    };
    process.once('SIGINT', Shutdown);
    process.once('SIGTERM', Shutdown);

    await new Promise((Resolve, Reject) => {
        WebServer.once('error', Reject);
        WebServer.listen(CliOptions.webPort || 0, '127.0.0.1', () => {
            const Port = WebServer.address().port;
            WebAuthority = `127.0.0.1:${Port}`;
            const Url = `http://${WebAuthority}/`;
            console.log('========================================');
            console.log(`Prism 账户与二维码订阅工作台已启动: ${Url}`);
            console.log(`当前配置: ${ConfigPath}`);
            console.log('仅监听本机回环地址 127.0.0.1，按 Ctrl+C 停止服务。');
            console.log('========================================');
            if (!CliOptions.noOpen) OpenBrowser(Url);
            Resolve();
        });
    });
}
