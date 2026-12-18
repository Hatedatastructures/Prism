/**
 * 自动创建 Prism 账户、更新配置、生成 Mihomo YAML / 通用分享链接，并输出二维码订阅。
 * 仅使用 Node.js 内置模块与本机 npm 自带的 qrcode-terminal，无需额外安装依赖。
 */
import {
    createHash,
    createPrivateKey,
    createPublicKey,
    randomBytes,
    randomInt,
    randomUUID,
    timingSafeEqual,
} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';
import {isIPv4} from 'node:net';
import {networkInterfaces} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {createInterface} from 'node:readline/promises';
import {fileURLToPath} from 'node:url';
import {crc32, deflateSync} from 'node:zlib';

const Require = createRequire(import.meta.url);
const ScriptDir = dirname(fileURLToPath(import.meta.url));
const RepoRoot = resolve(ScriptDir, '..');
const LifetimeMs = 15 * 60 * 1000;
const X25519Pkcs8Prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');

const ProtocolCredentialKeys = {
    http: 'Http',
    socks5: 'Socks5',
    vless: 'Vless',
    trojan: 'Trojan',
    vmess: 'Vmess',
    ss2022: 'Shadowsocks2022',
    anytls: 'AnyTls',
    trusttunnel: 'TrustTunnel',
};

const QuicBuiltins = new Set(['hysteria2', 'tuic']);

const CycleKindMap = {
    day: 'Day',
    week: 'Week',
    month: 'Month',
    none: 'None',
};

const HashHex = Data => createHash('sha256').update(Data).digest('hex');
const RandomPassword = (Bytes = 24) => randomBytes(Bytes).toString('base64url');
const RandomRoute = Name => '/' + randomBytes(24).toString('base64url') + '/' + Name;
const YamlStr = Value => JSON.stringify(String(Value));

function FindQrDirectory() {
    const ExecDir = dirname(process.execPath);
    const Candidates = [
        join(ExecDir, 'node_modules', 'npm', 'node_modules', 'qrcode-terminal'),
        join(ExecDir, '..', 'lib', 'node_modules', 'npm', 'node_modules', 'qrcode-terminal'),
        join(RepoRoot, 'node_modules', 'qrcode-terminal'),
    ];
    for (const Candidate of Candidates) {
        if (existsSync(join(Candidate, 'vendor', 'QRCode', 'index.js')) ||
            existsSync(join(Candidate, 'vendor', 'QRCode.js')) ||
            existsSync(join(Candidate, 'package.json'))) {
            return Candidate;
        }
    }
    throw new Error('未找到本机 npm 自带的 qrcode-terminal 模块，请确认 Node.js / npm 安装完整');
}

function PrintHelp() {
    console.log(`Prism 自动创建账户与二维码订阅工具

用法:
  node Scripts/AccountSub.mjs --web [--config <path>] [--web-port <port>]
  node Scripts/AccountSub.mjs [选项]
  node Scripts/AccountSub.mjs --activate <Subscribe.png> [--yes]

网页工作台选项:
  --web                    启动本地网页管理界面（仅监听 127.0.0.1，自动打开浏览器一键建号与扫码）
  --web-port <port>        指定本地网页工作台端口（默认随机空闲端口）
  --no-open                与 --web 搭配使用，启动服务但不自动拉起浏览器

核心选项:
  --config <path>          Prism 配置文件路径（默认自动探测 Matrix.json / build/src/Prism.json / Prism.json）
  --out-config <path>      将更新后的 Prism 配置写入另存路径，不覆盖原文件
  --no-write-config        只生成订阅与二维码，不写回 Prism 配置
  --backup                 就地修改配置前先生成 <config>.bak 备份
  --id <name>              新账户 ID（默认自动生成 user-YYYYMMDD-<6位随机>）
  --export <id>            不新建账户，直接为配置中已有账户导出订阅与二维码
  --group <id>             所属账户组 ID（默认取配置中第一个 AccountGroup）
  --server <host>          客户端订阅里的服务器 IP 或域名（默认自动探测私网 IPv4）
  --out-dir <dir>          输出目录（默认 build/Accounts/<account-id>/）

凭据与协议选项:
  --secret-mode <mode>     inline（默认，写入配置 Accounts）或 env（主凭据改用 SecretRef + PRISM_SECRET_*）
  --bind-quic              将单账户 QUIC 协议（Hysteria2 / TUIC）的凭据重新绑定到本账户
  --with-mux               在 Mihomo YAML 中同时生成 H2Mux / Yamux / Smux 多路复用节点

账户策略选项（可选，写入 Prism Account.Policy）:
  --max-conns <n>          最大并发连接数
  --max-streams <n>        最大并发子流数
  --traffic-gb <n>         周期流量上限（GiB，支持小数）
  --up-mbps <n>            上传限速（Mbps，支持小数）
  --down-mbps <n>          下载限速（Mbps，支持小数）
  --admissions <n>         每秒最大准入次数
  --cycle <kind>           流量结算周期：day | week | month | none（默认随组或 month）

二维码与分享选项:
  --qr-mode <mode>         auto（默认）| lan | uri | url | none
                           - lan: 生成局域网一次性订阅二维码（默认离线 prepare，配合 --serve 或 --activate 开启分享）
                           - uri: 离线生成主节点分享链接二维码（NodeQr.png + 终端二维码，无需 HTTP 服务）
                           - url: 为 --sub-url 指定的 HTTPS 订阅地址生成二维码
                           - none: 仅生成文件，不输出二维码
  --serve                  直接启动一次性局域网 HTTP 订阅分享（限本机 /24 网段、15 分钟自动关闭、下载一次即停）
  --serve-format <fmt>     yaml（默认，Mihomo/Clash）或 base64（v2rayN/Shadowrocket 通用 Base64 订阅）
  --activate <png>         激活此前离线生成的 Subscribe.png 一次性订阅分享
  --sub-url <url>          与 --qr-mode url 搭配使用的外部 HTTPS 订阅地址
  --uri-protocol <proto>   指定 NodeQr.png 优先编码的协议（如 vless / trojan / ss2022 / vmess / socks5 / hysteria2 / tuic）
  --yes                    跳过启动局域网分享前的交互确认（适用于非交互自动化）
  --interactive            在交互终端提示输入可选账户 ID（供 AccountSub.cmd 双击使用）
  --show-secrets           在终端显示节点分享链接（默认仅写入 0600 本地文件，不在终端打印明文凭据）
  -h, --help               显示此帮助信息

示例:
  node Scripts/AccountSub.mjs --web
  node Scripts/AccountSub.mjs --serve
  node Scripts/AccountSub.mjs --id alice --server 192.168.3.75 --traffic-gb 100 --max-conns 64 --with-mux
  node Scripts/AccountSub.mjs --id bob --server proxy.example.com --qr-mode uri --show-secrets
  node Scripts/AccountSub.mjs --export local --serve
`);
}

function ParsePositiveNumber(Raw, Flag, AllowFloat = false) {
    if (Raw === undefined || Raw === null || Raw === '') {
        throw new Error(`参数 ${Flag} 缺少数值`);
    }
    const Value = Number(Raw);
    if (!Number.isFinite(Value) || Value < 0 || (!AllowFloat && !Number.isInteger(Value))) {
        throw new Error(`参数 ${Flag} 数值无效: ${Raw}`);
    }
    return Value;
}

function ParseArgs(Argv) {
    const Options = {
        config: null,
        outConfig: null,
        writeConfig: true,
        backup: false,
        id: null,
        exportId: null,
        group: null,
        server: null,
        outDir: null,
        secretMode: 'inline',
        bindQuic: false,
        withMux: false,
        maxConns: null,
        maxStreams: null,
        trafficGb: null,
        upMbps: null,
        downMbps: null,
        admissions: null,
        cycle: null,
        qrMode: 'auto',
        serve: false,
        serveFormat: 'yaml',
        activate: null,
        subUrl: null,
        uriProtocol: null,
        yes: false,
        interactive: false,
        showSecrets: false,
        web: false,
        webPort: 0,
        noOpen: false,
        help: false,
    };

    const NeedValue = (Index, Flag) => {
        if (Index + 1 >= Argv.length || Argv[Index + 1].startsWith('--')) {
            throw new Error(`参数 ${Flag} 需要一个值`);
        }
        return Argv[Index + 1];
    };

    for (let Index = 0; Index < Argv.length; Index++) {
        const Arg = Argv[Index];
        switch (Arg) {
            case '-h':
            case '--help':
                Options.help = true;
                break;
            case '--config':
                Options.config = NeedValue(Index++, Arg);
                break;
            case '--out-config':
                Options.outConfig = NeedValue(Index++, Arg);
                break;
            case '--no-write-config':
                Options.writeConfig = false;
                break;
            case '--backup':
                Options.backup = true;
                break;
            case '--id':
                Options.id = NeedValue(Index++, Arg);
                break;
            case '--export':
                Options.exportId = NeedValue(Index++, Arg);
                Options.writeConfig = false;
                break;
            case '--group':
                Options.group = NeedValue(Index++, Arg);
                break;
            case '--server':
                Options.server = NeedValue(Index++, Arg);
                break;
            case '--out-dir':
                Options.outDir = NeedValue(Index++, Arg);
                break;
            case '--secret-mode':
                Options.secretMode = NeedValue(Index++, Arg).toLowerCase();
                if (!['inline', 'env'].includes(Options.secretMode)) {
                    throw new Error('--secret-mode 仅支持 inline 或 env');
                }
                break;
            case '--bind-quic':
                Options.bindQuic = true;
                break;
            case '--with-mux':
                Options.withMux = true;
                break;
            case '--max-conns':
                Options.maxConns = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, false);
                break;
            case '--max-streams':
                Options.maxStreams = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, false);
                break;
            case '--traffic-gb':
                Options.trafficGb = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, true);
                break;
            case '--up-mbps':
                Options.upMbps = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, true);
                break;
            case '--down-mbps':
                Options.downMbps = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, true);
                break;
            case '--admissions':
                Options.admissions = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, false);
                break;
            case '--cycle': {
                const Raw = NeedValue(Index++, Arg).toLowerCase();
                if (!CycleKindMap[Raw]) {
                    throw new Error('--cycle 仅支持 day | week | month | none');
                }
                Options.cycle = CycleKindMap[Raw];
                break;
            }
            case '--qr-mode':
                Options.qrMode = NeedValue(Index++, Arg).toLowerCase();
                if (!['auto', 'lan', 'uri', 'url', 'none'].includes(Options.qrMode)) {
                    throw new Error('--qr-mode 仅支持 auto | lan | uri | url | none');
                }
                break;
            case '--serve':
                Options.serve = true;
                break;
            case '--serve-format':
                Options.serveFormat = NeedValue(Index++, Arg).toLowerCase();
                if (!['yaml', 'base64'].includes(Options.serveFormat)) {
                    throw new Error('--serve-format 仅支持 yaml 或 base64');
                }
                break;
            case '--activate':
                Options.activate = NeedValue(Index++, Arg);
                break;
            case '--sub-url':
                Options.subUrl = NeedValue(Index++, Arg);
                break;
            case '--uri-protocol':
                Options.uriProtocol = NeedValue(Index++, Arg).toLowerCase();
                break;
            case '--yes':
                Options.yes = true;
                break;
            case '--interactive':
                Options.interactive = true;
                break;
            case '--show-secrets':
                Options.showSecrets = true;
                break;
            case '--web':
                Options.web = true;
                break;
            case '--web-port':
                Options.webPort = ParsePositiveNumber(NeedValue(Index++, Arg), Arg, false);
                if (Options.webPort > 65535) {
                    throw new Error('--web-port 须在 0..65535 之间');
                }
                break;
            case '--no-open':
                Options.noOpen = true;
                break;
            default:
                throw new Error(`未知参数: ${Arg}（运行 --help 查看用法）`);
        }
    }

    if (Options.id && Options.exportId) {
        throw new Error('--id 与 --export 不能同时使用');
    }
    if (Options.qrMode === 'url' && !Options.subUrl) {
        throw new Error('--qr-mode url 需要提供 --sub-url <url>');
    }
    if (Options.subUrl && Options.qrMode === 'auto') {
        Options.qrMode = 'url';
    }
    if (Options.serve && Options.qrMode === 'auto') {
        Options.qrMode = 'lan';
    }
    return Options;
}

function DetectDefaultConfig() {
    const Candidates = [
        join(RepoRoot, 'Matrix.json'),
        join(RepoRoot, 'build', 'src', 'Prism.json'),
        join(RepoRoot, 'Include', 'Prism', 'Application', 'Configuration', 'Prism.json'),
    ];
    for (const Candidate of Candidates) {
        if (existsSync(Candidate)) {
            return Candidate;
        }
    }
    throw new Error('未找到 Prism 配置文件，请通过 --config <path> 显式指定');
}

function ToSecretEnvName(Ref) {
    let Name = 'PRISM_SECRET_';
    for (const Char of Ref) {
        if (/^[A-Za-z0-9]$/.test(Char)) {
            Name += Char.toUpperCase();
        } else {
            Name += '_';
        }
    }
    return Name;
}

function ResolveSecret(Config, Ref) {
    if (!Ref) return null;
    const EnvName = ToSecretEnvName(Ref);
    const EnvValue = process.env[EnvName];
    if (EnvValue && EnvValue.length > 0) {
        return EnvValue;
    }
    if (Config.Secrets && typeof Config.Secrets[Ref] === 'string' && Config.Secrets[Ref].length > 0) {
        return Config.Secrets[Ref];
    }
    return null;
}

function DeriveRealityPublicKey(PrivateKeyText) {
    if (!PrivateKeyText) return null;
    const Normalized = PrivateKeyText.trim();
    let Raw = Buffer.from(Normalized, 'base64url');
    if (Raw.length !== 32) {
        Raw = Buffer.from(Normalized, 'base64');
    }
    if (Raw.length !== 32) {
        throw new Error('Reality 私钥长度不是 32 字节（X25519）');
    }
    const PrivateKey = createPrivateKey({
        key: Buffer.concat([X25519Pkcs8Prefix, Raw]),
        format: 'der',
        type: 'pkcs8',
    });
    const PublicKey = createPublicKey(PrivateKey);
    const Spki = PublicKey.export({format: 'der', type: 'spki'});
    return Spki.subarray(-32).toString('base64url');
}

function IsPrivateIpv4(Address) {
    return isIPv4(Address) && /^(?:192\.168\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(Address);
}

function ListPrivateIpv4Devices() {
    const Result = [];
    const Interfaces = networkInterfaces();
    for (const [Name, Entries] of Object.entries(Interfaces)) {
        for (const Item of Entries ?? []) {
            if (!Item.internal && Item.family === 'IPv4' && IsPrivateIpv4(Item.address)) {
                Result.push({...Item, name: Name});
            }
        }
    }
    const Score = Device => {
        let Points = 0;
        if (Device.address.startsWith('192.168.')) Points += 30;
        else if (Device.address.startsWith('10.')) Points += 20;
        else Points += 10;
        if (/vEthernet|WSL|Hyper-V|VMware|VirtualBox|Tailscale|ZeroTier|Docker|Loopback|Clash|Mihomo|Meta|utun/i
            .test(Device.name)) {
            Points -= 40;
        }
        return Points;
    };
    Result.sort((Left, Right) => Score(Right) - Score(Left));
    return Result;
}

function FindLocalPrivateInterface(Host) {
    const Devices = ListPrivateIpv4Devices();
    if (Host) {
        const Exact = Devices.find(Item => Item.address === Host);
        if (Exact) return Exact;
        return null;
    }
    return Devices[0] ?? null;
}

function ResolveServerHost(Config, ExplicitServer) {
    if (ExplicitServer) {
        return ExplicitServer.trim();
    }
    const Listeners = [
        ...(Config.Listeners?.Tcp ?? []),
        ...(Config.Listeners?.Udp ?? []),
        ...(Config.Listeners?.Quic ?? []),
    ];
    const Wildcard = Listeners.some(Item => !Item.Address || Item.Address === '0.0.0.0' || Item.Address === '::');
    if (Wildcard) {
        const Local = FindLocalPrivateInterface(null);
        if (Local) return Local.address;
    }
    const FirstBound = Listeners.find(Item => Item.Address && Item.Address !== '0.0.0.0' && Item.Address !== '::');
    if (FirstBound) {
        return FirstBound.Address;
    }
    return FindLocalPrivateInterface(null)?.address ?? '127.0.0.1';
}

function CollectExistingIds(Config) {
    const Ids = new Set();
    const Push = List => {
        for (const Item of List ?? []) {
            if (Item && typeof Item.Id === 'string' && Item.Id.length > 0) {
                Ids.add(Item.Id);
            }
        }
    };
    Push(Config.Listeners?.Tcp);
    Push(Config.Listeners?.Udp);
    Push(Config.Listeners?.Quic);
    Push(Config.Builtins);
    Push(Config.Protocols);
    Push(Config.Carriers);
    Push(Config.ProtocolBindings);
    Push(Config.AccountGroups);
    Push(Config.Accounts);
    Push(Config.Routes);
    return Ids;
}

function GenerateUniqueAccountId(ExistingIds) {
    const Now = new Date();
    const Stamp = String(Now.getFullYear()) +
        String(Now.getMonth() + 1).padStart(2, '0') +
        String(Now.getDate()).padStart(2, '0');
    for (let Attempt = 0; Attempt < 64; Attempt++) {
        const Candidate = `user-${Stamp}-${randomBytes(3).toString('hex')}`;
        if (!ExistingIds.has(Candidate)) {
            return Candidate;
        }
    }
    throw new Error('无法生成唯一的账户 ID');
}

function ValidateAccountId(Id) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(Id)) {
        throw new Error(`账户 ID 格式不安全或无效: "${Id}"（仅允许字母/数字开头及字母、数字、.、_、-）`);
    }
}

function BuildPolicyObject(Options) {
    const HasAny = Options.maxConns !== null || Options.maxStreams !== null ||
        Options.trafficGb !== null || Options.upMbps !== null || Options.downMbps !== null ||
        Options.admissions !== null || Options.cycle !== null;
    if (!HasAny) return null;

    const Policy = {};
    if (Options.maxConns !== null) {
        Policy.Connections = {Mode: 'Finite', Value: Options.maxConns};
    }
    if (Options.maxStreams !== null) {
        Policy.Streams = {Mode: 'Finite', Value: Options.maxStreams};
    }
    if (Options.trafficGb !== null) {
        Policy.TrafficBytes = {Mode: 'Finite', Value: Math.round(Options.trafficGb * 1024 * 1024 * 1024)};
    }
    if (Options.upMbps !== null) {
        Policy.UploadBytesPerSecond = {Mode: 'Finite', Value: Math.round(Options.upMbps * 125000)};
    }
    if (Options.downMbps !== null) {
        Policy.DownloadBytesPerSecond = {Mode: 'Finite', Value: Math.round(Options.downMbps * 125000)};
    }
    if (Options.admissions !== null) {
        Policy.AdmissionsPerSecond = {Mode: 'Finite', Value: Options.admissions};
    }
    if (Options.cycle !== null) {
        Policy.Cycle = {Kind: Options.cycle, OffsetMinutes: 480};
    }
    return Policy;
}

function GenerateAccountEntry(Config, Options) {
    const ExistingIds = CollectExistingIds(Config);
    const AccountId = Options.id ?? GenerateUniqueAccountId(ExistingIds);
    ValidateAccountId(AccountId);
    if (ExistingIds.has(AccountId)) {
        throw new Error(`标识 "${AccountId}" 在配置文件中已存在（Prism 要求全局 Id 唯一）`);
    }

    const Groups = Config.AccountGroups ?? [];
    let GroupId = Options.group;
    if (GroupId) {
        if (!Groups.some(Group => Group.Id === GroupId)) {
            throw new Error(`账户组 "${GroupId}" 不存在于配置 AccountGroups 中`);
        }
    } else if (Groups.length > 0) {
        GroupId = Groups[0].Id;
    }

    const Protocols = Config.Protocols ?? [];
    const EnabledBuiltins = new Set(Protocols.map(Item => String(Item.Builtin ?? '').toLowerCase()));
    const PrimaryPassword = RandomPassword(24);
    const EnvSecrets = {};
    const Credentials = {};
    const Resolved = {};
    const Notices = [];

    const NeedsDifferentFormat = Builtin => ['vless', 'vmess', 'ss2022', 'trusttunnel'].includes(Builtin);
    const AllPlainPasswordProtocols = [...EnabledBuiltins]
        .filter(Item => !QuicBuiltins.has(Item))
        .every(Item => !NeedsDifferentFormat(Item));

    for (const Builtin of EnabledBuiltins) {
        if (QuicBuiltins.has(Builtin)) continue;
        const AccountKey = ProtocolCredentialKeys[Builtin];
        if (!AccountKey) continue;

        let Value;
        if (Builtin === 'vless' || Builtin === 'vmess') {
            Value = randomUUID();
        } else if (Builtin === 'ss2022') {
            Value = randomBytes(16).toString('base64');
        } else if (Builtin === 'trusttunnel') {
            Value = `${AccountId}:${RandomPassword(20)}`;
        } else if (Options.secretMode === 'env' && AllPlainPasswordProtocols) {
            Value = PrimaryPassword;
        } else if (Builtin === 'anytls') {
            Value = RandomPassword(24);
        } else {
            Value = PrimaryPassword;
        }

        Resolved[Builtin] = Value;
        if (!(Options.secretMode === 'env' && Value === PrimaryPassword)) {
            Credentials[AccountKey] = Value;
        }
    }

    // 处理 QUIC 单账户协议（Hysteria2 / TUIC）
    const ExistingAccounts = Config.Accounts ?? [];
    const QuicProtocols = Protocols.filter(Item => Item.Quic && QuicBuiltins.has(String(Item.Builtin).toLowerCase()));
    const ShouldBindQuic = QuicProtocols.length > 0 && (Options.bindQuic || ExistingAccounts.length === 0);

    if (QuicProtocols.length > 0 && !ShouldBindQuic) {
        Notices.push(
            '当前配置包含单账户 QUIC 协议（Hysteria2/TUIC），为避免与现有账户凭据冲突，本次未绑定 QUIC；' +
            '如需切换 QUIC 归属到新账户，请追加 --bind-quic。',
        );
    }

    if (ShouldBindQuic) {
        if (!Config.Secrets || typeof Config.Secrets !== 'object') {
            Config.Secrets = {};
        }
        for (const Protocol of QuicProtocols) {
            const Builtin = String(Protocol.Builtin).toLowerCase();
            const NewPassword = RandomPassword(24);
            const SecretRef = Protocol.Quic.CredentialSecretRef || `secret/${Builtin}/password`;
            Protocol.Quic.CredentialSecretRef = SecretRef;

            // 清理其他账户上匹配的旧 QUIC 凭据，保证 Prism 严格满足“单账户归属”校验
            const OldSecret = ResolveSecret(Config, SecretRef);
            for (const Existing of ExistingAccounts) {
                if (Existing.Credentials && Object.hasOwn(Existing.Credentials, Builtin)) {
                    delete Existing.Credentials[Builtin];
                }
                if (Existing.SecretRef && Existing.SecretRef === SecretRef) {
                    Notices.push(`提示：旧账户 "${Existing.Id}" 的 SecretRef 指向 ${SecretRef}，请确认未与新账户冲突。`);
                }
                if (OldSecret && Existing.Credential === OldSecret && Existing.Credential === NewPassword) {
                    Existing.Credential = RandomPassword(24);
                }
            }

            if (Builtin === 'tuic') {
                const TuicUuid = randomUUID();
                Protocol.Quic.Uuid = TuicUuid;
                Resolved.tuicUuid = TuicUuid;
            }
            Credentials[Builtin] = NewPassword;
            Resolved[Builtin] = NewPassword;

            if (Options.secretMode === 'env') {
                EnvSecrets[ToSecretEnvName(SecretRef)] = NewPassword;
                delete Config.Secrets[SecretRef];
            } else {
                Config.Secrets[SecretRef] = NewPassword;
            }
        }
    }

    const Account = {Id: AccountId};
    if (GroupId) {
        Account.GroupId = GroupId;
    }

    if (Options.secretMode === 'env') {
        const Ref = `secret/accounts/${AccountId}/credential`;
        Account.SecretRef = Ref;
        Account.Credential = '';
        EnvSecrets[ToSecretEnvName(Ref)] = PrimaryPassword;
        if (Object.keys(Credentials).length > 0) {
            Account.Credentials = Credentials;
        }
    } else {
        Account.SecretRef = '';
        Account.Credential = PrimaryPassword;
        if (Object.keys(Credentials).length > 0) {
            Account.Credentials = Credentials;
        }
    }

    const Policy = BuildPolicyObject(Options);
    if (Policy) {
        Account.Policy = Policy;
    }

    return {Account, PrimaryPassword, Resolved, EnvSecrets, QuicOwned: ShouldBindQuic, Notices};
}

function LoadExistingAccount(Config, AccountId) {
    const Account = (Config.Accounts ?? []).find(Item => Item.Id === AccountId);
    if (!Account) {
        throw new Error(`配置文件中未找到账户 "${AccountId}"`);
    }
    const PrimaryPassword = Account.SecretRef
        ? (ResolveSecret(Config, Account.SecretRef) ?? Account.Credential ?? '')
        : (Account.Credential ?? '');
    const Resolved = {};
    const Notices = [];
    let QuicOwned = false;

    for (const Protocol of Config.Protocols ?? []) {
        const Builtin = String(Protocol.Builtin ?? '').toLowerCase();
        if (Protocol.Quic && QuicBuiltins.has(Builtin)) {
            const QuicSecret = ResolveSecret(Config, Protocol.Quic.CredentialSecretRef);
            const AccountQuicCred = Account.Credentials?.[Builtin] ?? PrimaryPassword;
            const MatchesRef = Account.SecretRef && Account.SecretRef === Protocol.Quic.CredentialSecretRef;
            if (QuicSecret && (MatchesRef || AccountQuicCred === QuicSecret || PrimaryPassword === QuicSecret)) {
                Resolved[Builtin] = QuicSecret;
                if (Builtin === 'tuic' && Protocol.Quic.Uuid) {
                    Resolved.tuicUuid = Protocol.Quic.Uuid;
                }
                QuicOwned = true;
            }
            continue;
        }
        const AccountKey = ProtocolCredentialKeys[Builtin];
        if (!AccountKey) continue;
        const Value = Account.Credentials?.[AccountKey] ?? PrimaryPassword;
        if (Value) {
            Resolved[Builtin] = Value;
        }
    }

    return {Account, PrimaryPassword, Resolved, EnvSecrets: {}, QuicOwned, Notices};
}

const PlainYamlKeys = new Set([
    'type', 'server', 'network', 'cipher', 'client-fingerprint', 'plugin', 'udp-relay-mode', 'protocol',
]);

function FormatYamlScalar(Key, Value) {
    const Text = String(Value);
    if (PlainYamlKeys.has(Key) && /^[A-Za-z0-9._-]+$/.test(Text)) {
        return Text;
    }
    return YamlStr(Text);
}

function FormatProxyNode(Node) {
    const Lines = [];
    const Push = (Key, Value, Indent = '    ') => {
        if (Value === undefined || Value === null || Value === '') return;
        if (typeof Value === 'boolean' || typeof Value === 'number') {
            Lines.push(`${Indent}${Key}: ${Value}`);
        } else if (Array.isArray(Value)) {
            Lines.push(`${Indent}${Key}:`);
            for (const Item of Value) {
                Lines.push(`${Indent}  - ${Item}`);
            }
        } else if (typeof Value === 'object') {
            Lines.push(`${Indent}${Key}:`);
            for (const [SubKey, SubValue] of Object.entries(Value)) {
                if (SubValue === undefined || SubValue === null || SubValue === '') continue;
                if (typeof SubValue === 'boolean' || typeof SubValue === 'number') {
                    Lines.push(`${Indent}  ${SubKey}: ${SubValue}`);
                } else if (typeof SubValue === 'object') {
                    Lines.push(`${Indent}  ${SubKey}:`);
                    for (const [LeafKey, LeafVal] of Object.entries(SubValue)) {
                        Lines.push(`${Indent}    ${LeafKey}: ${YamlStr(LeafVal)}`);
                    }
                } else {
                    Lines.push(`${Indent}  ${SubKey}: ${FormatYamlScalar(SubKey, SubValue)}`);
                }
            }
        } else {
            Lines.push(`${Indent}${Key}: ${FormatYamlScalar(Key, Value)}`);
        }
    };

    Lines.push(`  - name: ${YamlStr(Node.name)}`);
    const OrderedKeys = [
        'type', 'server', 'port', 'username', 'uuid', 'alterId', 'cipher', 'password',
        'network', 'tls', 'udp', 'skip-cert-verify', 'servername', 'sni', 'alpn',
        'udp-relay-mode', 'client-fingerprint', 'reality-opts', 'ws-opts', 'grpc-opts',
        'plugin', 'plugin-opts', 'smux',
    ];
    for (const Key of OrderedKeys) {
        if (Object.hasOwn(Node, Key)) {
            Push(Key, Node[Key]);
        }
    }
    return Lines.join('\n');
}

function BuildShareUri(Node) {
    const Tag = encodeURIComponent(Node.name);
    const Host = Node.realServer ?? Node.server;
    const Port = Node.port;

    switch (Node.type) {
        case 'vless': {
            const Params = new URLSearchParams({encryption: 'none', type: Node.network || 'tcp'});
            if (Node['reality-opts']) {
                Params.set('security', 'reality');
                if (Node.servername) Params.set('sni', Node.servername);
                Params.set('fp', Node['client-fingerprint'] || 'chrome');
                Params.set('pbk', Node['reality-opts']['public-key']);
                if (Node['reality-opts']['short-id']) Params.set('sid', Node['reality-opts']['short-id']);
            } else if (Node.tls) {
                Params.set('security', 'tls');
                if (Node.servername) Params.set('sni', Node.servername);
                if (Node['skip-cert-verify']) Params.set('allowInsecure', '1');
            } else {
                Params.set('security', 'none');
            }
            if (Node.network === 'ws' && Node['ws-opts']) {
                if (Node['ws-opts'].path) Params.set('path', Node['ws-opts'].path);
                if (Node['ws-opts'].headers?.Host) Params.set('host', Node['ws-opts'].headers.Host);
            } else if (Node.network === 'grpc' && Node['grpc-opts']?.['grpc-service-name']) {
                Params.set('serviceName', Node['grpc-opts']['grpc-service-name']);
            }
            return `vless://${Node.uuid}@${Host}:${Port}?${Params.toString()}#${Tag}`;
        }
        case 'trojan': {
            const Params = new URLSearchParams();
            if (Node['reality-opts']) {
                Params.set('security', 'reality');
                if (Node.sni) Params.set('sni', Node.sni);
                Params.set('fp', Node['client-fingerprint'] || 'chrome');
                Params.set('pbk', Node['reality-opts']['public-key']);
                if (Node['reality-opts']['short-id']) Params.set('sid', Node['reality-opts']['short-id']);
            } else {
                Params.set('security', 'tls');
                if (Node.sni) Params.set('sni', Node.sni);
                if (Node['skip-cert-verify']) Params.set('allowInsecure', '1');
            }
            return `trojan://${encodeURIComponent(Node.password)}@${Host}:${Port}?${Params.toString()}#${Tag}`;
        }
        case 'vmess': {
            if (Node['reality-opts']) return null;
            const Payload = {
                v: '2',
                ps: Node.name,
                add: Host,
                port: String(Port),
                id: Node.uuid,
                aid: '0',
                scy: 'auto',
                net: Node.network || 'tcp',
                type: 'none',
                host: Node['ws-opts']?.headers?.Host || '',
                path: Node['ws-opts']?.path || Node['grpc-opts']?.['grpc-service-name'] || '',
                tls: Node.tls ? 'tls' : '',
                sni: Node.servername || '',
                alpn: '',
            };
            return 'vmess://' + Buffer.from(JSON.stringify(Payload), 'utf8').toString('base64');
        }
        case 'ss': {
            if (Node.plugin) return null;
            const UserInfo = Buffer.from(`${Node.cipher}:${Node.password}`, 'utf8').toString('base64');
            return `ss://${UserInfo}@${Host}:${Port}#${Tag}`;
        }
        case 'hysteria2': {
            const Params = new URLSearchParams();
            if (Node.sni) Params.set('sni', Node.sni);
            if (Node.alpn?.[0]) Params.set('alpn', Node.alpn[0]);
            if (Node['skip-cert-verify']) Params.set('insecure', '1');
            return `hysteria2://${encodeURIComponent(Node.password)}@${Host}:${Port}?${Params.toString()}#${Tag}`;
        }
        case 'tuic': {
            const Params = new URLSearchParams({
                congestion_control: 'bbr',
                udp_relay_mode: Node['udp-relay-mode'] || 'native',
            });
            if (Node.sni) Params.set('sni', Node.sni);
            if (Node.alpn?.[0]) Params.set('alpn', Node.alpn[0]);
            if (Node['skip-cert-verify']) Params.set('allow_insecure', '1');
            const Auth = `${encodeURIComponent(Node.uuid)}:${encodeURIComponent(Node.password)}`;
            return `tuic://${Auth}@${Host}:${Port}?${Params.toString()}#${Tag}`;
        }
        case 'socks5': {
            if (Node.tls) return null;
            const Auth = Buffer.from(`${Node.username}:${Node.password}`, 'utf8').toString('base64');
            return `socks5://${Auth}@${Host}:${Port}#${Tag}`;
        }
        case 'http': {
            if (Node.tls) return null;
            return `http://${encodeURIComponent(Node.username)}:${encodeURIComponent(Node.password)}@${Host}:${Port}#${Tag}`;
        }
        default:
            return null;
    }
}

function SynthesizeSubscription(Config, AccountBundle, ServerHost, Options) {
    const ProtocolsById = new Map((Config.Protocols ?? []).map(Item => [Item.Id, Item]));
    const CarriersById = new Map((Config.Carriers ?? []).map(Item => [Item.Id, Item]));
    const TcpPort = Config.Listeners?.Tcp?.[0]?.Port ?? 1080;
    const UdpPort = Config.Listeners?.Udp?.[0]?.Port ?? TcpPort;
    const QuicPort = Config.Listeners?.Quic?.[0]?.Port ?? UdpPort;
    const AccountId = AccountBundle.Account.Id;
    const Creds = AccountBundle.Resolved;

    const HostsMap = new Map();
    const Proxies = [];
    const UsedNames = new Set();
    const Warnings = [...AccountBundle.Notices];

    const UniqueName = Base => {
        if (!UsedNames.has(Base)) {
            UsedNames.add(Base);
            return Base;
        }
        let Suffix = 2;
        while (UsedNames.has(`${Base} #${Suffix}`)) Suffix++;
        const Name = `${Base} #${Suffix}`;
        UsedNames.add(Name);
        return Name;
    };

    const AddProxy = (Node, Category, PreferredRank = 100) => {
        const Entry = {...Node, name: UniqueName(Node.name), _category: Category, _rank: PreferredRank};
        Proxies.push(Entry);
        return Entry;
    };

    const AddMuxVariants = (BaseNode, Binding, LabelPrefix) => {
        if (!Options.withMux || !Array.isArray(Binding.MuxModes) || Binding.MuxModes.length === 0) return;
        const Supported = new Set(['vless', 'trojan', 'vmess', 'ss']);
        if (!Supported.has(BaseNode.type)) return;
        for (const Mode of Binding.MuxModes) {
            const Lower = String(Mode).toLowerCase();
            if (!['h2mux', 'yamux', 'smux'].includes(Lower)) continue;
            const Display = Lower === 'h2mux' ? 'H2Mux' : (Lower === 'yamux' ? 'Yamux' : 'Smux');
            const Variant = {
                ...BaseNode,
                name: `${LabelPrefix} + ${Display}`,
                udp: false,
                smux: {enabled: true, protocol: Lower, 'max-connections': 4, 'only-tcp': true},
            };
            delete Variant._category;
            delete Variant._rank;
            AddProxy(Variant, 'mux', Lower === 'h2mux' ? 15 : 40);
        }
    };

    for (const Binding of Config.ProtocolBindings ?? []) {
        const Protocol = ProtocolsById.get(Binding.ProtocolId);
        if (!Protocol) continue;
        const Builtin = String(Protocol.Builtin ?? '').toLowerCase();
        const Carrier = Binding.CarrierId ? CarriersById.get(Binding.CarrierId) : null;
        const CarrierType = Carrier?.Options?.Type ?? null;
        const Sni = Binding.Recognition?.Pattern ||
            Carrier?.Match?.ServerNames?.[0] ||
            Carrier?.Options?.ServerNames?.[0] ||
            Protocol.Quic?.ServerName ||
            '';

        if (Builtin === 'hysteria2') {
            if (!Creds.hysteria2) continue;
            AddProxy({
                name: 'Hysteria2 QUIC',
                type: 'hysteria2',
                server: ServerHost,
                port: QuicPort,
                udp: true,
                password: Creds.hysteria2,
                sni: Sni || 'hysteria2.preview',
                'skip-cert-verify': true,
                alpn: [Protocol.Quic?.Alpn || 'h3'],
            }, 'quic', 12);
            continue;
        }

        if (Builtin === 'tuic') {
            if (!Creds.tuic || !Creds.tuicUuid) continue;
            AddProxy({
                name: 'TUIC v5 QUIC',
                type: 'tuic',
                server: ServerHost,
                port: QuicPort,
                uuid: Creds.tuicUuid,
                password: Creds.tuic,
                sni: Sni || 'tuic.preview',
                'skip-cert-verify': true,
                alpn: [Protocol.Quic?.Alpn || 'h3'],
                'udp-relay-mode': 'native',
            }, 'quic', 14);
            continue;
        }

        const Secret = Creds[Builtin];
        if (!Secret) continue;

        if (Builtin === 'socks5') {
            if (CarrierType === 'NativeTls') {
                const UseHost = Sni || ServerHost;
                if (Sni && isIPv4(ServerHost)) HostsMap.set(Sni, ServerHost);
                AddProxy({
                    name: 'SOCKS5 TLS',
                    type: 'socks5',
                    server: UseHost,
                    realServer: ServerHost,
                    port: TcpPort,
                    username: AccountId,
                    password: Secret,
                    tls: true,
                    'skip-cert-verify': true,
                }, 'basic', 65);
            } else {
                if (Binding.TcpEnabled && Binding.UdpEnabled) {
                    AddProxy({
                        name: 'SOCKS5 TCP',
                        type: 'socks5',
                        server: ServerHost,
                        port: TcpPort,
                        username: AccountId,
                        password: Secret,
                        udp: false,
                    }, 'basic', 70);
                    AddProxy({
                        name: 'SOCKS5 UDP',
                        type: 'socks5',
                        server: ServerHost,
                        port: UdpPort,
                        username: AccountId,
                        password: Secret,
                        udp: true,
                    }, 'basic', 71);
                } else {
                    AddProxy({
                        name: 'SOCKS5',
                        type: 'socks5',
                        server: ServerHost,
                        port: TcpPort,
                        username: AccountId,
                        password: Secret,
                        udp: Boolean(Binding.UdpEnabled),
                    }, 'basic', 70);
                }
            }
            continue;
        }

        if (Builtin === 'http') {
            if (CarrierType === 'NativeTls') {
                const UseHost = Sni || ServerHost;
                if (Sni && isIPv4(ServerHost)) HostsMap.set(Sni, ServerHost);
                AddProxy({
                    name: 'HTTP TLS',
                    type: 'http',
                    server: UseHost,
                    realServer: ServerHost,
                    port: TcpPort,
                    username: AccountId,
                    password: Secret,
                    tls: true,
                    'skip-cert-verify': true,
                    sni: Sni || undefined,
                }, 'basic', 75);
            } else {
                AddProxy({
                    name: 'HTTP',
                    type: 'http',
                    server: ServerHost,
                    port: TcpPort,
                    username: AccountId,
                    password: Secret,
                }, 'basic', 80);
            }
            continue;
        }

        if (Builtin === 'anytls') {
            AddProxy({
                name: 'AnyTLS',
                type: 'anytls',
                server: ServerHost,
                port: TcpPort,
                password: Secret,
                sni: Sni || undefined,
                'skip-cert-verify': true,
                udp: false,
            }, 'quic', 18);
            continue;
        }

        if (Builtin === 'ss2022') {
            if (CarrierType === 'ShadowTls') {
                const PluginPass = ResolveSecret(Config, Carrier.Options.PasswordSecretRef);
                if (!PluginPass) {
                    Warnings.push(`跳过 SS2022 ShadowTLS：未解析到密码 ${Carrier.Options.PasswordSecretRef}`);
                    continue;
                }
                AddProxy({
                    name: 'SS2022 ShadowTLS',
                    type: 'ss',
                    server: ServerHost,
                    port: TcpPort,
                    cipher: '2022-blake3-aes-128-gcm',
                    password: Secret,
                    plugin: 'shadow-tls',
                    'plugin-opts': {
                        host: Sni || Carrier.Options.ServerNames?.[0] || 'www.taobao.com',
                        password: PluginPass,
                        version: Carrier.Options.Version ?? 3,
                        'skip-cert-verify': true,
                    },
                }, 'quic', 22);
            } else if (CarrierType === 'Restls') {
                const PluginPass = ResolveSecret(Config, Carrier.Options.PasswordSecretRef);
                if (!PluginPass) {
                    Warnings.push(`跳过 SS2022 Restls：未解析到密码 ${Carrier.Options.PasswordSecretRef}`);
                    continue;
                }
                AddProxy({
                    name: 'SS2022 Restls',
                    type: 'ss',
                    server: ServerHost,
                    port: TcpPort,
                    cipher: '2022-blake3-aes-128-gcm',
                    password: Secret,
                    plugin: 'restls',
                    'plugin-opts': {
                        host: Sni || Carrier.Options.ServerNames?.[0] || 'www.jd.com',
                        password: PluginPass,
                        'version-hint': Carrier.Options.VersionHint || 'tls13',
                        'skip-cert-verify': true,
                    },
                }, 'quic', 24);
            } else if (!CarrierType) {
                const Base = AddProxy({
                    name: Binding.UdpEnabled ? 'SS2022 TCP+UDP' : 'SS2022 TCP',
                    type: 'ss',
                    server: ServerHost,
                    port: TcpPort,
                    cipher: '2022-blake3-aes-128-gcm',
                    password: Secret,
                    udp: Boolean(Binding.UdpEnabled),
                }, 'basic', 25);
                AddMuxVariants(Base, Binding, 'SS2022');
            }
            continue;
        }

        if (Builtin === 'vless' || Builtin === 'trojan' || Builtin === 'vmess') {
            const Upper = Builtin === 'vless' ? 'VLESS' : (Builtin === 'trojan' ? 'Trojan' : 'VMess');
            const Common = {
                type: Builtin,
                server: ServerHost,
                port: TcpPort,
                udp: Boolean(Binding.UdpEnabled && !CarrierType),
            };
            if (Builtin === 'vless') {
                Common.uuid = Secret;
                Common.network = 'tcp';
            } else if (Builtin === 'vmess') {
                Common.uuid = Secret;
                Common.alterId = 0;
                Common.cipher = 'auto';
                Common.network = 'tcp';
            } else {
                Common.password = Secret;
            }

            const SniField = Builtin === 'trojan' ? 'sni' : 'servername';

            if (!CarrierType) {
                if (Builtin === 'trojan') {
                    Common.tls = false;
                } else {
                    Common.tls = false;
                }
                AddProxy({...Common, name: `${Upper} TCP`}, 'basic', 50);
            } else if (CarrierType === 'NativeTls') {
                Common.tls = true;
                Common['skip-cert-verify'] = true;
                if (Sni) Common[SniField] = Sni;
                const Base = AddProxy({...Common, name: `${Upper} TLS`}, 'basic', Builtin === 'vless' ? 20 : 28);
                AddMuxVariants(Base, Binding, `${Upper} TLS`);
            } else if (CarrierType === 'Reality') {
                const PrivateKey = ResolveSecret(Config, Carrier.Options.PrivateKeyRef);
                const PublicKey = PrivateKey ? DeriveRealityPublicKey(PrivateKey) : null;
                if (!PublicKey) {
                    Warnings.push(`跳过 ${Upper} Reality：未解析到私钥 ${Carrier.Options.PrivateKeyRef}`);
                    continue;
                }
                Common.tls = true;
                Common['skip-cert-verify'] = true;
                if (Sni) Common[SniField] = Sni;
                Common['client-fingerprint'] = 'chrome';
                Common['reality-opts'] = {
                    'public-key': PublicKey,
                    'short-id': Carrier.Options.ShortIds?.[0] ?? '',
                };
                AddProxy({...Common, name: `${Upper} Reality`}, 'quic', Builtin === 'vless' ? 5 : 10);
            } else if (CarrierType === 'WebSocket') {
                Common.network = 'ws';
                Common.tls = false;
                Common['ws-opts'] = {
                    path: Carrier.Options.Path || '/',
                    headers: Carrier.Options.Host ? {Host: Carrier.Options.Host} : undefined,
                };
                AddProxy({...Common, name: `${Upper} WS`}, 'basic', 45);
            } else if (CarrierType === 'Gun') {
                Common.network = 'grpc';
                Common.tls = false;
                Common['grpc-opts'] = {'grpc-service-name': Carrier.Options.ServiceName || 'GunService'};
                AddProxy({...Common, name: `${Upper} gRPC`}, 'basic', 46);
            }
            continue;
        }

        if (Builtin === 'trusttunnel') {
            Warnings.push('TrustTunnel 暂未包含在 Mihomo/URI 模板中，凭据已写入 Account.json。');
        }
    }

    if (Proxies.length === 0) {
        throw new Error('未能根据当前配置文件生成任何可用代理节点，请检查 ProtocolBindings 与 Protocols 配置');
    }

    // 构造 Mihomo YAML
    const YamlLines = [
        `# Prism 自动生成订阅 · 账户: ${AccountId}`,
        'mixed-port: 17898',
        'socks-port: 0',
        'allow-lan: false',
        'ipv6: false',
        'bind-address: 127.0.0.1',
        'mode: rule',
        'log-level: info',
        '',
        'dns:',
        '  enable: true',
        '  use-hosts: true',
        '  ipv6: false',
        '  enhanced-mode: redir-host',
        '  nameserver:',
        '    - https://dns.alidns.com/dns-query',
        '    - https://doh.pub/dns-query',
        '',
    ];

    if (HostsMap.size > 0) {
        YamlLines.push('hosts:');
        for (const [Domain, Ip] of HostsMap.entries()) {
            YamlLines.push(`  ${Domain}: ${Ip}`);
        }
        YamlLines.push('');
    }

    YamlLines.push('proxies:');
    for (const Node of Proxies) {
        YamlLines.push(FormatProxyNode(Node));
        YamlLines.push('');
    }

    const Recommended = [...Proxies]
        .sort((Left, Right) => Left._rank - Right._rank)
        .slice(0, Math.min(10, Proxies.length))
        .map(Item => Item.name);
    const MuxNames = Proxies.filter(Item => Item._category === 'mux').map(Item => Item.name);
    const QuicNames = Proxies.filter(Item => Item._category === 'quic').map(Item => Item.name);
    const BasicNames = Proxies.filter(Item => Item._category === 'basic').map(Item => Item.name);
    const AllNames = Proxies.map(Item => Item.name);

    const SubGroups = [];
    if (Recommended.length > 0) SubGroups.push({name: 'Prism-推荐', proxies: Recommended});
    if (AllNames.length > 0) SubGroups.push({name: 'Prism-全协议', proxies: AllNames});
    if (MuxNames.length > 0) SubGroups.push({name: 'Prism-多路复用', proxies: MuxNames});
    if (QuicNames.length > 0) SubGroups.push({name: 'Prism-QUIC与抗封锁', proxies: QuicNames});
    if (BasicNames.length > 0) SubGroups.push({name: 'Prism-基础协议', proxies: BasicNames});

    const RenderGroup = Group => {
        const Lines = [
            `  - name: ${YamlStr(Group.name)}`,
            '    type: select',
            '    url: "http://connectivitycheck.platform.hicloud.com/generate_204"',
            '    proxies:',
        ];
        for (const Member of Group.proxies) {
            Lines.push(`      - ${YamlStr(Member)}`);
        }
        return Lines.join('\n');
    };

    YamlLines.push('proxy-groups:');
    YamlLines.push(RenderGroup({name: 'Prism', proxies: SubGroups.map(Group => Group.name)}));
    YamlLines.push('');
    for (const Group of SubGroups) {
        YamlLines.push(RenderGroup(Group));
        YamlLines.push('');
    }

    YamlLines.push('rules:');
    YamlLines.push('  - IP-CIDR6,::/0,REJECT');
    YamlLines.push('  - IP-CIDR,192.168.0.0/16,DIRECT');
    YamlLines.push('  - IP-CIDR,10.0.0.0/8,DIRECT');
    YamlLines.push('  - IP-CIDR,172.16.0.0/12,DIRECT');
    YamlLines.push('  - IP-CIDR,127.0.0.0/8,DIRECT');
    YamlLines.push('  - MATCH,Prism');
    YamlLines.push('');

    // 生成通用分享链接（排除 Mux 重复变体，保持列表精简）
    const ShareEntries = [];
    for (const Node of Proxies) {
        if (Node._category === 'mux') continue;
        const Uri = BuildShareUri(Node);
        if (Uri) {
            ShareEntries.push({name: Node.name, type: Node.type, rank: Node._rank, uri: Uri});
        }
    }

    return {
        yamlText: YamlLines.join('\n'),
        proxies: Proxies,
        shareEntries: ShareEntries,
        warnings: Warnings,
    };
}

function PickPrimaryUri(ShareEntries, PreferredProtocol) {
    if (ShareEntries.length === 0) return null;
    if (PreferredProtocol) {
        const Alias = PreferredProtocol === 'ss2022' ? 'ss' : PreferredProtocol;
        const Matched = ShareEntries.find(Item => Item.type === Alias);
        if (Matched) return Matched;
    }
    return [...ShareEntries].sort((Left, Right) => Left.rank - Right.rank)[0];
}

function PngChunk(Type, Payload) {
    const Frame = Buffer.alloc(Payload.length + 12);
    Frame.writeUInt32BE(Payload.length);
    Frame.write(Type, 4, 'ascii');
    Payload.copy(Frame, 8);
    Frame.writeUInt32BE(crc32(Frame.subarray(4, -4)), Frame.length - 4);
    return Frame;
}

function CreateQrPng(Text, QrDirectory) {
    const Matrix = Require(join(QrDirectory, 'vendor', 'QRCode'));
    const Level = Require(join(QrDirectory, 'vendor', 'QRCode', 'QRErrorCorrectLevel'));
    let Symbol;
    try {
        Symbol = new Matrix(-1, Level.M);
        Symbol.addData(Text);
        Symbol.make();
    } catch {
        Symbol = new Matrix(-1, Level.L);
        Symbol.addData(Text);
        Symbol.make();
    }
    const Quiet = 4;
    const Scale = 10;
    const Side = (Symbol.getModuleCount() + 2 * Quiet) * Scale;
    const Header = Buffer.alloc(13);
    Header.writeUInt32BE(Side);
    Header.writeUInt32BE(Side, 4);
    Header[8] = 8;
    const Bitmap = Buffer.alloc(Side * (Side + 1), 255);
    for (let Row = 0; Row < Side; Row++) {
        Bitmap[Row * (Side + 1)] = 0;
    }
    for (let Row = 0; Row < Symbol.getModuleCount(); Row++) {
        for (let Col = 0; Col < Symbol.getModuleCount(); Col++) {
            if (!Symbol.isDark(Row, Col)) continue;
            for (let Pixel = 0; Pixel < Scale; Pixel++) {
                const Start = ((Row + Quiet) * Scale + Pixel) * (Side + 1) + 1 + (Col + Quiet) * Scale;
                Bitmap.fill(0, Start, Start + Scale);
            }
        }
    }
    return Buffer.concat([
        Buffer.from('89504e470d0a1a0a', 'hex'),
        PngChunk('IHDR', Header),
        PngChunk('IDAT', deflateSync(Bitmap)),
        PngChunk('IEND', Buffer.alloc(0)),
    ]);
}

function PrintTerminalQr(Text, QrDirectory) {
    const QrTerminal = Require(QrDirectory);
    QrTerminal.generate(Text, {small: true});
}

function NetworkId(Address, Mask) {
    const Parts = Address.split('.');
    // 即便网卡掩码更宽，仍强制限制在同 /24 网段内访问
    return Mask.split('.').map((Part, Index) => Number(Parts[Index]) & (Index < 3 ? 255 : Number(Part))).join('.');
}

function WriteFileAtomic(TargetPath, Content, Mode = 0o600) {
    const TempPath = `${TargetPath}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
    writeFileSync(TempPath, Content, {mode: Mode});
    try {
        renameSync(TempPath, TargetPath);
    } catch (ErrorValue) {
        try {
            unlinkSync(TempPath);
        } catch {
            // 忽略清理失败
        }
        throw ErrorValue;
    }
}

function PrepareLanSubscription(Device, ProfileBuffer, PngFile, Meta, QrDirectory) {
    const Port = randomInt(24000, 48000);
    const Authority = `${Device.address}:${Port}`;
    const Route = RandomRoute(Meta.fileName);
    const Image = CreateQrPng(`http://${Authority}${Route}`, QrDirectory);
    const Ticket = JSON.stringify({
        Port,
        Address: Device.address,
        ProfileFile: Meta.profilePath,
        FileName: Meta.fileName,
        ContentType: Meta.contentType,
        UserInfo: Meta.userInfo ?? '',
        Image: HashHex(Image),
        Profile: HashHex(ProfileBuffer),
        Host: HashHex(Authority),
        Link: HashHex(Route),
    }, null, 2);

    WriteFileAtomic(PngFile, Image, 0o600);
    WriteFileAtomic(PngFile + '.pending', Ticket, 0o600);
    return {port: Port, pngFile: PngFile};
}

function ValidateLanTicket(PngFile) {
    const TicketPath = PngFile + '.pending';
    if (!existsSync(TicketPath)) {
        throw new Error(`未找到待激活票据: ${TicketPath}（可能已激活过或尚未生成）`);
    }
    const Ticket = JSON.parse(readFileSync(TicketPath, 'utf8'));
    const Device = FindLocalPrivateInterface(Ticket.Address);
    if (!Device) {
        throw new Error(`本机未找到私网地址 ${Ticket.Address}，无法激活该订阅二维码`);
    }
    const ProfileBuffer = readFileSync(Ticket.ProfileFile);
    const Port = Ticket.Port;
    if (!Number.isInteger(Port) || Port < 24000 || Port >= 48000 ||
        HashHex(`${Device.address}:${Port}`) !== Ticket.Host ||
        HashHex(ProfileBuffer) !== Ticket.Profile ||
        HashHex(readFileSync(PngFile)) !== Ticket.Image ||
        !/^[a-f0-9]{64}$/.test(Ticket.Link)) {
        ProfileBuffer.fill(0);
        throw new Error('订阅文件、主机地址或二维码图片已变更，拒绝激活');
    }
    return {
        Device,
        ProfileBuffer,
        Port,
        Digest: Buffer.from(Ticket.Link, 'hex'),
        FileName: Ticket.FileName || 'Prism.yaml',
        ContentType: Ticket.ContentType || 'application/yaml; charset=utf-8',
        UserInfo: Ticket.UserInfo || '',
        TicketPath,
    };
}

async function ConfirmLanShare(AutoYes, FileName) {
    if (AutoYes) return true;
    if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
    const Console = createInterface({input: process.stdin, output: process.stdout});
    try {
        console.log('Prism · 本机一次性局域网订阅');
        console.log(`${FileName} 包含账户凭据，请仅在受信任的局域网内使用（HTTP 传输未加密）。`);
        console.log('只允许本机所在 /24 网段下载一次，15 分钟后自动关闭，可随时按 Ctrl+C 停止。');
        const Answer = await Console.question('输入 Y 并按回车开始分享，其他输入取消 > ');
        return Answer.trim().toUpperCase() === 'Y';
    } finally {
        Console.close();
    }
}

function StartLanServer({Device, ProfileBuffer, Port, Digest, Route, FileName, ContentType, UserInfo, TicketPath, QrDirectory, ShowUrl = false}) {
    const LocalNetwork = NetworkId(Device.address, Device.netmask);
    let Claimed = false;
    let Authority = '';
    let Timer = null;

    const Cleanup = () => {
        if (Timer) {
            clearTimeout(Timer);
            Timer = null;
        }
        ProfileBuffer.fill(0);
    };

    const Server = createServer({maxHeaderSize: 4096, requestTimeout: 5000, headersTimeout: 5000},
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
            if (UserInfo) {
                Response.setHeader('Subscription-Userinfo', UserInfo);
            }
            Response.setHeader('Content-Length', ProfileBuffer.length);
            if (Request.method === 'HEAD') {
                Response.end();
                return;
            }
            Claimed = true;
            Response.once('finish', () => {
                console.log('订阅已送出，一次性分享已自动关闭。');
                Server.close();
                Server.closeIdleConnections();
            });
            Response.once('close', () => {
                if (!Response.writableFinished) Claimed = false;
            });
            Response.end(ProfileBuffer);
        });

    Server.maxConnections = 8;
    Server.maxRequestsPerSocket = 1;
    Server.setTimeout(8000, Socket => Socket.destroy());
    Server.once('close', Cleanup);
    Server.once('error', ErrorValue => {
        Cleanup();
        console.error(`订阅监听失败: ${ErrorValue.message}`);
        process.exitCode = 1;
    });

    const HandleSignal = () => {
        console.log('\n已手动停止订阅分享。');
        Server.close();
        Server.closeAllConnections();
    };
    process.once('SIGINT', HandleSignal);
    process.once('SIGTERM', HandleSignal);

    Server.listen(Port ?? 0, Device.address, () => {
        Authority = `${Device.address}:${Server.address().port}`;
        try {
            if (TicketPath) {
                unlinkSync(TicketPath);
                console.log(`一次性订阅已开启（监听 ${Authority}），请扫码导入已生成的 Subscribe.png。`);
            } else {
                const Url = `http://${Authority}${Route}`;
                console.log('');
                PrintTerminalQr(Url, QrDirectory);
                if (ShowUrl) {
                    console.log(`临时订阅地址: ${Url}`);
                }
                console.log(`一次性订阅已开启（仅允许同网段下载一次，15 分钟后自动过期）。`);
            }
            console.log('请保持当前窗口运行，待手机客户端导入完成后自动退出。');
        } catch (ErrorValue) {
            console.error(`分享准备失败: ${ErrorValue.message}`);
            Server.close();
            process.exitCode = 1;
            return;
        }
        Timer = setTimeout(() => {
            console.log('一次性订阅分享已到期关闭。');
            Server.close();
            Server.closeAllConnections();
        }, LifetimeMs);
        Timer.unref();
    });
}

async function Main() {
    const Options = ParseArgs(process.argv.slice(2));
    if (Options.help) {
        PrintHelp();
        return;
    }

    if (Options.web) {
        const {StartWebStudio} = await import('./AccountSubWeb.mjs');
        await StartWebStudio(Options);
        return;
    }

    const QrDirectory = Options.qrMode === 'none' && !Options.activate ? null : FindQrDirectory();

    // 模式 1：直接激活已离线生成的 Subscribe.png
    if (Options.activate) {
        const PngFile = resolve(Options.activate);
        const Validated = ValidateLanTicket(PngFile);
        const Accepted = await ConfirmLanShare(Options.yes, Validated.FileName);
        if (!Accepted) {
            Validated.ProfileBuffer.fill(0);
            console.log('已取消开启分享。');
            return;
        }
        StartLanServer({...Validated, QrDirectory});
        return;
    }

    if (Options.interactive && !Options.id && !Options.exportId &&
        process.stdin.isTTY && process.stdout.isTTY) {
        const Console = createInterface({input: process.stdin, output: process.stdout});
        try {
            const Entered = (await Console.question('请输入新账户 ID（直接回车自动生成）> ')).trim();
            if (Entered) {
                Options.id = Entered;
            }
        } finally {
            Console.close();
        }
    }

    const ConfigPath = resolve(Options.config ?? DetectDefaultConfig());
    if (!existsSync(ConfigPath)) {
        throw new Error(`找不到配置文件: ${ConfigPath}`);
    }
    const RawConfigText = readFileSync(ConfigPath, 'utf8');
    const Config = JSON.parse(RawConfigText);
    if (!Array.isArray(Config.Accounts)) {
        Config.Accounts = [];
    }

    const AccountBundle = Options.exportId
        ? LoadExistingAccount(Config, Options.exportId)
        : GenerateAccountEntry(Config, Options);
    const AccountId = AccountBundle.Account.Id;

    // 写回 Prism 配置（仅在新建账户且未禁用写入时）
    let WrittenConfigPath = null;
    if (!Options.exportId && Options.writeConfig) {
        Config.Accounts.push(AccountBundle.Account);
        const TargetPath = resolve(Options.outConfig ?? ConfigPath);
        mkdirSync(dirname(TargetPath), {recursive: true});
        if (Options.backup && existsSync(TargetPath)) {
            WriteFileAtomic(TargetPath + '.bak', readFileSync(TargetPath), 0o600);
        }
        WriteFileAtomic(TargetPath, JSON.stringify(Config, null, 2) + '\n', 0o600);
        WrittenConfigPath = TargetPath;
    }

    const ServerHost = ResolveServerHost(Config, Options.server);
    const Sub = SynthesizeSubscription(Config, AccountBundle, ServerHost, Options);
    const OutDir = resolve(Options.outDir ?? join(RepoRoot, 'build', 'Accounts', AccountId));
    mkdirSync(OutDir, {recursive: true});

    const YamlPath = join(OutDir, 'Client.yaml');
    const LinksPath = join(OutDir, 'Links.txt');
    const Base64Path = join(OutDir, 'SubBase64.txt');
    const AccountJsonPath = join(OutDir, 'Account.json');

    const LinksText = Sub.shareEntries.map(Item => Item.uri).join('\n') + (Sub.shareEntries.length > 0 ? '\n' : '');
    const Base64Text = Buffer.from(LinksText, 'utf8').toString('base64') + '\n';

    WriteFileAtomic(YamlPath, Sub.yamlText, 0o600);
    WriteFileAtomic(LinksPath, LinksText, 0o600);
    WriteFileAtomic(Base64Path, Base64Text, 0o600);

    const AccountSummary = {
        CreatedAt: new Date().toISOString(),
        SourceConfig: ConfigPath,
        UpdatedConfig: WrittenConfigPath,
        Server: ServerHost,
        Account: AccountBundle.Account,
        EnvSecrets: AccountBundle.EnvSecrets,
        NodeCount: Sub.proxies.length,
        ShareUriCount: Sub.shareEntries.length,
        Files: {
            MihomoYaml: YamlPath,
            ShareLinks: LinksPath,
            Base64Subscription: Base64Path,
        },
    };
    WriteFileAtomic(AccountJsonPath, JSON.stringify(AccountSummary, null, 2) + '\n', 0o600);

    // 决定实际二维码模式
    const LocalDevice = FindLocalPrivateInterface(ServerHost) ?? FindLocalPrivateInterface(null);
    let EffectiveQrMode = Options.qrMode;
    if (EffectiveQrMode === 'auto') {
        EffectiveQrMode = (LocalDevice && ServerHost === LocalDevice.address) ? 'lan' : 'uri';
    }

    const PrimaryUri = PickPrimaryUri(Sub.shareEntries, Options.uriProtocol);
    let NodeQrPath = null;
    let SubQrPath = null;

    if (EffectiveQrMode !== 'none' && PrimaryUri) {
        NodeQrPath = join(OutDir, 'NodeQr.png');
        WriteFileAtomic(NodeQrPath, CreateQrPng(PrimaryUri.uri, QrDirectory), 0o600);
    }

    // 构造 Subscription-Userinfo 响应头（若有流量限额）
    const TrafficLimit = AccountBundle.Account.Policy?.TrafficBytes?.Mode === 'Finite'
        ? AccountBundle.Account.Policy.TrafficBytes.Value
        : null;
    const UserInfoHeader = TrafficLimit ? `upload=0; download=0; total=${TrafficLimit}` : '';

    // 打印摘要（默认不泄露明文凭据）
    console.log('========================================');
    console.log(`Prism 账户${Options.exportId ? '导出' : '创建'}完成: ${AccountId}`);
    console.log(`配置文件  : ${WrittenConfigPath ?? `${ConfigPath}（未修改）`}`);
    console.log(`节点地址  : ${ServerHost}（共生成 ${Sub.proxies.length} 个 Mihomo 节点，${Sub.shareEntries.length} 条通用链接）`);
    console.log(`输出目录  : ${OutDir}`);
    console.log(`  - Mihomo YAML : ${YamlPath}`);
    console.log(`  - 通用分享链接 : ${LinksPath}`);
    console.log(`  - Base64 订阅 : ${Base64Path}`);
    console.log(`  - 账户摘要 JSON: ${AccountJsonPath}`);
    if (NodeQrPath) {
        console.log(`  - 主节点二维码 : ${NodeQrPath}（${PrimaryUri.name}）`);
    }

    const EnvKeys = Object.keys(AccountBundle.EnvSecrets);
    if (EnvKeys.length > 0) {
        console.log(`环境变量模式已启用，请在启动 Prism 前设置以下环境变量（值已写入 Account.json）：`);
        for (const Key of EnvKeys) {
            console.log(`  $env:${Key}`);
        }
    }

    for (const Warning of Sub.warnings) {
        console.log(`[提示] ${Warning}`);
    }

    if (Options.showSecrets && Sub.shareEntries.length > 0) {
        console.log('\n--- 节点分享链接 ---');
        for (const Entry of Sub.shareEntries) {
            console.log(`${Entry.name}: ${Entry.uri}`);
        }
    }

    if (EffectiveQrMode === 'none') {
        console.log('========================================');
        return;
    }

    if (EffectiveQrMode === 'url') {
        SubQrPath = join(OutDir, 'Subscribe.png');
        WriteFileAtomic(SubQrPath, CreateQrPng(Options.subUrl, QrDirectory), 0o600);
        console.log(`  - 订阅链接二维码: ${SubQrPath}`);
        console.log('========================================');
        console.log('\n外部订阅二维码:');
        PrintTerminalQr(Options.subUrl, QrDirectory);
        return;
    }

    if (EffectiveQrMode === 'uri') {
        console.log('========================================');
        if (PrimaryUri) {
            console.log(`\n离线主节点二维码（${PrimaryUri.name}，可直接扫码导入）:`);
            PrintTerminalQr(PrimaryUri.uri, QrDirectory);
        } else {
            console.log('当前账户节点暂无可直接编码为单条 URI 的协议，请使用 Mihomo 导入 Client.yaml。');
        }
        return;
    }

    // EffectiveQrMode === 'lan'
    if (!LocalDevice) {
        console.log('========================================');
        throw new Error('未检测到可用的本机私网 IPv4 网卡，无法开启局域网订阅；可改用 --qr-mode uri 生成离线节点二维码');
    }

    const ServeBase64 = Options.serveFormat === 'base64';
    const ProfilePath = ServeBase64 ? Base64Path : YamlPath;
    const ProfileBuffer = readFileSync(ProfilePath);
    const FileName = ServeBase64 ? `Prism-${AccountId}.txt` : `Prism-${AccountId}.yaml`;
    const ContentType = ServeBase64 ? 'text/plain; charset=utf-8' : 'application/yaml; charset=utf-8';

    if (!Options.serve) {
        SubQrPath = join(OutDir, 'Subscribe.png');
        PrepareLanSubscription(
            LocalDevice,
            ProfileBuffer,
            SubQrPath,
            {profilePath: ProfilePath, fileName: FileName, contentType: ContentType, userInfo: UserInfoHeader},
            QrDirectory,
        );
        ProfileBuffer.fill(0);
        console.log(`  - 局域网订阅码 : ${SubQrPath}（离线已生成，尚未监听端口）`);
        console.log('========================================');
        console.log(`下一步（准备扫码时运行，一次性共享 15 分钟）：`);
        console.log(`  node Scripts/AccountSub.mjs --activate "${SubQrPath}"`);
        if (WrittenConfigPath) {
            console.log(`如 Prism 已在运行，修改配置后会通过热重载生效，或重启 Prism 加载新账户。`);
        }
        return;
    }

    console.log('========================================');
    const Accepted = await ConfirmLanShare(Options.yes, FileName);
    if (!Accepted) {
        ProfileBuffer.fill(0);
        console.log('已取消开启局域网分享（订阅文件已保存在输出目录）。');
        return;
    }

    const Route = RandomRoute(FileName);
    const Digest = Buffer.from(HashHex(Route), 'hex');
    StartLanServer({
        Device: LocalDevice,
        ProfileBuffer,
        Port: 0,
        Digest,
        Route,
        FileName,
        ContentType,
        UserInfo: UserInfoHeader,
        TicketPath: null,
        QrDirectory,
        ShowUrl: Options.showSecrets,
    });
}

export {
    CycleKindMap,
    CreateQrPng,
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
};

const SelfFile = fileURLToPath(import.meta.url);
if (process.argv[1] && resolve(process.argv[1]) === resolve(SelfFile)) {
    Main().catch(ErrorValue => {
        console.error(`错误: ${ErrorValue?.message ?? ErrorValue}`);
        process.exitCode = 1;
    });
}
