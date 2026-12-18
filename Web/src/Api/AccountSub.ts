/**
 * @file Prism 账户凭据自动生成、配置补丁及 Mihomo YAML / 通用分享链接合成。
 */

import { ParseJsonDocument } from './JsonDoc.ts';

/** @brief 账户凭据写入模式。 */
export type AccountSecretMode = 'inline' | 'env';

/** @brief 结算周期类型。 */
export type AccountCycleKind = 'Inherit' | 'Day' | 'Week' | 'Month' | 'None';

/** @brief 前端生成账户与订阅所需的输入参数。 */
export type AccountSubInput = Readonly<{
    AccountId: string;
    GroupId: string | null;
    ServerHost: string;
    SecretMode: AccountSecretMode;
    WithMux: boolean;
    MaxConnections: number | null;
    MaxStreams: number | null;
    TrafficGb: number | null;
    UploadMbps: number | null;
    DownloadMbps: number | null;
    AdmissionsPerSecond: number | null;
    CycleKind: AccountCycleKind;
    RealityPublicKey: string;
    ShadowTlsPassword: string;
    RestlsPassword: string;
}>;

/** @brief 一条可独立导入客户端的节点分享链接。 */
export type ShareNodeLink = Readonly<{
    Name: string;
    Protocol: string;
    Rank: number;
    Uri: string;
}>;

/** @brief 合成后的完整账户与订阅产物。 */
export type GeneratedAccountBundle = Readonly<{
    AccountId: string;
    ServerHost: string;
    AccountObject: Readonly<Record<string, unknown>>;
    AccountJson: string;
    PublicAccountObject: Readonly<Record<string, unknown>>;
    EnvSecrets: Readonly<Record<string, string>>;
    EnvPowerShell: string;
    EnvBash: string;
    Credentials: Readonly<Record<string, string>>;
    MihomoYaml: string;
    ShareLinks: readonly ShareNodeLink[];
    LinksText: string;
    Base64Subscription: string;
    NodeCount: number;
    Notices: readonly string[];
}>;

/** @brief 从 Prism 公开配置快照提取的协议、载体、绑定和监听摘要。 */
export type ParsedPrismPublicConfig = Readonly<{
    ExistingIds: ReadonlySet<string>;
    AccountGroups: readonly Readonly<{ Id: string; Name: string }>[];
    Protocols: readonly Readonly<{
        Id: string;
        Name: string;
        Builtin: string;
        Quic?: Readonly<{ Alpn?: string; ServerName?: string; CredentialSecretRef?: string }>;
    }>[];
    Carriers: readonly Readonly<{
        Id: string;
        Name: string;
        Builtin: string;
        Match?: Readonly<{ ServerNames?: readonly string[] }>;
        Options?: Readonly<Record<string, unknown>>;
    }>[];
    ProtocolBindings: readonly Readonly<{
        Id: string;
        ProtocolId: string;
        CarrierId?: string | null;
        TcpEnabled?: boolean;
        UdpEnabled?: boolean;
        MuxModes?: readonly string[];
        Recognition?: Readonly<{ Pattern?: string }>;
    }>[];
    TcpPort: number;
    UdpPort: number;
    QuicPort: number;
    DefaultServerHost: string;
    NeedsRealityPublicKey: boolean;
    NeedsShadowTlsPassword: boolean;
    NeedsRestlsPassword: boolean;
}>;

const ProtocolCredentialKeys: Readonly<Record<string, string>> = {
    http: 'Http',
    socks5: 'Socks5',
    vless: 'Vless',
    trojan: 'Trojan',
    vmess: 'Vmess',
    ss2022: 'Shadowsocks2022',
    shadowsocks: 'Shadowsocks2022',
    anytls: 'AnyTls',
    trusttunnel: 'TrustTunnel',
};

const QuicBuiltins = new Set(['hysteria2', 'tuic']);

const PlainYamlKeys = new Set([
    'type', 'server', 'network', 'cipher', 'client-fingerprint', 'plugin', 'udp-relay-mode', 'protocol',
]);

function RandomBytes(Length: number): Uint8Array {
    const BufferValue = new Uint8Array(Length);
    globalThis.crypto.getRandomValues(BufferValue);
    return BufferValue;
}

function BytesToBase64(Bytes: Uint8Array): string {
    let Binary = '';
    for (const Byte of Bytes) Binary += String.fromCharCode(Byte);
    return btoa(Binary);
}

function Utf8ToBase64(Text: string): string {
    return BytesToBase64(new TextEncoder().encode(Text));
}

function BytesToBase64Url(Bytes: Uint8Array): string {
    return BytesToBase64(Bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function BytesToHex(Bytes: Uint8Array): string {
    return Array.from(Bytes, Byte => Byte.toString(16).padStart(2, '0')).join('');
}

function RandomPassword(Bytes = 24): string {
    return BytesToBase64Url(RandomBytes(Bytes));
}

function RandomUuid(): string {
    if (typeof globalThis.crypto.randomUUID === 'function') {
        return globalThis.crypto.randomUUID();
    }
    const Data = RandomBytes(16);
    Data[6] = (Data[6]! & 0x0f) | 0x40;
    Data[8] = (Data[8]! & 0x3f) | 0x80;
    const Hex = BytesToHex(Data);
    return `${Hex.slice(0, 8)}-${Hex.slice(8, 12)}-${Hex.slice(12, 16)}-${Hex.slice(16, 20)}-${Hex.slice(20)}`;
}

/** @brief 将 SecretRef 转换为 Prism 使用的 PRISM_SECRET_* 环境变量名。 */
export function ToSecretEnvName(Ref: string): string {
    let Result = 'PRISM_SECRET_';
    for (const Char of Ref) {
        Result += /^[A-Za-z0-9]$/.test(Char) ? Char.toUpperCase() : '_';
    }
    return Result;
}

/** @brief 生成不与现有配置标识冲突的随机账户 ID。 */
export function SuggestAccountId(ExistingIds: ReadonlySet<string>): string {
    const Now = new Date();
    const Stamp =
        String(Now.getFullYear()) +
        String(Now.getMonth() + 1).padStart(2, '0') +
        String(Now.getDate()).padStart(2, '0');
    for (let Attempt = 0; Attempt < 64; Attempt++) {
        const Candidate = `user-${Stamp}-${BytesToHex(RandomBytes(3))}`;
        if (!ExistingIds.has(Candidate)) return Candidate;
    }
    return `user-${Stamp}-${Date.now().toString(36)}`;
}

/** @brief 校验账户 ID 格式是否安全且唯一。 */
export function ValidateAccountId(AccountId: string, ExistingIds: ReadonlySet<string>): string | null {
    const Trimmed = AccountId.trim();
    if (!Trimmed) return '账户 ID 不能为空';
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(Trimmed)) {
        return '账户 ID 须以字母或数字开头，且仅包含字母、数字、.、_、-（最多 64 字符）';
    }
    if (ExistingIds.has(Trimmed)) {
        return `标识 "${Trimmed}" 已存在于当前配置中（Prism 要求全局 Id 唯一）`;
    }
    return null;
}

function IsIpv4Address(Text: string): boolean {
    const Parts = Text.split('.');
    if (Parts.length !== 4) return false;
    return Parts.every(Part => /^(?:0|[1-9]\d{0,2})$/.test(Part) && Number(Part) <= 255);
}

/** @brief 从 Prism 公开配置 JSON 解析协议、绑定、载体与监听端口摘要。 */
export function ParsePrismPublicConfigSummary(
    ConfigJson: string,
    FallbackHost = '127.0.0.1',
): ParsedPrismPublicConfig {
    const Raw = JSON.parse(ConfigJson) as Record<string, unknown>;
    const ExistingIds = new Set<string>();
    const Collect = (List: unknown): void => {
        if (!Array.isArray(List)) return;
        for (const Item of List) {
            if (Item && typeof Item === 'object' && typeof (Item as Record<string, unknown>).Id === 'string') {
                const Id = (Item as Record<string, unknown>).Id as string;
                if (Id) ExistingIds.add(Id);
            }
        }
    };

    const Listeners = (Raw.Listeners ?? {}) as Record<string, unknown>;
    const TcpList = Array.isArray(Listeners.Tcp) ? (Listeners.Tcp as Record<string, unknown>[]) : [];
    const UdpList = Array.isArray(Listeners.Udp) ? (Listeners.Udp as Record<string, unknown>[]) : [];
    const QuicList = Array.isArray(Listeners.Quic) ? (Listeners.Quic as Record<string, unknown>[]) : [];
    Collect(TcpList);
    Collect(UdpList);
    Collect(QuicList);
    Collect(Raw.Builtins);
    Collect(Raw.Protocols);
    Collect(Raw.Carriers);
    Collect(Raw.ProtocolBindings);
    Collect(Raw.AccountGroups);
    Collect(Raw.Accounts);
    Collect(Raw.Routes);

    const Protocols = (Array.isArray(Raw.Protocols) ? Raw.Protocols : []) as ParsedPrismPublicConfig['Protocols'];
    const Carriers = (Array.isArray(Raw.Carriers) ? Raw.Carriers : []) as ParsedPrismPublicConfig['Carriers'];
    const ProtocolBindings = (
        Array.isArray(Raw.ProtocolBindings) ? Raw.ProtocolBindings : []
    ) as ParsedPrismPublicConfig['ProtocolBindings'];
    const AccountGroups = (Array.isArray(Raw.AccountGroups) ? Raw.AccountGroups : [])
        .filter((Item): Item is Record<string, unknown> => !!Item && typeof Item === 'object')
        .map(Item => ({ Id: String(Item.Id ?? ''), Name: String(Item.Name ?? Item.Id ?? '') }))
        .filter(Item => Item.Id.length > 0);

    const TcpPort = Number(TcpList[0]?.Port ?? 1080) || 1080;
    const UdpPort = Number(UdpList[0]?.Port ?? TcpPort) || TcpPort;
    const QuicPort = Number(QuicList[0]?.Port ?? UdpPort) || UdpPort;

    const FirstBound = [...TcpList, ...UdpList, ...QuicList]
        .map(Item => String(Item.Address ?? '').trim())
        .find(Addr => Addr && Addr !== '0.0.0.0' && Addr !== '::');
    const DefaultServerHost = FirstBound && FirstBound !== '127.0.0.1' ? FirstBound : FallbackHost;

    const CarrierTypes = new Set(
        Carriers.map(Carrier => String(Carrier.Options?.Type ?? '')).filter(Boolean),
    );

    return {
        ExistingIds,
        AccountGroups,
        Protocols,
        Carriers,
        ProtocolBindings,
        TcpPort,
        UdpPort,
        QuicPort,
        DefaultServerHost,
        NeedsRealityPublicKey: CarrierTypes.has('Reality'),
        NeedsShadowTlsPassword: CarrierTypes.has('ShadowTls'),
        NeedsRestlsPassword: CarrierTypes.has('Restls'),
    };
}

function FormatYamlScalar(Key: string, Value: unknown): string {
    const Text = String(Value);
    if (PlainYamlKeys.has(Key) && /^[A-Za-z0-9._-]+$/.test(Text)) return Text;
    return JSON.stringify(Text);
}

type ProxyInput = Record<string, unknown> & {
    name: string;
    type: string;
    server: string;
    port: number;
    realServer?: string;
};

type ProxyRecord = ProxyInput & {
    _category: 'basic' | 'quic' | 'mux';
    _rank: number;
};

function FormatProxyYaml(Node: ProxyRecord): string {
    const Lines: string[] = [`  - name: ${JSON.stringify(Node.name)}`];
    const OrderedKeys = [
        'type', 'server', 'port', 'username', 'uuid', 'alterId', 'cipher', 'password',
        'network', 'tls', 'udp', 'skip-cert-verify', 'servername', 'sni', 'alpn',
        'udp-relay-mode', 'client-fingerprint', 'reality-opts', 'ws-opts', 'grpc-opts',
        'plugin', 'plugin-opts', 'smux',
    ];
    for (const Key of OrderedKeys) {
        const Value = Node[Key];
        if (Value === undefined || Value === null || Value === '') continue;
        if (typeof Value === 'boolean' || typeof Value === 'number') {
            Lines.push(`    ${Key}: ${Value}`);
        } else if (Array.isArray(Value)) {
            Lines.push(`    ${Key}:`);
            for (const Item of Value) Lines.push(`      - ${String(Item)}`);
        } else if (typeof Value === 'object') {
            Lines.push(`    ${Key}:`);
            for (const [SubKey, SubValue] of Object.entries(Value as Record<string, unknown>)) {
                if (SubValue === undefined || SubValue === null || SubValue === '') continue;
                if (typeof SubValue === 'boolean' || typeof SubValue === 'number') {
                    Lines.push(`      ${SubKey}: ${SubValue}`);
                } else if (typeof SubValue === 'object') {
                    Lines.push(`      ${SubKey}:`);
                    for (const [LeafKey, LeafValue] of Object.entries(SubValue as Record<string, unknown>)) {
                        Lines.push(`        ${LeafKey}: ${JSON.stringify(String(LeafValue))}`);
                    }
                } else {
                    Lines.push(`      ${SubKey}: ${FormatYamlScalar(SubKey, SubValue)}`);
                }
            }
        } else {
            Lines.push(`    ${Key}: ${FormatYamlScalar(Key, Value)}`);
        }
    }
    return Lines.join('\n');
}

function BuildShareUri(Node: ProxyRecord): string | null {
    const Tag = encodeURIComponent(Node.name);
    const Host = Node.realServer ?? Node.server;
    const Port = Node.port;

    switch (Node.type) {
        case 'vless': {
            const Params = new URLSearchParams({ encryption: 'none', type: String(Node.network ?? 'tcp') });
            const Reality = Node['reality-opts'] as Record<string, string> | undefined;
            if (Reality) {
                Params.set('security', 'reality');
                if (Node.servername) Params.set('sni', String(Node.servername));
                Params.set('fp', String(Node['client-fingerprint'] ?? 'chrome'));
                Params.set('pbk', Reality['public-key'] ?? '');
                if (Reality['short-id']) Params.set('sid', Reality['short-id']);
            } else if (Node.tls) {
                Params.set('security', 'tls');
                if (Node.servername) Params.set('sni', String(Node.servername));
                if (Node['skip-cert-verify']) Params.set('allowInsecure', '1');
            } else {
                Params.set('security', 'none');
            }
            const WsOpts = Node['ws-opts'] as Readonly<{ path?: string; headers?: Readonly<{ Host?: string }> }> | undefined;
            if (Node.network === 'ws' && WsOpts) {
                if (WsOpts.path) Params.set('path', WsOpts.path);
                if (WsOpts.headers?.Host) Params.set('host', WsOpts.headers.Host);
            }
            const GrpcOpts = Node['grpc-opts'] as Readonly<{ 'grpc-service-name'?: string }> | undefined;
            if (Node.network === 'grpc' && GrpcOpts?.['grpc-service-name']) {
                Params.set('serviceName', GrpcOpts['grpc-service-name']);
            }
            return `vless://${String(Node.uuid)}@${Host}:${Port}?${Params.toString()}#${Tag}`;
        }
        case 'trojan': {
            const Params = new URLSearchParams();
            const Reality = Node['reality-opts'] as Record<string, string> | undefined;
            if (Reality) {
                Params.set('security', 'reality');
                if (Node.sni) Params.set('sni', String(Node.sni));
                Params.set('fp', String(Node['client-fingerprint'] ?? 'chrome'));
                Params.set('pbk', Reality['public-key'] ?? '');
                if (Reality['short-id']) Params.set('sid', Reality['short-id']);
            } else if (Node.tls) {
                Params.set('security', 'tls');
                if (Node.sni) Params.set('sni', String(Node.sni));
                if (Node['skip-cert-verify']) Params.set('allowInsecure', '1');
            } else {
                Params.set('security', 'none');
            }
            return `trojan://${encodeURIComponent(String(Node.password))}@${Host}:${Port}?${Params.toString()}#${Tag}`;
        }
        case 'vmess': {
            if (Node['reality-opts']) return null;
            const WsOpts = Node['ws-opts'] as Readonly<{ path?: string; headers?: Readonly<{ Host?: string }> }> | undefined;
            const GrpcOpts = Node['grpc-opts'] as Readonly<{ 'grpc-service-name'?: string }> | undefined;
            const Payload = {
                v: '2',
                ps: Node.name,
                add: Host,
                port: String(Port),
                id: String(Node.uuid),
                aid: '0',
                scy: 'auto',
                net: String(Node.network ?? 'tcp'),
                type: 'none',
                host: WsOpts?.headers?.Host ?? '',
                path: WsOpts?.path ?? GrpcOpts?.['grpc-service-name'] ?? '',
                tls: Node.tls ? 'tls' : '',
                sni: String(Node.servername ?? ''),
                alpn: '',
            };
            return `vmess://${Utf8ToBase64(JSON.stringify(Payload))}`;
        }
        case 'ss': {
            if (Node.plugin) return null;
            const UserInfo = Utf8ToBase64(`${String(Node.cipher)}:${String(Node.password)}`);
            return `ss://${UserInfo}@${Host}:${Port}#${Tag}`;
        }
        case 'socks5': {
            if (Node.tls) return null;
            const Auth = Utf8ToBase64(`${String(Node.username)}:${String(Node.password)}`);
            return `socks5://${Auth}@${Host}:${Port}#${Tag}`;
        }
        case 'http': {
            if (Node.tls) return null;
            return `http://${encodeURIComponent(String(Node.username))}:${encodeURIComponent(String(Node.password))}@${Host}:${Port}#${Tag}`;
        }
        default:
            return null;
    }
}

function BuildPolicy(Input: AccountSubInput): Record<string, unknown> | null {
    const Policy: Record<string, unknown> = {};
    if (Input.MaxConnections !== null && Number.isInteger(Input.MaxConnections) && Input.MaxConnections >= 0) {
        Policy.Connections = { Mode: 'Finite', Value: Input.MaxConnections };
    }
    if (Input.MaxStreams !== null && Number.isInteger(Input.MaxStreams) && Input.MaxStreams >= 0) {
        Policy.Streams = { Mode: 'Finite', Value: Input.MaxStreams };
    }
    if (Input.TrafficGb !== null && Number.isFinite(Input.TrafficGb) && Input.TrafficGb >= 0) {
        Policy.TrafficBytes = { Mode: 'Finite', Value: Math.round(Input.TrafficGb * 1024 * 1024 * 1024) };
    }
    if (Input.UploadMbps !== null && Number.isFinite(Input.UploadMbps) && Input.UploadMbps >= 0) {
        Policy.UploadBytesPerSecond = { Mode: 'Finite', Value: Math.round(Input.UploadMbps * 125000) };
    }
    if (Input.DownloadMbps !== null && Number.isFinite(Input.DownloadMbps) && Input.DownloadMbps >= 0) {
        Policy.DownloadBytesPerSecond = { Mode: 'Finite', Value: Math.round(Input.DownloadMbps * 125000) };
    }
    if (Input.AdmissionsPerSecond !== null && Number.isInteger(Input.AdmissionsPerSecond) && Input.AdmissionsPerSecond >= 0) {
        Policy.AdmissionsPerSecond = { Mode: 'Finite', Value: Input.AdmissionsPerSecond };
    }
    if (Input.CycleKind !== 'Inherit') {
        Policy.Cycle = { Kind: Input.CycleKind, OffsetMinutes: 480 };
    }
    return Object.keys(Policy).length > 0 ? Policy : null;
}

/** @brief 根据 Prism 公开配置摘要与表单参数生成新账户、Mihomo YAML 与分享链接。 */
export function GenerateAccountBundle(
    Config: ParsedPrismPublicConfig,
    Input: AccountSubInput,
): GeneratedAccountBundle {
    const AccountId = Input.AccountId.trim();
    const IdError = ValidateAccountId(AccountId, Config.ExistingIds);
    if (IdError) throw new Error(IdError);
    const ServerHost = Input.ServerHost.trim();
    if (!ServerHost) throw new Error('服务器地址不能为空');

    const EnabledBuiltins = new Set(Config.Protocols.map(Item => Item.Builtin.toLowerCase()));
    const PrimaryPassword = RandomPassword(24);
    const Credentials: Record<string, string> = {};
    const Resolved: Record<string, string> = {};
    const EnvSecrets: Record<string, string> = {};
    const Notices: string[] = [];

    const NeedsDifferentFormat = (Builtin: string): boolean =>
        ['vless', 'vmess', 'ss2022', 'shadowsocks', 'trusttunnel'].includes(Builtin);
    const AllPlain = [...EnabledBuiltins]
        .filter(Item => !QuicBuiltins.has(Item))
        .every(Item => !NeedsDifferentFormat(Item));

    for (const Builtin of EnabledBuiltins) {
        if (QuicBuiltins.has(Builtin)) continue;
        const AccountKey = ProtocolCredentialKeys[Builtin];
        if (!AccountKey) continue;
        let Value: string;
        if (Builtin === 'vless' || Builtin === 'vmess') Value = RandomUuid();
        else if (Builtin === 'ss2022' || Builtin === 'shadowsocks') Value = BytesToBase64(RandomBytes(16));
        else if (Builtin === 'trusttunnel') Value = `${AccountId}:${RandomPassword(20)}`;
        else if (Input.SecretMode === 'env' && AllPlain) Value = PrimaryPassword;
        else if (Builtin === 'anytls') Value = RandomPassword(24);
        else Value = PrimaryPassword;

        Resolved[Builtin] = Value;
        if (!(Input.SecretMode === 'env' && Value === PrimaryPassword)) {
            Credentials[AccountKey] = Value;
        }
    }

    if ([...EnabledBuiltins].some(Item => QuicBuiltins.has(Item))) {
        Notices.push(
            '当前配置包含单账户 QUIC 协议（Hysteria2 / TUIC），浏览器端出于安全脱敏不会修改服务端 QUIC 密钥；如需切换 QUIC 归属请使用本地 Scripts/AccountSub.mjs --bind-quic。',
        );
    }

    const Policy = BuildPolicy(Input);
    const SecretRef = `secret/accounts/${AccountId}/credential`;
    const AccountObject: Record<string, unknown> = { Id: AccountId };
    if (Input.GroupId) AccountObject.GroupId = Input.GroupId;
    if (Input.SecretMode === 'env') {
        AccountObject.SecretRef = SecretRef;
        AccountObject.Credential = '';
        EnvSecrets[ToSecretEnvName(SecretRef)] = PrimaryPassword;
        if (Object.keys(Credentials).length > 0) AccountObject.Credentials = Credentials;
    } else {
        AccountObject.SecretRef = '';
        AccountObject.Credential = PrimaryPassword;
        if (Object.keys(Credentials).length > 0) AccountObject.Credentials = Credentials;
    }
    if (Policy) AccountObject.Policy = Policy;

    const PublicAccountObject: Record<string, unknown> = {
        Id: AccountId,
        SecretRef: Input.SecretMode === 'env' ? SecretRef : '',
    };
    if (Input.GroupId) PublicAccountObject.GroupId = Input.GroupId;
    if (Policy) PublicAccountObject.Policy = Policy;

    const ProtocolsById = new Map(Config.Protocols.map(Item => [Item.Id, Item]));
    const CarriersById = new Map(Config.Carriers.map(Item => [Item.Id, Item]));
    const HostsMap = new Map<string, string>();
    const Proxies: ProxyRecord[] = [];
    const UsedNames = new Set<string>();

    const UniqueName = (Base: string): string => {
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

    const AddProxy = (
        Node: ProxyInput,
        Category: ProxyRecord['_category'],
        Rank: number,
    ): ProxyRecord => {
        const Entry: ProxyRecord = { ...Node, name: UniqueName(Node.name), _category: Category, _rank: Rank };
        Proxies.push(Entry);
        return Entry;
    };

    const AddMuxVariants = (Base: ProxyRecord, MuxModes: readonly string[] | undefined, Prefix: string): void => {
        if (!Input.WithMux || !MuxModes?.length) return;
        if (!['vless', 'trojan', 'vmess', 'ss'].includes(Base.type)) return;
        for (const Mode of MuxModes) {
            const Lower = Mode.toLowerCase();
            if (!['h2mux', 'yamux', 'smux'].includes(Lower)) continue;
            const Label = Lower === 'h2mux' ? 'H2Mux' : Lower === 'yamux' ? 'Yamux' : 'Smux';
            const { _category: _DroppedCat, _rank: _DroppedRank, ...BaseFields } = Base;
            void _DroppedCat;
            void _DroppedRank;
            const Clone: ProxyInput = {
                ...BaseFields,
                name: `${Prefix} + ${Label}`,
                udp: false,
                smux: { enabled: true, protocol: Lower, 'max-connections': 4, 'only-tcp': true },
            };
            AddProxy(Clone, 'mux', Lower === 'h2mux' ? 15 : 40);
        }
    };

    for (const Binding of Config.ProtocolBindings) {
        const Protocol = ProtocolsById.get(Binding.ProtocolId);
        if (!Protocol) continue;
        const Builtin = Protocol.Builtin.toLowerCase();
        if (QuicBuiltins.has(Builtin)) continue;
        const Secret = Resolved[Builtin];
        if (!Secret) continue;

        const Carrier = Binding.CarrierId ? CarriersById.get(Binding.CarrierId) : undefined;
        const CarrierOpts = Carrier?.Options ?? {};
        const CarrierType = typeof CarrierOpts.Type === 'string' ? CarrierOpts.Type : null;
        const CarrierServerNames = Array.isArray(CarrierOpts.ServerNames)
            ? (CarrierOpts.ServerNames as string[])
            : [];
        const Sni =
            Binding.Recognition?.Pattern ||
            Carrier?.Match?.ServerNames?.[0] ||
            CarrierServerNames[0] ||
            '';

        if (Builtin === 'socks5') {
            if (CarrierType === 'NativeTls') {
                const UseHost = Sni || ServerHost;
                if (Sni && IsIpv4Address(ServerHost)) HostsMap.set(Sni, ServerHost);
                AddProxy({
                    name: 'SOCKS5 TLS',
                    type: 'socks5',
                    server: UseHost,
                    realServer: ServerHost,
                    port: Config.TcpPort,
                    username: AccountId,
                    password: Secret,
                    tls: true,
                    'skip-cert-verify': true,
                }, 'basic', 65);
            } else if (Binding.TcpEnabled && Binding.UdpEnabled) {
                AddProxy({
                    name: 'SOCKS5 TCP',
                    type: 'socks5',
                    server: ServerHost,
                    port: Config.TcpPort,
                    username: AccountId,
                    password: Secret,
                    udp: false,
                }, 'basic', 70);
                AddProxy({
                    name: 'SOCKS5 UDP',
                    type: 'socks5',
                    server: ServerHost,
                    port: Config.UdpPort,
                    username: AccountId,
                    password: Secret,
                    udp: true,
                }, 'basic', 71);
            } else {
                AddProxy({
                    name: 'SOCKS5',
                    type: 'socks5',
                    server: ServerHost,
                    port: Config.TcpPort,
                    username: AccountId,
                    password: Secret,
                    udp: Boolean(Binding.UdpEnabled),
                }, 'basic', 70);
            }
            continue;
        }

        if (Builtin === 'http') {
            if (CarrierType === 'NativeTls') {
                const UseHost = Sni || ServerHost;
                if (Sni && IsIpv4Address(ServerHost)) HostsMap.set(Sni, ServerHost);
                AddProxy({
                    name: 'HTTP TLS',
                    type: 'http',
                    server: UseHost,
                    realServer: ServerHost,
                    port: Config.TcpPort,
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
                    port: Config.TcpPort,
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
                port: Config.TcpPort,
                password: Secret,
                sni: Sni || undefined,
                'skip-cert-verify': true,
                udp: false,
            }, 'quic', 18);
            continue;
        }

        if (Builtin === 'ss2022' || Builtin === 'shadowsocks') {
            if (CarrierType === 'ShadowTls') {
                const Pass = Input.ShadowTlsPassword.trim();
                if (!Pass) {
                    Notices.push('已跳过 SS2022 ShadowTLS：Operations API 脱敏不返回载体密码，可在高级选项中填入 ShadowTLS 密码。');
                    continue;
                }
                AddProxy({
                    name: 'SS2022 ShadowTLS',
                    type: 'ss',
                    server: ServerHost,
                    port: Config.TcpPort,
                    cipher: '2022-blake3-aes-128-gcm',
                    password: Secret,
                    plugin: 'shadow-tls',
                    'plugin-opts': {
                        host: Sni || CarrierServerNames[0] || 'www.taobao.com',
                        password: Pass,
                        version: Number(CarrierOpts.Version ?? 3),
                        'skip-cert-verify': true,
                    },
                }, 'quic', 22);
            } else if (CarrierType === 'Restls') {
                const Pass = Input.RestlsPassword.trim();
                if (!Pass) {
                    Notices.push('已跳过 SS2022 Restls：Operations API 脱敏不返回载体密码，可在高级选项中填入 Restls 密码。');
                    continue;
                }
                AddProxy({
                    name: 'SS2022 Restls',
                    type: 'ss',
                    server: ServerHost,
                    port: Config.TcpPort,
                    cipher: '2022-blake3-aes-128-gcm',
                    password: Secret,
                    plugin: 'restls',
                    'plugin-opts': {
                        host: Sni || CarrierServerNames[0] || 'www.jd.com',
                        password: Pass,
                        'version-hint': String(CarrierOpts.VersionHint ?? 'tls13'),
                        'skip-cert-verify': true,
                    },
                }, 'quic', 24);
            } else if (!CarrierType) {
                const Base = AddProxy({
                    name: Binding.UdpEnabled ? 'SS2022 TCP+UDP' : 'SS2022 TCP',
                    type: 'ss',
                    server: ServerHost,
                    port: Config.TcpPort,
                    cipher: '2022-blake3-aes-128-gcm',
                    password: Secret,
                    udp: Boolean(Binding.UdpEnabled),
                }, 'basic', 25);
                AddMuxVariants(Base, Binding.MuxModes, 'SS2022');
            }
            continue;
        }

        if (Builtin === 'vless' || Builtin === 'trojan' || Builtin === 'vmess') {
            const Upper = Builtin === 'vless' ? 'VLESS' : Builtin === 'trojan' ? 'Trojan' : 'VMess';
            const Common: ProxyInput = {
                name: `${Upper} TCP`,
                type: Builtin,
                server: ServerHost,
                port: Config.TcpPort,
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
                Common.tls = false;
                AddProxy(Common, 'basic', 50);
            } else if (CarrierType === 'NativeTls') {
                Common.name = `${Upper} TLS`;
                Common.tls = true;
                Common['skip-cert-verify'] = true;
                if (Sni) Common[SniField] = Sni;
                const Base = AddProxy(Common, 'basic', Builtin === 'vless' ? 20 : 28);
                AddMuxVariants(Base, Binding.MuxModes, `${Upper} TLS`);
            } else if (CarrierType === 'Reality') {
                const PublicKey = Input.RealityPublicKey.trim();
                if (!PublicKey) {
                    Notices.push(`已跳过 ${Upper} Reality：Operations API 脱敏不返回私钥，可在高级选项中填入 Reality 公钥。`);
                    continue;
                }
                const ShortIds = Array.isArray(CarrierOpts.ShortIds) ? (CarrierOpts.ShortIds as string[]) : [];
                Common.name = `${Upper} Reality`;
                Common.tls = true;
                Common['skip-cert-verify'] = true;
                if (Sni) Common[SniField] = Sni;
                Common['client-fingerprint'] = 'chrome';
                Common['reality-opts'] = {
                    'public-key': PublicKey,
                    'short-id': ShortIds[0] ?? '',
                };
                AddProxy(Common, 'quic', Builtin === 'vless' ? 5 : 10);
            } else if (CarrierType === 'WebSocket') {
                Common.name = `${Upper} WS`;
                Common.network = 'ws';
                Common.tls = false;
                Common['ws-opts'] = {
                    path: String(CarrierOpts.Path ?? '/'),
                    headers: CarrierOpts.Host ? { Host: String(CarrierOpts.Host) } : undefined,
                };
                AddProxy(Common, 'basic', 45);
            } else if (CarrierType === 'Gun') {
                Common.name = `${Upper} gRPC`;
                Common.network = 'grpc';
                Common.tls = false;
                Common['grpc-opts'] = { 'grpc-service-name': String(CarrierOpts.ServiceName ?? 'GunService') };
                AddProxy(Common, 'basic', 46);
            }
        }
    }

    if (Proxies.length === 0) {
        throw new Error('当前配置下没有可生成的客户端代理节点，请检查 ProtocolBindings 或补充载体参数');
    }

    const YamlLines: string[] = [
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
        for (const [Domain, Ip] of HostsMap) YamlLines.push(`  ${Domain}: ${Ip}`);
        YamlLines.push('');
    }

    YamlLines.push('proxies:');
    for (const Node of Proxies) {
        YamlLines.push(FormatProxyYaml(Node));
        YamlLines.push('');
    }

    const Recommended = [...Proxies].sort((L, R) => L._rank - R._rank).slice(0, 10).map(Item => Item.name);
    const MuxNames = Proxies.filter(Item => Item._category === 'mux').map(Item => Item.name);
    const QuicNames = Proxies.filter(Item => Item._category === 'quic').map(Item => Item.name);
    const BasicNames = Proxies.filter(Item => Item._category === 'basic').map(Item => Item.name);
    const AllNames = Proxies.map(Item => Item.name);

    const SubGroups: Readonly<{ Name: string; Members: readonly string[] }>[] = [
        ...(Recommended.length ? [{ Name: 'Prism-推荐', Members: Recommended }] : []),
        ...(AllNames.length ? [{ Name: 'Prism-全协议', Members: AllNames }] : []),
        ...(MuxNames.length ? [{ Name: 'Prism-多路复用', Members: MuxNames }] : []),
        ...(QuicNames.length ? [{ Name: 'Prism-QUIC与抗封锁', Members: QuicNames }] : []),
        ...(BasicNames.length ? [{ Name: 'Prism-基础协议', Members: BasicNames }] : []),
    ];

    const RenderGroup = (Name: string, Members: readonly string[]): string =>
        [
            `  - name: ${JSON.stringify(Name)}`,
            '    type: select',
            '    url: "http://connectivitycheck.platform.hicloud.com/generate_204"',
            '    proxies:',
            ...Members.map(Member => `      - ${JSON.stringify(Member)}`),
        ].join('\n');

    YamlLines.push('proxy-groups:');
    YamlLines.push(RenderGroup('Prism', SubGroups.map(Group => Group.Name)));
    YamlLines.push('');
    for (const Group of SubGroups) {
        YamlLines.push(RenderGroup(Group.Name, Group.Members));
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

    const ShareLinks: ShareNodeLink[] = [];
    for (const Node of Proxies) {
        if (Node._category === 'mux') continue;
        const Uri = BuildShareUri(Node);
        if (Uri) ShareLinks.push({ Name: Node.name, Protocol: Node.type, Rank: Node._rank, Uri });
    }
    ShareLinks.sort((Left, Right) => Left.Rank - Right.Rank);

    const LinksText = ShareLinks.map(Item => Item.Uri).join('\n') + (ShareLinks.length ? '\n' : '');
    const Base64Subscription = LinksText ? Utf8ToBase64(LinksText) : '';
    const EnvPowerShell = Object.entries(EnvSecrets)
        .map(([Key, Value]) => `$env:${Key} = ${JSON.stringify(Value)}`)
        .join('\n');
    const EnvBash = Object.entries(EnvSecrets)
        .map(([Key, Value]) => `export ${Key}=${JSON.stringify(Value)}`)
        .join('\n');

    return {
        AccountId,
        ServerHost,
        AccountObject,
        AccountJson: JSON.stringify(AccountObject, null, 2),
        PublicAccountObject,
        EnvSecrets,
        EnvPowerShell,
        EnvBash,
        Credentials: Resolved,
        MihomoYaml: YamlLines.join('\n'),
        ShareLinks,
        LinksText,
        Base64Subscription,
        NodeCount: Proxies.length,
        Notices: [...new Set(Notices)],
    };
}

/**
 * @brief 将新建的 SecretRef 公开账户条目追加到 Prism 公开配置 JSON 草稿，保留其他原始 token。
 * @param PublicConfigText 当前公开配置 JSON 文本。
 * @param PublicAccount 仅含公开字段（Id / GroupId / SecretRef / Policy）的账户对象。
 * @return 更新后的公开配置 JSON 文本。
 */
export function AppendPublicAccountToConfig(
    PublicConfigText: string,
    PublicAccount: Readonly<Record<string, unknown>>,
): string {
    const Parsed = ParseJsonDocument({ Text: PublicConfigText, MaxBytes: 256 * 1024 });
    if (!Parsed.Ok || Parsed.Value.Kind !== 'object') {
        throw new Error('当前公开配置不是有效的 JSON 对象');
    }
    const Accounts = Parsed.Value.Members.get('Accounts');
    if (!Accounts || Accounts.Kind !== 'array') {
        throw new Error('当前公开配置缺少 Accounts 数组');
    }
    const NextElements = [...Accounts.Elements.map(Node => Node.Raw), JSON.stringify(PublicAccount)];
    const Entries = [...Parsed.Value.Members]
        .filter(([Key]) => Key !== 'Accounts')
        .map(([Key, Value]) => `${JSON.stringify(Key)}:${Value.Raw}`);
    Entries.push(`"Accounts":[${NextElements.join(',')}]`);
    return JSON.stringify(JSON.parse(`{${Entries.join(',')}}`), null, 2);
}
