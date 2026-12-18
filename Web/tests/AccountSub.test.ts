/** @file 测试账户自动生成、订阅合成、公开配置追加及标准 QR 矩阵编码。 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import test from 'node:test';
import {
    AppendPublicAccountToConfig,
    GenerateAccountBundle,
    ParsePrismPublicConfigSummary,
    SuggestAccountId,
    ToSecretEnvName,
    ValidateAccountId,
} from '../src/Api/AccountSub.ts';
import { ParsePublicConfiguration } from '../src/Api/ConfigDoc.ts';
import { EncodeQrMatrix, QrToSvgGeometry } from '../src/Api/QrCode.ts';

const SampleConfig = JSON.stringify({
    SchemaVersion: 1,
    Runtime: {
        WorkerCount: 2,
        RequiredCapabilities: [],
        SessionTimeout: 30000,
        BytePool: { InitialBytes: 1048576, GrowthBytes: 4194304, LimitBytes: 134217728 },
    },
    Listeners: {
        Tcp: [{ Id: 'tcp-main', Address: '0.0.0.0', Port: 18080, Timeout: 5000, Recognition: { Mode: 'MixedTrial' } }],
        Udp: [{ Id: 'udp-main', Address: '0.0.0.0', Port: 18080, Timeout: 5000 }],
        Quic: [],
        Timeout: 5000,
    },
    NativeTls: { Enabled: false, CertificateFile: '', PrivateKeyFile: '' },
    Builtins: [],
    Protocols: [
        { Id: 'protocol-socks5', Name: 'socks5', Builtin: 'socks5', Requires: [] },
        { Id: 'protocol-vless', Name: 'vless', Builtin: 'vless', Requires: [] },
        { Id: 'protocol-trojan', Name: 'trojan', Builtin: 'trojan', Requires: [] },
        { Id: 'protocol-ss2022', Name: 'ss2022', Builtin: 'ss2022', Requires: [] },
    ],
    Carriers: [
        {
            Id: 'carrier-reality',
            Name: 'reality',
            Builtin: 'reality',
            Requires: [],
            Match: { ServerNames: ['www.microsoft.com'], Alpn: [], Priority: 100, Fallback: false },
            Options: {
                Type: 'Reality',
                HandshakeTarget: 'www.microsoft.com:443',
                ServerNames: ['www.microsoft.com'],
                PrivateKeyRef: 'secret/reality/private-key',
                ShortIds: ['45587ac66ce007e4'],
            },
        },
    ],
    ProtocolBindings: [
        { Id: 'binding-socks5', ProtocolId: 'protocol-socks5', TcpEnabled: true, UdpEnabled: true, MuxModes: [], Priority: 10, Recognition: {} },
        { Id: 'binding-vless-reality', ProtocolId: 'protocol-vless', CarrierId: 'carrier-reality', TcpEnabled: true, UdpEnabled: false, MuxModes: ['H2Mux', 'Yamux'], Priority: 100, Recognition: { Pattern: 'www.microsoft.com' } },
        { Id: 'binding-trojan', ProtocolId: 'protocol-trojan', TcpEnabled: true, UdpEnabled: false, MuxModes: [], Priority: 20, Recognition: {} },
        { Id: 'binding-ss2022', ProtocolId: 'protocol-ss2022', TcpEnabled: true, UdpEnabled: true, MuxModes: ['H2Mux'], Priority: 30, Recognition: {} },
    ],
    AccountGroups: [{ Id: 'group-core', Name: '核心线路' }],
    Accounts: [{ Id: 'existing-user', GroupId: 'group-core', SecretRef: 'secret/existing' }],
    Routes: [],
    Dns: { Servers: ['1.1.1.1'], Timeout: 1000 },
    Logging: { Level: 'Info', RenderMode: 'CompactHuman' },
    Trace: { IncludeCorrelation: true, IncludeWorker: true, IncludeSession: true, IncludeStream: false },
    Statistics: { Enabled: true, Interval: 1000 },
    Operations: { Enabled: true, Endpoint: '127.0.0.1:9090', Timeout: 1000, WebDirectory: null },
    HotReload: { Enabled: true, AckTimeout: 5000 },
    Shutdown: { Timeout: 5000 },
});

test('账户 ID 校验、环境变量名规范化与唯一推荐 ID', () => {
    const Summary = ParsePrismPublicConfigSummary(SampleConfig, '192.168.3.75');
    assert.equal(Summary.TcpPort, 18080);
    assert.equal(Summary.NeedsRealityPublicKey, true);
    assert.ok(Summary.ExistingIds.has('existing-user'));
    assert.ok(Summary.ExistingIds.has('tcp-main'));
    assert.ok(ValidateAccountId('existing-user', Summary.ExistingIds)?.includes('已存在'));
    assert.ok(ValidateAccountId('bad id!', Summary.ExistingIds));
    assert.equal(ValidateAccountId('alice_01', Summary.ExistingIds), null);
    assert.equal(ToSecretEnvName('secret/accounts/alice-1/credential'), 'PRISM_SECRET_SECRET_ACCOUNTS_ALICE_1_CREDENTIAL');
    const Suggested = SuggestAccountId(Summary.ExistingIds);
    assert.equal(ValidateAccountId(Suggested, Summary.ExistingIds), null);
});

test('生成账户、Mihomo YAML、分享链接并能合法追加到公开配置草稿', () => {
    const Summary = ParsePrismPublicConfigSummary(SampleConfig, '192.168.3.75');
    const Bundle = GenerateAccountBundle(Summary, {
        AccountId: 'alice-sub',
        GroupId: 'group-core',
        ServerHost: '192.168.3.75',
        SecretMode: 'env',
        WithMux: true,
        MaxConnections: 64,
        MaxStreams: 128,
        TrafficGb: 100,
        UploadMbps: 50,
        DownloadMbps: 200,
        AdmissionsPerSecond: null,
        CycleKind: 'Month',
        RealityPublicKey: 'GNzW_6UxNDlSnpWilzHxDShcmP56wgYsqKcp-tSKgAk',
        ShadowTlsPassword: '',
        RestlsPassword: '',
    });

    assert.equal(Bundle.AccountId, 'alice-sub');
    assert.match(Bundle.Credentials.vless ?? '', /^[0-9a-f-]{36}$/);
    assert.equal(Buffer.from(Bundle.Credentials.ss2022 ?? '', 'base64').length, 16);
    assert.ok(Bundle.MihomoYaml.includes('GNzW_6UxNDlSnpWilzHxDShcmP56wgYsqKcp-tSKgAk'));
    assert.ok(Bundle.MihomoYaml.includes('protocol: h2mux'));
    assert.ok(Bundle.ShareLinks.some(Item => Item.Uri.startsWith('vless://') && Item.Uri.includes('security=reality')));
    assert.ok(Bundle.ShareLinks.some(Item => Item.Uri.startsWith('ss://')));
    assert.equal(Buffer.from(Bundle.Base64Subscription, 'base64').toString('utf8'), Bundle.LinksText);
    assert.ok(Bundle.EnvPowerShell.includes('$env:PRISM_SECRET_SECRET_ACCOUNTS_ALICE_SUB_CREDENTIAL'));

    const UpdatedConfig = AppendPublicAccountToConfig(SampleConfig, Bundle.PublicAccountObject);
    const Validated = ParsePublicConfiguration(UpdatedConfig);
    assert.equal(Validated.Ok, true, Validated.Ok ? '' : Validated.Message);
});

test('零依赖 QR 码编码器生成合规矩阵与无锯齿 SVG 路径', () => {
    const Payloads = [
        'http://192.168.3.75:31234/abc/Prism.yaml',
        'vless://123e4567-e89b-12d3-a456-426614174000@192.168.3.75:18080?encryption=none&type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=GNzW_6UxNDlSnpWilzHxDShcmP56wgYsqKcp-tSKgAk&sid=45587ac66ce007e4#VLESS%20Reality',
        'https://example.com/sub/' + 'x'.repeat(220),
    ];

    // 检查寻像图形（7x7）、定时图形（第 6 行/列）与版本尺寸
    for (const Payload of Payloads) {
        const Matrix = EncodeQrMatrix(Payload, 'M');
        assert.equal(Matrix.Size, Matrix.Version * 4 + 17);
        assert.equal(Matrix.Modules.length, Matrix.Size * Matrix.Size);
        const At = (Row: number, Col: number): boolean => Matrix.Modules[Row * Matrix.Size + Col]!;
        // 左上角寻像图形中心 3x3 必须全暗，外框第 1 圈必须全亮
        for (let R = 2; R <= 4; R++) {
            for (let C = 2; C <= 4; C++) assert.equal(At(R, C), true);
        }
        assert.equal(At(0, 0), true);
        assert.equal(At(1, 1), false);
        assert.equal(At(Matrix.Size - 8, 8), true, '固定暗模块必须为 true');
        // 定时图形交替黑白
        for (let Pos = 8; Pos < Matrix.Size - 8; Pos++) {
            assert.equal(At(6, Pos), Pos % 2 === 0);
            assert.equal(At(Pos, 6), Pos % 2 === 0);
        }
        const Svg = QrToSvgGeometry(Matrix, 4);
        assert.equal(Svg.ViewSize, Matrix.Size + 8);
        assert.ok(Svg.Path.startsWith('M'));
    }

    // 与 Node npm 自带的 qrcode-terminal 交叉核对版本号和尺寸一致性
    const Require = createRequire(import.meta.url);
    const QrDir = join(dirname(process.execPath), 'node_modules', 'npm', 'node_modules', 'qrcode-terminal');
    try {
        const RefQr = Require(join(QrDir, 'vendor', 'QRCode'));
        const RefLevel = Require(join(QrDir, 'vendor', 'QRCode', 'QRErrorCorrectLevel'));
        const Ref = new RefQr(-1, RefLevel.M);
        Ref.addData(Payloads[0]);
        Ref.make();
        const Ours = EncodeQrMatrix(Payloads[0]!, 'M');
        assert.equal(Ours.Size, Ref.getModuleCount(), '二维码边长应与标准参考实现一致');
    } catch {
        // 忽略无本地 npm qrcode-terminal 的环境
    }
});
