/** @file 账户自动生成与二维码订阅工作台对话框。 */
import { useEffect, useId, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import {
    Check,
    Copy,
    Dices,
    Download,
    ExternalLink,
    QrCode,
    RefreshCw,
} from 'lucide-react';
import { useNavigate } from 'react-router';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogHeader,
    DialogTitle,
} from '@/Components/ui/dialog';
import { Input as TextInput } from '@/Components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/Components/ui/select';
import { Switch } from '@/Components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/Components/ui/tabs';
import { Textarea } from '@/Components/ui/textarea';
import {
    AppendPublicAccountToConfig,
    GenerateAccountBundle,
    ParsePrismPublicConfigSummary,
    SuggestAccountId,
} from '../../Api/AccountSub';
import type {
    AccountCycleKind,
    AccountSecretMode,
    GeneratedAccountBundle,
    ParsedPrismPublicConfig,
} from '../../Api/AccountSub';
import { EncodeQrMatrix, QrToSvgGeometry } from '../../Api/QrCode';
import type { QrMatrix } from '../../Api/QrCode';
import { SetConfigurationDraft } from '../../App/CfgDraft';
import type { ConfigurationDraftSource } from '../../App/CfgDraft';
import { useAdminQuery, useAdminServices, useBootstrapIdentity } from '../UseOps';

const UngroupedValue = '__none__';

function ParseOptionalInt(Text: string): number | null {
    const Trimmed = Text.trim();
    if (!Trimmed) return null;
    if (!/^\d+$/.test(Trimmed)) return Number.NaN;
    return Number.parseInt(Trimmed, 10);
}

function ParseOptionalFloat(Text: string): number | null {
    const Trimmed = Text.trim();
    if (!Trimmed) return null;
    const Value = Number(Trimmed);
    return Number.isFinite(Value) && Value >= 0 ? Value : Number.NaN;
}

function DownloadBlob(FileName: string, Content: BlobPart, MimeType: string): void {
    const BlobValue = new Blob([Content], { type: MimeType });
    const Url = URL.createObjectURL(BlobValue);
    const Anchor = document.createElement('a');
    Anchor.href = Url;
    Anchor.download = FileName;
    document.body.appendChild(Anchor);
    Anchor.click();
    Anchor.remove();
    URL.revokeObjectURL(Url);
}

function DownloadQrPng(Matrix: QrMatrix, FileName: string): void {
    const Quiet = 4;
    const Scale = 10;
    const Side = (Matrix.Size + Quiet * 2) * Scale;
    const Canvas = document.createElement('canvas');
    Canvas.width = Side;
    Canvas.height = Side;
    const Context = Canvas.getContext('2d');
    if (!Context) return;
    const Styles = getComputedStyle(document.documentElement);
    const Background = Styles.getPropertyValue('--qr-bg').trim() || 'white';
    const Foreground = Styles.getPropertyValue('--qr-fg').trim() || 'black';
    Context.fillStyle = Background;
    Context.fillRect(0, 0, Side, Side);
    Context.fillStyle = Foreground;
    for (let Row = 0; Row < Matrix.Size; Row++) {
        for (let Col = 0; Col < Matrix.Size; Col++) {
            if (!Matrix.Modules[Row * Matrix.Size + Col]) continue;
            Context.fillRect((Col + Quiet) * Scale, (Row + Quiet) * Scale, Scale, Scale);
        }
    }
    const DataUrl = Canvas.toDataURL('image/png');
    const Anchor = document.createElement('a');
    Anchor.href = DataUrl;
    Anchor.download = FileName;
    document.body.appendChild(Anchor);
    Anchor.click();
    Anchor.remove();
}

/** @brief 账户自动生成、Mihomo 订阅与二维码导出工作台。 */
export function AccountSubStudio(
    Input: Readonly<{
        Open: boolean;
        OnOpenChange: (Open: boolean) => void;
    }>,
): ReactNode {
    const Navigate = useNavigate();
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const IdPrefix = useId();
    const ConfigQuery = useAdminQuery('configuration', Source => Source.GetConfiguration(), {
        Enabled: Input.Open,
    });

    const DefaultHost = useMemo(() => {
        const Host = window.location.hostname;
        return Host && Host !== 'localhost' ? Host : '127.0.0.1';
    }, []);

    const ParsedConfig = useMemo<ParsedPrismPublicConfig | null>(() => {
        if (!ConfigQuery.data?.Text) return null;
        try {
            return ParsePrismPublicConfigSummary(ConfigQuery.data.Text, DefaultHost);
        } catch {
            return null;
        }
    }, [ConfigQuery.data?.Text, DefaultHost]);

    const [AccountId, SetAccountId] = useState('');
    const [GroupId, SetGroupId] = useState<string>(UngroupedValue);
    const [ServerHost, SetServerHost] = useState('');
    const [SecretMode, SetSecretMode] = useState<AccountSecretMode>('inline');
    const [WithMux, SetWithMux] = useState(false);
    const [MaxConnsText, SetMaxConnsText] = useState('');
    const [MaxStreamsText, SetMaxStreamsText] = useState('');
    const [TrafficGbText, SetTrafficGbText] = useState('');
    const [UpMbpsText, SetUpMbpsText] = useState('');
    const [DownMbpsText, SetDownMbpsText] = useState('');
    const [CycleKind, SetCycleKind] = useState<AccountCycleKind>('Inherit');
    const [RealityPublicKey, SetRealityPublicKey] = useState('');
    const [ShadowTlsPassword, SetShadowTlsPassword] = useState('');
    const [RestlsPassword, SetRestlsPassword] = useState('');

    const [Seed, SetSeed] = useState(0);
    const [QrSource, SetQrSource] = useState<'node' | 'url'>('node');
    const [SelectedUriIndex, SetSelectedUriIndex] = useState('0');
    const [CustomSubUrl, SetCustomSubUrl] = useState('');
    const [CopiedKey, SetCopiedKey] = useState('');
    const [DraftStatus, SetDraftStatus] = useState('');

    useEffect(() => {
        if (!Input.Open || !ParsedConfig) return;
        SetAccountId(Current => Current || SuggestAccountId(ParsedConfig.ExistingIds));
        SetServerHost(Current => Current || ParsedConfig.DefaultServerHost);
        SetGroupId(Current =>
            Current !== UngroupedValue
                ? Current
                : (ParsedConfig.AccountGroups[0]?.Id ?? UngroupedValue),
        );
    }, [Input.Open, ParsedConfig]);

    const Generation = useMemo<
        Readonly<{ Ok: true; Bundle: GeneratedAccountBundle }> | Readonly<{ Ok: false; Message: string }> | null
    >(() => {
        void Seed;
        if (!ParsedConfig || !AccountId.trim() || !ServerHost.trim()) return null;
        const MaxConnections = ParseOptionalInt(MaxConnsText);
        const MaxStreams = ParseOptionalInt(MaxStreamsText);
        const TrafficGb = ParseOptionalFloat(TrafficGbText);
        const UploadMbps = ParseOptionalFloat(UpMbpsText);
        const DownloadMbps = ParseOptionalFloat(DownMbpsText);
        if (
            Number.isNaN(MaxConnections) ||
            Number.isNaN(MaxStreams) ||
            Number.isNaN(TrafficGb) ||
            Number.isNaN(UploadMbps) ||
            Number.isNaN(DownloadMbps)
        ) {
            return { Ok: false, Message: '限额参数必须为非负数值（连接数和子流数须为整数）' };
        }
        try {
            const Bundle = GenerateAccountBundle(ParsedConfig, {
                AccountId,
                GroupId: GroupId === UngroupedValue ? null : GroupId,
                ServerHost,
                SecretMode,
                WithMux,
                MaxConnections,
                MaxStreams,
                TrafficGb,
                UploadMbps,
                DownloadMbps,
                AdmissionsPerSecond: null,
                CycleKind,
                RealityPublicKey,
                ShadowTlsPassword,
                RestlsPassword,
            });
            return { Ok: true, Bundle };
        } catch (ErrorValue) {
            return {
                Ok: false,
                Message: ErrorValue instanceof Error ? ErrorValue.message : '生成订阅失败',
            };
        }
    }, [
        AccountId,
        CycleKind,
        DownMbpsText,
        GroupId,
        MaxConnsText,
        MaxStreamsText,
        ParsedConfig,
        RealityPublicKey,
        RestlsPassword,
        SecretMode,
        Seed,
        ServerHost,
        ShadowTlsPassword,
        TrafficGbText,
        UpMbpsText,
        WithMux,
    ]);

    const Bundle = Generation?.Ok ? Generation.Bundle : null;
    const ActiveLink = useMemo(() => {
        if (!Bundle || Bundle.ShareLinks.length === 0) return null;
        const Index = Number.parseInt(SelectedUriIndex, 10) || 0;
        return Bundle.ShareLinks[Index] ?? Bundle.ShareLinks[0] ?? null;
    }, [Bundle, SelectedUriIndex]);

    const QrPayload = QrSource === 'url' ? CustomSubUrl.trim() : (ActiveLink?.Uri ?? '');
    const QrResult = useMemo<
        Readonly<{ Matrix: QrMatrix; ViewSize: number; Path: string }> | Readonly<{ Error: string }> | null
    >(() => {
        if (!QrPayload) return null;
        try {
            const Matrix = EncodeQrMatrix(QrPayload, 'M');
            const { ViewSize, Path } = QrToSvgGeometry(Matrix, 4);
            return { Matrix, ViewSize, Path };
        } catch (ErrorValue) {
            return { Error: ErrorValue instanceof Error ? ErrorValue.message : '二维码编码失败' };
        }
    }, [QrPayload]);

    const CopyText = async (Key: string, Value: string): Promise<void> => {
        if (!Value) return;
        try {
            await navigator.clipboard.writeText(Value);
            SetCopiedKey(Key);
            window.setTimeout(() => SetCopiedKey(Current => (Current === Key ? '' : Current)), 1800);
        } catch {
            SetDraftStatus('无法访问剪贴板，请直接选中文本框手动复制。');
        }
    };

    const LoadIntoConfigDraft = (): void => {
        if (!Bundle || !ConfigQuery.data) return;
        if (SecretMode !== 'env') {
            SetDraftStatus('Operations 公开配置接口仅接受 SecretRef 账户；请切换为“环境变量 SecretRef”后再载入草稿。');
            return;
        }
        try {
            const Updated = AppendPublicAccountToConfig(ConfigQuery.data.Text, Bundle.PublicAccountObject);
            const Source: ConfigurationDraftSource = {
                Mode: Services.Mode,
                Identity:
                    Bootstrap.isSuccess && Bootstrap.data
                        ? {
                              InstanceKey: Bootstrap.data.InstanceKey,
                              ProcessId: Bootstrap.data.ProcessId,
                              Incarnation: Bootstrap.data.Incarnation,
                          }
                        : null,
            };
            const Saved = SetConfigurationDraft({
                Text: Updated,
                Baseline: ConfigQuery.data,
                Source,
            });
            if (!Saved) {
                SetDraftStatus('当前已有另一实例的未提交配置草稿，请先前往配置页处理现有草稿。');
                return;
            }
            Input.OnOpenChange(false);
            void Navigate('/configuration');
        } catch (ErrorValue) {
            SetDraftStatus(ErrorValue instanceof Error ? ErrorValue.message : '写入配置草稿失败');
        }
    };

    const RerollAccount = (): void => {
        if (!ParsedConfig) return;
        SetAccountId(SuggestAccountId(ParsedConfig.ExistingIds));
        SetSeed(Value => Value + 1);
        SetDraftStatus('');
    };

    return (
        <Dialog open={Input.Open} onOpenChange={Input.OnOpenChange}>
            <DialogContent className="account-sub-dialog">
                <DialogHeader>
                    <DialogTitle className="flex items-center gap-2">
                        <QrCode size={18} aria-hidden="true" />
                        生成账户与二维码订阅
                    </DialogTitle>
                    <DialogDescription>
                        基于当前 Prism 协议与监听配置自动生成随机强凭据、Mihomo YAML、通用分享链接和可扫描二维码。
                    </DialogDescription>
                </DialogHeader>

                {ConfigQuery.isPending && (
                    <p role="status" className="py-10 text-center text-sm text-muted-foreground">
                        正在读取当前 Prism 配置快照…
                    </p>
                )}

                {ConfigQuery.error && (
                    <Alert variant="destructive">
                        <AlertTitle>无法读取 Prism 配置</AlertTitle>
                        <AlertDescription>{ConfigQuery.error.message}</AlertDescription>
                    </Alert>
                )}

                {ParsedConfig && (
                    <div className="account-sub-layout">
                        <section className="account-sub-form" aria-label="新账户参数">
                            <div className="account-sub-field">
                                <label htmlFor={`${IdPrefix}-id`}>账户 ID</label>
                                <div className="account-sub-inline-row">
                                    <TextInput
                                        id={`${IdPrefix}-id`}
                                        value={AccountId}
                                        onChange={Event => SetAccountId(Event.target.value)}
                                        placeholder="例如 alice 或 user-20261218-a1b2c3"
                                        spellCheck={false}
                                    />
                                    <Button
                                        type="button"
                                        variant="outline"
                                        size="sm"
                                        onClick={RerollAccount}
                                        aria-label="随机生成新账户 ID 与凭据">
                                        <Dices size={15} aria-hidden="true" />
                                        随机
                                    </Button>
                                </div>
                            </div>

                            <div className="account-sub-field">
                                <label htmlFor={`${IdPrefix}-server`}>客户端节点地址（IP 或域名）</label>
                                <TextInput
                                    id={`${IdPrefix}-server`}
                                    value={ServerHost}
                                    onChange={Event => SetServerHost(Event.target.value)}
                                    placeholder="例如 192.168.3.75 或 proxy.example.com"
                                    spellCheck={false}
                                />
                            </div>

                            <div className="account-sub-field">
                                <span id={`${IdPrefix}-group-label`} className="account-sub-field-label">
                                    所属用户组
                                </span>
                                <Select value={GroupId} onValueChange={SetGroupId}>
                                    <SelectTrigger className="w-full min-w-0" aria-labelledby={`${IdPrefix}-group-label`}>
                                        <SelectValue placeholder="选择用户组" />
                                    </SelectTrigger>
                                    <SelectContent>
                                        <SelectItem value={UngroupedValue}>未分组</SelectItem>
                                        {ParsedConfig.AccountGroups.map(Group => (
                                            <SelectItem key={Group.Id} value={Group.Id}>
                                                {Group.Name} ({Group.Id})
                                            </SelectItem>
                                        ))}
                                    </SelectContent>
                                </Select>
                            </div>

                            <div className="account-sub-field">
                                <span id={`${IdPrefix}-secret-label`} className="account-sub-field-label">
                                    配置凭据写入方式
                                </span>
                                <Select
                                    value={SecretMode}
                                    onValueChange={Value => SetSecretMode(Value as AccountSecretMode)}>
                                    <SelectTrigger className="w-full min-w-0" aria-labelledby={`${IdPrefix}-secret-label`}>
                                        <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                        <SelectItem value="inline">内联凭据 JSON（本地配置）</SelectItem>
                                        <SelectItem value="env">环境变量 SecretRef（支持热重载）</SelectItem>
                                    </SelectContent>
                                </Select>
                            </div>

                            <label className="account-sub-switch-row">
                                <span>生成多路复用节点（H2Mux / Yamux / Smux）</span>
                                <Switch
                                    checked={WithMux}
                                    onCheckedChange={SetWithMux}
                                    aria-label="包含多路复用节点"
                                />
                            </label>

                            <details
                                className="account-sub-advanced"
                                open={
                                    ParsedConfig.NeedsRealityPublicKey ||
                                    ParsedConfig.NeedsShadowTlsPassword ||
                                    ParsedConfig.NeedsRestlsPassword
                                }>
                                <summary>限额策略与载体补充参数（可选）</summary>
                                <div className="account-sub-advanced-grid">
                                    <div className="account-sub-field">
                                        <label htmlFor={`${IdPrefix}-conns`}>并发连接上限</label>
                                        <TextInput
                                            id={`${IdPrefix}-conns`}
                                            inputMode="numeric"
                                            value={MaxConnsText}
                                            onChange={Event => SetMaxConnsText(Event.target.value)}
                                            placeholder="不限"
                                        />
                                    </div>
                                    <div className="account-sub-field">
                                        <label htmlFor={`${IdPrefix}-streams`}>并发子流上限</label>
                                        <TextInput
                                            id={`${IdPrefix}-streams`}
                                            inputMode="numeric"
                                            value={MaxStreamsText}
                                            onChange={Event => SetMaxStreamsText(Event.target.value)}
                                            placeholder="不限"
                                        />
                                    </div>
                                    <div className="account-sub-field">
                                        <label htmlFor={`${IdPrefix}-traffic`}>周期流量（GiB）</label>
                                        <TextInput
                                            id={`${IdPrefix}-traffic`}
                                            inputMode="decimal"
                                            value={TrafficGbText}
                                            onChange={Event => SetTrafficGbText(Event.target.value)}
                                            placeholder="例如 100"
                                        />
                                    </div>
                                    <div className="account-sub-field">
                                        <span id={`${IdPrefix}-cycle-label`} className="account-sub-field-label">
                                            结算周期
                                        </span>
                                        <Select
                                            value={CycleKind}
                                            onValueChange={Value => SetCycleKind(Value as AccountCycleKind)}>
                                            <SelectTrigger className="w-full min-w-0" aria-labelledby={`${IdPrefix}-cycle-label`}>
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                <SelectItem value="Inherit">继承组配置</SelectItem>
                                                <SelectItem value="Month">按月（UTC+8）</SelectItem>
                                                <SelectItem value="Week">按周（UTC+8）</SelectItem>
                                                <SelectItem value="Day">按日（UTC+8）</SelectItem>
                                                <SelectItem value="None">不重置</SelectItem>
                                            </SelectContent>
                                        </Select>
                                    </div>
                                    <div className="account-sub-field">
                                        <label htmlFor={`${IdPrefix}-up`}>上传限速（Mbps）</label>
                                        <TextInput
                                            id={`${IdPrefix}-up`}
                                            inputMode="decimal"
                                            value={UpMbpsText}
                                            onChange={Event => SetUpMbpsText(Event.target.value)}
                                            placeholder="不限"
                                        />
                                    </div>
                                    <div className="account-sub-field">
                                        <label htmlFor={`${IdPrefix}-down`}>下载限速（Mbps）</label>
                                        <TextInput
                                            id={`${IdPrefix}-down`}
                                            inputMode="decimal"
                                            value={DownMbpsText}
                                            onChange={Event => SetDownMbpsText(Event.target.value)}
                                            placeholder="不限"
                                        />
                                    </div>
                                    {ParsedConfig.NeedsRealityPublicKey && (
                                        <div className="account-sub-field account-sub-advanced-full">
                                            <label htmlFor={`${IdPrefix}-reality`}>Reality 公钥（public-key）</label>
                                            <TextInput
                                                id={`${IdPrefix}-reality`}
                                                value={RealityPublicKey}
                                                onChange={Event => SetRealityPublicKey(Event.target.value)}
                                                placeholder="填入 X25519 公钥即可生成 Reality 节点"
                                                spellCheck={false}
                                            />
                                        </div>
                                    )}
                                    {ParsedConfig.NeedsShadowTlsPassword && (
                                        <div className="account-sub-field account-sub-advanced-full">
                                            <label htmlFor={`${IdPrefix}-shadowtls`}>ShadowTLS 载体密码</label>
                                            <TextInput
                                                id={`${IdPrefix}-shadowtls`}
                                                type="password"
                                                value={ShadowTlsPassword}
                                                onChange={Event => SetShadowTlsPassword(Event.target.value)}
                                                placeholder="填入载体密码以生成 ShadowTLS 节点"
                                            />
                                        </div>
                                    )}
                                    {ParsedConfig.NeedsRestlsPassword && (
                                        <div className="account-sub-field account-sub-advanced-full">
                                            <label htmlFor={`${IdPrefix}-restls`}>Restls 载体密码</label>
                                            <TextInput
                                                id={`${IdPrefix}-restls`}
                                                type="password"
                                                value={RestlsPassword}
                                                onChange={Event => SetRestlsPassword(Event.target.value)}
                                                placeholder="填入载体密码以生成 Restls 节点"
                                            />
                                        </div>
                                    )}
                                </div>
                            </details>

                            <Button
                                type="button"
                                variant="outline"
                                onClick={() => SetSeed(Value => Value + 1)}>
                                <RefreshCw size={15} aria-hidden="true" />
                                重新生成全部协议凭据
                            </Button>
                        </section>

                        <section className="account-sub-output" aria-label="生成结果与二维码">
                            {Generation && !Generation.Ok && (
                                <Alert variant="destructive">
                                    <AlertTitle>参数校验未通过</AlertTitle>
                                    <AlertDescription>{Generation.Message}</AlertDescription>
                                </Alert>
                            )}

                            {Bundle && (
                                <>
                                    <Tabs defaultValue="qr">
                                        <TabsList className="account-sub-tabs">
                                            <TabsTrigger value="qr">二维码</TabsTrigger>
                                            <TabsTrigger value="yaml">Mihomo ({Bundle.NodeCount})</TabsTrigger>
                                            <TabsTrigger value="links">链接/Base64</TabsTrigger>
                                            <TabsTrigger value="config">Prism 配置</TabsTrigger>
                                        </TabsList>

                                        <TabsContent value="qr" className="mt-3 space-y-3">
                                            <div className="account-sub-actions-row">
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant={QrSource === 'node' ? 'default' : 'outline'}
                                                    onClick={() => SetQrSource('node')}>
                                                    单节点二维码
                                                </Button>
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant={QrSource === 'url' ? 'default' : 'outline'}
                                                    onClick={() => SetQrSource('url')}>
                                                    自定义订阅链接二维码
                                                </Button>
                                            </div>

                                            {QrSource === 'node' ? (
                                                <div className="account-sub-field">
                                                    <span id={`${IdPrefix}-node-label`} className="account-sub-field-label">
                                                        选择要生成二维码的节点
                                                    </span>
                                                    <Select value={SelectedUriIndex} onValueChange={SetSelectedUriIndex}>
                                                        <SelectTrigger className="w-full min-w-0" aria-labelledby={`${IdPrefix}-node-label`}>
                                                            <SelectValue placeholder="选择节点" />
                                                        </SelectTrigger>
                                                        <SelectContent>
                                                            {Bundle.ShareLinks.map((Link, Index) => (
                                                                <SelectItem key={`${Link.Name}-${Index}`} value={String(Index)}>
                                                                    {Link.Name} ({Link.Protocol.toUpperCase()})
                                                                </SelectItem>
                                                            ))}
                                                        </SelectContent>
                                                    </Select>
                                                </div>
                                            ) : (
                                                <div className="account-sub-field">
                                                    <label htmlFor={`${IdPrefix}-sub-url`}>HTTPS 订阅地址</label>
                                                    <TextInput
                                                        id={`${IdPrefix}-sub-url`}
                                                        value={CustomSubUrl}
                                                        onChange={Event => SetCustomSubUrl(Event.target.value)}
                                                        placeholder="例如 https://sub.example.com/prism/alice.yaml"
                                                        spellCheck={false}
                                                    />
                                                </div>
                                            )}

                                            <div className="account-sub-qr-stage">
                                                {QrResult && 'Matrix' in QrResult ? (
                                                    <>
                                                        <div className="account-sub-qr-frame">
                                                            <svg
                                                                className="account-sub-qr-svg"
                                                                viewBox={`0 0 ${QrResult.ViewSize} ${QrResult.ViewSize}`}
                                                                role="img"
                                                                aria-label={
                                                                    QrSource === 'node' && ActiveLink
                                                                        ? `${ActiveLink.Name} 节点导入二维码`
                                                                        : '订阅地址二维码'
                                                                }>
                                                                <rect
                                                                    className="account-sub-qr-bg"
                                                                    width={QrResult.ViewSize}
                                                                    height={QrResult.ViewSize}
                                                                />
                                                                <path className="account-sub-qr-fg" d={QrResult.Path} />
                                                            </svg>
                                                        </div>
                                                        <p className="account-sub-qr-meta">
                                                            {QrSource === 'node' && ActiveLink
                                                                ? `${ActiveLink.Name} · QR v${QrResult.Matrix.Version}（v2rayNG / Shadowrocket / NekoBox 直接扫码）`
                                                                : `自定义订阅地址 · QR v${QrResult.Matrix.Version}`}
                                                        </p>
                                                        <div className="account-sub-actions-row">
                                                            <Button
                                                                type="button"
                                                                size="sm"
                                                                onClick={() =>
                                                                    DownloadQrPng(
                                                                        QrResult.Matrix,
                                                                        `${Bundle.AccountId}-${QrSource === 'node' ? 'NodeQr' : 'Subscribe'}.png`,
                                                                    )
                                                                }>
                                                                <Download size={14} aria-hidden="true" />
                                                                下载高清 PNG
                                                            </Button>
                                                            <Button
                                                                type="button"
                                                                size="sm"
                                                                variant="outline"
                                                                onClick={() => void CopyText('qr-uri', QrPayload)}>
                                                                {CopiedKey === 'qr-uri' ? (
                                                                    <Check size={14} aria-hidden="true" />
                                                                ) : (
                                                                    <Copy size={14} aria-hidden="true" />
                                                                )}
                                                                {CopiedKey === 'qr-uri' ? '已复制' : '复制当前链接'}
                                                            </Button>
                                                        </div>
                                                    </>
                                                ) : QrResult && 'Error' in QrResult ? (
                                                    <Alert variant="destructive">
                                                        <AlertTitle>二维码编码失败</AlertTitle>
                                                        <AlertDescription>{QrResult.Error}</AlertDescription>
                                                    </Alert>
                                                ) : (
                                                    <p className="account-sub-qr-meta">
                                                        {QrSource === 'url'
                                                            ? '输入订阅地址后将实时生成可扫描二维码。'
                                                            : '当前节点暂不支持单条 URI，请切换到“Mihomo YAML”下载完整配置。'}
                                                    </p>
                                                )}
                                            </div>
                                        </TabsContent>

                                        <TabsContent value="yaml" className="mt-3 space-y-3">
                                            <div className="account-sub-actions-row">
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    onClick={() =>
                                                        DownloadBlob(
                                                            `Client-${Bundle.AccountId}.yaml`,
                                                            Bundle.MihomoYaml,
                                                            'application/yaml;charset=utf-8',
                                                        )
                                                    }>
                                                    <Download size={14} aria-hidden="true" />
                                                    下载 Client.yaml
                                                </Button>
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant="outline"
                                                    onClick={() => void CopyText('yaml', Bundle.MihomoYaml)}>
                                                    {CopiedKey === 'yaml' ? (
                                                        <Check size={14} aria-hidden="true" />
                                                    ) : (
                                                        <Copy size={14} aria-hidden="true" />
                                                    )}
                                                    {CopiedKey === 'yaml' ? '已复制' : '复制 YAML'}
                                                </Button>
                                            </div>
                                            <Textarea
                                                aria-label="Mihomo YAML 订阅预览"
                                                readOnly
                                                value={Bundle.MihomoYaml}
                                                className="account-sub-code"
                                            />
                                        </TabsContent>

                                        <TabsContent value="links" className="mt-3 space-y-3">
                                            <div className="account-sub-actions-row">
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant="outline"
                                                    onClick={() => void CopyText('links', Bundle.LinksText)}>
                                                    {CopiedKey === 'links' ? (
                                                        <Check size={14} aria-hidden="true" />
                                                    ) : (
                                                        <Copy size={14} aria-hidden="true" />
                                                    )}
                                                    {CopiedKey === 'links' ? '已复制链接' : '复制全部链接'}
                                                </Button>
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant="outline"
                                                    onClick={() => void CopyText('b64', Bundle.Base64Subscription)}>
                                                    {CopiedKey === 'b64' ? (
                                                        <Check size={14} aria-hidden="true" />
                                                    ) : (
                                                        <Copy size={14} aria-hidden="true" />
                                                    )}
                                                    {CopiedKey === 'b64' ? '已复制 Base64' : '复制 Base64 订阅'}
                                                </Button>
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant="outline"
                                                    onClick={() =>
                                                        DownloadBlob(
                                                            `Links-${Bundle.AccountId}.txt`,
                                                            Bundle.LinksText,
                                                            'text/plain;charset=utf-8',
                                                        )
                                                    }>
                                                    <Download size={14} aria-hidden="true" />
                                                    下载 Links.txt
                                                </Button>
                                            </div>
                                            <Textarea
                                                aria-label="节点分享链接列表"
                                                readOnly
                                                value={Bundle.LinksText}
                                                className="account-sub-code account-sub-code-short"
                                            />
                                            <Textarea
                                                aria-label="Base64 通用订阅内容"
                                                readOnly
                                                value={Bundle.Base64Subscription}
                                                className="account-sub-code account-sub-code-short"
                                            />
                                        </TabsContent>

                                        <TabsContent value="config" className="mt-3 space-y-3">
                                            <div className="account-sub-actions-row">
                                                <Button
                                                    type="button"
                                                    size="sm"
                                                    variant="outline"
                                                    onClick={() => void CopyText('acct-json', Bundle.AccountJson)}>
                                                    {CopiedKey === 'acct-json' ? (
                                                        <Check size={14} aria-hidden="true" />
                                                    ) : (
                                                        <Copy size={14} aria-hidden="true" />
                                                    )}
                                                    {CopiedKey === 'acct-json' ? '已复制 JSON' : '复制账户 JSON'}
                                                </Button>
                                                {SecretMode === 'env' && (
                                                    <Button
                                                        type="button"
                                                        size="sm"
                                                        onClick={LoadIntoConfigDraft}>
                                                        <ExternalLink size={14} aria-hidden="true" />
                                                        载入配置草稿并前往发布
                                                    </Button>
                                                )}
                                            </div>
                                            <Textarea
                                                aria-label="Prism 账户配置 JSON"
                                                readOnly
                                                value={Bundle.AccountJson}
                                                className="account-sub-code account-sub-code-short"
                                            />
                                            {SecretMode === 'env' && Bundle.EnvPowerShell && (
                                                <div className="space-y-2">
                                                    <div className="account-sub-actions-row">
                                                        <span className="account-sub-field-label">
                                                            启动 Prism 前设置的环境变量
                                                        </span>
                                                        <Button
                                                            type="button"
                                                            size="sm"
                                                            variant="outline"
                                                            onClick={() =>
                                                                void CopyText('env-ps', Bundle.EnvPowerShell)
                                                            }>
                                                            {CopiedKey === 'env-ps' ? '已复制 PowerShell' : '复制 PowerShell'}
                                                        </Button>
                                                        <Button
                                                            type="button"
                                                            size="sm"
                                                            variant="outline"
                                                            onClick={() => void CopyText('env-sh', Bundle.EnvBash)}>
                                                            {CopiedKey === 'env-sh' ? '已复制 Bash' : '复制 Bash'}
                                                        </Button>
                                                    </div>
                                                    <Textarea
                                                        aria-label="PRISM_SECRET 环境变量设置命令"
                                                        readOnly
                                                        value={`${Bundle.EnvPowerShell}\n\n# Linux / macOS\n${Bundle.EnvBash}`}
                                                        className="account-sub-code account-sub-code-short"
                                                    />
                                                </div>
                                            )}
                                            {DraftStatus && (
                                                <p role="status" className="account-sub-feedback">
                                                    {DraftStatus}
                                                </p>
                                            )}
                                        </TabsContent>
                                    </Tabs>

                                    {Bundle.Notices.length > 0 && (
                                        <div className="account-sub-notices" role="status">
                                            {Bundle.Notices.map(Notice => (
                                                <p key={Notice}>{Notice}</p>
                                            ))}
                                        </div>
                                    )}
                                </>
                            )}
                        </section>
                    </div>
                )}
            </DialogContent>
        </Dialog>
    );
}
