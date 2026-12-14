/** @file 按协议类型比较已观测的累计流量，点击图例精确筛选下方清单。 */
import { useState } from 'react';
import { Link } from 'react-router';
import { Check } from 'lucide-react';
import { FormatBytes } from '../../Components/Ui';
import type { ProtocolVolumes } from './ProtoInfo';

type Parts = ReturnType<typeof ProtocolVolumes>['Visible'];

export function DisplayName(Name: string) {
    switch (Name.toLowerCase()) {
        case 'vless': case 'socks5': case 'http': case 'tuic': case 'tls': return Name.toUpperCase();
        case 'trojan': return 'Trojan';
        case 'shadowsocks': return 'Shadowsocks';
        case 'vmess': return 'VMess';
        case 'hysteria2': return 'Hysteria2';
        case 'anytls': return 'AnyTLS';
        case 'trusttunnel': return 'TrustTunnel';
        default: return Name;
    }
}

/** 色带、图标和曲线使用同一映射。预留常用协议色位，按类型键分配其余颜色，避免排序换色。 */
export function ProtocolTints(Parts: Parts) {
    const MapByKey = new Map<string, number>();
    const Preferred = ['vless', 'trojan', 'shadowsocks', 'socks5'];
    const Slots = new Set([0, 1, 2, 3]);
    // 合并项的展示键可能恰好是某个真实类型键，只按实际筛选键分配色位。
    const Ranked = Parts.toSorted((A, B) => A.Keys[0]!.localeCompare(B.Keys[0]!));
    for (const { Keys, Name } of Ranked) {
        const Tint = Preferred.indexOf(Name.toLowerCase());
        if (Slots.delete(Tint)) MapByKey.set(Keys[0]!, Tint);
    }
    const Free = [...Slots];
    for (const { Keys } of Ranked) {
        const Tint = Keys.length > 1 ? 4 : MapByKey.get(Keys[0]!) ?? Free.shift() ?? 4;
        for (const Id of Keys) MapByKey.set(Id, Tint);
    }
    return MapByKey;
}

export function ProtocolDistribution({ Parts, Total, Selected, FilterLink, Tints }: Readonly<{
    Parts: Parts;
    Total: bigint;
    Selected: ReadonlySet<string>;
    FilterLink: (Keys: readonly string[]) => string;
    Tints: ReadonlyMap<string, number>;
}>) {
    const [Preview, SetPreview] = useState<string | null>(null);
    const Items = Parts.map(({ Keys, Name, Bytes }) => ({
        Id: JSON.stringify(Keys), Keys, Name: DisplayName(Name), Bytes,
        Percent: Total > 0n ? Number(Bytes) / Number(Total) * 100 : null,
        Color: Tints.get(Keys[0]!),
        Active: Selected.size === Keys.length && Keys.every(Key => Selected.has(Key)),
    }));
    const Highlight = Items.find(Item => Item.Id === Preview) ?? Items.find(Item => Item.Active);
    return (
        <div className="protocol-composition" aria-label="各类型累计流量占比" role="group">
            {Total > 0n ? <div className="protocol-scale" aria-hidden="true">
                {Items.map(({ Id, Percent, Color }) => Percent !== null && Percent > 0 && <span key={Id}
                    data-tint={Color} data-muted={!!Highlight && Id !== Highlight.Id} style={{ flexGrow: Percent }} />)}
            </div> : <p className="service-meta">暂无可比较的累计流量</p>}
            <div className="protocol-shares">
                {Items.map(({ Id, Keys, Name, Percent, Color, Bytes, Active }) => (
                    <Link key={Id} to={FilterLink(Active ? [] : Keys)} data-tint={Color} aria-current={Active ? 'true' : undefined}
                        aria-description={Active ? '再次选择以清除类型筛选' : '按此类型筛选协议与配置'}
                        onPointerEnter={() => SetPreview(Id)} onPointerLeave={() => SetPreview(null)}
                        onFocus={() => SetPreview(Id)} onBlur={() => SetPreview(null)}>
                        {Active ? <Check size={15} aria-hidden="true" /> : <i aria-hidden="true" />}
                        <span>{Name}</span>
                        {Percent !== null && <b>{Percent.toFixed(1)}%</b>}
                        <span className="sr-only">{FormatBytes(Bytes.toString())}</span>
                        {Preview === Id && <span className="protocol-dial" aria-hidden="true">
                            {FormatBytes(Bytes.toString())}{Percent !== null && <> · <strong>{Percent.toFixed(1)}%</strong></>}
                        </span>}
                    </Link>
                ))}
            </div>
        </div>
    );
}
