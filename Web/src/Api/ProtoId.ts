/** @file 统一管理接口中的协议名称和历史统计键。 */

/** @brief API v2 的 ProtocolType 编码，与 Contract/Ingress/Protocol.hpp 顺序一致。 */
const ProtocolCodes = [
    'unknown',
    'http',
    'socks5',
    'trojan',
    'vless',
    'shadowsocks',
    'vmess',
    'hysteria2',
    'tuic',
    'tls',
    'anytls',
    'trusttunnel',
] as const;

/**
 * @brief 将协议数值或名称转换为统一名称。
 * @param Value 管理接口返回的协议数值文本或名称。
 * @return 已知协议的小写名称；未知值保留在 unknown 描述中。
 */
export function CanonicalProtocol(Value: string): string {
    if (/^\d+$/.test(Value)) {
        return ProtocolCodes[Number(Value)] ?? `unknown (${Value})`;
    }
    const Name = Value.toLowerCase();
    return ProtocolCodes.includes(Name as (typeof ProtocolCodes)[number]) ? Name : `unknown (${Value})`;
}

/**
 * @brief 将 API v2 协议名称映射到统计历史使用的数值键。
 * @param Value 协议数值文本或名称。
 * @return 已知协议的十进制键；未知协议返回 null。
 */
export function ProtocolHistoryTypeKey(Value: string): string | null {
    const Name = CanonicalProtocol(Value);
    const Key = ProtocolCodes.indexOf(Name as (typeof ProtocolCodes)[number]);
    return Key > 0 ? String(Key) : null;
}
