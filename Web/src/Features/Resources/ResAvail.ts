import { Fraction } from '../../Api/Analysis';
import { FormatBytes, FormatCount } from '../../Components/Ui';
import type { UInt64Value } from '../../Services/DataSource';

/** @brief 资源指标可用性及无法计算的原因。 */
export type MetricValueState = 'available' | 'unavailable' | 'missing' | 'zero-capacity' | 'invalid';
/** @brief 字节池使用率及其可用状态。 */
export type BytePoolUsage = Readonly<{ Value: number | null; State: MetricValueState }>;

/**
 * @brief 按采集状态格式化字节指标。
 * @param Available 数据源是否提供该指标。
 * @param Value 字节计数，空值表示缺失。
 * @return 可用时返回格式化字节数，否则返回未采集提示。
 */
export function AvailableBytes(Available: boolean, Value: UInt64Value | null): string {
    return Available && Value !== null ? FormatBytes(Value) : '未采集';
}

/**
 * @brief 按采集状态格式化计数指标。
 * @param Available 数据源是否提供该指标。
 * @param Value 计数值，空值表示缺失。
 * @return 可用时返回格式化计数，否则返回未采集提示。
 */
export function AvailableCount(Available: boolean, Value: UInt64Value | null): string {
    return Available && Value !== null ? FormatCount(Value) : '未采集';
}

/**
 * @brief 根据采集状态及字节容量计算字节池使用率。
 * @param Available 数据源是否提供字节池指标。
 * @param UsedBytes 已使用字节数，空值表示缺失。
 * @param CapacityBytes 容量字节数，空值表示缺失。
 * @return 使用率及状态；未采集、缺值、零容量或无法计算时使用空值。
 * @throws 非整数或无法转换为整数的计数会使 BigInt 转换失败。
 */
export function DecideBytePoolUsage(
    Available: boolean,
    UsedBytes: UInt64Value | null,
    CapacityBytes: UInt64Value | null,
): BytePoolUsage {
    if (!Available) return { Value: null, State: 'unavailable' };
    if (UsedBytes === null || CapacityBytes === null) return { Value: null, State: 'missing' };
    if (BigInt(CapacityBytes) === 0n) return { Value: null, State: 'zero-capacity' };
    const Value = Fraction(UsedBytes, CapacityBytes);
    return Value === null ? { Value: null, State: 'invalid' } : { Value, State: 'available' };
}
