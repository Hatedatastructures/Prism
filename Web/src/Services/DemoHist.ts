import { CanonicalProtocol } from '../Api/ProtoId.ts';
import type { HistoryRequest, HistorySnapshot } from './DataSource.ts';

/** 与演示线程共用的累计增量。用同一曲线的端点差生成不同时间粒度的历史桶。 */
export function DemoTransfer(Seconds: number) {
    const Wave = (Period: number, Phase: number) =>
        (Math.sin(Seconds / Period + Phase) - Math.sin(Phase)) * Period;
    const Noise = (Seed: number) => {
        const Bucket = Math.floor(Seconds / 10);
        const Mix = Seconds / 10 - Bucket;
        return DeterministicNoise(Seed + Bucket) * (1 - Mix) +
            DeterministicNoise(Seed + Bucket + 1) * Mix - DeterministicNoise(Seed);
    };
    return {
        Up: 365_000 * Seconds + 108_000 * Wave(91, 2.1) + 18_000 * Wave(12, 1.5) + 420_000 * Noise(234) +
            18_000 * Wave(3200, 1.3) + 18_000 * Wave(88000, 1.9),
        Down: 585_000 * Seconds + 134_000 * Wave(117, 0.8) + 32_000 * Wave(9, 2.1) + 580_000 * Noise(728) +
            35_000 * Wave(4100, 1.1) + 39_000 * Wave(96800, 1.6),
    };
}

/** 将演示进程的同一桶字节分给四种协议。对端点作差，让各条曲线在不同时间粒度下保持一致。 */
function ProtocolShare(Name: string, Before: number, After: number, Fallback: number) {
    const Total = Math.round(After - Before);
    const Wave = (Scale: number) => Scale * (Math.sin(After / Scale) - Math.sin(Before / Scale));
    // 波动幅度小于各自的最小基础份额。每对都把取整后的余量交给另一方。
    const Main = Math.round(.67 * Total + .07 * Wave(23_000_000) + .035 * Wave(1_000_000_000));
    const Vless = Math.round(.56 * Main + .17 * Wave(41_000_000) + .036 * Wave(2_400_000_000));
    const Socks = Math.round(.42 * (Total - Main) + .065 * Wave(9_000_000));
    switch (Name) {
        case 'vless': return Vless;
        case 'trojan': return Main - Vless;
        case 'socks5': return Socks;
        case 'shadowsocks': return Total - Main - Socks;
        default: return Math.round((After - Before) * Fallback);
    }
}

/** @brief 仅由显式演示模式调用的确定性窗口夹具，不参与真实请求或故障回退。 */
export function DemoHistory(Request: HistoryRequest, Origin = 0): HistorySnapshot {
    const From = Date.parse(Request.From),
        To = Date.parse(Request.To);
    const Window = To - From;
    const Resolution = Window <= 900_000 ? 10_000 : Window <= 86_400_000 ? 60_000 : 900_000;
    const Count = Math.min(Request.MaxPoints ?? 1200, Math.max(2, Math.ceil(Window / Resolution)));
    const Step = Math.max(Resolution, Math.ceil(Window / Count));
    const Seed = [...`${Request.Scope}:${Request.Key}`].reduce(
        (Sum, Character) => Sum + Character.charCodeAt(0),
        0,
    );
    const Multiplier = Request.Scope === 'process' ? 1 : 0.2 + (Seed % 5) / 10;
    const Protocol = Request.Scope === 'protocol_type' ? CanonicalProtocol(Request.Key) : null;
    const Bytes = (Before: number, After: number) => String(Protocol
        ? ProtocolShare(Protocol, Before, After, Multiplier)
        : Math.round((After - Before) * Multiplier));
    const LatencyMetric =
        Request.Metric === 'recognition_admission' ||
        Request.Metric === 'dns_resolution' ||
        Request.Metric === 'tcp_connect';
    const MetricLabel =
        Request.Metric === 'dns_resolution'
            ? 'DNS 解析'
            : Request.Metric === 'tcp_connect'
              ? 'TCP 建连'
              : '识别准入';
    const Coverage = LatencyMetric ? `演示夹具 · ${MetricLabel}窗口延迟样本` : '演示夹具 · 窗口有效载荷';
    return {
        SampledAt: Request.To,
        From: Request.From,
        To: Request.To,
        ResolutionMs: String(Step),
        Coverage,
        Gaps: [],
        Items: Array.from({ length: Count }, (_, Index) => {
            const Phase = Index / Count;
            const Burst =
                Index > 0 && Index % 47 >= 41 ? Math.sin((((Index % 47) - 41) / 6) * Math.PI) * 0.34 : 0;
            const Noise = DeterministicNoise(Seed + Index * 17) - 0.5;
            const Time = Math.min(To, From + (Index + 1) * Step);
            const Before = DemoTransfer((Time - Step - Origin) / 1000);
            const After = DemoTransfer((Time - Origin) / 1000);
            const P50 = Math.max(
                3_200,
                Math.round(5_400 + 900 * Math.sin(Phase * Math.PI * 2.2) + 540 * Noise + 920 * Burst),
            );
            return {
                Time: new Date(Time).toISOString(),
                UpBytes: LatencyMetric ? null : Bytes(Before.Up, After.Up),
                DownBytes: LatencyMetric ? null : Bytes(Before.Down, After.Down),
                Active: null,
                P50Us: LatencyMetric ? String(P50) : null,
                P95Us: LatencyMetric
                    ? String(
                          P50 +
                              9_200 +
                              Math.round(8_500 * Burst + 2_600 * DeterministicNoise(Seed + 67 + Index * 11)),
                      )
                    : null,
                P99Us: LatencyMetric ? String(P50 + 22_000 + Math.round(14_000 * Burst)) : null,
                SampleCount: LatencyMetric ? '24' : '0',
                Quality: 'demo',
            };
        }),
    };
}

/** @brief 固定种子的低成本噪声，保持演示可复现，不引入随机源或外部依赖。 */
function DeterministicNoise(Seed: number): number {
    const Value = Math.sin(Seed * 12.9898) * 43_758.5453;
    return Value - Math.floor(Value);
}
