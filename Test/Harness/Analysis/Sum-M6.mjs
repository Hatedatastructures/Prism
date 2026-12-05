// 从六组迁移场景的结果目录汇总吞吐、延迟和资源指标，写入新的 summary.json。
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const dir = process.argv[2];
if (!dir) throw new Error('A result directory is required');
const manifest = JSON.parse(readFileSync(join(dir, 'migration-six-manifest.json'), 'utf8'));
const percentile = (values, p) => {
  if (!values.length) return null;
  values.sort((a, b) => a - b);
  return values[Math.ceil(p * values.length) - 1];
};
const output = [];
for (const entry of manifest.scenarios) {
  const result = JSON.parse(readFileSync(join(dir, entry.result), 'utf8'));
  const arms = (result.arms ?? []).map(arm => {
    const client = arm.workload?.client;
    const hz = arm.window?.qpcFrequency;
    const latencies = (client?.requests ?? []).filter(r => !r.error && r.completeQpc && r.startQpc)
      .map(r => (r.completeQpc - r.startQpc) * 1000 / hz);
    const peak = (arm.processSamples ?? []).filter(s => s.role === 'ingress' && s.peakPrivateBytes != null)
      .reduce((value, s) => Math.max(value, s.peakPrivateBytes), 0);
    const clientProcess = (arm.processes ?? []).find(p => p.role === 'client');
    const rtt = arm.workload?.rtt;
    return {
      implementation: arm.implementation, status: arm.workload?.status, error: arm.error,
      verifiedBytes: arm.workload?.verifiedBytes, mbps: arm.workload?.goodputBytesPerSecond * 8 / 1e6,
      requests: client?.requests?.length ?? null,
      latencyP50Ms: rtt ? rtt.p50Microseconds / 1000 : percentile([...latencies], .50),
      latencyP95Ms: rtt ? rtt.p95Microseconds / 1000 : percentile([...latencies], .95),
      latencyP99Ms: rtt ? rtt.p99Microseconds / 1000 : percentile([...latencies], .99),
      cpuSecondsPerGiB: arm.equalLoadCost?.cpuSecondsPerGiB ?? null,
      cpuSecondsPer10000Requests: arm.equalLoadCost?.cpuSecondsPer10000Requests ?? null,
      cpuIntervalRequests: arm.equalLoadCost?.completedRequests ?? null,
      peakPrivateMiB: peak ? peak / 1048576 : null,
      connections: client?.connections ?? client?.associations ?? null,
      h2Connections: client?.xhttp?.physicalConnections ?? null,
      h2Streams: client?.xhttp?.totalStreams ?? null,
      packetTotals: arm.workload?.totals ?? null,
      clientError: clientProcess?.stderr ?? '',
      buildObservationCount: arm.buildObservations?.length ?? 0,
      window: arm.window ?? null,
    };
  });
  output.push({ id: entry.id, file: entry.result, status: result.assessment?.status ?? result.status,
    reasons: result.assessment?.reasons ?? [result.error], arms });
}
const summary = { schema: 'PrismMigrationSixSummary/1', sourceManifest: 'migration-six-manifest.json', scenarios: output };
const target = join(dir, 'summary.json');
writeFileSync(target, JSON.stringify(summary, null, 2) + '\n', { flag: 'wx' });
console.log(JSON.stringify(summary, null, 2));
