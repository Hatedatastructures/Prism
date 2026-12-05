// 汇总测量窗口内每个逻辑处理器的频率和 CPU 样本；输出路径必须尚不存在。
import { readFileSync, writeFileSync } from 'node:fs';

const [input, output] = process.argv.slice(2);
if (!input || !output) throw new Error('Expected result JSON and new output path');
const data = JSON.parse(readFileSync(input, 'utf8'));
const result = [];
for (const arm of data.arms) {
  for (const role of data.roles) {
    for (const core of role.logicalProcessors) {
      const inWindow = s => s.role === role.role && s.group === core.group && s.logical === core.logical &&
        s.status === 'ok' && s.qpcBefore >= arm.window.t0 && s.qpcAfter <= arm.window.t1;
      const freq = arm.samples.filter(s => s.counter === 'frequency' && inWindow(s));
      const cpu = new Map(arm.samples.filter(s => s.counter === 'cpu' && inWindow(s)).map(s => [s.collectionId, s.value]));
      const points = freq.filter(s => cpu.has(s.collectionId)).map(s => ({
        collectionId:s.collectionId, timestamp:s.counterTimestamp, mhz:s.value, cpu:cpu.get(s.collectionId),
        first:s.firstValue, base:s.secondValue, before:s.qpcBefore, after:s.qpcAfter, nominalMHz:s.baseFrequencyMHz,
      }));
      if (points.length < 2) continue;
      const minimum = points.reduce((a, b) => a.mhz < b.mhz ? a : b);
      const maximum = points.reduce((a, b) => a.mhz > b.mhz ? a : b);
      const gaps = points.slice(1).map((p, i) => (p.after - points[i].after) / arm.window.qpcFrequency);
      const buckets = new Map();
      for (let i = 1; i < points.length; i++) {
        const p = points[i], prev = points[i - 1];
        const second = Math.floor((p.after - arm.window.t0) / arm.window.qpcFrequency);
        const b = buckets.get(second) ?? { numerator:0, denominator:0, nominalMHz:p.nominalMHz };
        b.numerator += p.first - prev.first;
        b.denominator += p.base - prev.base;
        buckets.set(second, b);
      }
      const seconds = [...buckets.entries()].filter(([s, b]) => s < Math.floor((arm.window.t1 - arm.window.t0) / arm.window.qpcFrequency) - 1 && b.denominator > 0)
        .map(([s, b]) => ({ second:s, mhz:b.nominalMHz * b.numerator / b.denominator / 100 }));
      result.push({arm:arm.implementation, role:role.role, group:core.group, logical:core.logical,
        efficiencyClass:core.efficiencyClass, samples:points.length, uniqueTimestamps:new Set(points.map(p => p.timestamp)).size,
        gapSeconds:{min:Math.min(...gaps), max:Math.max(...gaps)},
        below10Percent:points.filter(p => p.cpu < .1).length, atLeast50Percent:points.filter(p => p.cpu >= .5).length,
        minimum, maximum, oneSecondMin:seconds.length ? Math.min(...seconds.map(x => x.mhz)) : null,
        oneSecondMax:seconds.length ? Math.max(...seconds.map(x => x.mhz)) : null, oneSecondBins:seconds.length,
      });
    }
  }
}
writeFileSync(output, JSON.stringify({schema:'PrismFrequencyAnalysis/1', note:'Exploratory one-second buckets contain the preceding 100-ms delta at a bucket boundary; not a new validity gate.', cores:result}, null, 2)+'\n',{flag:'wx'});
