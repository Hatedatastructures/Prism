# All-protocol transport evidence — 2026-11-12

Current outcome: IN_PROGRESS / NOT_PROVEN. Goal: [Goal.md](../../Docs/Plan/Goal.md). State: `TaskWorkspace/TransportAllProtocols/State.md`（本机任务工作区，Git 忽略，不在版本控制内）。Decisions: see "Decisions and measurements" in the state file.

## 原始数据与归档

本文件是本任务唯一的正式性能报告，只保留结论、统计表和证据引用。逐样本遥测、逐进程记录与全部被脱敏命令的原文不进入版本控制：

- 完整原文归档（`TaskWorkspace/` 任务工作区，Git 忽略，仅本机）：`TaskWorkspace/TransportAllProtocols/TransportAllProtocols-20261112.full.md`，117,508 行（其中非空行 112,998）/ 3,554,023 字节，SHA-256 `1D127049B69428C026FFDFD3DB6437303F8BFFF59828B28229F14A0E1D838336`。内容与压缩前原文逐行一致（含全部 80 段逐样本遥测）；行尾统一为 LF，是 Git 规范化后的形式，与最初磁盘副本的混合行尾字节哈希不同。
- 可复核证据目录：`build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677`（2,747 文件 / 401.4 MiB）。`NativeTlsRawEvidence.jsonl` 存放命令与标准输出的原始字节，`Continuation/NativeTlsComparisonEvidence.jsonl` 存放可解析的测量负载。

压缩只搬运、不改判据：80 个内联测量段转为附录 A 的统计行（协议、形态、速率、采样数、窗口、三端 CPU 峰值、三端内存峰值），439 个命令段转为附录 B 的索引行（命令原文 + 证据记录号），59 条轮次对比转为表格，7 份 `Final status` 转为摘要表。被替换的逐样本原始数组与证据目录中的测量负载逐一比对后无一命中（证据目录内的 56 份明文负载来自其他轮次），因此本机归档是这部分数据的唯一副本，本报告不能单独重放完整追踪。

## Latest decision: H12 rejected

All 30 H12 native cases completed, inputStateStable=true, cleanupErrors empty and scratch removed. All protocol gates remain FAIL. Mean MiB/s Prism/reference: Trojan 705.49/1245.04, VLESS 751.83/1296.17, AnyTLS 506.53/1104.39. Paired 95% ratio intervals: 53.16–60.28%, 54.74–61.56%, 40.93–51.59%. CPU s/GiB Prism/reference: 1.354/0.705, 1.280/0.693, 1.833/0.825. Cross-run reference drift and inconsistent CPU improvement prevent a reliable shared benefit claim.

The Connector dispatch experiment is reverted in source; D004 and the corrected TLS public executor documentation remain. The last built executable (2A9453B0...) is stale after this revert and will not be described as current-source output. Next experiment targets ABI composition overhead, with frozen and candidate executables interleaved in one run. Full raw H12 rounds remain below; no slow sample is excluded.

## Initial identity and interpretation

- HEAD `df06b61cad0ceb442f214cb71247b2e2b12c0bf6`, branch `codex/prism-header-boundaries`; dirty pre-existing work preserved. No production edit by this task at capture time.
- Initial `build/src/Prism.exe`: SHA256 `488B20B522FAF8EB21C7A38B88100B711171E2DCC440D0A5D807D6E7512FC8D0`; 90,564,772 bytes; timestamp 2026-11-12 19:06:05. Current-source correspondence NOT_PROVEN.
- Existing CMake: Release / MinGW Makefiles, `C:/msys64/ucrt64/bin/g++.exe`; benchmarks enabled, stress/interop/experiment/ASan/coverage disabled in this cache. These settings are observations, not test evidence.
- Hardware: i9-13900K, 24 physical cores, 32 logical processors. Physical-core affinity and fair multiworker layout not established yet.
- A single bounded evidence root under `build/` will retain the initial tracked patch, source/build identity and one baseline executable. Maximum 500 MiB and 2000 files. This report is the sole current task performance report, capped at 5 MiB. Existing historical artifacts belong to earlier work.

## Safety preflight

2026-11-12 20:16 +08:00, three 1-second samples from `Scripts/MeasurePrismSystemSafety.ps1`: physical available 40.24–41.24 GiB; commit headroom 48.02–48.85 GiB; all observed disk queues zero; maximum disk latency 10.67 ms; no thresholds hit. Build uses `-j32` with process-local `MAKEFILES=build/PrismSerialMakeGuard.mk` (`.NOTPARALLEL:`), resource Job supervisor and one-core-equivalent cap. Performance measurements must use uncapped performance mode and matched reference settings, without running agents/builds concurrently.

## Historical evidence limitations

The earlier `NativeTransportRewrite-20261112.md` report (named here for the record; no longer present in this worktree) is retained as historical evidence only. Its four reported VLESS-single ratios include 147.85%, 103.70%, 88.57% and 125.18%; 8-stream cases include gate failures. Its older numeric thresholds do not establish the current goal. The new baseline will be built and measured independently; no inherited PASS is accepted.

## Current-source build

Preflight attempt 20:18 stopped before creating a build child because the caller incorrectly inspected a stale native `$LASTEXITCODE` after a successful PowerShell sampler. Its three samples all passed; no source/build output changed. Caller now checks PowerShell invocation success directly. Corrected attempt started 2026-11-12 20:20 +08:00, running in background. Command: `Scripts/InvokePrismGuarded.ps1` -> `NativeM0CaptureBuild.ps1 -IdentityOnly -OutputRoot <evidence-root>` -> `cmake --build build --config Release --target Prism -j 32 -- VERBOSE=1`. Resource cap: one logical-core equivalent, 4096 MiB job, 1800-second timeout; `MAKEFILES=I:/code/Prism/build/PrismSerialMakeGuard.mk`. Child TEMP/TMP are on I: inside the evidence root. No force rebuild or source snapshot duplication.

Evidence root: `build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677`. Initial patch: 2,027,749 bytes, SHA256 `EB339C00D8EAE439C2E1C071C6AB1DDD6DB01F27B399F6E83CB47D0464918CAD`. Initial cache SHA256 `432F27BEC684B6CBFD5121D2F229E23AAC80A8DA034CD19C254112DEFC54FFDD`; compile commands SHA256 `CF72A6E814430542203CD7C1242193BD272445714AFA1912331F081F1A8730AF`. Practical identity evidence does not prove a hermetic dependency closure.

20:20 build outcome: CMake PID 20116 ran 20:20:03–20:20:37 and exited 0; executable content, cache, compile commands and all 52 recorded link-input contents remained unchanged. Snapshot capture failed because source identity changed from `50541FD6A1E0E0EBE1E05919C2E323C021F2C2071380E195691F69D1F6133D10` to `537B1C44F240B104BD1979D996025F49B04AA70CC76F86CF3BD5B45209BD7197`. The main session edited task documentation during the build; the snapshot intentionally includes tracked and nonignored untracked documentation. Compilation succeeded; the identity record is invalid and cannot establish correspondence. Finish all documentation edits before retry, freeze source writes through both snapshots, then replace the superseded failed capture using the repository cleanup helper.

## Protocol and performance results

No throughput, CPU/GiB, latency, memory, scalability or cross-platform pass has been established by this task. Seven static layer/protocol audits are recorded in the state file.

### Stable baseline capture

20:27 incremental build: COMPLETE, CMake exit 0, sourceStable=true, source identity `540120A98CFB6DEE4B8D4A561A302EB6DB9FDC99E9130F89D1388BC9ECE2A3E2`; evidence `NativeM0Build-20261112-202712-2f4106279bcb427b9c6166d5b4fda221/build-evidence.json` under the evidence root. One referenced `PrismBaseline.exe` retains the initial SHA256. Complete dependency closure remains NOT_PROVEN.

### TLS correctness: RED before production changes

20:41 build of NativeTlsTest / ApplicationNativeTlsTest / StreamRelayCancellationTest succeeded. Focused CTest, `-j1`, 10 tests: 6 passed and 4 failed in 6.22 seconds. Three new real-socket scenarios demonstrate that nested AB + CD previews become AB + EF socket bytes, a reset on the last CD prefix is lost and socket bytes are consumed, and an opaque decorator sees zero read/write calls. Existing application test `GlobalNativeTlsRemainsFallbackForExplicitProtocolBindings` fails with `stream truncated`. No production edit occurred before these failures. The earlier test-only compile failure came from direct use_awaitable instantiating a final Asio initiation; the corrected test uses composed async_read without changing production.

### Repeated native TLS baseline

Scheduled: three rounds each of Trojan, VLESS and AnyTLS, native verified one-GiB download and real target, alternating Prism/mihomo order. Native Windows topology confirms P-core masks `0x3`, `0xC`, `0x30`, `0xC0`, `0x300`, `0xC00`, `0x3000`, `0xC000`; LP 0 / 2 / 4 select three distinct P cores for proxy / target / client. Workers and GOMAXPROCS are 1. No agents, builds or source edits overlap measurement. Runner now accepts explicit processor placement and current task output/report paths; existing defaults remain available. The 18 cases completed, with inputStateStable=true and verified payloads. Current-goal analysis below supersedes the legacy runner's numerical labels. Three paired samples use a Student-t interval on log throughput ratios (2 degrees of freedom, t=4.30265273); the small sample and short payload windows limit precision.

| Protocol | Prism mean MiB/s | mihomo mean MiB/s | Prism CV | mihomo CV | Paired geometric ratio | Paired 95% CI |
|---|---:|---:|---:|---:|---:|---|
| Trojan | 975.24 | 1062.42 | 16.55% | 7.61% | 91.07% | 63.10%–131.42% |
| VLESS | 1039.91 | 1025.04 | 5.20% | 8.51% | 101.61% | 93.34%–110.61% |
| AnyTLS | 711.14 | 897.26 | 1.48% | 10.14% | 79.53% | 61.43%–102.98% |

No lower bound exceeds 100%; no protocol passes. At least one side exceeds 5% CV in each workload. This establishes the original adapter's diagnostic baseline; later gate measurements must increase stable payload duration or isolate a concrete source of variance.

### Shared TLS change awaiting GREEN

Deleted the private raw-socket adapter and switched all five Asio SSL operations to the owned Connector. Removed the duplicate member and Transmission friend. The three regression assertions remain intact and now exercise `TlsStream::next_layer()`; no private header injection remains. Production/tests will be rebuilt before reporting a fix.

# G4 native TLS comparison: 20261112-204712-cc42458b051348b88e255d58b3e14dcb

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 74FBF61599F6056F5ABF03121CD1E032511BEE7371DE5B9C28DB4FC6A2A50A92</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 1.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 D12D2126F2A67DF388D580157645A4B641969F726081AB24D7D97E916423FFE4</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 2.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 B7171559FAA8980D924AA15A3A62CB6A3BCEF46D372A94FC8E9829243A4EBEF7</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 5.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T12:47:12.4914632+00:00",
  "rounds": 3,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": "Intel64 Family 6 Model 183 Stepping 1, GenuineIntel",
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 12972,
  "hashesBefore": {
    "prism": "488B20B522FAF8EB21C7A38B88100B711171E2DCC440D0A5D807D6E7512FC8D0",
    "mihomo": "2849BA3C287F98ECD63F8729FCCA5B0FA8F5ED268FB2D6A1BDEC1C88EDF2AA2A",
    "tlsClient": "C4324771D6004B67FD43BB36929193DBA4A692EBCC86001166A9E477835EF459",
    "target": "5A791A5388D9308556AD80314B6B151F94899C50A846E2CEA0B4DDEC544A4A24",
    "tlsClientSource": "1C5C68F2600B79594876217A88B21E9865263537A2C9F2C784BB8D9B0EDF5950",
    "targetSource": "D5593869549A7716577675AB76028C960FEB21F120DF935AFC39244705AF9F29",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "78D9E134FD896FFB0A4CB51737B3CDD89AEF4B7A2AB72F86F6C490D3A17CAE5E"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "DAC105808B98176E7727CB2C8FF3946D19D14D98682EF257F42A41DAD1E87F59",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": false,
  "pinAffinity": true,
  "affinityAssignment": {
    "target": 2,
    "proxy": 0,
    "client": 4
  },
  "workload": "single stream, 1073741824 verified download bytes per case",
  "sampleIntervalMs": 25,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 EB11D8B490AD7D28D3E94416A1E07C6A2C8BAF9D670419F01B2BF0344BF804F2</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 9.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 39F685E5E92F32BCEB97DBA1249F4F73BD8741D5448860EF48E76184E393DA46</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 10.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 D44C35D710B6C45C53B2BDBD68F9D0D2E957EC97A02B9A602A7564CB588DEA58</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 11.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "EB11D8B490AD7D28D3E94416A1E07C6A2C8BAF9D670419F01B2BF0344BF804F2",
  "certificateSha256": "39F685E5E92F32BCEB97DBA1249F4F73BD8741D5448860EF48E76184E393DA46",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T12:47:12.5487189+00:00"
}
```

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 D74AF1B24E16D006097ECCD48F18F77EE4AE880A54C1D404E8AE82F1AAD307A8</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 12.
</details>

<details><summary>r1-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 C6CC7B253934E4CF4C2816583D2103DD76D2D701CFE50095BD29F49BB68168CA</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 13.
</details>

<details><summary>r1-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>r1-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 7DAD0A7831F1848664A48B792D457E343794FC259B0A71016036C8B255CBB5DC</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 14.
</details>


## r1-trojan-prism measurement（统计摘要）

- 轮次 1，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 789.25 MiB/s；采样 26；窗口 1.28 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-trojan-mihomo measurement（统计摘要）

- 轮次 1，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,015.19 MiB/s；采样 22；窗口 1.00 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-vless-prism measurement（统计摘要）

- 轮次 1，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,057.16 MiB/s；采样 20；窗口 0.97 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-vless-mihomo measurement（统计摘要）

- 轮次 1，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,052.14 MiB/s；采样 20；窗口 0.99 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-anytls-prism measurement（统计摘要）

- 轮次 1，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 711.87 MiB/s；采样 30；窗口 1.44 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-anytls-mihomo measurement（统计摘要）

- 轮次 1，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 793.78 MiB/s；采样 25；窗口 1.29 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-trojan-mihomo measurement（统计摘要）

- 轮次 2，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,016.33 MiB/s；采样 20；窗口 1.01 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-trojan-prism measurement（统计摘要）

- 轮次 2，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,058.53 MiB/s；采样 22；窗口 0.98 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-vless-mihomo measurement（统计摘要）

- 轮次 2，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,095.46 MiB/s；采样 21；窗口 0.95 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-vless-prism measurement（统计摘要）

- 轮次 2，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,083.26 MiB/s；采样 20；窗口 0.93 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-anytls-mihomo measurement（统计摘要）

- 轮次 2，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 933.09 MiB/s；采样 22；窗口 1.10 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-anytls-prism measurement（统计摘要）

- 轮次 2，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 700.30 MiB/s；采样 30；窗口 1.47 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-trojan-prism measurement（统计摘要）

- 轮次 3，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,077.94 MiB/s；采样 19；窗口 0.93 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-trojan-mihomo measurement（统计摘要）

- 轮次 3，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,155.74 MiB/s；采样 18；窗口 0.92 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-vless-prism measurement（统计摘要）

- 轮次 3，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 979.30 MiB/s；采样 23；窗口 1.04 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-vless-mihomo measurement（统计摘要）

- 轮次 3，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 927.52 MiB/s；采样 23；窗口 1.13 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-anytls-prism measurement（统计摘要）

- 轮次 3，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 721.27 MiB/s；采样 29；窗口 1.40 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-anytls-mihomo measurement（统计摘要）

- 轮次 3，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 964.90 MiB/s；采样 23；窗口 1.07 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## All round comparisons（汇总表）

| 轮次 | 协议 | Prism MiB/s | mihomo MiB/s | 比率 | 数值门槛 | 相对门槛 | 总门槛 |
|---:|---|---:|---:|---:|---|---|---|
| 1 | trojan | 789.25 | 1,015.19 | 77.74% | FAIL | FAIL | FAIL |
| 1 | vless | 1,057.16 | 1,052.14 | 100.48% | PASS | NUMERICAL_PASS | NOT_PROVEN |
| 1 | anytls | 711.87 | 793.78 | 89.68% | FAIL | FAIL | FAIL |
| 2 | trojan | 1,058.53 | 1,016.33 | 104.15% | PASS | NUMERICAL_PASS | NOT_PROVEN |
| 2 | vless | 1,083.26 | 1,095.46 | 98.89% | PASS | FAIL | NOT_PROVEN |
| 2 | anytls | 700.30 | 933.09 | 75.05% | FAIL | FAIL | FAIL |
| 3 | trojan | 1,077.94 | 1,155.74 | 93.27% | PASS | FAIL | NOT_PROVEN |
| 3 | vless | 979.30 | 927.52 | 105.58% | FAIL | NUMERICAL_PASS | FAIL |
| 3 | anytls | 721.27 | 964.90 | 74.75% | FAIL | FAIL | FAIL |

| 轮次 | 协议 | 判定理由 |
|---:|---|---|
| 1 | trojan | Observed values fall below the fixed threshold; source-to-binary lineage and clock error bounds remain unproven. |
| 1 | vless | Complete source-to-binary lineage and native client clock error bounds are not independently proven. |
| 1 | anytls | Observed values fall below the fixed threshold; source-to-binary lineage and clock error bounds remain unproven. |
| 2 | trojan | Complete source-to-binary lineage and native client clock error bounds are not independently proven. |
| 2 | vless | Complete source-to-binary lineage and native client clock error bounds are not independently proven. |
| 2 | anytls | Observed values fall below the fixed threshold; source-to-binary lineage and clock error bounds remain unproven. |
| 3 | trojan | Complete source-to-binary lineage and native client clock error bounds are not independently proven. |
| 3 | vless | Observed values fall below the fixed threshold; source-to-binary lineage and clock error bounds remain unproven. |
| 3 | anytls | Observed values fall below the fixed threshold; source-to-binary lineage and clock error bounds remain unproven. |


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 18/18/18 | FAIL | COMPLETE | REMOVED | 0 | 58 | 2026/11/12 20:48:33 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## Continuation at 21:52 +08:00

- Preserved the existing dirty tree and baseline evidence; no Git commit/push/reset/branch change. File contents are now read directly via filesystem access as requested.
- Started the guarded existing-tree build of Prism, NativeTlsTest, ApplicationNativeTlsTest, StreamRelayCancellationTest and VmessCodecDeep. Build log is temporary under the existing unique evidence directory. No performance inference is made while compilation is pending.
- Four initial inherited-model audit agents were closed before completion after the model correction. Their replacements explicitly use gpt-6.1-terra / max, with at most four agents. No results from the interrupted agents are counted.
- Native TLS measurement now records TCP connect, verified TLS handshake, protocol setup, marker-to-first-verified-64-KiB and bounded 64-MiB completion windows (at most 1024 for the allowed 64-GiB payload). Window jitter is not request or recognition latency; one connection sample per case cannot prove p95/p99 tails. The same revised native binary and workload must be used on both sides.
- Shared-cost candidate: Connector ReadOperation/WriteOperation post before Transmission::Begin queues again. The initial post may be unnecessary for nonempty I/O because the underlying typed front door already enforces asynchronous initiation. Preserve empty-buffer, cancellation, associated-executor and scatter/exact-write behavior. No production change for this candidate yet.

## 22:01 correctness and shared architecture findings

Guarded existing-tree build completed with exit 0 for Prism, NativeTlsTest, ApplicationNativeTlsTest, StreamRelayCancellationTest and VmessCodecDeep. Executable SHA256 before the next correction: DA05CAD0EE478AD790D1B826423F90B4E8DC7C462ED24291CC8D4775CB9F006B. Current focused CTest: 19/22 passed, 1.31 s. All true TLS record/terminal/duplex and six application TLS cases pass. Two mixed TLS relay cases fail at inbound-relay-session; the ordinary VMess nonce test proves nonce-zero reuse and accepts its replay after 65,536 distinct records. Two other VMess boundary tests pass. No test input/assertion was relaxed.

The mixed relay regression is caused by unconditional strand wrapping, not a need to weaken ownership validation: Encrypted publishes the nested TLS strand while the Reliable leaf belongs to the worker strand. D004 now reuses the existing worker strand and wraps only ordinary executors. Rebuild started 22:04; correctness/performance pending. Resource preflight: available physical 36.66–36.75 GiB, commit headroom 45.43–45.51 GiB, queues zero, maximum observed disk latency 10.48 ms.

Native Go client and target rebuilt with trimpath and single-process compilation; SHA256 respectively A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88 and E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1. Statistics checks pass for paired CI, noncompletion of the full gate, timing/window sample counts, nearest-rank p95/p99, and rejection of mismatched TLS ciphers. No live comparison yet uses these revised clients.

| Audit | Static evidence | Shared implication / next regression |
|---|---|---|
| Socks5 | Include/Prism/Protocols/Socks5/ConnHandshake.hpp:202; Src/Prism/Protocols/Socks5/UdpAssoc.cpp:229; Src/Prism/Transport/RelaySession.cpp:203 | Post-greeting handshake deadline and serialized UDP request/response require real stalled-peer tests; executor/transfer eligibility must precede success publication. |
| Http1 | Src/Prism/Protocols/Http1/Forward/Request/State.cpp:93; Src/Prism/Protocols/Http1/Forward/Request/Source.cpp:69; Src/Prism/Runtime/Recognition/MixedTrialMode.cpp:297 | Header plus body buffering may deadlock Expect:100-continue; shared recognition must consume bytes before the same-completion EOF. |
| Anytls | Src/Prism/Composition/Recognition/LayeredCandidateFactory.cpp:57; Src/Prism/Composition/Recognition/LayeredCandidateFactory.cpp:230; Src/Prism/Protocols/Anytls/Detail/Session/Writer.hpp:249 | Authenticated evidence and generation lease must survive dispatch; queue admission failure must not report accepted bytes. FIN/queue fairness need reference semantic tests. |
| Shadowtls | Src/Prism/Protocols/Shadowtls/Detail/CarrierWire.hpp:71; Src/Prism/Protocols/Shadowtls/Detail/RecordProtector.hpp:224; Src/Prism/Protocols/Shadowtls/Detail/Conn.hpp:391 | Record payload/wire limits disagree at 16381–16384 payload bytes; terminal failures are not sticky; shared record/lifetime contracts need explicit validation. |
| Vless | Src/Prism/Protocols/Vless/Xudp.cpp:1235; Include/Prism/Protocols/Vless/Dgram.hpp:236; Src/Prism/Runtime/Recognition/MixedTrialMode.cpp:182 | Complete framed bytes plus EOF and fragmented recognition are cross-protocol risks; UDP-disable semantics require a concrete configuration test. |

All five audits are static only; paths are repository-relative. No interop/performance pass follows from audit completion.

Additional readonly audits confirm shared concerns in recognition and the QUIC protocol family; these remain untested findings:

- Recognition: Src/Prism/Runtime/Recognition/ProbeBuffer.cpp:96 and Src/Prism/Runtime/Recognition/MixedTrialMode.cpp:304 reject a final complete prefix plus EOF before inspecting it. ProbeBuffer.cpp:150 repeatedly initializes unused short-read window capacity. MixedTrialMode.cpp:250 can advance HTTP one byte per read, multiplying scans and control-race allocations. Src/Prism/Runtime/Session/Recognition/Admission.cpp:471 does not pass the remaining recognition deadline to Accept.
- Hysteria2: Src/Prism/Protocols/Hysteria2/StreamSession.cpp:71 returns NeedMore for a zero-length address while StreamSession.cpp:230 keeps appending; admission can retain an unauthenticated stream that HTTP/3 also reads. Src/Prism/Protocols/Hysteria2/Datagram/Detail/SessionState.hpp:138 emits cancellation from the root despite association worker ownership. Datagram/Association.cpp:302 borrows a mutable destination across sends.
- TUIC: Src/Prism/Protocols/Tuic/DatagramSession.cpp:1003 reads the association map from reply workers while the root mutates it. DatagramSession.cpp:629 and :1036 leave queued reply counts after a writer failure, blocking retirement. Src/Prism/Protocols/Tuic/Control.cpp:170 does not route stream Packet commands to the datagram session. Per-frame authentication/Connect deadlines and worker-wide byte budgets need regressions.

D004 rebuilt successfully and focused TLS/application/mixed-relay/Connector CTest is GREEN, 30/30 in 1.69 s. Current Prism SHA256 7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F. VMess nonce RED remains independent and unresolved. The next comparison uses available official Mihomo Meta v1.19.32 / windows amd64 / go1.26.8 / with_gvisor, SHA256 04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314. The old reference hash differs, so old absolute rates will not be used to attribute a gain to D004.

# G4 native TLS comparison: 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 3DA0775D3ECCD1E7A0348C721331EB694B2AA34936235AEE1E00A5C4D1BA6095</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 147.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 E17AEB85A2AED4B112444B940863EE1730E30DDAA66711A899DEDB21B25871D9</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 148.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 5C1CE00B91C0BA4386C0DF165D7D3619FECF4F0AB196CD191A26BD72CDAA8580</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 149.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T14:13:23.3326410+00:00",
  "rounds": 5,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": null,
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 4864,
  "hashesBefore": {
    "prism": "7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F",
    "mihomo": "04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314",
    "tlsClient": "A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88",
    "target": "E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1",
    "tlsClientSource": "BC31142991BF1E55AE733F584B7880B97F0EB70B1CA742465C0A832FE69320D0",
    "targetSource": "F5B43D9BF49850C642109A6120562870B601E4E7E5D762B7018FD7B1BBED7D30",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "0C1415641355949BD44E644DA3E73053C15B444B54331733FD63E7BD442B002E"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "810F13A2EB9F3516F377885431F1F78C9E1398952158ABF299328F5E2514836D",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": false,
  "pinAffinity": true,
  "affinityAssignment": {
    "proxy": 0,
    "target": 2,
    "client": 4
  },
  "workload": "single stream, 8589934592 verified download bytes per case",
  "payloadBytes": 8589934592,
  "sampleIntervalMs": 100,
  "publicSampleLimit": 32,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 94D92A781779BF90BCACA45C53470C7FC2470FD6286DC56B4FDFA5C0F4782E24</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 152.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 785E120DA3BD23F19BE0840239795BA7C599C232A8C7F0BBFBEFE5886CFF6A0F</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 153.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 BDD72A5F92A7EBD940443F44BA911D9511803118615D2F1759655A02432FD01A</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 154.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "94D92A781779BF90BCACA45C53470C7FC2470FD6286DC56B4FDFA5C0F4782E24",
  "certificateSha256": "785E120DA3BD23F19BE0840239795BA7C599C232A8C7F0BBFBEFE5886CFF6A0F",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T14:13:23.3852419+00:00"
}
```

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 0FE3A4CB3BC92F244F11B77C4CAF9F04DE66E9D3B1C6064DC90FFAC7A4339A7B</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 155.
</details>

<details><summary>r1-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 8CA7D00D0493916974E40B178D0F3A4016EA6DCB272C5B02FE7CFC3761997D90</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 156.
</details>

<details><summary>r1-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>r1-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 1E01115BF7A9A69F4A87A570BC1B2EA2DB6DD02CA9745AF32017A1E35601A732</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 157.
</details>


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 0/30/0 | NOT_PROVEN | INCOMPLETE | REMOVED | 0 | 5 | 2026/11/12 22:13:40 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## 22:13 sampler aggregation failure

The first revised 8-GiB Trojan/Prism case launched target PID 11044, Prism PID 2192 and client PID 39192. Client and target exited 0, but Invoke-Case failed in its finally block while Measure-Object inspected privateBytes on ordered dictionaries. No comparison or paired gate exists for this attempt. The historical final counter says attemptedCases=0 because it counted returned records; one case actually ran. All directly owned processes were stopped/drained, scratch REMOVED, cleanupErrors empty. Raw client/target output remains protected in this report.

Fix: Get-Sample now returns a PSCustomObject, preserving JSON fields and making numeric properties visible to Measure-Object. A live-process smoke check verifies peak privateBytes aggregation. Attempted cases are counted before execution, saved records separately, and incomplete cases stop the run. No payload, security, count or threshold was reduced. Repeat exactly five rounds, eight GiB, three protocols, matched official reference and pinned P cores.

# G4 native TLS comparison: 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 BE122B39BCBEBA18441E13DD81A93EBC2ADF8C8C07FD11E7FF9A96D5A83F6E5E</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 164.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 E17AEB85A2AED4B112444B940863EE1730E30DDAA66711A899DEDB21B25871D9</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 148.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 5F263DB19966CFD745D4AB559C1052A0A9F98D2D4D9E4FD296BD467F9843F1B0</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 165.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T14:16:21.1909329+00:00",
  "rounds": 5,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": null,
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 38444,
  "hashesBefore": {
    "prism": "7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F",
    "mihomo": "04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314",
    "tlsClient": "A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88",
    "target": "E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1",
    "tlsClientSource": "BC31142991BF1E55AE733F584B7880B97F0EB70B1CA742465C0A832FE69320D0",
    "targetSource": "F5B43D9BF49850C642109A6120562870B601E4E7E5D762B7018FD7B1BBED7D30",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "EA9D27F306DC2AC72379E790B39F82734E114E9BABABC65618C1D8764D013A17"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "810F13A2EB9F3516F377885431F1F78C9E1398952158ABF299328F5E2514836D",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": false,
  "pinAffinity": true,
  "affinityAssignment": {
    "target": 2,
    "proxy": 0,
    "client": 4
  },
  "workload": "single stream, 8589934592 verified download bytes per case",
  "payloadBytes": 8589934592,
  "sampleIntervalMs": 100,
  "publicSampleLimit": 32,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 041B152535A5A09BBBEE353694F8A78B161404DB92245E4D07C1B8506A81B24D</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 167.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 CA4462B77989DAB49D125DC1A9ADF78732C162B22E597586DDCB46CA77A1A658</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 168.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 CCEF17AE8A9B56C8B212D65981F90DA003DE74FDF09504498A73FD78D386278B</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 169.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "041B152535A5A09BBBEE353694F8A78B161404DB92245E4D07C1B8506A81B24D",
  "certificateSha256": "CA4462B77989DAB49D125DC1A9ADF78732C162B22E597586DDCB46CA77A1A658",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T14:16:21.2585009+00:00"
}
```

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 F121737B65CB24AC1FF9FF59D1241C576201DF1A385A588DDCA5A454A943FC39</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 170.
</details>

<details><summary>r1-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 0E289DBE070CBE6E09277C6E59DDD3319037BAC9F2429C0C3DE6D5DEEB0A2734</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 171.
</details>

<details><summary>r1-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>r1-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 60FDFB97D20ED8466EEC58FDD2660430F9856C554E476A34003DF585215EB332</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 172.
</details>


## r1-trojan-prism measurement（统计摘要）

- 轮次 1，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 661.01 MiB/s；采样 32；窗口 12.37 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-trojan-mihomo measurement（统计摘要）

- 轮次 1，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,069.83 MiB/s；采样 32；窗口 7.62 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-vless-prism measurement（统计摘要）

- 轮次 1，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 688.44 MiB/s；采样 32；窗口 11.82 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-vless-mihomo measurement（统计摘要）

- 轮次 1，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,044.04 MiB/s；采样 32；窗口 7.79 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-anytls-prism measurement（统计摘要）

- 轮次 1，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 507.61 MiB/s；采样 32；窗口 16.14 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-anytls-mihomo measurement（统计摘要）

- 轮次 1，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,062.99 MiB/s；采样 32；窗口 7.67 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-trojan-mihomo measurement（统计摘要）

- 轮次 2，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,253.70 MiB/s；采样 32；窗口 6.54 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-trojan-prism measurement（统计摘要）

- 轮次 2，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 680.64 MiB/s；采样 32；窗口 12.00 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-vless-mihomo measurement（统计摘要）

- 轮次 2，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,076.29 MiB/s；采样 32；窗口 7.53 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-vless-prism measurement（统计摘要）

- 轮次 2，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 684.58 MiB/s；采样 32；窗口 11.89 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-anytls-mihomo measurement（统计摘要）

- 轮次 2，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,031.08 MiB/s；采样 32；窗口 7.87 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-anytls-prism measurement（统计摘要）

- 轮次 2，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 512.95 MiB/s；采样 32；窗口 15.88 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-trojan-prism measurement（统计摘要）

- 轮次 3，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 697.10 MiB/s；采样 32；窗口 11.71 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-trojan-mihomo measurement（统计摘要）

- 轮次 3，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 971.57 MiB/s；采样 32；窗口 8.43 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-vless-prism measurement（统计摘要）

- 轮次 3，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 699.66 MiB/s；采样 32；窗口 11.70 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-vless-mihomo measurement（统计摘要）

- 轮次 3，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,053.51 MiB/s；采样 32；窗口 7.77 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-anytls-prism measurement（统计摘要）

- 轮次 3，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 493.96 MiB/s；采样 32；窗口 16.59 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-anytls-mihomo measurement（统计摘要）

- 轮次 3，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 969.59 MiB/s；采样 32；窗口 8.42 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-trojan-mihomo measurement（统计摘要）

- 轮次 4，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,098.08 MiB/s；采样 32；窗口 7.40 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-trojan-prism measurement（统计摘要）

- 轮次 4，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 705.29 MiB/s；采样 32；窗口 11.57 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-vless-mihomo measurement（统计摘要）

- 轮次 4，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,150.99 MiB/s；采样 32；窗口 7.13 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-vless-prism measurement（统计摘要）

- 轮次 4，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 720.14 MiB/s；采样 32；窗口 11.29 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-anytls-mihomo measurement（统计摘要）

- 轮次 4，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 954.54 MiB/s；采样 32；窗口 8.51 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-anytls-prism measurement（统计摘要）

- 轮次 4，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 480.41 MiB/s；采样 32；窗口 17.00 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-trojan-prism measurement（统计摘要）

- 轮次 5，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 707.46 MiB/s；采样 32；窗口 11.56 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-trojan-mihomo measurement（统计摘要）

- 轮次 5，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,045.20 MiB/s；采样 32；窗口 7.78 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-vless-prism measurement（统计摘要）

- 轮次 5，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 673.28 MiB/s；采样 32；窗口 12.07 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-vless-mihomo measurement（统计摘要）

- 轮次 5，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,274.03 MiB/s；采样 32；窗口 6.33 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-anytls-prism measurement（统计摘要）

- 轮次 5，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 469.85 MiB/s；采样 32；窗口 17.34 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-anytls-mihomo measurement（统计摘要）

- 轮次 5，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,100.51 MiB/s；采样 32；窗口 7.42 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## All round comparisons（汇总表）

| 轮次 | 协议 | Prism MiB/s | mihomo MiB/s | 比率 | 数值门槛 | 相对门槛 | 总门槛 |
|---:|---|---:|---:|---:|---|---|---|
| 1 | trojan | 661.01 | 1,069.83 | 61.79% | FAIL | FAIL | FAIL |
| 1 | vless | 688.44 | 1,044.04 | 65.94% | FAIL | FAIL | FAIL |
| 1 | anytls | 507.61 | 1,062.99 | 47.75% | FAIL | FAIL | FAIL |
| 2 | trojan | 680.64 | 1,253.70 | 54.29% | FAIL | FAIL | FAIL |
| 2 | vless | 684.58 | 1,076.29 | 63.61% | FAIL | FAIL | FAIL |
| 2 | anytls | 512.95 | 1,031.08 | 49.75% | FAIL | FAIL | FAIL |
| 3 | trojan | 697.10 | 971.57 | 71.75% | FAIL | FAIL | FAIL |
| 3 | vless | 699.66 | 1,053.51 | 66.41% | FAIL | FAIL | FAIL |
| 3 | anytls | 493.96 | 969.59 | 50.95% | FAIL | FAIL | FAIL |
| 4 | trojan | 705.29 | 1,098.08 | 64.23% | FAIL | FAIL | FAIL |
| 4 | vless | 720.14 | 1,150.99 | 62.57% | FAIL | FAIL | FAIL |
| 4 | anytls | 480.41 | 954.54 | 50.33% | FAIL | FAIL | FAIL |
| 5 | trojan | 707.46 | 1,045.20 | 67.69% | FAIL | FAIL | FAIL |
| 5 | vless | 673.28 | 1,274.03 | 52.85% | FAIL | FAIL | FAIL |
| 5 | anytls | 469.85 | 1,100.51 | 42.69% | FAIL | FAIL | FAIL |

| 轮次 | 协议 | 判定理由 |
|---:|---|---|
| 1 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 1 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 1 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 30/30/30 | FAIL | COMPLETE | REMOVED | 0 | 94 | 2026/11/12 22:23:42 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## Stable current-code TLS baseline, five rounds × eight GiB

Run 22:16–22:23 +08:00: 30 attempted, 30 saved, 30 COMPLETE; inputStateStable=true; scratch REMOVED and cleanupErrors empty. The full per-round raw outputs and 15 pairs are above. Same official mihomo binary, native binaries, one worker, TLS/certificate per paired run, and distinct physical P-core assignments. This is the baseline for the next shared experiment.

| Protocol | Prism mean MiB/s | mihomo mean MiB/s | Throughput CV Prism / reference | Paired 95% ratio CI | CPU seconds/GiB Prism / reference | Gate |
|---|---:|---:|---|---|---|---|
| trojan | 690.30 | 1087.68 | 2.82% / 9.56% | 55.86%–72.57% | 1.353 / 0.689 | FAIL |
| vless | 693.22 | 1119.77 | 2.56% / 8.56% | 55.28%–69.68% | 1.346 / 0.689 | FAIL |
| anytls | 492.96 | 1023.74 | 3.67% / 6.02% | 44.07%–52.70% | 1.857 / 0.812 | FAIL |

Prism throughput CV is below 4%, while reference CV exceeds 5% for all three protocols. Every pair is below reference. No performance pass is possible; uncertainty in the reference is retained. Connection timing has only five samples per side and does not establish tail latency. Next: one diagnostic native stack sample before changing shared scheduling or ownership.

# G4 native TLS comparison: 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 8EF0D938246724A9AE3BA55D00E433E48ACC2E4AB7E6956F732EE7CA623A3429</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 395.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 468EAA94AEF5499DCAAAE58B5058252C118EC7CA4880BB005BE995BCE2E05E5D</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 396.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 7E087EDA09BE6BF50F95265A467BD1D827AD97F5025A4F686FF3340257C7A34D</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 397.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T14:25:33.7572031+00:00",
  "rounds": 1,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": null,
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 33236,
  "hashesBefore": {
    "prism": "7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F",
    "mihomo": "04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314",
    "tlsClient": "A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88",
    "target": "E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1",
    "tlsClientSource": "BC31142991BF1E55AE733F584B7880B97F0EB70B1CA742465C0A832FE69320D0",
    "targetSource": "F5B43D9BF49850C642109A6120562870B601E4E7E5D762B7018FD7B1BBED7D30",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "EA9D27F306DC2AC72379E790B39F82734E114E9BABABC65618C1D8764D013A17",
    "profileSampler": "2C9A9D96F9FA2D171912CA31364EB84A4EBE5DC2C515D5BB7B62492CEC6B93F9"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "810F13A2EB9F3516F377885431F1F78C9E1398952158ABF299328F5E2514836D",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": true,
  "pinAffinity": true,
  "affinityAssignment": {
    "target": 2,
    "proxy": 0,
    "client": 4
  },
  "workload": "single stream, 8589934592 verified download bytes per case",
  "payloadBytes": 8589934592,
  "sampleIntervalMs": 100,
  "publicSampleLimit": 32,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 54F7B83B9A1AE5251B8EC68DE560DCADF37EA62CCFE1121858B347D201DA1F9A</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 399.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 AAD97047E0BC57C10326C9B54E1C7AA6C89934A2EB74C72D8C9ADDDF4BAA1180</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 400.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 BFCE57D6E5CF651D0D7BDE6BCFFF8E638F0588CAF25D4F0D078856AE5DDACA0D</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 401.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "54F7B83B9A1AE5251B8EC68DE560DCADF37EA62CCFE1121858B347D201DA1F9A",
  "certificateSha256": "AAD97047E0BC57C10326C9B54E1C7AA6C89934A2EB74C72D8C9ADDDF4BAA1180",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T14:25:33.8032597+00:00"
}
```

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 F13C01037E3B44E39F6BE0378DF7C12D57EFFA69C55449BB996C07D9FAB64214</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 402.
</details>

<details><summary>r1-trojan-prism profiler stdout exact; DPAPI CurrentUser; SHA-256 973B437B2825C225DF06402DB9CCE93C75FBD47918B51DE8D60F0A8FB3198C01</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 403.
</details>

<details><summary>r1-trojan-prism profiler stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>r1-trojan-prism profiler command and controlled environment exact; DPAPI CurrentUser; SHA-256 4DA7E32E537A093D778427F1419917133E706A4FF383D5A9D9F0D0244B3E9D04</summary>

Raw bytes: [Native TLS evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 404.
</details>


## r1-trojan-prism measurement（统计摘要）

- 轮次 1，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 635.29 MiB/s；采样 32；窗口 12.84 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-trojan-mihomo measurement（统计摘要）

- 轮次 1，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 996.59 MiB/s；采样 32；窗口 8.19 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## All round comparisons（汇总表）

| 轮次 | 协议 | Prism MiB/s | mihomo MiB/s | 比率 | 数值门槛 | 相对门槛 | 总门槛 |
|---:|---|---:|---:|---:|---|---|---|
| 1 | trojan | 0.00 | 0.00 | 0.00% | NOT_PROVEN | NOT_PROVEN | NOT_PROVEN |

| 轮次 | 协议 | 判定理由 |
|---:|---|---|
| 1 | trojan | Stack-profiling mode; traced rates are diagnostic and do not form a gate. |


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 2/2/2 | NOT_PROVEN | COMPLETE | REMOVED | 0 | 11 | 2026/11/12 22:26:07 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## H12 shared scheduling experiment

Diagnostic Trojan profile COMPLETE, two native cases, scratch REMOVED, cleanupErrors empty. 1920 samples / 1912 eligible / 23 main-image samples; traced Prism 635.29 MiB/s is diagnostic only. Names included executor copy/move, Connector write composition and scheduling, with nearest-symbol fallback for most main-image observations. Sampling coverage is insufficient for a CPU self-time ranking; raw analysis is protected above.

H12 changes nonempty Connector initiation from post to dispatch and preserves empty-buffer post, typed I/O initiation, scatter reads and full exact writes. It also corrects the TLS public executor documentation. This is a single scheduling variable; no ownership/queue/crypto change. Clang-format checks pass. Current executable and exact header before-bytes are checkpointed under the existing unique evidence/Continuation directory. Production/contract build started 22:32 +08:00; correctness and repeated native performance pending. Four Terra/max readonly agents now cover Trojan, Http3, Ech and Trusttunnel and will be reused for related audits.

## Remaining protocol audits, first reused wave

The same four Terra/max agents completed Trojan, Http3, Ech and Trusttunnel, then continued with Common helpers, Gun, Native and ProviderLifecycle; no agent edits/builds/tests/benchmarks. These findings are static and require dedicated regressions.

| Owner | Current source evidence | Shared issue to validate |
|---|---|---|
| Trojan | Include/Prism/Protocols/Trojan/Conn.hpp:277; Include/Prism/Protocols/Common/Datagram/Relay/Pump.hpp:246; Src/Prism/Runtime/Session/Recognition/Admission.cpp:471 | Handshake deadline handoff, repeated prefix movement, UDP resolver HOL and EOF stopping reverse replies. |
| Http3 | Src/Prism/Protocols/Http3/NativeServer.cpp:643; Src/Prism/Protocols/Http3/Detail/BoundedEventQueue.hpp:52; Src/Prism/Protocols/Quic/Native/Stream/Connection.cpp:136 | Pre-auth raw stream double-reader path independently confirmed; connection queue overflow and shared write permit can couple streams. |
| Ech | Src/Prism/Runtime/Recognition/CandidateSelection.cpp:62; Src/Prism/Runtime/Recognition/Tls.cpp:348; Src/Prism/Runtime/Recognition/Tls.cpp:342 | Outer-SNI routing before decrypt, truncated final extension recognition and quadratic extension deduplication; repeated ClientHello parsing/copying. |
| Trusttunnel | Src/Prism/Protocols/Trusttunnel/Http2/Accept.cpp:664; Src/Prism/Protocols/Trusttunnel/Http2/Transport.cpp:74; Src/Prism/Protocols/Http2/StreamController.cpp:110 | Single CONNECT delivery, credit returned before consumer drain, queue-full close, small-window write deadlock and missing close wakeup. |

The repository Go TrustTunnel client exercises generic H2 CONNECT and a small echo; it is not an official-client interoperability proof. ECH rotation, per-stream cancellation, multi-stream fairness and partial progress remain pending. No static audit changes a protocol to correctness-pass or perf-pass.

## H12 build and expanded correctness checkpoint

H12 production and eight contract executables built successfully. Current CTest selection is derived from registered command executables, not historical counts: 137 cases, 136 passed / one failed, 7.39 s. The original TLS/application/Connector cases remain GREEN; expanded transfer, half-close, cancellation, associated-executor and scatter cases pass. Failure: CarrierActivityReceipt.WaitReturnedOnlyWaitsForCompletedOperationsToRetire, Test/Prism/Transport/Decorators/WaitReturnedTest.cpp:35.

The fixture marked its guard returned, destroyed it, then required non-idle state. Unchanged Src/Prism/Transport/IoActivity.cpp:324 uses dispatch, so guard destruction may already retire the operation in the owner domain. The non-idle assertion now occurs after Returned() but before guard destruction; all original inputs and assertions remain, followed by WaitReturned and idle assertions. This removes an unsupported scheduling assumption without changing production retirement. Rebuild and full 137-case rerun pending.

To preserve the report budget, 607 DPAPI blocks were copied without decrypting into 419 SHA-addressed records in [NativeTlsRawEvidence.jsonl](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl). Duplicate plaintext fingerprints share one protected record. Exact original native/configuration/log bytes remain available with Windows CurrentUser DPAPI; public round records and confidence summaries remain in this Markdown. Report shrank from 3558815 to 1912285 bytes, archive 1347873 bytes. No measured round or native output was excluded.

## H12 correctness GREEN

After rebuilding the fixture, one complete run passed all 137 currently registered cases in 8.45 s, across NativeTlsTest, ApplicationNativeTlsTest, StreamRelayCancellationTest, ConnectorTest, TransmissionHandlerTest, PrismTransmissionTest, TransmissionLayerTest and EncryptedDecoratorTest. Production SHA256 is 2A9453B0FF6541344BE5B1C228BA631E3AE70D18BC1AEA2315B3F97A590D2C76. This is focused correctness only; independent VMess nonce RED and broader protocol gates remain unresolved.

Next performance run repeats the unchanged native clients/target, official reference SHA 04F8D7FC..., five paired rounds, eight GiB, 100 ms samples and proxy/target/client LP 0/2/4. All retained audit agents must be idle, with no build or audit work during the window. H12 remains pending keep/revert until the measured result.

# G4 native TLS comparison: 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 0B81ABDAF313AD94BB6C3B86047DC8CF4C8F2FE1864FF1B5B258441B1FCEFCB1</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 420.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 E17AEB85A2AED4B112444B940863EE1730E30DDAA66711A899DEDB21B25871D9</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 148.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 1C9F154F23570588B53171E5441BA78963189224B35271727486BEF43500A26B</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 421.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T14:52:10.7342343+00:00",
  "rounds": 5,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": null,
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 36272,
  "hashesBefore": {
    "prism": "2A9453B0FF6541344BE5B1C228BA631E3AE70D18BC1AEA2315B3F97A590D2C76",
    "mihomo": "04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314",
    "tlsClient": "A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88",
    "target": "E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1",
    "tlsClientSource": "BC31142991BF1E55AE733F584B7880B97F0EB70B1CA742465C0A832FE69320D0",
    "targetSource": "F5B43D9BF49850C642109A6120562870B601E4E7E5D762B7018FD7B1BBED7D30",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "EA9D27F306DC2AC72379E790B39F82734E114E9BABABC65618C1D8764D013A17"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "3BD4DECA491FE5C486CAA626385A2267103B6E527AA51D092601B0DADF1405F4",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": false,
  "pinAffinity": true,
  "affinityAssignment": {
    "proxy": 0,
    "target": 2,
    "client": 4
  },
  "workload": "single stream, 8589934592 verified download bytes per case",
  "payloadBytes": 8589934592,
  "sampleIntervalMs": 100,
  "publicSampleLimit": 32,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 0A2EF2B2E3B0FE58B80C7C3241C09CB6DB365D0A49AC3D1B347437E431C0E8BF</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 424.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 F5CC9CB1810BA3394837FBBC0C78E70FE47986C0121F7C0C4F0D14965E57349E</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 425.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 3BAD76531714451C8A6F8BB1F6EA048355B7E280744D17E90836F01E1CE9B7BC</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 426.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "0A2EF2B2E3B0FE58B80C7C3241C09CB6DB365D0A49AC3D1B347437E431C0E8BF",
  "certificateSha256": "F5CC9CB1810BA3394837FBBC0C78E70FE47986C0121F7C0C4F0D14965E57349E",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T14:52:10.7860194+00:00"
}
```

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 24A68B1BE1C5BE3A5DD085B090205E240583D8C3A9B1BFAA23DBD6D6578A45CD</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 427.
</details>

<details><summary>r1-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 9B1927C1C5848080172787FA026EE17F89DD22174E1A4DE3B461B0F4170857CA</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 428.
</details>

<details><summary>r1-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 4.
</details>

<details><summary>r1-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 BAE54B9F6E5240CE0D813A4D4A9A9B003F44F967ED1797CC5573F769F9198489</summary>

Raw bytes: [protected evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/NativeTlsRawEvidence.jsonl), record 429.
</details>


## r1-trojan-prism measurement（统计摘要）

- 轮次 1，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 639.36 MiB/s；采样 32；窗口 12.79 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-trojan-mihomo measurement（统计摘要）

- 轮次 1，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,211.23 MiB/s；采样 32；窗口 6.81 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-vless-prism measurement（统计摘要）

- 轮次 1，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 747.20 MiB/s；采样 32；窗口 10.92 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-vless-mihomo measurement（统计摘要）

- 轮次 1，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,221.61 MiB/s；采样 32；窗口 6.68 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-anytls-prism measurement（统计摘要）

- 轮次 1，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 462.28 MiB/s；采样 32；窗口 17.78 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r1-anytls-mihomo measurement（统计摘要）

- 轮次 1，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,101.62 MiB/s；采样 32；窗口 7.38 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-trojan-mihomo measurement（统计摘要）

- 轮次 2，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,247.22 MiB/s；采样 32；窗口 6.49 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-trojan-prism measurement（统计摘要）

- 轮次 2，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 737.97 MiB/s；采样 32；窗口 11.11 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-vless-mihomo measurement（统计摘要）

- 轮次 2，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,369.96 MiB/s；采样 32；窗口 5.96 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-vless-prism measurement（统计摘要）

- 轮次 2，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 745.11 MiB/s；采样 32；窗口 10.99 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-anytls-mihomo measurement（统计摘要）

- 轮次 2，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,212.87 MiB/s；采样 32；窗口 6.76 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r2-anytls-prism measurement（统计摘要）

- 轮次 2，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 516.73 MiB/s；采样 32；窗口 15.83 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-trojan-prism measurement（统计摘要）

- 轮次 3，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 720.75 MiB/s；采样 32；窗口 11.38 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-trojan-mihomo measurement（统计摘要）

- 轮次 3，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,310.26 MiB/s；采样 32；窗口 6.29 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-vless-prism measurement（统计摘要）

- 轮次 3，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 763.76 MiB/s；采样 32；窗口 10.72 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-vless-mihomo measurement（统计摘要）

- 轮次 3，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,296.37 MiB/s；采样 32；窗口 6.34 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-anytls-prism measurement（统计摘要）

- 轮次 3，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 510.47 MiB/s；采样 32；窗口 16.06 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r3-anytls-mihomo measurement（统计摘要）

- 轮次 3，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,122.37 MiB/s；采样 32；窗口 7.24 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-trojan-mihomo measurement（统计摘要）

- 轮次 4，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,227.97 MiB/s；采样 32；窗口 6.67 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-trojan-prism measurement（统计摘要）

- 轮次 4，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 731.17 MiB/s；采样 32；窗口 11.14 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-vless-mihomo measurement（统计摘要）

- 轮次 4，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,260.86 MiB/s；采样 32；窗口 6.41 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-vless-prism measurement（统计摘要）

- 轮次 4，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 753.07 MiB/s；采样 32；窗口 10.85 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-anytls-mihomo measurement（统计摘要）

- 轮次 4，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,138.86 MiB/s；采样 32；窗口 7.21 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r4-anytls-prism measurement（统计摘要）

- 轮次 4，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 543.88 MiB/s；采样 32；窗口 15.07 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-trojan-prism measurement（统计摘要）

- 轮次 5，协议 trojan，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 698.21 MiB/s；采样 32；窗口 11.69 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-trojan-mihomo measurement（统计摘要）

- 轮次 5，协议 trojan，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,228.53 MiB/s；采样 32；窗口 6.61 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-vless-prism measurement（统计摘要）

- 轮次 5，协议 vless，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 750.03 MiB/s；采样 32；窗口 10.85 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-vless-mihomo measurement（统计摘要）

- 轮次 5，协议 vless，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 1,332.03 MiB/s；采样 32；窗口 6.12 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-anytls-prism measurement（统计摘要）

- 轮次 5，协议 anytls，形态 prism，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 499.30 MiB/s；采样 32；窗口 16.42 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## r5-anytls-mihomo measurement（统计摘要）

- 轮次 5，协议 anytls，形态 mihomo，状态 COMPLETE，TLS TLS 1.3/TLS_AES_128_GCM_SHA256
- 速率 946.20 MiB/s；采样 32；窗口 8.57 s
- 逐样本遥测（server/client/target 的 pid、qpc、cpuSeconds、privateBytes、workingSetBytes、affinity）见归档全文。


## All round comparisons（汇总表）

| 轮次 | 协议 | Prism MiB/s | mihomo MiB/s | 比率 | 数值门槛 | 相对门槛 | 总门槛 |
|---:|---|---:|---:|---:|---|---|---|
| 1 | trojan | 639.36 | 1,211.23 | 52.79% | FAIL | FAIL | FAIL |
| 1 | vless | 747.20 | 1,221.61 | 61.16% | FAIL | FAIL | FAIL |
| 1 | anytls | 462.28 | 1,101.62 | 41.96% | FAIL | FAIL | FAIL |
| 2 | trojan | 737.97 | 1,247.22 | 59.17% | FAIL | FAIL | FAIL |
| 2 | vless | 745.11 | 1,369.96 | 54.39% | FAIL | FAIL | FAIL |
| 2 | anytls | 516.73 | 1,212.87 | 42.60% | FAIL | FAIL | FAIL |
| 3 | trojan | 720.75 | 1,310.26 | 55.01% | FAIL | FAIL | FAIL |
| 3 | vless | 763.76 | 1,296.37 | 58.92% | FAIL | FAIL | FAIL |
| 3 | anytls | 510.47 | 1,122.37 | 45.48% | FAIL | FAIL | FAIL |
| 4 | trojan | 731.17 | 1,227.97 | 59.54% | FAIL | FAIL | FAIL |
| 4 | vless | 753.07 | 1,260.86 | 59.73% | FAIL | FAIL | FAIL |
| 4 | anytls | 543.88 | 1,138.86 | 47.76% | FAIL | FAIL | FAIL |
| 5 | trojan | 698.21 | 1,228.53 | 56.83% | FAIL | FAIL | FAIL |
| 5 | vless | 750.03 | 1,332.03 | 56.31% | FAIL | FAIL | FAIL |
| 5 | anytls | 499.30 | 946.20 | 52.77% | FAIL | FAIL | FAIL |

| 轮次 | 协议 | 判定理由 |
|---:|---|---|
| 1 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 1 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 1 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 30/30/30 | FAIL | COMPLETE | REMOVED | 0 | 94 | 2026/11/12 23:00:30 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## H14 contract and measurement preparation

2026-11-12 23:25 +08. D006 removes the outer Connector coroutine for standard nonempty buffers while retaining the original post and typed ReadSome/WriteExact. Production SHA256 `C452C2825B7F0EF06A2A0958F888F2B69DB1CB5BE63FCBC2CDF46FBF75AC92E6`; Connector source SHA256 `51BC6C7992662198CBF250EF5534E624FAF0FB401FC82E14CC265B762F3A6AD0`. Guarded serial build completed exit 0; 138/138 current transport/TLS/application tests pass in 7.99 seconds, including the real-socket queued total-cancellation/carrier-lifetime/prefix regression. Full suite remains pending.

Native runner validation passed: six distinct permutations with each implementation twice in each position, original two-way ordering, exact candidate/frozen (1.1) and candidate/reference (0.55) CI mapping, unchanged input cases, TLS mismatch and incomplete cases rejected, byte-exact protected evidence and public JSON roundtrips. These synthetic checks validate tooling only. Evidence: unique evidence/Continuation/runner-validation.json. Runner SHA256 `FFE1CDBD6CF9060C99E2950279F21AD1A877373E4EA102E793DC855619B02624`. Temporary validation script/output were cleaned with the repository preview/apply helper; result JSON retained.

Static audit coverage now includes HttpCompression. Shared HTTP2 findings: unbounded aggregate CONTINUATION input (`Http2/Detail/ConnectionState.hpp:141`, `FrameProcessor.cpp:279`), unbounded decoded HPACK fields (`Hpack.cpp:259,412`), synchronous long-Huffman-code scanning (`HttpCompression/Huffman.cpp:103,137`), and QPACK allocations before output-budget checks (`Http3/Http3Codec.cpp:176,443`). These require bounded-input and scheduler-latency regressions; DATA throughput is not inferred.

Gun review confirms production TLS StreamTransport differs from the short h2c interop fixture. Static suspects are END_STREAM stopping the H2 reader (`Gun/GrpcEndpoint.cpp:767,1011`), full-block send-window waits (`Http2/StreamController.cpp:110`), receive credit before consumer reads (`Http2/FrameProcessor.cpp:203`, `Gun/GrpcEndpoint.cpp:874`), close not waking AwaitWritable (`Gun/GrpcEndpoint.cpp:553,580,776`), truncated/empty messages and same-stream trailers (`Gun/GrpcEndpoint.cpp:804,874,898`). Real reproduction remains pending.

ProviderLifecycle review identifies per-operation wrapper co_spawn/shared_ptr costs (`Common/BindingLifetime.hpp:181`) and O(N²) cumulative active-ticket copying (`ProviderLifecycle/ProviderBindingLifecycle.hpp:396`). Static lifecycle risks: cross-domain root-field access (`Common/Provider/Session/Retirement.hpp:184`), wrapper registration after lower retirement (`Common/BindingLifetime.cpp:359,438`), checking lower activity after wrapper receipt (`Common/BindingLifetime.cpp:255`), and delayed ticket trimming (`ProviderBindingLifecycle.hpp:335,396`). Concurrent Track overlap remains a conditional hypothesis, not a proven reachable race. No build, test or benchmark was performed by agents.

## H14 rejected before measurement; D007 A/A/reference diagnostic

2026-11-12 23:35 +08. Independent review found standard single-buffer deferred token returned incompatible operation types. The added real-socket deferred/empty/duplex regression reproduced a compile failure (exit 2). After moving empty selection inside concrete-handler initiation and retaining associated-executor work, ConnectorTest rebuilt successfully and all 14 registered Connector cases passed (0.39 seconds), including the three new real-socket regressions.

H14 is rejected at the architecture/contract gate. Its callback bridge needs extra owner/work management and an unproven cancellation handoff. Static review identified an allocator-reentrancy cancellation window and a similar existing typed-to-native window; neither was reproduced at runtime, and neither is labeled an observed H14-specific failure. No H14 throughput or CPU result exists. Original co_composed/post behavior was restored; D004, carrier semantics and meaningful regressions remain. Production binary is stale relative to the reverted source and will be rebuilt before representing it.

The next native run is explicitly A/A/reference: both Prism roles use the same frozen D004 executable (SHA256 7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F). Six balanced orders, three protocols, eight GiB per case, LP0/2/4 and one worker; fixed Mihomo/client/target/certificate in one invocation. Identical-binary role differences quantify measurement noise and cannot demonstrate optimization. Native script checks passed; all raw cases and failures stay in the sole report/evidence root. No agents, build, audits or source edits during measurement.

The temporary readonly file service and script are removed. Browser use is prohibited by the user; direct file tools only. Another 333 protected blocks were deduplicated into 231 additional records, giving 650 SHA-addressed records; every retained record was decrypted and its plaintext SHA checked successfully. No raw measurement was discarded. Report after this archive was 3,174,213 bytes.
# G4 native TLS comparison: 20261112-233529-5fc373e5524a47a9a0c145701e6e7039

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 0B81C37DC5D49D657BDDABBEC7C3D473871B045E595BD7BE73947C59079D3A8E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 1.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 77E6BFC7430C2782E4CE69F59AA96CD8F65BE0BCC69ED42EF947BE4681377C30</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 2.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 7085E33FAC333109C0BE408E43F99E36DF88D2FF0DC85A029B19A331DC0D7100</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 5.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T15:35:29.6994208+00:00",
  "rounds": 6,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": null,
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 30148,
  "hashesBefore": {
    "prism": "7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F",
    "mihomo": "04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314",
    "tlsClient": "A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88",
    "target": "E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1",
    "tlsClientSource": "BC31142991BF1E55AE733F584B7880B97F0EB70B1CA742465C0A832FE69320D0",
    "targetSource": "F5B43D9BF49850C642109A6120562870B601E4E7E5D762B7018FD7B1BBED7D30",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "FFE1CDBD6CF9060C99E2950279F21AD1A877373E4EA102E793DC855619B02624",
    "baseline": "7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "6FCA719ED8A9AC027A2EF3B52ACC3793FD0B6845DD5C6B0A41F862F3F84A870C",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": false,
  "pinAffinity": true,
  "affinityAssignment": {
    "client": 4,
    "proxy": 0,
    "target": 2
  },
  "workload": "single stream, 8589934592 verified download bytes per case",
  "payloadBytes": 8589934592,
  "sampleIntervalMs": 100,
  "publicSampleLimit": 32,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 9E987DCD8490B04DC4A1D1E54D9DFDE88AC01E2BEA1BA756FEDA881EF4331EC7</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 10.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 4CF7B3C01DD5F0AE1B7AB19452D86D3146A903D5A79C0A55CAB1DA9C9979F2D3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 11.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 D74322422A875B3799CDB1D6B6C5E1F8DA7A246D26783D71021E520EF3B4B2C0</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 12.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "9E987DCD8490B04DC4A1D1E54D9DFDE88AC01E2BEA1BA756FEDA881EF4331EC7",
  "certificateSha256": "4CF7B3C01DD5F0AE1B7AB19452D86D3146A903D5A79C0A55CAB1DA9C9979F2D3",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T15:35:29.7547476+00:00"
}
```

<details><summary>r1-trojan-baseline configuration exact; DPAPI CurrentUser; SHA-256 0FD2395FFF6B297518BE20E68E0326B5B5E8DD8CA24C80A4470F900CA7008692</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 13.
</details>

<details><summary>r1-trojan-baseline client stdout exact; DPAPI CurrentUser; SHA-256 81F1B220ADBD8296C000382BEAADC3792347699312FF647806B7620229BB968E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 14.
</details>

<details><summary>r1-trojan-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 15.
</details>

<details><summary>r1-trojan-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 AA506D9143AFE593727E800317346A4800A8151A9139123089DA262705E23F02</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 16.
</details>

## r1-trojan-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 24, SHA256 5F252656A00EDA5F73AB1DBBF16C757A87F9A0AD2947E3B924A6115C07E44C61.

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 AB586C0840787A67488532BF4A8D9B2539F5B2B9B62913B3711C71D95B08EF65</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 25.
</details>

<details><summary>r1-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 9E90048B81167C5F5CFB810F6C06BD0C3DCE14C5569A0A52D76D204DAAB0F8E1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 26.
</details>

<details><summary>r1-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 27.
</details>

<details><summary>r1-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 A39236EC7F71A4D75396228B0E457FE6DF1FFA304BF85A2A8182D1F8B3983CAE</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 28.
</details>

## r1-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 36, SHA256 6D5080A1FED013B0DF462FC1DF9DE2427C992727349FC00B89DB87BC05E92AA5.

<details><summary>r1-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 344BF8EA9B74D89DEDCFB48306A3033D759C8F21DED658086B22B6522A682DA2</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 37.
</details>

<details><summary>r1-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 5410B57143E1A7818DB53D42C1949FE83073853EA5E5663DE0E59D64F5214CF9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 38.
</details>

<details><summary>r1-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 39.
</details>

<details><summary>r1-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 B6C4288173FAA93114EE549D246660258C097BCFD1EAD0502EB713B7C8003DC0</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 40.
</details>

## r1-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 47, SHA256 30044D8DC70710D4D49B246536B7FC46DCD8B502C83C48FB8F291DA54A278D2E.

<details><summary>r1-vless-baseline configuration exact; DPAPI CurrentUser; SHA-256 ACFD98C36DB4DB07CF40B2E25FD4931D0C6D4391821905D63A729880503FE4AB</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 48.
</details>

<details><summary>r1-vless-baseline client stdout exact; DPAPI CurrentUser; SHA-256 50C8FDAC02C5A78E979236FCA35B773AB7C112BBBB92EC675A1CB2BAAC8A50EB</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 49.
</details>

<details><summary>r1-vless-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 50.
</details>

<details><summary>r1-vless-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 55F3FCD304680550389D9C99066F41CB49AFECCC5BD6C69E8677C56EE820D39E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 51.
</details>

## r1-vless-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 59, SHA256 9439EC5A9270F9D0C50A732B34D25B33D8B3438D0D416AFBF484F77E973EB417.

<details><summary>r1-vless-prism configuration exact; DPAPI CurrentUser; SHA-256 F316FF2DB3FB7ECB29289C9F4CABB343C71E5348BC7EC64F04425D62240D221F</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 60.
</details>

<details><summary>r1-vless-prism client stdout exact; DPAPI CurrentUser; SHA-256 E057677626F05C0437B2DD7EC6E804F87F57438C3216B7E1B73B3B1EF37856AB</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 61.
</details>

<details><summary>r1-vless-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 62.
</details>

<details><summary>r1-vless-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 D20D56D9A1E3C7303AE3074C7C2C61750E7800CA2EB4D3765C839F9357A5BBB1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 63.
</details>

## r1-vless-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 71, SHA256 145C2CD9A04AB1ADE688F16C5BC923B2D92B9622EA80EDB10E87E046447EC88F.

<details><summary>r1-vless-mihomo configuration exact; DPAPI CurrentUser; SHA-256 45B21D211AD3749CDC46158A698B5D1784D8FD2635D2349CAAE3DFA691B9046D</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 72.
</details>

<details><summary>r1-vless-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 EC8D21FAF4EB7DCE1F709F1CA009F86F77507411446696230351BDC3EB0A23D6</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 73.
</details>

<details><summary>r1-vless-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 74.
</details>

<details><summary>r1-vless-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 A3FD1EAFC3968A5E9BAD6D982BF562C898055FF4FC8A9459C25A59F1BCE39592</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 75.
</details>

## r1-vless-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 82, SHA256 44006A8FA4D835F518B327D5A01BB67AF0044BC311340969526B5AD1FC9C19F6.

<details><summary>r1-anytls-baseline configuration exact; DPAPI CurrentUser; SHA-256 51F768A959A04615C86AB822362132A64316E27BFEAEFB8927824226D8A63C34</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 83.
</details>

<details><summary>r1-anytls-baseline client stdout exact; DPAPI CurrentUser; SHA-256 C5283F8B939D750172B6CF7C9B7ED8CC558428C5D5D033600291DD67853F5845</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 84.
</details>

<details><summary>r1-anytls-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 85.
</details>

<details><summary>r1-anytls-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 C754035C47613D11BF460EF17774C4E7ED0E0CF2FC4B7ACA3F2D8E9934D1CFE7</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 86.
</details>

## r1-anytls-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 94, SHA256 61A34B676046D4BC36CE406D6C2C3530D86E491070DC2F33A1334315AE95C81F.

<details><summary>r1-anytls-prism configuration exact; DPAPI CurrentUser; SHA-256 40DF701B5DE13CCD7A0317F39D9D1485A3BEDD794DB5A3C88BCE47D3C158C53E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 95.
</details>

<details><summary>r1-anytls-prism client stdout exact; DPAPI CurrentUser; SHA-256 BA560B124BFCC1AEFF5B997CAAEE1E2F0F6A4BEA7CE58FC2E5FB66E92A4D2A16</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 96.
</details>

<details><summary>r1-anytls-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 97.
</details>

<details><summary>r1-anytls-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0B350209E59121D6EED269849938D560058C2219603FB50F532E6C8B9EA953BC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 98.
</details>

## r1-anytls-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 106, SHA256 A088123B6A70EC5C8741A12F6AD15B4DF9027832C4DB7CADB4AF0562DCA82E92.

<details><summary>r1-anytls-mihomo configuration exact; DPAPI CurrentUser; SHA-256 E4A9E9C6138829B0A84C288D55D90888428121D74C554FADCA7164CF9C5B1115</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 107.
</details>

<details><summary>r1-anytls-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 AD10BD4B35F1CB54B1C466F0E19F8A76BDCE752E957FBC30B0A0F4BB7CDDC82F</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 108.
</details>

<details><summary>r1-anytls-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 109.
</details>

<details><summary>r1-anytls-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 23C3ABBAEF0E3C344276AF5C7A9E222B400C7BDD965733326622E580E67B99E1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 110.
</details>

## r1-anytls-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 117, SHA256 A99CCD02585D4FD6B0FEC4923FB300B73DCCABD67071DE23E81A271EA8F0CE6B.

<details><summary>r2-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 63073B20ACA94DFFA9C6DD728CD58257C566CBCC0535D975C643B74AA4C1899F</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 118.
</details>

<details><summary>r2-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 97B73EFB91ACBF8FEA9A9779BEE271A0D25D36B615F8668E97BB3EFF1505F355</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 119.
</details>

<details><summary>r2-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 120.
</details>

<details><summary>r2-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 D29DF4D37739D9C8279B01B12F06B1CE73914002310807BD9492D9FE278E12A4</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 121.
</details>

## r2-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 128, SHA256 F7CC7C0979D259D944672C74DA3CE1E7DB257382BA953682D9ABF53447B35281.

<details><summary>r2-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 7C59003DFB0C93B7BD0B38FC7DCCBEAEF815723AB04071BBFF75FDAE15766B0C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 129.
</details>

<details><summary>r2-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 1FA5BEB750674505742569C4A150D5ED5B2530FE8D08BE8F07F46555915E834E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 130.
</details>

<details><summary>r2-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 131.
</details>

<details><summary>r2-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 B324463AC571E46287C2452FC4F0B8F18DCD7EFCB3A1569281145278B0D08B97</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 132.
</details>

## r2-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 140, SHA256 57C17F93A7370FFD28D584422B5EEBB01B172D06B0136B4EE189B5CD254E5A9D.

<details><summary>r2-trojan-baseline configuration exact; DPAPI CurrentUser; SHA-256 0A8171F954B69C1D185CBC06F2F4CE5D4576539F521B30125961EE1792F70EBF</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 141.
</details>

<details><summary>r2-trojan-baseline client stdout exact; DPAPI CurrentUser; SHA-256 4332C86E9F3EAA124D3169C92E25A3D29C4B6ADD7BEF224A92F2484A478A0DF3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 142.
</details>

<details><summary>r2-trojan-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 143.
</details>

<details><summary>r2-trojan-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 709601D573BC0C3328484961C61809FBF4865CFBF4CC9ABC6574A475AAF5C10D</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 144.
</details>

## r2-trojan-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 152, SHA256 7F440F36E6F46121E15628D5AAF93E6BF15B0749231E5C8BB55C0C61E727C5EF.

<details><summary>r2-vless-mihomo configuration exact; DPAPI CurrentUser; SHA-256 11742EDC01201E8DD2A0499A231CB937CF577515F473E9C6B4318758B261ACFD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 153.
</details>

<details><summary>r2-vless-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 ADB11BE7B644548DB3A2F810253B04A151682B2C5D881283786A51CAF76006D9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 154.
</details>

<details><summary>r2-vless-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 155.
</details>

<details><summary>r2-vless-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 E18ACCC47208F22E3583E35FAD6F25711EE9E5556A238D1745F311E4D30A00C0</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 156.
</details>

## r2-vless-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 163, SHA256 B80896C0A9DCD5CE02FE8C0B99577F5B186575DFFAEAA0CA765400268C76519B.

<details><summary>r2-vless-prism configuration exact; DPAPI CurrentUser; SHA-256 D6C9B454451BE19E1EA9983E1FF5EBEDFD59C81811DAC2ACEA4B2D72B9D6A0D2</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 164.
</details>

<details><summary>r2-vless-prism client stdout exact; DPAPI CurrentUser; SHA-256 D6B11E85AE95A74CA5086970E3DBF385C840A20ED96144E452239F7A472D9D95</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 165.
</details>

<details><summary>r2-vless-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 166.
</details>

<details><summary>r2-vless-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 F9EB1D98776FC11F93CAA2D8CBB3F7B8B3DE3CBC83249C27647C756495C9E783</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 167.
</details>

## r2-vless-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 175, SHA256 A0D543BC1ED19A33F56EC137B94C8D0382A9E29A314B5A0D2969C86064BB36A0.

<details><summary>r2-vless-baseline configuration exact; DPAPI CurrentUser; SHA-256 C677AA7CB5FF39B06F34532256DEEFDC3747EB565E5AF8063703971A5461A6A0</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 176.
</details>

<details><summary>r2-vless-baseline client stdout exact; DPAPI CurrentUser; SHA-256 E76FFB9A8BE3BEF1FD151DC68ACF41A797988726C6CF2B92D05D238593D057BE</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 177.
</details>

<details><summary>r2-vless-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 178.
</details>

<details><summary>r2-vless-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 1AB4E559FBEED452BA99EF078A1A034AFA007574660F44868FF5B95BFD4F8504</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 179.
</details>

## r2-vless-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 187, SHA256 9D3FB39177615AD1A20956843137D4CC791D42F73D886A76180CCF80D0A49582.

<details><summary>r2-anytls-mihomo configuration exact; DPAPI CurrentUser; SHA-256 55C6E8597B3789A51C43A28C5F20A4306F7FED75EFB5F9319C4ECEA1FEFB967C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 188.
</details>

<details><summary>r2-anytls-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 EDFC27CA2C517BDA2D4AB62C23338CCED55ECD3F7D5B1F10863BF3033F2A28A5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 189.
</details>

<details><summary>r2-anytls-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 190.
</details>

<details><summary>r2-anytls-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0D5F05169B7305E76F55C6C49A5BE8686D337931CEF5DA2A0F83007E22968919</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 191.
</details>

## r2-anytls-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 198, SHA256 FA281D496EC37692637533018AEEB54F6D407B89BFE7B10FF8094B1C76583028.

<details><summary>r2-anytls-prism configuration exact; DPAPI CurrentUser; SHA-256 881C1907D2CE500E77975E941A6AD79D8E35EB28F57E05CF0F205895680584CC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 199.
</details>

<details><summary>r2-anytls-prism client stdout exact; DPAPI CurrentUser; SHA-256 6293D84968EEB6F1DB2BA4425B52C3033D4E0E3BD8A4F58B55B20FF3D38D607F</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 200.
</details>

<details><summary>r2-anytls-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 201.
</details>

<details><summary>r2-anytls-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 60884D39035757B02B61D6BEC12C8A7FEC09FEEBC0EF8B65D3CE914023C0D3C1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 202.
</details>

## r2-anytls-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 210, SHA256 826DE4AE67DF9707ACDBB1D8D46928541E7094CEF756D48B90B53023E18AD55F.

<details><summary>r2-anytls-baseline configuration exact; DPAPI CurrentUser; SHA-256 B114B158F9E5557099CC0ED84829E5ACDB98B8EAE4E7C8BA6F487E9C54875581</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 211.
</details>

<details><summary>r2-anytls-baseline client stdout exact; DPAPI CurrentUser; SHA-256 7F8EE5B41E904314DCEC26F805D4E64C53CC4C9148A7BA3120B132491BC3E0A9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 212.
</details>

<details><summary>r2-anytls-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 213.
</details>

<details><summary>r2-anytls-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 5536D76B454A3D683F1E1A0F0DA8388C78BC71786D8B160477C626D7D27AE890</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 214.
</details>

## r2-anytls-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 222, SHA256 21E3CC0E8A32A0B16C1D45B4963259E71BD26BE85ED6258D9B3571847042EA31.

<details><summary>r3-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 02BB27036D16BCB8EA75959E5CC3CB50B4A50A74630F941EB51AC57B0ED311B3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 223.
</details>

<details><summary>r3-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 E6AD6016DE46F6EFED4BF47166631BDE15B76E401C2EE5545AA81E648AAA4AA5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 224.
</details>

<details><summary>r3-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 225.
</details>

<details><summary>r3-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 320EB99B8DD2272DBAFCB9FAE40951DDE6A921448023093939A459D16E72EE1B</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 226.
</details>

## r3-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 234, SHA256 B53CDB65B721A8DE23B1844C782F3BDFBB3DF985CAE4AA28BC68685E58EC6A41.

<details><summary>r3-trojan-baseline configuration exact; DPAPI CurrentUser; SHA-256 B938F396AC4ED4558DDD36A9D760E77239FD65C69C066F9B456DDBB59844FA0D</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 235.
</details>

<details><summary>r3-trojan-baseline client stdout exact; DPAPI CurrentUser; SHA-256 0EA053F36FD81D59F955B7E2853E14530BBE4906C7D04F9027F9EF41A1174935</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 236.
</details>

<details><summary>r3-trojan-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 237.
</details>

<details><summary>r3-trojan-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 2D294C4DC29BA0E3FFB3398C5D7BD54FDD6030B95190BEE4FC0DDEE904287172</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 238.
</details>

## r3-trojan-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 246, SHA256 E6CF5ED275898773B502313B22A9BB024B0F7B0F78B909BE1DC521F825D2DDB0.

<details><summary>r3-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 DCC5115B957DC1ACFF2F6D8482BF191FD9EDDAFB0A0B3699991072A29FE78012</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 247.
</details>

<details><summary>r3-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 058CD85DEF4048DBC0571EE06DE117433EBA9DF6431F79E6D3901EA49AAFA0A5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 248.
</details>

<details><summary>r3-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 249.
</details>

<details><summary>r3-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 334D9F9017FD086381192931C6E79E5AF3DDF0816A5745BD5F29FF9FB55C69F4</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 250.
</details>

## r3-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 257, SHA256 FBC42DEA697A351671AADE8656FFE1BF88BAE425BBAB7BC4AED878EE64EDC104.

<details><summary>r3-vless-prism configuration exact; DPAPI CurrentUser; SHA-256 39DD7635B45063CCA4E503CBD7209FC1FCC55C1D946DAB111B641E3CF8955ACC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 258.
</details>

<details><summary>r3-vless-prism client stdout exact; DPAPI CurrentUser; SHA-256 F03DFA135CFFE3DB80B41CC346904203D029BAC019CF82E9612141DB0A2DB37B</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 259.
</details>

<details><summary>r3-vless-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 260.
</details>

<details><summary>r3-vless-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0B9FDDAD188A8653FF8C246D87DE3A1C708AFAA946F2884AAB9FD8FD9F35B7E7</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 261.
</details>

## r3-vless-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 269, SHA256 17DDCE7D58414BBC157853640C23849E59DAB3A95AD3D27BFC009A69604704B8.

<details><summary>r3-vless-baseline configuration exact; DPAPI CurrentUser; SHA-256 7182F8C0C8B502F56FE45549D1946FF44F3F19D74E70F4399D7D43BC4386D372</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 270.
</details>

<details><summary>r3-vless-baseline client stdout exact; DPAPI CurrentUser; SHA-256 1AF5F5151AFD30C4C123EEF34952FB8D4D3CB662DB84262C41A4DA294E728ECA</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 271.
</details>

<details><summary>r3-vless-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 272.
</details>

<details><summary>r3-vless-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 33274625DCD3DF4F6507D01184AF5908FC1A76E0BD8AB9C623361389B5D13600</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 273.
</details>

## r3-vless-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 281, SHA256 17036EE4DE9DCFC131FB60D4F424537FAC57B9781E31812BD96CE7D7B1626104.

<details><summary>r3-vless-mihomo configuration exact; DPAPI CurrentUser; SHA-256 B267BB8E4AA9EED215F6462BF85495519C473D957DFBC600BA4B455728D7B4AD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 282.
</details>

<details><summary>r3-vless-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 3F3F0ABC323864765F5C1956C9D011EF62F0525896DA9FDDC68242A29F6C62D6</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 283.
</details>

<details><summary>r3-vless-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 284.
</details>

<details><summary>r3-vless-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 F272DB8FA9AC548277A5D79E5DB25AF64721A0CFF7BF15C7BC26E9D703FDC794</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 285.
</details>

## r3-vless-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 292, SHA256 8BDCE3EEA2E99192706572A4F31225B3DB4EFECE5D38A8FDF0A672229CF8192E.

<details><summary>r3-anytls-prism configuration exact; DPAPI CurrentUser; SHA-256 21CB5B4589C8FAC04E10E56E81722FF4546DAA18D30BAE69E5CFE9756E1B2801</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 293.
</details>

<details><summary>r3-anytls-prism client stdout exact; DPAPI CurrentUser; SHA-256 8B0B5F56FF23B5940B60CD1DC0CD6CABB2D84733974E47DF68D125609AC2F7B5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 294.
</details>

<details><summary>r3-anytls-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 295.
</details>

<details><summary>r3-anytls-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 9C468259CB2C6B4EFDDD39E3E1704B1BF02E744C1080E8A628AB15BE319ED4CC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 296.
</details>

## r3-anytls-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 304, SHA256 BADAC48C612969AC413FE253A2CC876E55B68E45995E985AC5549380B3A4BC18.

<details><summary>r3-anytls-baseline configuration exact; DPAPI CurrentUser; SHA-256 47A87A815CEAE99528AF6919B926C0FFD12D05FD3D7165DADBAA52C6A2310865</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 305.
</details>

<details><summary>r3-anytls-baseline client stdout exact; DPAPI CurrentUser; SHA-256 086945BD7D3E0F048570294035008CF1ADE5F5A2F02D548B69AB5CE31372B04C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 306.
</details>

<details><summary>r3-anytls-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 307.
</details>

<details><summary>r3-anytls-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 EB4BA28E304F2CF793D661668121ABCB3D2ED9CED7CEBD24A729A03166AFE84F</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 308.
</details>

## r3-anytls-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 316, SHA256 977CEA6E2BF479D9A265656CB4DCE05B5C9B4F293BEBD6AC0AD79CBCBE60B767.

<details><summary>r3-anytls-mihomo configuration exact; DPAPI CurrentUser; SHA-256 72EF13A6CCBA31F9780934D6BD14EDECE8A4E55FF0D0613D35C8E09D061E1AAF</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 317.
</details>

<details><summary>r3-anytls-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 9C0FF9913ABAA7ACB4324EB08657521793B97AB5B8CE723E285AABB314BD1D52</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 318.
</details>

<details><summary>r3-anytls-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 319.
</details>

<details><summary>r3-anytls-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 4B225FB1F742C32739F8DD1C6A0223AF5D0F35D26B98FEDED53A8D3643FAAF37</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 320.
</details>

## r3-anytls-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 327, SHA256 E94B6AE608DDD46984D3513FD73FE80A76DA888AEEA325DFC128A663BA584EE6.

<details><summary>r4-trojan-baseline configuration exact; DPAPI CurrentUser; SHA-256 C224AEEBAF3E5EE1C492308ABA8B1F71EF47AC59057E24B4CE792CEFA3321FED</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 328.
</details>

<details><summary>r4-trojan-baseline client stdout exact; DPAPI CurrentUser; SHA-256 3399635998BBD2004D1AB5CE093498ABBCECC79DC9B35F12037B678D671AFC37</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 329.
</details>

<details><summary>r4-trojan-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 330.
</details>

<details><summary>r4-trojan-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 FF049EBC67AD4BB51B3027EEFFAEA1781B51F75E53D0C07326902129F1F2C407</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 331.
</details>

## r4-trojan-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 339, SHA256 087089ED8BB376FAEFECE5C70F086733881D63DAB552E71A4184E8BDAE6FB82D.

<details><summary>r4-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 E37C47B0C7B38C11E35BAA1F9688AA0477F86AB23C2BEBB1C1A880313FCCAD67</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 340.
</details>

<details><summary>r4-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 6D843D46733988A045114AF8C645067C382F9EEBF15408CEB1409BE49B5D1F3E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 341.
</details>

<details><summary>r4-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 342.
</details>

<details><summary>r4-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 EF83841F428475465CD219E779E0631E0AD18CB106CC0C7AEEA2ADE4BC9E7E7E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 343.
</details>

## r4-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 350, SHA256 5DB9D23E16C77497655A5EA86F7FF59DB720E28C10C671896A970A57277C4045.

<details><summary>r4-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 EDCA9009766FAD1FE1B8258368C35BEDEF10934394D86D183926666855ADE0D8</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 351.
</details>

<details><summary>r4-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 A4882E1BF24F205A8F789C4DF13D99A6C1C564C021D602808C84582FC9B4F0F8</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 352.
</details>

<details><summary>r4-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 353.
</details>

<details><summary>r4-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0E6B97137A79F9E4FF702EF1D66AA0B83A74A5343C4F5F5F2DF5B4357EC73CCF</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 354.
</details>

## r4-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 362, SHA256 A600D4C8D02D717D722B79AC8C55167D258E6BA87A0A8A04C559222AD82AA6F0.

<details><summary>r4-vless-baseline configuration exact; DPAPI CurrentUser; SHA-256 32006358F44D1407F8A25A7A314482E2AF4D017292B82B61366E6ACF1112C1B1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 363.
</details>

<details><summary>r4-vless-baseline client stdout exact; DPAPI CurrentUser; SHA-256 3A24E9BA141241D90754A701CC9C71BBFA86108D7CDAF83221F5B678669EED74</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 364.
</details>

<details><summary>r4-vless-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 365.
</details>

<details><summary>r4-vless-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 A5FF2C9EFD17B509190191D0D07D9C86D3935A4FD39F424EE833C6ED84E23EB1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 366.
</details>

## r4-vless-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 374, SHA256 AD825F54D9503FCC9A613F6650F87E82C1DEAE3581D08A509D8EE6DECC2C14A2.

<details><summary>r4-vless-mihomo configuration exact; DPAPI CurrentUser; SHA-256 5029A0B56759A6BD1B4266A26EDF616CDA5285B63B34BCD197479662F2FBE53D</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 375.
</details>

<details><summary>r4-vless-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 EB5F6B869588A595838E9B07D728D3DBF297ABA0E60F574DB624134C850AB216</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 376.
</details>

<details><summary>r4-vless-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 377.
</details>

<details><summary>r4-vless-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 8F0EA2A7BF9EAB29B6E777A289F5068D50317E90912398CF1E77586EF9BCD9D5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 378.
</details>

## r4-vless-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 385, SHA256 2D1F56FFCC66F7519EA6DB0F55896A2231D4F6A43F5908E3C5AFFCB271E12AB2.

<details><summary>r4-vless-prism configuration exact; DPAPI CurrentUser; SHA-256 E8971C8A64DB10A6FB98A47ECFE4436C5ED824884C2F3459AFE80E272BEB5DFE</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 386.
</details>

<details><summary>r4-vless-prism client stdout exact; DPAPI CurrentUser; SHA-256 421C09AE1C7D068E1898FDB9447134C10A67D85F756FA88BFDD0C369446698E3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 387.
</details>

<details><summary>r4-vless-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 388.
</details>

<details><summary>r4-vless-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 6FCBA7DC90653D89D31EAE33E2A66F62DF091BB7DCF116D01BBA84A4ED6A34B9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 389.
</details>

## r4-vless-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 397, SHA256 5D8AB8173FB7564E95051EB9359B45BD45AEDD862E4A46EF5D047F3A57703C0C.

<details><summary>r4-anytls-baseline configuration exact; DPAPI CurrentUser; SHA-256 C761C91353F7590209290F43A7F942C35875B8AB598BE67ADC2FC093F5E1898B</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 398.
</details>

<details><summary>r4-anytls-baseline client stdout exact; DPAPI CurrentUser; SHA-256 00E5C427DC03E46554CA374C05A76E0DB8DD885B68AA5002953AFA402A633457</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 399.
</details>

<details><summary>r4-anytls-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 400.
</details>

<details><summary>r4-anytls-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 745003258A84EBDD0101F24939CD9ECB749D9C2AAF05D8F311A330BEA691CCFE</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 401.
</details>

## r4-anytls-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 409, SHA256 5817B69A326F7F5D134F9A14516557663FA51C3E5A3A605414089DDF88B24D56.

<details><summary>r4-anytls-mihomo configuration exact; DPAPI CurrentUser; SHA-256 0066142F424C5A7CCF1423388F54CCB8A534A67361B869CC239B0396D3C76ECB</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 410.
</details>

<details><summary>r4-anytls-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 0EC86E4A79F1F218557A6B0E28E6C9B7D04D27F714BD012134B9732BF505DDCB</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 411.
</details>

<details><summary>r4-anytls-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 412.
</details>

<details><summary>r4-anytls-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 605C97171BABF99FF569BA4604FD20F7E5C1E86C7D1C945005CAF409F98EEA4C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 413.
</details>

## r4-anytls-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 420, SHA256 AB1B95B67974E7E73BDA1C6FDB9B2F369DB1106724E76C19A296768903E16964.

<details><summary>r4-anytls-prism configuration exact; DPAPI CurrentUser; SHA-256 36F87C972E8648FF018E20FF4C4149C94C871042280D3FD09FEC83FFA617EE52</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 421.
</details>

<details><summary>r4-anytls-prism client stdout exact; DPAPI CurrentUser; SHA-256 45A98AEE6232AA0211E3C3286B2AFA9AE1AED54B22D01CAF9FDDE7AEC2756CBF</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 422.
</details>

<details><summary>r4-anytls-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 423.
</details>

<details><summary>r4-anytls-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 2E3FBB9663022075AAA1C38F6A7AE3FD219FAE843F6D130796F2BD371A2A656A</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 424.
</details>

## r4-anytls-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 432, SHA256 955CBD5681FDEFCF2D555C9CF2B0F278FBE88938342E77A6E0E3CC4FE624155F.

<details><summary>r5-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 FED4BD0042F3AC74193361757A04CD378AE99D4DF4F2E72E1C20BF50CE4FC340</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 433.
</details>

<details><summary>r5-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 78712E8358766D4AB0B6452149C8C92C20FF79DB732BE548EF48B34B9D352AB6</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 434.
</details>

<details><summary>r5-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 435.
</details>

<details><summary>r5-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 FBA5A9A08EE3AC05B7D5573D30878D4E20EB0305A6DC73F80D6C5D3DE39E9D5A</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 436.
</details>

## r5-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 444, SHA256 031EC2DD098171F81AA117022CF50AB61F224B267F423675ACDB77A50C358854.

<details><summary>r5-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 1190CD7DE5D19DA80363D490B5FF8AB1FC5DF729D803D316045906C593A7E834</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 445.
</details>

<details><summary>r5-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 DABB98526CACE29120361DF6DB666A301C61551285433F940A7D02AF201A265C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 446.
</details>

<details><summary>r5-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 447.
</details>

<details><summary>r5-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 42152CBDD911E50FB9175056336EC90F63C0BBF17B9B3072D3609D5A38F634C1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 448.
</details>

## r5-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 455, SHA256 61E746131598FA2784369D2209BB8FB622BE00829510FECBBCF37C0620B8046C.

<details><summary>r5-trojan-baseline configuration exact; DPAPI CurrentUser; SHA-256 798E306195DA8C57E3D821DD9C622815E96BD3DE12F0EF1AAC7429A8BDD0CF28</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 456.
</details>

<details><summary>r5-trojan-baseline client stdout exact; DPAPI CurrentUser; SHA-256 F9B4D39A7918F22C073896C77DBA69FEA73B2E7B20DA39273013E40EE5A39182</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 457.
</details>

<details><summary>r5-trojan-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 458.
</details>

<details><summary>r5-trojan-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 D83B8327882CDCD239EB427CF2859834873443B96B59BD27EF0C2500CBC36246</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 459.
</details>

## r5-trojan-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 467, SHA256 8AAB275712E12ABC0FFB73324C245D5BA8F5C7B56BD1440FE6031227282FA516.

<details><summary>r5-vless-prism configuration exact; DPAPI CurrentUser; SHA-256 D1B40484E1364AD839CE6BC695026468B7820C3DA3582A7CFED60C0D8C16C4C9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 468.
</details>

<details><summary>r5-vless-prism client stdout exact; DPAPI CurrentUser; SHA-256 501D5D1F4E04F7B495AB6FCE3DB60D2322205CC1CDBFC3C6D37AA19B0E2751F8</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 469.
</details>

<details><summary>r5-vless-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 470.
</details>

<details><summary>r5-vless-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 2CD68DD7719ADC0AA636F6BC06F26AA10C43BABF5AAB782870FCAB97A94A9344</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 471.
</details>

## r5-vless-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 479, SHA256 C60D8C2812CB96F71624A1EE7380C554345BBC827FC028C71DFC7A1A94918CAD.

<details><summary>r5-vless-mihomo configuration exact; DPAPI CurrentUser; SHA-256 AAD01E92CD59AB97C25DECDDEF371AC902E6DBDA6525E34CF16589312C45E1FB</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 480.
</details>

<details><summary>r5-vless-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 9B9BFCF64C3587B6CD3DDCA68E8B91FEC8E681A1D275A25BB8F26FD575B80FB8</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 481.
</details>

<details><summary>r5-vless-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 482.
</details>

<details><summary>r5-vless-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 276A9802A983D7AE1D668AEFAB6C9D9284C62A0FD91B03D6E388FEDC0D99EE06</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 483.
</details>

## r5-vless-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 490, SHA256 2638BDA29CAB5A83C12EE6B288AC5F1D3A2EAC5FEA1E69F42910832778B808EC.

<details><summary>r5-vless-baseline configuration exact; DPAPI CurrentUser; SHA-256 013E17CCBD2B2179191F51DED370781A7F46A57762FBD3CBD833761161EE97A9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 491.
</details>

<details><summary>r5-vless-baseline client stdout exact; DPAPI CurrentUser; SHA-256 D12ED9865052DB5E7388AE2D4400D91366AB410FD1118F20A72B42802671B0C5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 492.
</details>

<details><summary>r5-vless-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 493.
</details>

<details><summary>r5-vless-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 6A49D266CD90EC1E8A859BC75ED3CF29A07BF04C34B21AFC66754281E3F0355E</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 494.
</details>

## r5-vless-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 502, SHA256 A264BD0D5EB39DCB15F8CD5D9A4CD5559BE102F55881D0ABF9C695D3534E6909.

<details><summary>r5-anytls-prism configuration exact; DPAPI CurrentUser; SHA-256 CAEE65071A423AA9BE3221BBF48B4CE4CFC7E1ADFB028FB2DB9FB5534136E0D2</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 503.
</details>

<details><summary>r5-anytls-prism client stdout exact; DPAPI CurrentUser; SHA-256 4A17B55CCD34DE9171CEDEF646822FC6779D86EC3B150E488F3EC8DCE739E123</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 504.
</details>

<details><summary>r5-anytls-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 505.
</details>

<details><summary>r5-anytls-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 FBBE95F3F41575BF7EE746C5253F194A18D5B5E1FB6E145573DDA3D001F5332C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 506.
</details>

## r5-anytls-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 514, SHA256 B959E19812A0E48F36F0567074F2DC15B69394122CB12C93884D22BADE02ACA9.

<details><summary>r5-anytls-mihomo configuration exact; DPAPI CurrentUser; SHA-256 8BD838510D3C028803083D1B3B68CC4C154795DC78146BE50BD73AC0159C5DDD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 515.
</details>

<details><summary>r5-anytls-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 62D1D067A21D28827F33F11487B59E62CEC2AA9E03C765E768F71322CD2E1C1F</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 516.
</details>

<details><summary>r5-anytls-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 517.
</details>

<details><summary>r5-anytls-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 1B8C734083AA64E28F1D65610F320CAA01C87D422368CD1FB7D7C10DDF7C56DD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 518.
</details>

## r5-anytls-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 525, SHA256 6C4243ADCF1F1EEDDC7DEF97A2399271427FB5832E25CE5A79A43F3486F255FD.

<details><summary>r5-anytls-baseline configuration exact; DPAPI CurrentUser; SHA-256 148D0965AAD0BEC0990968E46DCFCCEE399CCBFB6528644BC97BCC44EB5A2570</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 526.
</details>

<details><summary>r5-anytls-baseline client stdout exact; DPAPI CurrentUser; SHA-256 AA5D9C76694A1CED099CAFF13579013E0F2DD95173EBA0493BDCFABB39B86A53</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 527.
</details>

<details><summary>r5-anytls-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 528.
</details>

<details><summary>r5-anytls-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 F9A89C635999F9C108F1932CF432365DAA3801903B1B3DEE642160CA5BF1B46A</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 529.
</details>

## r5-anytls-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 537, SHA256 CECD641D5C9156DF8A70402C0259319E256E091B12A1E3751DEE9E7D4FEE4BAD.

<details><summary>r6-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 84E2070DB94BF4553F044FF8C08117E9CA5D43B0B5BDC6655B33D7D0E9BA9150</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 538.
</details>

<details><summary>r6-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 D70DCA79385B8B50DCEABA3AAA46EC82BCA4D6A6D7F83FE541A8FC06150F9F79</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 539.
</details>

<details><summary>r6-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 540.
</details>

<details><summary>r6-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0A7D28546B5233A5EA92C5EBA35E353CC7089E9D1252DE4B3A1CB713327451E4</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 541.
</details>

## r6-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 548, SHA256 F39783A6836E0941B565573FE96EF65CE2B7DFB294F597C4874B22CF89D7F2B0.

<details><summary>r6-trojan-baseline configuration exact; DPAPI CurrentUser; SHA-256 97595864A1BDB7DC2D69BB0FE3E18B4C255BB15AC53CD7FA7620A25AE9DD50D3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 549.
</details>

<details><summary>r6-trojan-baseline client stdout exact; DPAPI CurrentUser; SHA-256 21A20E05AD986B1DFD5D0499F786EC47C59B4778B77239D5D4569A95AF314428</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 550.
</details>

<details><summary>r6-trojan-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 551.
</details>

<details><summary>r6-trojan-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 9ADA9CD4C41611FFF09131A7C23F0AD8053EEDB6EEB354061652C0F0F1FCBACD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 552.
</details>

## r6-trojan-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 560, SHA256 A599CC4B56F39B49920FBDC58E4749B9BA9D1AAE4F464C38F64DF39875E7D41E.

<details><summary>r6-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 B22045E49C77DCF9AB12D40452D6ECA68D78FCA930CA77360A8814E68B007519</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 561.
</details>

<details><summary>r6-trojan-prism client stdout exact; DPAPI CurrentUser; SHA-256 EB5C2B624326263F3AD9D077E3FDB76177A9AAFC1E29807DF0B86C618F8CA6BE</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 562.
</details>

<details><summary>r6-trojan-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 563.
</details>

<details><summary>r6-trojan-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 4B8A7C22816D8FFDF85658F16193678C85D745604FB0D622B1E79A6B59147A30</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 564.
</details>

## r6-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 572, SHA256 B8895D5CEBA2683DDDA0442C4E5375B04A45EA5440941E33C90D41484EB85F46.

<details><summary>r6-vless-mihomo configuration exact; DPAPI CurrentUser; SHA-256 2B49078794EDA1CA470538D71E4E5FE62993048B4B7A23F6FF0AC6D905BC53A3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 573.
</details>

<details><summary>r6-vless-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 53BAB6A139EE308DBD45D1284750760B30D1990732E4CD6C5BD6B3CDCA84D53D</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 574.
</details>

<details><summary>r6-vless-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 575.
</details>

<details><summary>r6-vless-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 4104A14761A77BFFA471CCC067B60EEF18A738CD69B607CBF4D26E31999D105C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 576.
</details>

## r6-vless-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 583, SHA256 47C0C08D4AF9039935499A4DF032A3E5F8A631EEC105A489BA8B2B677DEB3D10.

<details><summary>r6-vless-baseline configuration exact; DPAPI CurrentUser; SHA-256 16B81F8B8F0DC75670205D3423AAD1ECADEEA80E7E1E23E5C366C03A1147CB12</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 584.
</details>

<details><summary>r6-vless-baseline client stdout exact; DPAPI CurrentUser; SHA-256 570320A68DEB42C54A7DA24EEA84ACC86529F63D46880826FB9B9D808F0D94AC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 585.
</details>

<details><summary>r6-vless-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 586.
</details>

<details><summary>r6-vless-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 5C852E911FCA1A1600C6C671A83CFDD5F195A764D55FDA010103ABFB75D254F1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 587.
</details>

## r6-vless-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 595, SHA256 12E7A21898460FCA717DC31278936D61A196187EBAE58769CDC8E186AA82D1DC.

<details><summary>r6-vless-prism configuration exact; DPAPI CurrentUser; SHA-256 45950AD61722A69DBD34425813738DE7FC5887E41B6C2FF0418E1052555674F1</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 596.
</details>

<details><summary>r6-vless-prism client stdout exact; DPAPI CurrentUser; SHA-256 2EA00D2FC4038987CC0956915266EF90C71233F31B21269ABE2E5D448BEC3F6B</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 597.
</details>

<details><summary>r6-vless-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 598.
</details>

<details><summary>r6-vless-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 EF41C959A34C8A3FE2EF41A926CFA31DFE7D7666460A4288F20FA6D7843AD5D5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 599.
</details>

## r6-vless-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 607, SHA256 0AA8728B2D4330B34FDA7737CB8708CA0C6C4C6A0DBB6713809D6210FD2E05A2.

<details><summary>r6-anytls-mihomo configuration exact; DPAPI CurrentUser; SHA-256 6F9F1F681CBDF030506ED740672895F06BB7AF238FF37CC40B48B978E6CA37DF</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 608.
</details>

<details><summary>r6-anytls-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 44BAFB8BF067E33A04523DF434B5F6A4482D14ED3E492AC258B953F3832E9763</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 609.
</details>

<details><summary>r6-anytls-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 610.
</details>

<details><summary>r6-anytls-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0318FCCC56B2B78C80E45D10413C1ED170E95C73495DFF304F88D492685E10FD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 611.
</details>

## r6-anytls-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 618, SHA256 F9EA5BC1F58E1A3D151E23E26C794B4353955C3EB398013E4862464FB9FBFB3E.

<details><summary>r6-anytls-baseline configuration exact; DPAPI CurrentUser; SHA-256 DD35A4DB50B9ED221F09BDFD41ADDEA9C37D67779888B48DD8C163247BCBC777</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 619.
</details>

<details><summary>r6-anytls-baseline client stdout exact; DPAPI CurrentUser; SHA-256 2441A5A8918C84A5B0F6BE28C28B98E93E03BBFB08CCB15175A53284917BDDE3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 620.
</details>

<details><summary>r6-anytls-baseline client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 621.
</details>

<details><summary>r6-anytls-baseline client command and controlled environment exact; DPAPI CurrentUser; SHA-256 4DF77EDD1C77F455C2BB116892105E3C247AB766F005AD738FA8AA28A346EABC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 622.
</details>

## r6-anytls-baseline measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 630, SHA256 B5F97D946BD29318C56FCDAF9E76636462CBDC1F8D22A2A8CD2FE54B5C51418E.

<details><summary>r6-anytls-prism configuration exact; DPAPI CurrentUser; SHA-256 5FBBE6E0D900BF553E3B644F40FD26E1906EFA527EC4256639A5D54700A8BB76</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 631.
</details>

<details><summary>r6-anytls-prism client stdout exact; DPAPI CurrentUser; SHA-256 DE252FAECC53DA473E4C59FD3E74FE4719C0CBC1D5FF2B9712AD1FAF0B892496</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 632.
</details>

<details><summary>r6-anytls-prism client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 633.
</details>

<details><summary>r6-anytls-prism client command and controlled environment exact; DPAPI CurrentUser; SHA-256 4A16A5BCB9F2103F065A15EB098EECA5BC7ECEC0CFC323DA2F160CE73B573997</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 634.
</details>

## r6-anytls-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 642, SHA256 665A3FDB1570A6D2485D03AD290F0B32D19A407D28D07FC45DA0E60B0B8BA790.

<details><summary>source-head-after git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 643.
</details>

<details><summary>source-head-after git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 644.
</details>

<details><summary>source-head-after git command and controlled environment exact; DPAPI CurrentUser; SHA-256 7085E33FAC333109C0BE408E43F99E36DF88D2FF0DC85A029B19A331DC0D7100</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsComparisonEvidence.jsonl), record 645.
</details>


## All round comparisons（汇总表）

| 轮次 | 协议 | Prism MiB/s | mihomo MiB/s | 比率 | 数值门槛 | 相对门槛 | 总门槛 |
|---:|---|---:|---:|---:|---|---|---|
| 1 | trojan | 638.84 | 1,098.98 | 58.13% | FAIL | FAIL | FAIL |
| 1 | vless | 688.91 | 1,207.00 | 57.08% | FAIL | FAIL | FAIL |
| 1 | anytls | 447.92 | 992.60 | 45.13% | FAIL | FAIL | FAIL |
| 2 | trojan | 699.29 | 1,103.95 | 63.34% | FAIL | FAIL | FAIL |
| 2 | vless | 675.54 | 1,195.41 | 56.51% | FAIL | FAIL | FAIL |
| 2 | anytls | 415.36 | 975.85 | 42.56% | FAIL | FAIL | FAIL |
| 3 | trojan | 612.27 | 1,141.57 | 53.63% | FAIL | FAIL | FAIL |
| 3 | vless | 685.52 | 1,192.25 | 57.50% | FAIL | FAIL | FAIL |
| 3 | anytls | 472.44 | 1,142.17 | 41.36% | FAIL | FAIL | FAIL |
| 4 | trojan | 687.82 | 1,187.72 | 57.91% | FAIL | FAIL | FAIL |
| 4 | vless | 687.20 | 1,149.70 | 59.77% | FAIL | FAIL | FAIL |
| 4 | anytls | 475.91 | 974.84 | 48.82% | FAIL | FAIL | FAIL |
| 5 | trojan | 692.91 | 1,195.69 | 57.95% | FAIL | FAIL | FAIL |
| 5 | vless | 672.35 | 1,103.09 | 60.95% | FAIL | FAIL | FAIL |
| 5 | anytls | 477.51 | 983.11 | 48.57% | FAIL | FAIL | FAIL |
| 6 | trojan | 675.45 | 1,072.81 | 62.96% | FAIL | FAIL | FAIL |
| 6 | vless | 682.86 | 937.35 | 72.85% | FAIL | FAIL | FAIL |
| 6 | anytls | 437.42 | 1,061.48 | 41.21% | FAIL | FAIL | FAIL |

| 轮次 | 协议 | 判定理由 |
|---:|---|---|
| 1 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 1 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 1 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 2 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 3 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 4 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 5 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 6 | trojan | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 6 | vless | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |
| 6 | anytls | Observed throughput is below the reference; paired confidence, CPU, latency, memory and lineage gates still apply. |


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 54/54/54 | FAIL | COMPLETE | REMOVED | 0 | 166 | 2026/11/12 23:50:14 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## H15 expanded GREEN and H16 diagnostic readiness

2026-11-13. Production and seven related targets built successfully; all 140 currently registered transport/TLS/application contracts PASS in 7.56 seconds. Production SHA256 AED85F2DDB65C615F768BBCBA24A31C55035DC335BB3116C8E86CDDAB7C92849. Independent review confirms native Asio consign retains carrier/work through the callback and forwards associated properties. This fixes the reproduced lifetime and executor bugs; no performance gain is claimed.

Profiler schema v2 records thread creation identity and cumulative user/kernel times. Analysis groups PID/TID/creation and reports covered CPU windows separately from instruction distributions; it removes misleading preceding-cycle attribution to the current function/module. Synthetic reused-TID/unit/decreasing-counter checks PASS. A real owned-process self-check PASS captured 12631 samples and five thread identities, separating the busy worker from idle threads. The failed initial static-runtime link and initial event-name argument construction were retained in the task decision/state and corrected before use. Temporary validation sources/data were previewed and removed; summary JSON retained. Sampler SHA256 336B7FA3761804C914B743D797D1CDED9E83C893F6DB7047E7E22BE70E3EDF6E.

The next one-round/eight-GiB Trojan run is diagnostic only. It retains exact sample CSV and module snapshot through protected raw evidence, in addition to all measured client/target data. No builds, tests, audits or active agents overlap it. Function instruction observations do not establish CPU self-time.
# G4 native TLS comparison: 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08

Incomplete evidence is NOT_PROVEN.

<details><summary>Exact run paths; DPAPI CurrentUser; SHA-256 92E9BA72AE31CCED54340967F12301E390E2FC082535C91B5F0293EC2EA20FD3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 1.
</details>

<details><summary>Exact input paths; DPAPI CurrentUser; SHA-256 62AD2513769968CEF1E7579368BC97F48D31E865B9E8F66A1FAA390405620ED5</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 2.
</details>

<details><summary>source-head-before git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 3.
</details>

<details><summary>source-head-before git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 4.
</details>

<details><summary>source-head-before git command and controlled environment exact; DPAPI CurrentUser; SHA-256 890A3A7A1A8D16CD0DA7F752141B07674467DA475074BE3D096C5A9E8B45CF84</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 5.
</details>

## Run environment

```json
{
  "startedUtc": "2026-11-12T16:14:41.7861068+00:00",
  "rounds": 1,
  "qpcFrequency": 10000000,
  "qpcIsHighResolution": true,
  "logicalProcessors": 32,
  "processor": null,
  "os": "Microsoft Windows NT 10.0.26300.0",
  "runnerPid": 40060,
  "hashesBefore": {
    "prism": "AED85F2DDB65C615F768BBCBA24A31C55035DC335BB3116C8E86CDDAB7C92849",
    "mihomo": "04F8D7FC2B314771E1ECBF15951D59F0E1CB7914503C88CFB6972FF6A824E314",
    "tlsClient": "A47E529FA6EDCDAA9E4BAA819ACB229E1B297BEEC802FF0DB02CA1A231403E88",
    "target": "E7D4E46E034B0EB88276C03FEDB552D83B0D234B59730099EE90D7376ADD3AB1",
    "tlsClientSource": "BC31142991BF1E55AE733F584B7880B97F0EB70B1CA742465C0A832FE69320D0",
    "targetSource": "F5B43D9BF49850C642109A6120562870B601E4E7E5D762B7018FD7B1BBED7D30",
    "configurationTemplate": "D3771F34C0286AA98904CDD82A639742E3E3862FCA6DDFBD856B6DB837D098BC",
    "matrixTemplate": "094B37C34DAE383960B8DCD690C53CE00FDD77BF55432DDB908F3B1ED4CB9CC7",
    "runner": "089B4821BF32ECA224A110E534661F2876B051FB7C285518C93CE03372B48BE7",
    "profileSampler": "336B7FA3761804C914B743D797D1CDED9E83C893F6DB7047E7E22BE70E3EDF6E",
    "profileSamplerSource": "3646AAF447B4DDBE37478C54562F7850C75A84991C9109EEE0C012000515A440",
    "profileAnalyzer": "950C6B84465FD16B894CE70734034AED5682705208CEE22557FDAAB8B7733052"
  },
  "gitHeadOutputSha256": "B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9",
  "gitStatusOutputSha256": "6FCA719ED8A9AC027A2EF3B52ACC3793FD0B6845DD5C6B0A41F862F3F84A870C",
  "prismConfiguredWorkers": 1,
  "mihomoGomaxprocs": 1,
  "clientGomaxprocs": 1,
  "targetGomaxprocs": 1,
  "profilePrism": true,
  "pinAffinity": true,
  "affinityAssignment": {
    "client": 4,
    "target": 2,
    "proxy": 0
  },
  "workload": "single stream, 8589934592 verified download bytes per case",
  "payloadBytes": 8589934592,
  "sampleIntervalMs": 100,
  "publicSampleLimit": 32,
  "reportBudgetBytes": 5242880,
  "scratchBudgetBytes": 134217728,
  "processOutputBudgetBytes": 4194304,
  "timing": "Client timer begins before marker and ends after verified payload; it excludes TLS handshake and terminal wait. QPC brackets the full client process.",
  "limitations": [
    "Native client binary to source lineage is not independently verified.",
    "Prism binary to source and build configuration lineage is not independently verified.",
    "The client timer accuracy has no independent bound; QPC process brackets do not measure the payload interval.",
    "CPU time brackets the client process, not just payload; memory peaks are sampled and may be missed.",
    "Configured workers and GOMAXPROCS do not prove actual core assignment; process affinity is sampled.",
    "Other inherited environment values and the complete source snapshot are not captured.",
    "Cleanup tracks directly launched processes; descendants are not independently enumerated.",
    "The existing mihomo binary and configuration have not been validated by this script before execution."
  ]
}
```

<details><summary>CA certificate exact; DPAPI CurrentUser; SHA-256 B5A9CF12518AD7CBB52A4B9134162AAAEE400C2EFBAC03E22D9A520F5E0DCEBD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 10.
</details>

<details><summary>Server certificate exact; DPAPI CurrentUser; SHA-256 DEB1A0A855B224746EA5AD90CB9C0D12198B2E43E4BAD6CD2A876AD04E7B3187</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 11.
</details>

<details><summary>Server private key exact; DPAPI CurrentUser; SHA-256 BFCDCB325D78A53B84316B5294EF4D7F35784532449EB9AB13AC8391F44A305C</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 12.
</details>

## TLS material

```json
{
  "serverName": "tls.m0.invalid",
  "caSha256": "B5A9CF12518AD7CBB52A4B9134162AAAEE400C2EFBAC03E22D9A520F5E0DCEBD",
  "certificateSha256": "DEB1A0A855B224746EA5AD90CB9C0D12198B2E43E4BAD6CD2A876AD04E7B3187",
  "sanDns": "tls.m0.invalid",
  "clientTrust": "explicit CA file",
  "certificateVerification": "required by native client",
  "generatedAtUtc": "2026-11-12T16:14:41.8257338+00:00"
}
```

<details><summary>r1-trojan-prism configuration exact; DPAPI CurrentUser; SHA-256 462E67F03C9A1228F2B579090BBF89586A5F69517EB7047530B762E2AECA41BF</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 13.
</details>

<details><summary>r1-trojan-prism profiler stdout exact; DPAPI CurrentUser; SHA-256 017BF66094CCA4FBA2275F01681AB470035D8D7082AACD7E5A9025038B93F6FD</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 14.
</details>

<details><summary>r1-trojan-prism profiler stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 15.
</details>

<details><summary>r1-trojan-prism profiler command and controlled environment exact; DPAPI CurrentUser; SHA-256 21591D43A956B3502B7C6432216499249BA40FDDD20AB3A00B5FBC29E25A46B3</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 16.
</details>

## r1-trojan-prism measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 30, SHA256 5C0520CC8F2F29013B31C09756D3E0B22CBE3C9772BCFB5C7BBFD0D0EAD7FEC7.

<details><summary>r1-trojan-mihomo configuration exact; DPAPI CurrentUser; SHA-256 E5087096837F492D5256F9C23F8450B26E20FBBC58194AE933596F6B12030814</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 31.
</details>

<details><summary>r1-trojan-mihomo client stdout exact; DPAPI CurrentUser; SHA-256 9946C882620D8BC75F40EF60145FD14D84B72B71B4FB390F794A899B420632A0</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 32.
</details>

<details><summary>r1-trojan-mihomo client stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 33.
</details>

<details><summary>r1-trojan-mihomo client command and controlled environment exact; DPAPI CurrentUser; SHA-256 0A7430CADA9DC289F0CDF3C59F7E6598627CA2D14A3F7CA0578D5B8ED2ECC0AC</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 34.
</details>

## r1-trojan-mihomo measurement

Status: COMPLETE. Full measured JSON: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 41, SHA256 3C0ABF84709C55ADC58EF1DF8F19270AF83048ADE1F866D3453A4695361BED89.

<details><summary>source-head-after git stdout exact; DPAPI CurrentUser; SHA-256 B36783BC1C76BCAD5A711D3535E6EEEE666D72601069281384D987364A7F65F9</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 42.
</details>

<details><summary>source-head-after git stderr exact; DPAPI CurrentUser; SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 43.
</details>

<details><summary>source-head-after git command and controlled environment exact; DPAPI CurrentUser; SHA-256 890A3A7A1A8D16CD0DA7F752141B07674467DA475074BE3D096C5A9E8B45CF84</summary>

Raw bytes: [native evidence](../../build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677/Continuation/NativeTlsProfileEvidence.jsonl), record 44.
</details>


## All round comparisons（汇总表）

| 轮次 | 协议 | Prism MiB/s | mihomo MiB/s | 比率 | 数值门槛 | 相对门槛 | 总门槛 |
|---:|---|---:|---:|---:|---|---|---|
| 1 | trojan | 0.00 | 0.00 | 0.00% | NOT_PROVEN | NOT_PROVEN | NOT_PROVEN |

| 轮次 | 协议 | 判定理由 |
|---:|---|---|
| 1 | trojan | Stack-profiling mode; traced rates are diagnostic and do not form a gate. |


## Final status（摘要）

| 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 2/2/2 | NOT_PROVEN | COMPLETE | REMOVED | 0 | 11 | 2026/11/13 0:15:13 |

每个进程的 request/start/exit 时间、QPC、退出码见归档全文。

## H13 — recognition of a buffered prefix with EOF

A real TCP peer sent three bytes and half-closed its write side. `ReadExact` captured the three bytes and EOF, and the production `PreviewTransport` delivered them together to mixed recognition. Before the fix, recognition returned IoError before Inspect, Prepare and Commit; replay, reverse writing and drain still succeeded. This setup does not prove that a single native `read_some` naturally returned bytes and EOF together.

The configured-mode predicate for newly buffered bytes with EOF now lives in the private shared recognition helper and is also used by mixed recognition. Control cancellation and deadline checks remain ahead of inspection; reset and a later sticky EOF remain terminal. The reset case is explicitly fault-injected into the production preview layer.

Guarded Windows Release build: `Prism`, `MixedTrialAdmissionTest`, `ConfiguredAdmissionTest`, `ConfiguredModeCommitTest`, `ConfiguredCancelTest`, `MixedTrialLifecycleTest`, `ProbeBufferTest`, `SessionAdmissionTest`, `SessionCancelTest`; exit 0, serial make, `-j 32`, 1 logical-core-equivalent and 4096 MiB job limit. Full console diagnostics were truncated by the tool and were not retained. Current `Prism.exe` SHA256 `16C072CE03E52B6BBE1E9916B56B724FF056C53CED389FE4963179264BBBEA88`; `MixedTrialAdmissionTest.exe` SHA256 `3003CEC9F3B47EC99D11AECBF64E8F075CDBB79469900CB8673126B7F4620D9E`.

CTest selection `^(MixedTrialModeTest|ConfiguredModeTest|ProbeBufferTest|SessionRecognitionMode)\.`: 107/107 passed in 2.10 s. The complete EOF, incomplete EOF and injected reset cases each passed 20 consecutive executions; each checks prefix and terminal replay, reverse writing and final close/drain. Raw test logs and build telemetry are retained in the single evidence directory under `Continuation/recognition-h13-*`.

This establishes only the described focused correctness results. Full-suite, native interoperability, recognition latency and the complete performance gates remain unproven. Previous A/A measurement remains too noisy to infer small improvements, and all measured Prism/Mihomo TLS throughput intervals remain below the goal.

## A/A order grouping diagnostic

The 54 stored measurements were scanned in full; all 54 public measurement records passed SHA256 verification. Each case used the same frozen Prism binary in the candidate and baseline roles, with six balanced orders. The following arithmetic means are exploratory, with only three pairs in each group:

| Protocol | Baseline then candidate | Candidate then baseline |
|---|---:|---:|
| Trojan | 94.69% | 97.56% |
| VLESS | 106.64% | 95.83% |
| AnyTLS | 99.31% | 106.81% |

The differing patterns do not identify an order effect or its cause. Across all 18 paired cases, individual candidate/baseline ratios range from 91.32% to 118.54% despite identical binaries. Every candidate case contains 128 successive 64 MiB window durations; those windows share one connection and are not independent benchmark repetitions. Full per-round values remain in the existing raw comparison evidence; no sample was excluded and no performance improvement is claimed.

## H18 — exact I/O cancellation between short steps

A real TCP socket and a two-byte limiting carrier withheld the third real completion after the peer verified six bytes. Partial cancellation was emitted before that original completion was released. Before the fix, `WriteExact` started four more writes, sent seven further bytes and returned 13 bytes with Success; the same fixture without cancellation wrote all 13 bytes successfully. This does not establish a native completion that concurrently reports bytes and an error.

The shared exact read/write loop now checks its composed cancellation state before starting each remaining step and returns accumulated bytes with typed Canceled. Existing step failures and zero-progress handling remain ahead of the next-step check. A real-socket read case confirms that the unread seven bytes remain in the underlying socket.

The guarded `ConnectorTest` build passed. The canceled write, uncanceled control and canceled read cases each passed 20 consecutive runs. Full test output and build telemetry are in the unique evidence directory under `Continuation/exact-*`. A separate multi-buffer Connector cancellation case, broader transport contracts, and a rebuilt production executable remain pending; this result has no throughput claim.

### 2026-11-13: exact I/O and scatter cancellation

The gated real-socket H18 regression exposed two independent progress losses. With six bytes verified by the peer, canceling between short exact-write steps previously allowed seven more bytes to be sent and returned 13 bytes/success; the shared exact read/write compositions now check their cancellation state before starting a remaining step, retaining completed bytes and an already returned failure. In the separate Connector scatter test, the same six verified bytes were previously returned as zero when cancellation arrived between buffers. Its write composition now disables automatic cancellation completion and reports the accumulated bytes while refusing to start the next buffer. A no-cancellation scatter control verifies the complete payload and half-close.

Windows Release, guarded serial make with `-j 32`: ConnectorTest build exit 0. The exact-write canceled/control, exact-read canceled, scatter canceled/control real-socket cases each passed 20 consecutive CTest runs; the full currently registered Connector selection passed 19/19. Raw outputs are retained in the unique evidence directory under `Continuation/scatter-green-repeat.log`, `Continuation/connector-green-ctest.log`, and `Continuation/cross-quic-and-scatter-red-ctest.log`. The new Connector build console output was emitted directly by the guard and appears in the session output; `scatter-green-build.log` contains only the guard header. These focused tests do not establish full TLS/application behavior, interoperation, or performance, and the production executable is stale pending rebuild.

The H17 real UDP/QUIC dual-executor test separately reproduced a provider cancellation closing the connection, failing the following datagram and server drain. Its writer-wait precondition passed; no production QUIC fix is claimed yet. H18's synchronous reentrancy cancellation window remains under separate investigation.

## 2026-11-13 H18 扩展构建与取消回归

- Windows Release，既有构建树；守卫限制 1 核当量、4096 MiB，`cmake --build build --config Release --target Prism NativeTlsTest ApplicationNativeTlsTest StreamRelayCancellationTest TransmissionLayerTest PrismTransmissionTest TransmissionHandlerTest PreviewTransportTest ReliableTransportTest WriterTest ConnectorTest -j 32`。退出码 0；Prism SHA-256 `1EB4E108B082CBE566056E7DFD99AD871C18F6B94E4AA2A3A15765E0EE889927`。构建输出和遥测保留在唯一证据目录 `Continuation/h18-expanded-build.log` 与 `Continuation/h18-expanded-telemetry.jsonl`。编译器提示既有 TLS 测试中两处忽略 `Cancel()` 返回值。
- 从当前 CTest 注册信息按上述十个测试可执行文件精确选择，串行运行 `ctest --test-dir build --output-on-failure -j 1`：172/173 通过，9.97 s；完整输出为 `Continuation/h18-expanded-contract-tests.log`。注入 Timeout 和原生 reset、同时收到取消的真实 socket 门控测试通过；组合错误为测试注入，不能声称内核自然同次产生。
- 唯一失败是未取消对照将真实 socket 返回的零值 Boost 原生类别与默认 `std::error_code{}` 精确相等比较，二者均值为零但类别身份不同。已把成功预期改为对应的 Boost 原生零值，保留注入非零错误的类别和值断言、全部输入和 timeout；短读写门控现限制为到六字节的剩余距离，避免真实短操作跨过门。修改后的测试重建与完整选集重跑尚未完成。
- H17 仍为真实双 executor QUIC 回归 RED；H19 的真实 UDP 目标与门控内存 provider 测试尚未构建，不能称为真实 QUIC 互操作或性能结论。所有吞吐门槛仍未证明通过。

## 2026-11-13 H18 重测及 H17/H19 复现

- 受保护重建 Connector、QUIC、Hysteria2 和加密装饰层测试目标退出码为 0。守卫把编译器输出直接写到控制台，工具输出被截断；保存的构建日志只有守卫前置信息，完整编译诊断未保留，遥测保留。
- 按十一份已重建测试可执行文件精确选择：183/183 当前注册测试通过，10.00 s；六个真实 socket 取消、短读写与对照场景各连续通过 20 次。完整输出在 `Continuation/h18-expanded-contract-retest.log` 和 `Continuation/h18-corrected-repeat.log`。先前 172/173 失败及零值类别纠正均保留记录。
- Hysteria2：两个真实 UDP 目标交错回复，内存 provider 门控 IPv6 首片后让 IPv4 回复先发；旧代码的 IPv6 第二片实际携带 IPv4 覆盖的地址，重组失败。现将地址缓存移入各回复协程，修复后的构建和重测进行中。测试未使用真实 QUIC provider，不构成外部互操作结论。
- QUIC：两个真实 executor 和 UDP/QUIC 连接；通过测试入口将数据报交入内部队列并门控写许可，再取消 provider，旧代码关闭连接并导致 drain 失败。该用例未经过公开 `Send` 的完整入口。两项 RED 完整输出在 `Continuation/h17-h19-new-red-tests.log`。

## 2026-11-13 H19 修复验证

- 把同一 association 中共享的回复地址缓存改为每个 IPv4/IPv6 接收协程各自拥有；原分片编码、包序号和每族发送缓冲保持原行为。Windows Release 守卫构建 Prism 和五个 Hysteria2 数据报测试目标成功，守卫输出未截断；当前 Prism SHA-256 `C48CC760EC84C1613EBE5B536D8DEF7230514F0C01B230E1489214DD9A3FB959`。
- 同一真实 UDP 目标、门控内存 provider 的交错回归连续 20 次通过；上述五个已重建测试目标的当前注册选集 28/28 通过，16.64 s。完整输出与遥测保留在 `Continuation/h19-green-build.log`、`Continuation/h19-green-repeat.log`、`Continuation/h19-green-contract-tests.log` 和 `Continuation/h19-green-telemetry.jsonl`。真实 QUIC 背压、外部客户端互操作、性能及其他平台仍未验证。

## 2026-11-13 H17 公开发送及 H21 多缓冲读取

- H17 通过公开 provider `Send` 成功接纳数据报，再跨执行域取消并释放写许可；真实 UDP/QUIC 连接仍错误关闭，server drain 失败。此前内部队列注入的 RED 和此公开入口 RED 均保留；结果不能证明其余跨域登记竞态已经解决。
- H21 使用真实 TCP socket：挂起的多缓冲读取未响应纯 partial 取消，测试看门狗调用载体取消后才收尾；terminal 取消对照通过。独立回调执行域场景在 carrier 停止时发送 partial 取消，恢复后旧实现在 socket 读取一个字节并返回成功；失败路径已关闭并排空。完整输出分别为 `Continuation/h17-public-h21-red-tests.log` 与 `Continuation/h21-queued-red-test.log`。
- 当前候选将多缓冲读的 `co_spawn` 改为载体域中的类型化组合，需重建并通过排队/在途取消、跨执行域完成、真实进度和错误回执测试；当前生产可执行文件尚未重新构建，不作性能结论。

## 2026-11-13 02:02 — H17 cross-executor datagram candidate

- Source: dirty working tree at `df06b61cad0ceb442f214cb71247b2e2b12c0bf6`, including H17 and H21 edits; the existing Prism binary SHA-256 `C48CC760EC84C1613EBE5B536D8DEF7230514F0C01B230E1489214DD9A3FB959` predates those edits and is not a current-source production build.
- Earlier real UDP/QUIC regressions reproduced connection closure after provider Cancel, including a packet already accepted through public `Send`. The candidate distinguishes provider-owned operations from connection-owned accepted packets and retains the latter across Cancel; see D014. The latest source also strengthens write-wait and receipt-permit checks and adds a provider Close/stream/drain case.
- Guarded Release rebuild: `cmake --build build --config Release --target NativeQuicLoopback NativeDatagramInboxTest -j 32`; serial make guard, one-core equivalent and 4096 MiB job limit; exit 0. Before build: I: free 72,721,743,872 bytes; three safety samples showed at least 40.65 GiB physical and 52.68 GiB commit headroom and no guard threshold trigger. Guard output had no truncation marker; the full stdout/stderr and telemetry are preserved as `Continuation/h17-final-build.log`, `h17-final-build.err.log`, and `h17-final-telemetry.jsonl` within the task evidence directory.
- `ctest --test-dir build --output-on-failure -j 1 -R '^(NativeQuicLoopback|NativeQuicClock|NativeDatagramLifetime|NativeDatagramConcurrentReceive|NativeDatagramInbox)\.'`: 45/45 passed, 4.85 s. `ctest --test-dir build --output-on-failure -j 1 --repeat until-fail:20 -R '^NativeQuicLoopback\.CrossExecutorDatagram'`: five tests, each 20/20, 5.99 s. Exact output: `Continuation/h17-final-contract-tests.log` and `h17-final-cross-repeat.log`.
- The tests use real loopback QUIC/UDP and two active executor threads; they cover the observed cases and stream/drain checks, not external interop, throughput, or all orderings. First-observed retry timeout versus sender failure, permit handoff during provider Close, and cross-executor registration versus Cancel/Close still require independent tests. A static Runtime review separately identified mailbox close/publication, drain repost and statistics-snapshot hypotheses; these remain unmeasured.

### H17 provider Close during permit handoff

Two additional real dual-executor QUIC tests occupy the write permit or all 64 receipt permits, confirm that an already accepted packet is waiting, return one permit, and close its provider before the waiter resumes. They verify same-connection bidirectional stream traffic, actual connection drain, no remaining waiter, and exact restoration of the permit capacity. The existing test helper now reports whether a write permit was returned instead of discarding that result.

The guarded `NativeQuicLoopback` Release build completed with exit 0; prebuild I: free 72,720,773,120 bytes, physical headroom >=39.97 GiB, commit headroom >=52.44 GiB, no protection trigger. Each of the two cases passed 20 consecutive times, and the expanded registered QUIC/inbox selection passed 47/47. Complete output and guard telemetry are retained under `Continuation/h17-handoff-*`. This does not settle timeout versus sender-failure ordering or cross-domain registration races.

### H21 expanded production and transport build

Prism and eleven Connector/TLS/application/relay/transport test targets built successfully from the then-current H17/H21 production source using the one-core, 4096 MiB, serial `-j 32` guard. Before build, I: free was 72,720,281,600 bytes; three samples showed at least 40.54 GiB physical and 52.65 GiB commit headroom with no protection trigger. The production executable SHA-256 is `43D7FBECACF98561FC9F1D32739E70446F0071F40DDBD149CAA44292387D2DF1`. The complete guard stdout/stderr and telemetry are in `Continuation/h21-expanded-*`.

All 188 currently registered tests belonging to the rebuilt test executables passed in 10.10 seconds; the exact selected names and full CTest output are retained as `Continuation/h21-expanded-test-names.txt` and `h21-expanded-contract-tests.log`. Synchronous allocator reentrancy, truly concurrent cancellation-slot use, external interoperability and performance remain unproven by this selection.

### H21 synchronous allocator-reentrancy RED

A real TCP peer sent `0x5A` and half-closed. A two-buffer sequence armed its associated allocator at its second traversal; the allocator confirmed the root cancellation handler was installed, then synchronously emitted partial cancellation. The current scatter bridge nevertheless started one real read, returned success with one byte, and consumed the sentinel. The unchanged no-cancellation control passed. Both paths observed the peer EOF and completed both carrier close/drain lifecycles. Guarded ConnectorTest build exit 0; exact RED output and telemetry are retained in `Continuation/h21-reentrant-red-*`. The fix and broader cancellation guarantees remain pending.

### H21 synchronous allocator-reentrancy candidate

The scatter request now carries a non-owning view of the still-live outer composed cancellation state, and checks it along with the queued and inner states before starting a socket read. It does not replace an `IoResult` already returned by the underlying read. Guarded ConnectorTest build exited 0; prebuild I: free 72,668,864,512 bytes, physical/commit headroom at least 40.92/53.14 GiB over three samples. The same real-socket cancellation and no-cancellation controls each passed 20 times, and the then-current Connector selection passed 27/27. Raw build, telemetry, test and repeat outputs are retained as `Continuation/h21-reentrant-green-*`.

A no-inline-callback assertion was added after those runs and needs a rebuild. The production executable predates the header change; callback-slot reuse, earlier outer-frame allocation, direct Transmission/native initiation and concurrent cross-thread signal operations remain unproven. This functional result is not a performance claim.

### H21 callback-slot reuse and asynchronous completion

A real-socket regression now starts a second read with the same cancellation slot inside the first scatter callback, posts partial cancellation after that callback, verifies the second read returns canceled with zero bytes, and confirms a later real socket byte and carrier drain. The second read is canceled while queued on the same executor; the test does not claim the separate pending-socket or concurrent cross-thread case. A no-inline-callback assertion was also added to the allocator-reentrancy cases.

Guarded ConnectorTest build exited 0. All three cases passed 20 consecutive runs each, and the current Connector selection passed 28/28. Full build/test output and telemetry are retained as `Continuation/h21-slot-reuse-*`; production/TLS/relay rebuilding remains pending.

### Shared cancellation fixture split

The real-socket cancellation fixture was extracted from the growing exact-I/O test into a shared test header, and the allocator-reentrancy cases moved to their own compilation unit. After formatting, guarded ConnectorTest and NativeQuicLoopback builds succeeded; the combined Connector/QUIC/inbox selection passed 75/75, and the two reentrant cases plus queued callback-slot reuse each passed 20 times again. Complete output and telemetry are `Continuation/h21-split-*`. Production and the remaining TLS/relay test binaries still require rebuilding after the Connector header change.

### H0 native HTTP CONNECT reader RED

The native multi-stream client discarded the temporary buffered reader after parsing an HTTP CONNECT response. A real loopback TCP target sent a known prefix and a gated suffix through a real CONNECT peer. A test-side socket wrapper aggregated the header and prefix into one legal read, independent of TCP segmentation. The existing client returned only the suffix and lost the prefetched target prefix; the guarded Go test exited 1. The exact failure and telemetry are `Continuation/h0-http-red.log` and `h0-http-red-telemetry.jsonl`. This is a benchmark-client correctness failure, not a Prism wire or throughput result.

### H0 native HTTP CONNECT reader GREEN

The HTTP handshake now returns its buffered reader, which the tunnel uses for payload reads; writes, deadlines, half-close and close still use the real TCP connection. SOCKS5 and VLESS retain the TCP connection as their reader. The unchanged gated header-plus-prefix test passed 20 consecutive times. A separate real-TCP `openTunnel` case passed 20 times, verifying the returned tunnel reads the entire target prefix and suffix. Go formatting checks passed. The source SHA-256 is `296477D3B57F0AB7B3E2BB3005EFA000836A309E6F65108390C4A06B08DB1578`; raw guarded test logs and telemetry are `Continuation/h0-http-green-*` and `h0-http-integration-*`.

The test-side aggregator establishes a legal coalesced read but does not assert a normal packet segmentation pattern. No new benchmark executable or performance/observer-overhead result has been produced. The owned Go test processes exited, and the observed Go build temporary directory no longer exists.

### H0 target concurrency counter RED

With the existing peak algorithm preserved behind a small counter holder, two sequential real TCP connections to the same echo target produced peak 2 even though the first target handler had completely exited before the second started. A real two-connection overlap control passed with peak 2, as did both HTTP reader cases. The guarded Go test exited 1; full output and telemetry are `Continuation/h0-peak-red-*`. This is a measurement correctness issue and says nothing about Prism's actual concurrent session count.

### H0 built-in target concurrency counter GREEN

The echo and download target now count active accepted handlers separately from the maximum, decrementing after each target socket close returns and before the handler join completes. Sequential real TCP echo connections now report peak 1; two deliberately overlapping echo connections report peak 2; sequential download connections also report peak 1. These three cases and both HTTP reader cases each passed 20 consecutive runs under the guard, for 100 successful invocations. Complete output and telemetry are `Continuation/h0-peak-green-*`; current client source SHA-256 is `1B3C3DA4F22961EBBCF17BCC78EE9EDF649F38ADCDAA94AE57776DBEC99E9114`.

This is the target's accepted-handler high-water mark, not a Prism session or OS-wide socket count. External target reporting, a rebuilt benchmark executable, and measurement of counter overhead are pending.

### H0 external target concurrency reporting

The external native target now records its own accepted-handler peak and includes it in its final result. The native client reports an unknown peak when it did not own the target, and the Node wrapper maps a valid target peak into the client report; missing or invalid external values remain null. The PowerShell summary now includes a present peak even when `DownloadBytes` is zero. Across the built-in and external target implementations, seven real TCP Go scenarios each passed 20 times (140 invocations); three Node mapping tests, syntax checks, and direct wrapper entry validation passed. Guarded raw output is `Continuation/h0-external-peak-*`; wrapper test output is `Continuation/h0-external-wrapper-tests.log`.

Source SHA-256: client `3AA349BD59B560A44C28CD3F67A83CF8EF41037D3B8295D7747BE983A1B074B9`, external target `5A66CCE287A9BB5E5C3973244E53030B5899BCCD23FA04166F6D73ED4D9D1839`, wrapper `2ACAF6DD8A6C1C3CA98002A937B5F1D7BB1080DC6857E98F4E7578362A068A74`. The full external-process/wrapper benchmark chain and measurement overhead remain unverified. The historical compare driver's direct .NET scratch cleanup does not satisfy current repository cleanup rules and must be corrected before using it.

## H22 — HTTP/2 receive credit at exhausted windows (2026-11-13)

- Scope: shared deferred HTTP/2 receive flow control, exercised through H2Mux on real TCP. The pre-fix executable left one consumed byte unreturned after a stream or the 1 MiB connection window reached zero, both when consumption happened before exhaustion and when it happened afterward. Ordered PING acknowledgements established receipt of preceding input. Four failures are retained in `Continuation/h22-red-tests.log`.
- Change: preserve ordinary batching; when a stream or connection receive window is exhausted, queue pending already-consumed credit. Check both at application consumption and when subsequent DATA exhausts the window. No wire/configuration change or throughput improvement is claimed.
- Validation: guarded Release production plus HTTP/2 consumer builds succeeded. Initial focused selection 80/80 passed; current HTTP/2, H2Mux, Gun and TrustTunnel selection 196/196 passed in 2.86 s. The three real-TCP tests each passed 30 consecutive invocations, covering direct WINDOW_UPDATE observation without a follow-up PING and consumption on one stream while another exhausts connection credit, in both event orders. The server, streams and carrier were closed and drained.
- An initial revised cross-stream test passed its payload/credit assertions but reported server run and drain failure; `Continuation/h22-no-ping-tests.log` retains it. After the fixture waited for the ensuing WINDOW_UPDATEs and included failure diagnostics, it passed 30 repetitions; the original failure cause was not conclusively established. An earlier first attempt to build a newly introduced target failed because the target had not yet been generated; that output is retained in `Continuation/h22-missing-target-*`.
- Production SHA256 `33F06424BB1E759BADAD9EDD020C6AB3AAC6BC63F9EA3B68D4E00A9FDCCC65D4`; current H2Mux test executable SHA256 `0572DFBBA6D50F3A1345D7D83E43FCACD00E1E5652254265F6CBF7345766557C`. Full build, telemetry, selected names, failure and repeat outputs remain in the sole evidence directory under `Continuation/h22-*`.
- Limits: custom initial receive windows, padding under exhaustion, allocation-failure partial progress, external protocol interoperability, performance and non-Windows execution remain unverified. These results do not establish any performance gate.

## H0 — First observed echo byte and failure samples (2026-11-13)

- The prior `firstEchoByteRttMs` measured from the shared start gate until the first complete configured chunk was read. Unobserved failed streams were also included as zero samples. A real TCP peer held the remainder after sending one byte: the original observer fired only after release; a partial-read/EOF case also lost the observation. Both failures are retained in `Continuation/h0-first-byte-red.log`.
- The candidate records each stream's first payload write invocation and returned byte progress and the first read returning bytes, then merges those observations after both transfer goroutines exit. Only a verified first block, positive first write, valid ordering and no HTTP prebuffer contribute to echo RTT. Missing percentile and per-stream completion values are null; download's first-read timing is separate and echo RTT is null. This measures client-side execution and scheduling, not server recognition or network arrival.
- The current native source is SHA256 `F14F16F7A4B89044CE94E11FF1C1C375AC8FF8A111509F56CA5671B6C1F19F57`; its 11 real-TCP tests passed, and six timing/failure/pairing/download scenarios each passed 20 consecutive runs. Exact logs are `Continuation/h0-latency-expanded.log` and `Continuation/h0-latency-repeat.log`. These are functional tests only.
- The Node wrapper currently discards failed native JSON; the full external process chain, a rebuilt benchmark executable, dial versus handshake separation, first-byte observer overhead and stable A/A performance measurements remain pending. Earlier RTT numbers are not comparable to the revised definition. The task-owned Go cache was dry-run checked and removed; the sole evidence directory now contains 210 files and 212,923,722 bytes.

## H0 — Connection phases, wrapper closure and observer A/A (2026-11-13)

- Per-stream connection phases now preserve status, local port, dial/handshake duration and success, failure text and `transferStarted`. Echo and download both use the same concurrent `openTunnels()`/`recordSetup()` path; a successful slot is marked as transferred only after its workload crosses the common start gate. A mixed setup failure retains the ready slot and the failed handshake instead of reporting only one global error. `Continuation/h0-connection-phases-green.log` and `h0-connection-phases-repeat20.log` retain the focused and repeated evidence.
- The first-byte observer now records the first payload write and first read that returns bytes, merging per-stream writer/reader observations only after both goroutines exit. Missing values serialize as null. Download exposes a separate first-read metric. The observer has a real disabled branch that bypasses `firstPayloadWriter`, `firstPayloadReader` and their per-first-byte `time.Now()` calls while preserving payload, chunking, verification and half-close.
- The current Go selection is 14/14. The full set passed 20 repetitions, `go test -race` passed, and `go vet` passed. Evidence: `h0-final-go-tests.log`, `h0-final-repeat20.log`, `h0-final-race.log` and `h0-final-vet.log`.
- The Node wrapper now preserves valid native failure JSON, first-byte observations and native exit details; bounds target readiness, completion and termination waits; merges target failure and cleanup failure separately; preserves a valid partial peak; and requires the target completion count to equal the requested stream count. Node tests are 11/11 and `node --check` passes: `h0-final-wrapper-tests.log`.
- A real Prism SOCKS5 external-target wrapper run completed `status=ok`, 2/2 streams, external target peak 2, two samples for connection, dial, handshake and first byte, and left no target process. Evidence: `h0-observer-chain.log`, its Prism stdout/stderr, and the corresponding guard telemetry.
- Observer overhead was measured with alternating on/off order, three warmups per mode, one-worker Prism, fixed affinities and `GOGC=off`. The 16-pair 1 GiB aggregate workload produced a paired mean ratio `0.99816` and 95% interval `[0.97401,1.02231]` with CV `9.21%/10.65%`. The 16-pair 4 GiB aggregate workload produced `1.00710` and `[0.96233,1.05187]` with CV `14.67%/13.19%`. Both are retained as **INCONCLUSIVE** because the 95% lower bound is below the predeclared 0.98 overhead threshold; the near-unity means are not relabelled PASS.
- A/A raw evidence is `h0-observer-aa-short.jsonl` / `h0-observer-aa-short-summary.json` and `h0-observer-aa.jsonl` / `h0-observer-aa-summary.json`. Current client SHA256 `C738AB8957967DDD4E1CD564D6C181491A8E23FC8AF9550F0E1F9D3EDACB88C1`; source SHA256 `A4325DB8BA1E19D37BB5183DFE8B666C7A7CB554A59C000ED02AFBC6F355164D`. The long run showed throughput drift during the sequence; it is evidence for a future restart-per-pair design, not an observer slowdown claim.

## 附录 A：测量汇总（全报告）

| 运行 | 轮次 | 协议 | 形态 | 状态 | MiB/s | 采样 | 窗口 s | server CPU s | client CPU s | target CPU s | 峰值 private MiB | 峰值 working set MiB |
|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 1 | trojan | prism | COMPLETE | 789.25 | 26 | 1.28 | 1.000 | 0.547 | 0.109 | 45.6 | 16.4 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 1 | trojan | mihomo | COMPLETE | 1,015.19 | 22 | 1.00 | 0.703 | 0.516 | 0.094 | 59.3 | 25.7 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 1 | vless | prism | COMPLETE | 1,057.16 | 20 | 0.97 | 0.891 | 0.391 | 0.078 | 45.7 | 16.5 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 1 | vless | mihomo | COMPLETE | 1,052.14 | 20 | 0.99 | 0.688 | 0.375 | 0.047 | 59.8 | 26.5 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 1 | anytls | prism | COMPLETE | 711.87 | 30 | 1.44 | 1.188 | 0.484 | 0.078 | 46.2 | 17.2 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 1 | anytls | mihomo | COMPLETE | 793.78 | 25 | 1.29 | 0.859 | 0.391 | 0.094 | 60.2 | 27.1 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 2 | trojan | mihomo | COMPLETE | 1,016.33 | 20 | 1.01 | 0.688 | 0.375 | 0.109 | 59.4 | 25.7 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 2 | trojan | prism | COMPLETE | 1,058.53 | 22 | 0.98 | 0.891 | 0.453 | 0.141 | 45.6 | 16.3 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 2 | vless | mihomo | COMPLETE | 1,095.46 | 21 | 0.95 | 0.719 | 0.453 | 0.062 | 59.4 | 26.0 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 2 | vless | prism | COMPLETE | 1,083.26 | 20 | 0.93 | 0.844 | 0.422 | 0.109 | 45.6 | 16.5 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 2 | anytls | mihomo | COMPLETE | 933.09 | 22 | 1.10 | 0.812 | 0.406 | 0.078 | 60.3 | 27.2 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 2 | anytls | prism | COMPLETE | 700.30 | 30 | 1.47 | 1.172 | 0.484 | 0.047 | 46.3 | 17.1 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 3 | trojan | prism | COMPLETE | 1,077.94 | 19 | 0.93 | 0.781 | 0.531 | 0.125 | 45.6 | 16.3 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 3 | trojan | mihomo | COMPLETE | 1,155.74 | 18 | 0.92 | 0.688 | 0.391 | 0.141 | 59.4 | 25.7 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 3 | vless | prism | COMPLETE | 979.30 | 23 | 1.04 | 0.812 | 0.375 | 0.062 | 45.6 | 16.5 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 3 | vless | mihomo | COMPLETE | 927.52 | 23 | 1.13 | 0.734 | 0.375 | 0.062 | 59.3 | 25.6 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 3 | anytls | prism | COMPLETE | 721.27 | 29 | 1.40 | 1.219 | 0.484 | 0.047 | 46.2 | 17.1 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 3 | anytls | mihomo | COMPLETE | 964.90 | 23 | 1.07 | 0.844 | 0.375 | 0.094 | 59.8 | 26.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 1 | trojan | prism | COMPLETE | 661.01 | 32 | 12.37 | 11.406 | 4.406 | 0.469 | 48.8 | 16.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 1 | trojan | mihomo | COMPLETE | 1,069.83 | 32 | 7.62 | 5.688 | 3.141 | 0.594 | 60.7 | 27.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 1 | vless | prism | COMPLETE | 688.44 | 32 | 11.82 | 10.594 | 3.516 | 0.812 | 48.9 | 16.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 1 | vless | mihomo | COMPLETE | 1,044.04 | 32 | 7.79 | 5.484 | 3.094 | 0.562 | 60.4 | 27.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 1 | anytls | prism | COMPLETE | 507.61 | 32 | 16.14 | 14.891 | 4.438 | 1.172 | 49.0 | 17.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 1 | anytls | mihomo | COMPLETE | 1,062.99 | 32 | 7.67 | 6.609 | 3.203 | 0.656 | 60.5 | 27.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 2 | trojan | mihomo | COMPLETE | 1,253.70 | 32 | 6.54 | 5.078 | 2.953 | 0.562 | 60.4 | 27.0 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 2 | trojan | prism | COMPLETE | 680.64 | 32 | 12.00 | 10.453 | 4.188 | 0.703 | 48.9 | 16.5 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 2 | vless | mihomo | COMPLETE | 1,076.29 | 32 | 7.53 | 5.609 | 3.219 | 0.594 | 60.5 | 27.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 2 | vless | prism | COMPLETE | 684.58 | 32 | 11.89 | 10.719 | 3.719 | 0.547 | 48.9 | 16.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 2 | anytls | mihomo | COMPLETE | 1,031.08 | 32 | 7.87 | 6.094 | 2.953 | 0.594 | 60.5 | 27.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 2 | anytls | prism | COMPLETE | 512.95 | 32 | 15.88 | 14.797 | 4.312 | 1.141 | 48.7 | 17.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 3 | trojan | prism | COMPLETE | 697.10 | 32 | 11.71 | 10.828 | 3.719 | 0.859 | 49.1 | 16.5 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 3 | trojan | mihomo | COMPLETE | 971.57 | 32 | 8.43 | 5.609 | 3.438 | 0.594 | 60.7 | 27.4 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 3 | vless | prism | COMPLETE | 699.66 | 32 | 11.70 | 10.766 | 3.906 | 0.766 | 49.0 | 16.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 3 | vless | mihomo | COMPLETE | 1,053.51 | 32 | 7.77 | 5.375 | 3.016 | 0.688 | 60.2 | 27.2 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 3 | anytls | prism | COMPLETE | 493.96 | 32 | 16.59 | 14.391 | 4.672 | 0.953 | 49.1 | 17.4 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 3 | anytls | mihomo | COMPLETE | 969.59 | 32 | 8.42 | 6.594 | 3.453 | 0.547 | 60.5 | 27.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 4 | trojan | mihomo | COMPLETE | 1,098.08 | 32 | 7.40 | 5.766 | 3.219 | 0.688 | 60.4 | 26.9 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 4 | trojan | prism | COMPLETE | 705.29 | 32 | 11.57 | 10.391 | 3.828 | 0.703 | 48.7 | 16.5 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 4 | vless | mihomo | COMPLETE | 1,150.99 | 32 | 7.13 | 5.391 | 2.875 | 0.484 | 60.6 | 27.5 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 4 | vless | prism | COMPLETE | 720.14 | 32 | 11.29 | 10.766 | 4.078 | 0.594 | 48.7 | 16.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 4 | anytls | mihomo | COMPLETE | 954.54 | 32 | 8.51 | 6.453 | 3.312 | 0.641 | 60.2 | 27.4 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 4 | anytls | prism | COMPLETE | 480.41 | 32 | 17.00 | 14.797 | 4.094 | 1.000 | 48.7 | 17.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 5 | trojan | prism | COMPLETE | 707.46 | 32 | 11.56 | 10.859 | 3.484 | 0.453 | 48.6 | 16.5 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 5 | trojan | mihomo | COMPLETE | 1,045.20 | 32 | 7.78 | 5.344 | 2.922 | 0.688 | 60.4 | 27.2 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 5 | vless | prism | COMPLETE | 673.28 | 32 | 12.07 | 10.672 | 3.703 | 0.672 | 48.8 | 16.6 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 5 | vless | mihomo | COMPLETE | 1,274.03 | 32 | 6.33 | 5.484 | 3.375 | 0.500 | 60.5 | 27.4 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 5 | anytls | prism | COMPLETE | 469.85 | 32 | 17.34 | 15.125 | 4.875 | 1.266 | 48.8 | 17.3 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 5 | anytls | mihomo | COMPLETE | 1,100.51 | 32 | 7.42 | 6.547 | 3.562 | 0.531 | 60.6 | 27.7 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | 1 | trojan | prism | COMPLETE | 635.29 | 32 | 12.84 | 11.641 | 4.109 | 0.703 | 48.6 | 17.2 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | 1 | trojan | mihomo | COMPLETE | 996.59 | 32 | 8.19 | 5.391 | 3.172 | 0.875 | 60.5 | 27.1 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 1 | trojan | prism | COMPLETE | 639.36 | 32 | 12.79 | 11.812 | 4.578 | 0.719 | 49.0 | 16.7 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 1 | trojan | mihomo | COMPLETE | 1,211.23 | 32 | 6.81 | 5.531 | 3.078 | 0.812 | 60.6 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 1 | vless | prism | COMPLETE | 747.20 | 32 | 10.92 | 10.234 | 3.719 | 0.859 | 49.0 | 16.7 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 1 | vless | mihomo | COMPLETE | 1,221.61 | 32 | 6.68 | 5.625 | 3.250 | 0.734 | 60.4 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 1 | anytls | prism | COMPLETE | 462.28 | 32 | 17.78 | 15.078 | 4.750 | 1.375 | 49.0 | 17.4 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 1 | anytls | mihomo | COMPLETE | 1,101.62 | 32 | 7.38 | 6.500 | 3.656 | 0.594 | 60.2 | 27.2 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 2 | trojan | mihomo | COMPLETE | 1,247.22 | 32 | 6.49 | 5.375 | 3.109 | 0.641 | 60.5 | 27.1 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 2 | trojan | prism | COMPLETE | 737.97 | 32 | 11.11 | 10.156 | 3.891 | 0.531 | 48.7 | 16.6 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 2 | vless | mihomo | COMPLETE | 1,369.96 | 32 | 5.96 | 5.469 | 3.016 | 0.562 | 60.5 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 2 | vless | prism | COMPLETE | 745.11 | 32 | 10.99 | 10.156 | 4.250 | 0.422 | 48.7 | 16.7 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 2 | anytls | mihomo | COMPLETE | 1,212.87 | 32 | 6.76 | 6.547 | 3.609 | 0.719 | 60.4 | 27.6 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 2 | anytls | prism | COMPLETE | 516.73 | 32 | 15.83 | 14.844 | 4.922 | 1.531 | 48.8 | 17.4 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 3 | trojan | prism | COMPLETE | 720.75 | 32 | 11.38 | 10.828 | 4.344 | 0.969 | 48.6 | 16.6 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 3 | trojan | mihomo | COMPLETE | 1,310.26 | 32 | 6.29 | 5.688 | 3.266 | 0.609 | 60.4 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 3 | vless | prism | COMPLETE | 763.76 | 32 | 10.72 | 10.203 | 4.484 | 0.766 | 48.9 | 16.7 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 3 | vless | mihomo | COMPLETE | 1,296.37 | 32 | 6.34 | 5.547 | 3.062 | 1.016 | 60.4 | 27.4 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 3 | anytls | prism | COMPLETE | 510.47 | 32 | 16.06 | 14.438 | 4.938 | 1.281 | 49.0 | 17.4 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 3 | anytls | mihomo | COMPLETE | 1,122.37 | 32 | 7.24 | 6.641 | 3.250 | 0.719 | 60.2 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 4 | trojan | mihomo | COMPLETE | 1,227.97 | 32 | 6.67 | 5.719 | 3.406 | 0.859 | 60.6 | 27.2 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 4 | trojan | prism | COMPLETE | 731.17 | 32 | 11.14 | 10.703 | 4.234 | 0.938 | 49.0 | 16.6 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 4 | vless | mihomo | COMPLETE | 1,260.86 | 32 | 6.41 | 5.484 | 3.250 | 0.734 | 60.3 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 4 | vless | prism | COMPLETE | 753.07 | 32 | 10.85 | 10.188 | 4.219 | 0.750 | 49.1 | 16.7 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 4 | anytls | mihomo | COMPLETE | 1,138.86 | 32 | 7.21 | 6.469 | 3.359 | 0.875 | 60.4 | 27.5 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 4 | anytls | prism | COMPLETE | 543.88 | 32 | 15.07 | 14.234 | 5.188 | 1.219 | 49.0 | 17.4 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 5 | trojan | prism | COMPLETE | 698.21 | 32 | 11.69 | 10.578 | 4.312 | 0.703 | 48.8 | 16.6 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 5 | trojan | mihomo | COMPLETE | 1,228.53 | 32 | 6.61 | 5.719 | 3.172 | 0.656 | 60.8 | 27.3 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 5 | vless | prism | COMPLETE | 750.03 | 32 | 10.85 | 10.141 | 3.812 | 0.656 | 49.0 | 16.7 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 5 | vless | mihomo | COMPLETE | 1,332.03 | 32 | 6.12 | 5.359 | 2.953 | 0.656 | 60.1 | 26.9 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 5 | anytls | prism | COMPLETE | 499.30 | 32 | 16.42 | 14.688 | 4.703 | 0.906 | 48.7 | 17.4 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 5 | anytls | mihomo | COMPLETE | 946.20 | 32 | 8.57 | 6.719 | 3.531 | 0.703 | 60.3 | 27.4 |

## 附录 B：命令与原始字节索引（全报告）

每行给出被脱敏的命令描述与它对应的证据记录；原始字节按记录号在证据文件中取回。

| 运行 | 标签 | 命令 | 证据记录 |
|---|---|---|---|
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 6, 4, 7 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 8 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 50789 -target-port 50790 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 15, 4, 16 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-trojan-prism prism command redacted | PrismBaseline.exe r1-trojan-prism.json | 17, 4, 18 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-trojan-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 50790 | 19 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 50917 -target-port 50918 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 23, 4, 24 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-trojan-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r1-trojan-mihomo.yaml | 25, 4, 26 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-trojan-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 50918 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 50974 -target-port 50975 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 30, 4, 31 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-vless-prism prism command redacted | PrismBaseline.exe r1-vless-prism.json | 32, 4, 33 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-vless-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 50975 | 34 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 51021 -target-port 51022 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 38, 4, 39 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-vless-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r1-vless-mihomo.yaml | 40, 4, 41 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-vless-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 51022 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 51028 -target-port 51029 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 45, 4, 46 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-anytls-prism prism command redacted | PrismBaseline.exe r1-anytls-prism.json | 47, 4, 48 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-anytls-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 51029 | 49 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 51037 -target-port 51038 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 53, 4, 54 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-anytls-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r1-anytls-mihomo.yaml | 55, 4, 56 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r1-anytls-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 51038 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 51062 -target-port 51063 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 60, 4, 61 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-trojan-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r2-trojan-mihomo.yaml | 62, 4, 63 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-trojan-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 51063 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 51075 -target-port 51076 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 67, 4, 68 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-trojan-prism prism command redacted | PrismBaseline.exe r2-trojan-prism.json | 69, 4, 70 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-trojan-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 51076 | 71 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 57371 -target-port 57372 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 75, 4, 76 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-vless-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r2-vless-mihomo.yaml | 77, 4, 78 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-vless-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57372 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 57402 -target-port 57403 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 82, 4, 83 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-vless-prism prism command redacted | PrismBaseline.exe r2-vless-prism.json | 84, 4, 85 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-vless-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57403 | 86 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 57476 -target-port 57477 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 90, 4, 91 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-anytls-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r2-anytls-mihomo.yaml | 92, 4, 93 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-anytls-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57477 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 57483 -target-port 57484 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 97, 4, 98 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-anytls-prism prism command redacted | PrismBaseline.exe r2-anytls-prism.json | 99, 4, 100 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r2-anytls-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57484 | 101 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 57490 -target-port 57491 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 105, 4, 106 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-trojan-prism prism command redacted | PrismBaseline.exe r3-trojan-prism.json | 107, 4, 108 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-trojan-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57491 | 109 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 57518 -target-port 57519 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 113, 4, 114 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-trojan-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r3-trojan-mihomo.yaml | 115, 4, 116 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-trojan-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57519 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 57526 -target-port 57527 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 120, 4, 121 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-vless-prism prism command redacted | PrismBaseline.exe r3-vless-prism.json | 122, 4, 123 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-vless-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57527 | 124 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 57532 -target-port 57533 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 128, 4, 129 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-vless-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r3-vless-mihomo.yaml | 130, 4, 131 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-vless-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 57533 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 52336 -target-port 52337 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 135, 4, 136 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-anytls-prism prism command redacted | PrismBaseline.exe r3-anytls-prism.json | 137, 4, 138 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-anytls-prism target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 52337 | 139 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 52392 -target-port 52393 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s | 143, 4, 144 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-anytls-mihomo mihomo command redacted | PrismMihomoBenchmark-20261104-multi.exe -d <local-path> -f r3-anytls-mihomo.yaml | 145, 4, 146 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | r3-anytls-mihomo target command redacted | NativeLoopbackM0-M1Barrier-20261106.exe -role server -workload single -target-port 52393 | - |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | source-head-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 6, 4, 7 |
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | source-status-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | - |
| 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 150, 4, 151 |
| 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 8 |
| 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 52369 -target-port 52370 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 158, 4, 159 |
| 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a | r1-trojan-prism prism command redacted | Prism.exe r1-trojan-prism.json | 160, 4, 161 |
| 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a | r1-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52370 -single-bytes 8589934592 | 162, 163 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 150, 4, 166 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 8 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 62025 -target-port 62026 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 173, 4, 174 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-trojan-prism prism command redacted | Prism.exe r1-trojan-prism.json | 175, 4, 176 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62026 -single-bytes 8589934592 | 177 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 55490 -target-port 55491 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 181, 4, 182 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-trojan-mihomo.yaml | 183, 4, 184 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55491 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 52389 -target-port 52390 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 188, 4, 189 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-vless-prism prism command redacted | Prism.exe r1-vless-prism.json | 190, 4, 191 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52390 -single-bytes 8589934592 | 192 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 61498 -target-port 61499 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 196, 4, 197 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-vless-mihomo.yaml | 198, 4, 199 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 61499 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 63708 -target-port 63710 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 203, 4, 204 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-anytls-prism prism command redacted | Prism.exe r1-anytls-prism.json | 205, 4, 206 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63710 -single-bytes 8589934592 | 207 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 63630 -target-port 63632 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 211, 4, 212 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-anytls-mihomo.yaml | 213, 4, 214 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r1-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63632 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 53884 -target-port 53885 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 218, 4, 219 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-trojan-mihomo.yaml | 220, 4, 221 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 53885 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 60671 -target-port 60672 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 225, 4, 226 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-trojan-prism prism command redacted | Prism.exe r2-trojan-prism.json | 227, 4, 228 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60672 -single-bytes 8589934592 | 229 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 56343 -target-port 56344 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 233, 4, 234 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-vless-mihomo.yaml | 235, 4, 236 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 56344 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 64540 -target-port 64541 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 240, 4, 241 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-vless-prism prism command redacted | Prism.exe r2-vless-prism.json | 242, 4, 243 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64541 -single-bytes 8589934592 | 244 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 53375 -target-port 53376 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 248, 4, 249 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-anytls-mihomo.yaml | 250, 4, 251 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 53376 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 61908 -target-port 61909 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 255, 4, 256 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-anytls-prism prism command redacted | Prism.exe r2-anytls-prism.json | 257, 4, 258 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r2-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 61909 -single-bytes 8589934592 | 259 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 52712 -target-port 52713 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 263, 4, 264 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-trojan-prism prism command redacted | Prism.exe r3-trojan-prism.json | 265, 4, 266 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52713 -single-bytes 8589934592 | 267 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 55307 -target-port 55308 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 271, 4, 272 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-trojan-mihomo.yaml | 273, 4, 274 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55308 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 59995 -target-port 59996 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 278, 4, 279 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-vless-prism prism command redacted | Prism.exe r3-vless-prism.json | 280, 4, 281 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59996 -single-bytes 8589934592 | 282 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 49496 -target-port 49497 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 286, 4, 287 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-vless-mihomo.yaml | 288, 4, 289 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49497 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 60258 -target-port 60259 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 293, 4, 294 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-anytls-prism prism command redacted | Prism.exe r3-anytls-prism.json | 295, 4, 296 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60259 -single-bytes 8589934592 | 297 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 64539 -target-port 64542 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 301, 4, 302 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-anytls-mihomo.yaml | 303, 4, 304 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r3-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64542 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 52340 -target-port 52341 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 308, 4, 309 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-trojan-mihomo.yaml | 310, 4, 311 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52341 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 63004 -target-port 63005 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 315, 4, 316 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-trojan-prism prism command redacted | Prism.exe r4-trojan-prism.json | 317, 4, 318 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63005 -single-bytes 8589934592 | 319 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 63634 -target-port 63635 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 323, 4, 324 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-vless-mihomo.yaml | 325, 4, 326 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63635 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 62679 -target-port 62680 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 330, 4, 331 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-vless-prism prism command redacted | Prism.exe r4-vless-prism.json | 332, 4, 333 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62680 -single-bytes 8589934592 | 334 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 61579 -target-port 61580 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 338, 4, 339 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-anytls-mihomo.yaml | 340, 4, 341 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 61580 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59380 -target-port 59381 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 345, 4, 346 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-anytls-prism prism command redacted | Prism.exe r4-anytls-prism.json | 347, 4, 348 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r4-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59381 -single-bytes 8589934592 | 349 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 53780 -target-port 53781 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 353, 4, 354 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-trojan-prism prism command redacted | Prism.exe r5-trojan-prism.json | 355, 4, 356 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 53781 -single-bytes 8589934592 | 357 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 63631 -target-port 63633 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 361, 4, 362 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-trojan-mihomo.yaml | 363, 4, 364 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63633 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 51867 -target-port 51868 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 368, 4, 369 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-vless-prism prism command redacted | Prism.exe r5-vless-prism.json | 370, 4, 371 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 51868 -single-bytes 8589934592 | 372 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 52386 -target-port 52387 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 376, 4, 377 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-vless-mihomo.yaml | 378, 4, 379 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52387 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 53777 -target-port 53778 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 383, 4, 384 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-anytls-prism prism command redacted | Prism.exe r5-anytls-prism.json | 385, 4, 386 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 53778 -single-bytes 8589934592 | 387 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 52042 -target-port 52043 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 391, 4, 392 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-anytls-mihomo.yaml | 393, 4, 394 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | r5-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52043 -single-bytes 8589934592 | - |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | source-head-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 150, 4, 166 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | source-status-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | - |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 150, 4, 398 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 8 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-prism profiler command redacted | NativeG1Sampler.exe 28720 134389671353926029 <local-path>\build\src\Prism.exe 7162B9B0C505D0DC2D722C0B51AA8CF442665BBA2F1E80DF79E9A88A79750B2F Local\PrismM0Profile-fd7796058ec74a3e93bc931e4833bfe4-rea… | 405, 406, 4, 407 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 54033 -target-port 54043 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 408, 4, 409 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-prism prism command redacted | Prism.exe r1-trojan-prism.json | 410, 4, 411 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54043 -single-bytes 8589934592 | 412 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 63871 -target-port 63872 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 416, 4, 417 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-trojan-mihomo.yaml | 418, 4, 419 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | r1-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63872 -single-bytes 8589934592 | - |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | source-head-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 150, 4, 398 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | source-status-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 422, 4, 423 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 8 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 63855 -target-port 63856 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 430, 4, 431 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-trojan-prism prism command redacted | Prism.exe r1-trojan-prism.json | 432, 4, 433 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63856 -single-bytes 8589934592 | 434 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 54108 -target-port 54109 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 438, 4, 439 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-trojan-mihomo.yaml | 440, 4, 441 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54109 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 65063 -target-port 65064 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 445, 4, 446 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-vless-prism prism command redacted | Prism.exe r1-vless-prism.json | 447, 4, 448 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65064 -single-bytes 8589934592 | 449 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 65076 -target-port 65077 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 453, 4, 454 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-vless-mihomo.yaml | 455, 4, 456 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65077 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 57135 -target-port 57136 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 460, 4, 461 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-anytls-prism prism command redacted | Prism.exe r1-anytls-prism.json | 462, 4, 463 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 57136 -single-bytes 8589934592 | 464 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59549 -target-port 59550 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 468, 4, 469 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-anytls-mihomo.yaml | 470, 4, 471 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r1-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59550 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 59562 -target-port 59563 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 475, 4, 476 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-trojan-mihomo.yaml | 477, 4, 478 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59563 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 55469 -target-port 55470 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 482, 4, 483 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-trojan-prism prism command redacted | Prism.exe r2-trojan-prism.json | 484, 4, 485 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55470 -single-bytes 8589934592 | 486 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 55483 -target-port 55484 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 490, 4, 491 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-vless-mihomo.yaml | 492, 4, 493 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55484 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 57774 -target-port 57775 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 497, 4, 498 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-vless-prism prism command redacted | Prism.exe r2-vless-prism.json | 499, 4, 500 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 57775 -single-bytes 8589934592 | 501 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 51194 -target-port 51195 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 505, 4, 506 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-anytls-mihomo.yaml | 507, 4, 508 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 51195 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 54817 -target-port 54818 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 512, 4, 513 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-anytls-prism prism command redacted | Prism.exe r2-anytls-prism.json | 514, 4, 515 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r2-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54818 -single-bytes 8589934592 | 516 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 60778 -target-port 60779 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 520, 4, 521 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-trojan-prism prism command redacted | Prism.exe r3-trojan-prism.json | 522, 4, 523 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60779 -single-bytes 8589934592 | 524 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 60853 -target-port 60854 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 528, 4, 529 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-trojan-mihomo.yaml | 530, 4, 531 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60854 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 60917 -target-port 60918 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 535, 4, 536 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-vless-prism prism command redacted | Prism.exe r3-vless-prism.json | 537, 4, 538 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60918 -single-bytes 8589934592 | 539 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 60984 -target-port 60985 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 543, 4, 544 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-vless-mihomo.yaml | 545, 4, 546 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60985 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 61023 -target-port 61024 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 550, 4, 551 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-anytls-prism prism command redacted | Prism.exe r3-anytls-prism.json | 552, 4, 553 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 61024 -single-bytes 8589934592 | 554 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 65416 -target-port 65417 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 558, 4, 559 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-anytls-mihomo.yaml | 560, 4, 561 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r3-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65417 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 58975 -target-port 58976 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 565, 4, 566 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-trojan-mihomo.yaml | 567, 4, 568 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 58976 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 60009 -target-port 60010 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 572, 4, 573 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-trojan-prism prism command redacted | Prism.exe r4-trojan-prism.json | 574, 4, 575 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60010 -single-bytes 8589934592 | 576 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 59897 -target-port 59898 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 580, 4, 581 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-vless-mihomo.yaml | 582, 4, 583 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59898 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 63643 -target-port 63644 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 587, 4, 588 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-vless-prism prism command redacted | Prism.exe r4-vless-prism.json | 589, 4, 590 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 63644 -single-bytes 8589934592 | 591 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 60822 -target-port 60823 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 595, 4, 596 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-anytls-mihomo.yaml | 597, 4, 598 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60823 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 56033 -target-port 56034 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 602, 4, 603 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-anytls-prism prism command redacted | Prism.exe r4-anytls-prism.json | 604, 4, 605 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r4-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 56034 -single-bytes 8589934592 | 606 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 56074 -target-port 56075 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 610, 4, 611 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-trojan-prism prism command redacted | Prism.exe r5-trojan-prism.json | 612, 4, 613 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 56075 -single-bytes 8589934592 | 614 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 58705 -target-port 58706 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 618, 4, 619 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-trojan-mihomo.yaml | 620, 4, 621 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 58706 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 58754 -target-port 58755 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 625, 4, 626 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-vless-prism prism command redacted | Prism.exe r5-vless-prism.json | 627, 4, 628 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 58755 -single-bytes 8589934592 | 629 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 61165 -target-port 61166 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 633, 4, 634 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-vless-mihomo.yaml | 635, 4, 636 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 61166 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 58947 -target-port 58948 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 640, 4, 641 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-anytls-prism prism command redacted | Prism.exe r5-anytls-prism.json | 642, 4, 643 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 58948 -single-bytes 8589934592 | 644 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59079 -target-port 59080 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 648, 4, 649 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-anytls-mihomo.yaml | 250, 4, 650 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | r5-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59080 -single-bytes 8589934592 | - |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | source-head-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 422, 4, 423 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | source-status-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 6, 7, 8 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 9 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-baseline client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 57661 -target-port 57662 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 17, 18, 19 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-baseline baseline command redacted | PrismBeforeConnector.exe r1-trojan-baseline.json | 20, 21, 22 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 57662 -single-bytes 8589934592 | 23 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 57798 -target-port 57799 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 29, 30, 31 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-prism prism command redacted | PrismBeforeConnector.exe r1-trojan-prism.json | 32, 33, 34 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 57799 -single-bytes 8589934592 | 35 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 52974 -target-port 52975 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 41, 42, 43 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-trojan-mihomo.yaml | 44, 45, 46 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 52975 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-baseline client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 59192 -target-port 59193 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 52, 53, 54 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-baseline baseline command redacted | PrismBeforeConnector.exe r1-vless-baseline.json | 55, 56, 57 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59193 -single-bytes 8589934592 | 58 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 57311 -target-port 57312 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 64, 65, 66 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-prism prism command redacted | PrismBeforeConnector.exe r1-vless-prism.json | 67, 68, 69 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 57312 -single-bytes 8589934592 | 70 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 64577 -target-port 64578 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 76, 77, 78 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-vless-mihomo.yaml | 79, 80, 81 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64578 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-baseline client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 64636 -target-port 64637 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 87, 88, 89 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-baseline baseline command redacted | PrismBeforeConnector.exe r1-anytls-baseline.json | 90, 91, 92 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64637 -single-bytes 8589934592 | 93 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 49401 -target-port 49402 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 99, 100, 101 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-prism prism command redacted | PrismBeforeConnector.exe r1-anytls-prism.json | 102, 103, 104 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49402 -single-bytes 8589934592 | 105 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 49512 -target-port 49513 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 111, 112, 113 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-anytls-mihomo.yaml | 114, 115, 116 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r1-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49513 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 49524 -target-port 49525 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 122, 123, 124 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-trojan-mihomo.yaml | 125, 126, 127 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49525 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 49572 -target-port 49573 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 133, 134, 135 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-prism prism command redacted | PrismBeforeConnector.exe r2-trojan-prism.json | 136, 137, 138 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49573 -single-bytes 8589934592 | 139 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-baseline client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 49622 -target-port 49623 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 145, 146, 147 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-baseline baseline command redacted | PrismBeforeConnector.exe r2-trojan-baseline.json | 148, 149, 150 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-trojan-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49623 -single-bytes 8589934592 | 151 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 62307 -target-port 62308 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 157, 158, 159 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-vless-mihomo.yaml | 160, 161, 162 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62308 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 62330 -target-port 62331 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 168, 169, 170 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-prism prism command redacted | PrismBeforeConnector.exe r2-vless-prism.json | 171, 172, 173 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62331 -single-bytes 8589934592 | 174 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-baseline client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 62465 -target-port 62466 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 180, 181, 182 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-baseline baseline command redacted | PrismBeforeConnector.exe r2-vless-baseline.json | 183, 184, 185 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-vless-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62466 -single-bytes 8589934592 | 186 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 62555 -target-port 62556 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 192, 193, 194 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r2-anytls-mihomo.yaml | 195, 196, 197 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62556 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 62914 -target-port 62915 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 203, 204, 205 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-prism prism command redacted | PrismBeforeConnector.exe r2-anytls-prism.json | 206, 207, 208 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62915 -single-bytes 8589934592 | 209 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-baseline client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 64774 -target-port 64775 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 215, 216, 217 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-baseline baseline command redacted | PrismBeforeConnector.exe r2-anytls-baseline.json | 218, 219, 220 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r2-anytls-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64775 -single-bytes 8589934592 | 221 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 65004 -target-port 65005 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 227, 228, 229 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-prism prism command redacted | PrismBeforeConnector.exe r3-trojan-prism.json | 230, 231, 232 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65005 -single-bytes 8589934592 | 233 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-baseline client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 65034 -target-port 65035 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 239, 240, 241 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-baseline baseline command redacted | PrismBeforeConnector.exe r3-trojan-baseline.json | 242, 243, 244 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65035 -single-bytes 8589934592 | 245 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 65062 -target-port 65063 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 251, 252, 253 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-trojan-mihomo.yaml | 254, 255, 256 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65063 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 50775 -target-port 50777 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 262, 263, 264 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-prism prism command redacted | PrismBeforeConnector.exe r3-vless-prism.json | 265, 266, 267 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 50777 -single-bytes 8589934592 | 268 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-baseline client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 64536 -target-port 64538 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 274, 275, 276 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-baseline baseline command redacted | PrismBeforeConnector.exe r3-vless-baseline.json | 277, 278, 279 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64538 -single-bytes 8589934592 | 280 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 64576 -target-port 64577 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 286, 287, 288 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-vless-mihomo.yaml | 289, 290, 291 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64577 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 64614 -target-port 64615 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 297, 298, 299 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-prism prism command redacted | PrismBeforeConnector.exe r3-anytls-prism.json | 300, 301, 302 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 64615 -single-bytes 8589934592 | 303 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-baseline client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 62819 -target-port 62820 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 309, 310, 311 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-baseline baseline command redacted | PrismBeforeConnector.exe r3-anytls-baseline.json | 312, 313, 314 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62820 -single-bytes 8589934592 | 315 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 62901 -target-port 62902 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 321, 322, 323 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r3-anytls-mihomo.yaml | 324, 325, 326 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r3-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62902 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-baseline client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 62946 -target-port 62947 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 332, 333, 334 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-baseline baseline command redacted | PrismBeforeConnector.exe r4-trojan-baseline.json | 335, 336, 337 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 62947 -single-bytes 8589934592 | 338 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 54914 -target-port 54915 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 344, 345, 346 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-trojan-mihomo.yaml | 347, 348, 349 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54915 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 54934 -target-port 54935 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 355, 356, 357 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-prism prism command redacted | PrismBeforeConnector.exe r4-trojan-prism.json | 358, 359, 360 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54935 -single-bytes 8589934592 | 361 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-baseline client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 55064 -target-port 55065 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 367, 368, 369 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-baseline baseline command redacted | PrismBeforeConnector.exe r4-vless-baseline.json | 370, 371, 372 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55065 -single-bytes 8589934592 | 373 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 55310 -target-port 55311 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 379, 380, 381 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-vless-mihomo.yaml | 382, 383, 384 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55311 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 59895 -target-port 59896 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 390, 391, 392 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-prism prism command redacted | PrismBeforeConnector.exe r4-vless-prism.json | 393, 394, 395 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59896 -single-bytes 8589934592 | 396 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-baseline client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59975 -target-port 59976 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 402, 403, 404 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-baseline baseline command redacted | PrismBeforeConnector.exe r4-anytls-baseline.json | 405, 406, 407 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59976 -single-bytes 8589934592 | 408 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 55050 -target-port 55052 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 414, 415, 416 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r4-anytls-mihomo.yaml | 417, 418, 419 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55052 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 55336 -target-port 55337 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 425, 426, 427 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-prism prism command redacted | PrismBeforeConnector.exe r4-anytls-prism.json | 428, 429, 430 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r4-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55337 -single-bytes 8589934592 | 431 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 55421 -target-port 55422 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 437, 438, 439 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-prism prism command redacted | PrismBeforeConnector.exe r5-trojan-prism.json | 440, 441, 442 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 55422 -single-bytes 8589934592 | 443 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 54735 -target-port 54736 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 449, 450, 451 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-trojan-mihomo.yaml | 452, 453, 454 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54736 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-baseline client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 54786 -target-port 54787 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 460, 461, 462 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-baseline baseline command redacted | PrismBeforeConnector.exe r5-trojan-baseline.json | 463, 464, 465 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-trojan-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54787 -single-bytes 8589934592 | 466 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 54876 -target-port 54877 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 472, 473, 474 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-prism prism command redacted | PrismBeforeConnector.exe r5-vless-prism.json | 475, 476, 477 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54877 -single-bytes 8589934592 | 478 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 54917 -target-port 54918 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 484, 485, 486 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-vless-mihomo.yaml | 487, 488, 489 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54918 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-baseline client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 54965 -target-port 54966 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 495, 496, 497 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-baseline baseline command redacted | PrismBeforeConnector.exe r5-vless-baseline.json | 498, 499, 500 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-vless-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 54966 -single-bytes 8589934592 | 501 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59683 -target-port 59684 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 507, 508, 509 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-prism prism command redacted | PrismBeforeConnector.exe r5-anytls-prism.json | 510, 511, 512 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59684 -single-bytes 8589934592 | 513 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59920 -target-port 59921 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 519, 520, 521 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r5-anytls-mihomo.yaml | 522, 523, 524 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59921 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-baseline client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 60054 -target-port 60055 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 530, 531, 532 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-baseline baseline command redacted | PrismBeforeConnector.exe r5-anytls-baseline.json | 533, 534, 535 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r5-anytls-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 60055 -single-bytes 8589934592 | 536 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 49155 -target-port 49156 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 542, 543, 544 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r6-trojan-mihomo.yaml | 545, 546, 547 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 49156 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-baseline client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 65199 -target-port 65200 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 553, 554, 555 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-baseline baseline command redacted | PrismBeforeConnector.exe r6-trojan-baseline.json | 556, 557, 558 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65200 -single-bytes 8589934592 | 559 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 65240 -target-port 65241 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 565, 566, 567 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-prism prism command redacted | PrismBeforeConnector.exe r6-trojan-prism.json | 568, 569, 570 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 65241 -single-bytes 8589934592 | 571 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-mihomo client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 58909 -target-port 58910 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 577, 578, 579 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r6-vless-mihomo.yaml | 580, 581, 582 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 58910 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-baseline client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 58950 -target-port 58951 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 588, 589, 590 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-baseline baseline command redacted | PrismBeforeConnector.exe r6-vless-baseline.json | 591, 592, 593 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 58951 -single-bytes 8589934592 | 594 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-prism client command redacted | NativeTlsM0.exe -protocol vless -proxy-port 59294 -target-port 59295 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 600, 601, 602 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-prism prism command redacted | PrismBeforeConnector.exe r6-vless-prism.json | 603, 604, 605 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-vless-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59295 -single-bytes 8589934592 | 606 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-mihomo client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59386 -target-port 59387 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 612, 613, 614 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r6-anytls-mihomo.yaml | 615, 616, 617 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59387 -single-bytes 8589934592 | - |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-baseline client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 59436 -target-port 59437 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 623, 624, 625 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-baseline baseline command redacted | PrismBeforeConnector.exe r6-anytls-baseline.json | 626, 627, 628 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-baseline target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 59437 -single-bytes 8589934592 | 629 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-prism client command redacted | NativeTlsM0.exe -protocol anytls -proxy-port 53371 -target-port 53372 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 635, 636, 637 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-prism prism command redacted | PrismBeforeConnector.exe r6-anytls-prism.json | 638, 639, 640 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | r6-anytls-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 53372 -single-bytes 8589934592 | 641 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | source-head-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 646, 647, 648 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | source-status-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | - |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | source-head-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 6, 7, 8 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | source-status-before git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | 9 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-prism profiler command redacted | NativeG1Sampler.exe 19744 134389736837654740 <local-path>\build\src\Prism.exe AED85F2DDB65C615F768BBCBA24A31C55035DC335BB3116C8E86CDDAB7C92849 Local\PrismM0Profile-42760eaaa3b54b2c88fe3651626fc309-rea… | 17, 18, 19, 20, 21, 22 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-prism client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 51645 -target-port 51646 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 23, 24, 25 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-prism prism command redacted | Prism.exe r1-trojan-prism.json | 26, 27, 28 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-prism target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 51646 -single-bytes 8589934592 | 29 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-mihomo client command redacted | NativeTlsM0.exe -protocol trojan -proxy-port 51735 -target-port 51736 -server-name tls.m0.invalid -ca <local-path>\ca.pem -timeout 120s -single-bytes 8589934592 | 35, 36, 37 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-mihomo mihomo command redacted | Mihomo-v1.19.32-mihomo.exe -d <local-path> -f r1-trojan-mihomo.yaml | 38, 39, 40 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | r1-trojan-mihomo target command redacted | NativeLoopbackM0.exe -role server -workload single -target-port 51736 -single-bytes 8589934592 | - |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | source-head-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false rev-parse HEAD | 45, 46, 47 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | source-status-after git command redacted | git.exe --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=normal | - |

## 附录 C：汇总与归档

| 运行 | 尝试/预期/完成 | 总门槛 | 采集 | scratch | cleanupErrors | 进程记录数 | 完成时间 |
|---|---|---|---|---:|---:|---|
| 20261112-204712-cc42458b051348b88e255d58b3e14dcb | 18/18/18 | FAIL | COMPLETE | REMOVED | 0 | 58 | 2026/11/12 20:48:33 |
| 20261112-221322-1abacd3921f74258a1c929a9f9f37f1a | 0/30/0 | NOT_PROVEN | INCOMPLETE | REMOVED | 0 | 5 | 2026/11/12 22:13:40 |
| 20261112-221620-0e5543f6b36b482a8b0cc4860393ea7d | 30/30/30 | FAIL | COMPLETE | REMOVED | 0 | 94 | 2026/11/12 22:23:42 |
| 20261112-222533-f6910b4eb4114ed8b61226a335aba6bc | 2/2/2 | NOT_PROVEN | COMPLETE | REMOVED | 0 | 11 | 2026/11/12 22:26:07 |
| 20261112-225210-31fc7e0de67e4df285fbbcd2af31fc00 | 30/30/30 | FAIL | COMPLETE | REMOVED | 0 | 94 | 2026/11/12 23:00:30 |
| 20261112-233529-5fc373e5524a47a9a0c145701e6e7039 | 54/54/54 | FAIL | COMPLETE | REMOVED | 0 | 166 | 2026/11/12 23:50:14 |
| 20261113-001441-0476e0b35c8341879c1c50eac9ab9e08 | 2/2/2 | NOT_PROVEN | COMPLETE | REMOVED | 0 | 11 | 2026/11/13 0:15:13 |

## 产物与清理

- 最终报告：`Scripts/Performance/TransportAllProtocols-20261112.md`（本文件）。
- 保留证据：`build/TransportAllProtocolsEvidence-20261112-201819-a89b88928bf042ef94bd0f9e90ab6677`（2,747 文件 / 401.4 MiB；引用原因：原始命令字节、测量负载与逐轮日志的唯一副本，被本报告与 `Docs/Plan/State.md` 引用）。
- 本机归档：`TaskWorkspace/TransportAllProtocols/TransportAllProtocols-20261112.full.md`（117,508 行 / 3,554,023 字节；Git 忽略；引用原因：被压缩掉的 80 段逐样本遥测在证据目录中没有对应副本）。该归档一度随旧任务文件夹被整体删除，后从 Git 对象库（blob `5c5d7fe7e8ed4b11e8fb985e3650972fabc584b2`）逐行还原并校验地标行号。
- 已删除脚本：`Scripts/` 下 32 个 2026-11-03 至 11-08 的一次性实验脚本（既无入向引用，也不被当前工具链调用）已移出并删除。
- 已迁出的性能工具链：27 个 runner/benchmark/统计脚本（含全部 `.mjs`）连同 `NativeTcpEchoBenchmark/`、`NativeTcpEchoTarget/` 两个 Go 源码目录，已从 `Scripts/Performance/` 迁至 Git 忽略的 `TaskWorkspace/Scripts/`；构建出的 benchmark 可执行文件仍位于 `build/`。该目录位于仓库根下两层，脚本自身 `$PSScriptRoot/../..` 的仓库根解析保持正确；`Scripts/Performance/README.md` 的命令示例已同步更新为新路径。
- 仍在仓库的正式历史报告：`Scripts/Performance/NativeM1TransportRewrite-20261106.md`（M0/M1 里程碑）与 `Scripts/Performance/NativeGateBaselineReport.md`，按“正式报告长期保留”规则留在原位。
- 已删除：`build/` 顶层 990 个一次性文件（12.32 MiB：568 个遥测 JSONL、124 个 `.owner` 标记、124 个诊断 txt、59 个探针源码、41 个 `cc*` 汇编临时文件、38 个 `make*.bat`、13 个日志、8 个脚本副本、7 个采样 JSON、2 个一次性 exe 等），经 `CleanupPrismArtifacts.ps1 -DryRun` 判定 `DRY_RUN_ELIGIBLE` 后删除。
- 保留的 `build/` 顶层文件（12 个）：CMake/CTest 产物（`CMakeCache.txt`、`Makefile`、`cmake_install.cmake`、`CTestTestfile.cmake`、`compile_commands.json`）、`libBlake3C.a`（顶层 CMake 静态库输出）、`PrismSerialMakeGuard.mk`（受限构建守卫）、mihomo 参考二进制 `Mihomo-v1.19.32-mihomo.exe`，以及本地 harness 脚本以默认路径引用的 `NativeG1Sampler.exe`、`NativeSocks5DownloadBenchmark.exe`、`NativeTcpEchoBenchmark.exe`、`NativeTcpEchoTarget.exe`。
- 已删除：`build/` 顶层 10 个 scratch 目录与工具缓存，共约 27.57 MiB —— `PerfView-4.0.0`（22.29 MiB）、`NativeM0Build-20261112-1744xx` ×2、`NativeTlsComparisonM0-20261112-172504-…`、`Socks5Compare-097837…`、`mihomo-ref-20261112`、`PrismStateRepair-20261113-171456-…`、空的 `CrashDumps` 与 `build/data`，以及 `symlink-probe`（含一个符号链接）。全部经 `CleanupPrismArtifacts.ps1 -DryRun` 判定 `DRY_RUN_ELIGIBLE` 后删除；`mihomo-ref-20261112` 的只读与隐藏属性先被清除，`symlink-probe/link` 的符号链接先用 `Remove-Item` 单独摘除后再走同一清理入口。
- 残留：证据目录 `build/TransportAllProtocolsEvidence-…`（含 `Continuation/`）按要求完整保留；`build/` 顶层现只剩登记的构建目录与 12 个保留文件。

