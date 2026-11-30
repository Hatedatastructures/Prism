# Proxy loopback transfer comparison

The runners, benchmark workers and measurement helpers described here are task-scoped harness code. They live in the Git-ignored task workspace at `TaskWorkspace/Scripts/`, not in `Scripts/Performance/`, so this directory holds only the formal reports and this index. The two Go source directories `NativeTcpEchoBenchmark/` and `NativeTcpEchoTarget/` are also under `TaskWorkspace/Scripts/`; their built executables remain in `build/`. Every path below points at the task workspace copy; that directory sits two levels below the repository root, so the scripts' own `$PSScriptRoot/../..` repository-root resolution stays correct.

`MeasurementStatistics.psm1` is the shared ABBA and block-statistics layer for new performance runners. It provides single-workload and multi-workload schedule generators plus one block-level analysis path. A canonical run key contains protocol, workload, streams, workers, block, position and implementation. Each block is exactly `Prism,mihomo,mihomo,Prism`; the two measurements for each implementation are reduced inside the block, and the block yields one independent log-ratio contrast. A unique `measurementId` prevents a saved result from being copied into another position. Duplicate keys, duplicate measurement IDs, duplicate positions, missing positions and missing blocks fail validation. Complete-case filtering is forbidden: a missing or JSON `null` required metric makes that metric `INCONCLUSIVE`.

Run the deterministic module tests with:

```powershell
& .\TaskWorkspace\Scripts\MeasurementStatistics.Tests.ps1
```

`NativeTlsComparisonM0.ps1` uses this layer for Trojan, VLESS and AnyTLS. `-Blocks` controls ABBA blocks (the legacy `-Rounds` parameter name is an alias), and `-MinimumFinalBlocks` defaults to 6. A throughput result is `PASS` only when the block-adjusted 95% Student-t lower bound is greater than 1.0 and all arm and contrast CVs are at most 5%. `TARGET_MET` additionally requires a point ratio of at least 1.10. Request p95/p99, latency sample count, per-connection memory, 10-second memory recovery, recognition latency and recognition counter fields are emitted explicitly. The current runner leaves unavailable p95/p99, per-connection memory, recovery and recognition values as `null` or `false`, which keeps the result `INCONCLUSIVE`. Frozen-baseline comparison is rejected in this first ABBA implementation because it cannot share the two-arm canonical-key contract without a separate frozen-baseline design.

`NativeM0After.ps1` is the second ABBA runner. It schedules SOCKS5/VLESS and single/echo as four canonical cells, alternates workload order across blocks, and emits every planned, started, completed, failed, or not-run attempt to `run-ledger.jsonl`. `-Workers` is written to and read back from the Prism configuration, passed to mihomo as `GOMAXPROCS`, and client/target are explicitly fixed at one. `-Blocks` has the same block semantics as the TLS runner and `-MinimumFinalBlocks` defaults to 6. The retired `TaskWorkspace/Scripts/retired/NativeM0RoundAudit.ps1` 0.90/0.95 reader now requires `-HistoricalOnly` and cannot approve a current Goal gate.

`CompareGuardedSocks5Cohort.ps1` adds a separate cold-connection ABBA path without changing `NativeM0After.ps1`. It executes `CompareGuardedSocks5.ps1` once for every canonical schedule position. Each child starts one proxy, waits until that exact process is the loopback listener, and reuses the proxy for independent one-request trials that each create a new client-to-proxy connection. Proxy readiness is the shared warmup; there is no per-connection warmup and no failed trial is silently removed. A complete run records the connection-ready time, first-received-target-byte time after the handshake, their phase sum, private-memory increase, CPU delta, process identity and timestamps for every trial. Download trials complete only after the expected byte count is received; they do not compare payload contents. A 10-second post-cohort recovery span is measured only when the samples actually cover the requested duration.

Use six blocks for a final comparison. One thousand cold trials per canonical run is a useful high-resolution starting point, but it is not a universal recommended maximum:

```powershell
& .\TaskWorkspace\Scripts\CompareGuardedSocks5Cohort.ps1 `
    -PrismPath (Resolve-Path .\build\src\Prism.exe).Path `
    -MihomoPath 'I:\path\to\mihomo.exe' `
    -Protocol socks5 `
    -Blocks 6 `
    -MinimumFinalBlocks 6 `
    -Workers 1 `
    -ColdConnectionTrials 1000 `
    -RecoveryObservationMilliseconds 10000 `
    -DownloadBytes 1048576 `
    -ProxyAffinityMask 0x2 `
    -BenchmarkAffinityMask 0x4 `
    -TargetAffinityMask 0x8
```

The parent writes `schedule.json`, `environment.json`, an append-only `run-ledger.jsonl`, one complete child result under `runs/`, `summary.json`, and `report.md`. The ledger records `schedule_planned`, `run_started`, `run_finished` or `run_failed`, `analysis_finished`, and `run_finished` at run scope, with UTC timestamps and exact child PID/start/exit evidence. `PrismColdConnectionChildRun/1` retains every raw cohort trial. `PrismColdConnectionAbbaMeasurement/1` carries the canonical worker-bearing ABBA key plus requested affinity, metrics and the child evidence. `PrismColdConnectionAbbaSummary/1` embeds `PrismMeasurementAnalysis/1`, which remains the only block-statistics gate; no 0.90/0.95 single-run screening gate is reintroduced.

The block metrics use the within-run median byte-count-complete download rate, summed proxy CPU ticks divided by downloaded bytes, request-level end-to-end first-received-byte p95/p99, the median per-connection private-memory peak increase, maximum sampled private memory, and measured 10-second recovery overshoot. Missing, null, negative or non-finite trial evidence keeps the raw trial and produces `INCOMPLETE`/`INCONCLUSIVE`; no complete-case filtering is allowed. Recognition p95, sample count, cache hit/miss, queue drop, aggregation failure and histogram range fields remain explicitly `null` until a real recognition collector is connected, so the current overall result normally remains `INCONCLUSIVE` even when all cold-connection metrics are complete.

`Socks5LoopbackBenchmark.mjs` measures one already running local proxy endpoint per invocation. Run the same command settings separately for each configured endpoint and compare the JSON output. The script does not start, stop, configure, or otherwise control a proxy. It starts a temporary echo listener inside its own Node process, bound to `127.0.0.1` on an ephemeral port, and routes each selected protocol's TCP connection to that address.

The proxy must be able to reach the benchmark process's `127.0.0.1` in the same network namespace. The script accepts only literal loopback proxy addresses (`127/8` or `::1`) and connects only to the loopback echo target. By default it keeps the existing SOCKS5 no-authentication greeting. For an authenticated listener, set both `PRISM_SOCKS5_BENCH_USERNAME` and `PRISM_SOCKS5_BENCH_PASSWORD` in the benchmark process environment; the SOCKS5 client then offers RFC 1929 username/password only and validates the sub-negotiation reply. HTTP CONNECT uses Basic authentication and VLESS uses the username field as a UUID. Values are UTF-8 encoded and each field must occupy 1 through 255 bytes. Do not pass credentials as command-line arguments. They are omitted from the JSON report and error text, and the benchmark strips both variables from the environment of its PowerShell memory-sampler child.

When a guarded composite runner starts the proxy and benchmark together, it should remove these two variables from the proxy child's environment and pass them only to Node. The benchmark does not start or control a proxy.

`CompareGuardedSocks5.ps1` can run both cases sequentially with separate guarded proxy and benchmark jobs, isolated loopback listeners, and generated test-only credentials. It verifies the listener PID before measuring and stops only the proxy it started. For example, provide absolute paths to the two executables and select the same workload for both:

```powershell
& .\TaskWorkspace\Scripts\CompareGuardedSocks5.ps1 `
    -PrismPath 'C:\path\to\Prism.exe' `
    -MihomoPath 'C:\path\to\mihomo.exe' `
    -Streams 64 -BytesPerStream 2097152
```

Each guarded job has a one-logical-core-equivalent CPU limit and a 1536 MiB memory limit. The CPU limit is a Job Object rate cap, not processor affinity: a process may briefly use multiple cores. Prism is configured with one worker, while Mihomo inherits its Go runtime settings, including any `GOMAXPROCS` value in the parent environment. Record that value when interpreting a comparison. `-SampleIntervalMs` controls memory sampling; `-PreserveScratch` retains the generated configuration and telemetry for inspection. The configuration contains temporary test credentials. `-Protocol` selects authenticated `socks5` (default), authenticated `http` CONNECT, or plaintext TCP `vless`. Both sides use the same selected protocol and loopback IPv4 target. VLESS sends and checks one warmup byte before the timed transfer, allowing servers that defer their response header until target data arrives. These cases do not test remote interoperability, TLS, or UDP.

By default Prism runs first. Pass `-MihomoFirst` in alternating comparisons to measure order effects while keeping both cases sequential.

To measure the same client's loopback ceiling without a proxy, run the benchmark under the same guard with `--mode direct` and the same stream, byte, chunk, and sampling options. In this mode the memory sample describes the benchmark process itself. Direct loopback removes the proxy and one TCP hop, so it is a harness baseline, not a network or proxy throughput result.

For a longer single-stream download without the Node echo verifier in the data path, use the native `curl.exe` comparison:

```powershell
& .\TaskWorkspace\Scripts\CompareGuardedSocks5.ps1 `
    -PrismPath 'C:\path\to\Prism.exe' `
    -MihomoPath 'C:\path\to\mihomo.exe' `
    -Streams 1 -DownloadBytes 2147483648
```

The local Node server repeatedly sends a pre-generated 256 KiB block; curl checks HTTP completion and the received byte count. This is a single-direction measurement without byte-for-byte payload verification, so retain the verified echo workload for integrity checks. The data repeats and does not represent a compressed transport workload. Curl, the local server, and the memory sampler share the benchmark job's one-core-equivalent limit; the proxy uses its own job. `downloadedMiBPerSecond` includes curl startup and setup time, while `processPrivateMemory` samples the proxy and may miss brief peaks. Neither mode measures a physical NIC or other proxy protocols.

For concurrent downloads, set `-Streams` and the per-stream `-DownloadBytes`. The total must not exceed 2 GiB. Curl checks every HTTP status and byte count; throughput is the aggregate download divided by elapsed time. `peakServerConnections` reports the highest number of simultaneous server-side connections, which can be below the requested stream count. The installed curl must support `--out-null`.

## Guard and process ownership

The script refuses to start its sampler, listener, or workload unless `PRISM_GUARD_ACTIVE=1`. Use the repository's existing `Scripts/InvokePrismGuarded.ps1` wrapper to set that flag for the Node child. The flag is only an operator gate. The guard's Job Object covers its own child process tree; an externally supplied proxy PID is outside that tree and is **not protected by the guard**, even when `PRISM_GUARD_ACTIVE=1`. Supply the exact PID of the already running proxy only for read-only memory sampling. The script never signals or terminates that PID. It may stop its own PowerShell sampling helper during cleanup.

The current wrapper limits its child process tree to one logical-core equivalent. The Node benchmark's payload generator and verifier, loopback echo server, and memory sampler share that CPU allowance. They can limit observed throughput and add latency. A measured winner applies only to this guarded setup and these options. The guard's sampler, watchdog, and controller failure-injection behavior remains unverified. The host has previously frozen under load. The supported maximums are bounds, not a recommended workload.

Example, with the endpoint and PID replaced by values already configured on this machine:

```powershell
$nodePath = (Get-Command node).Source
$scriptPath = (Resolve-Path .\TaskWorkspace\Scripts\Socks5LoopbackBenchmark.mjs).Path
& .\Scripts\InvokePrismGuarded.ps1 -FilePath $nodePath -CommandArgument @(
    $scriptPath,
    '--proxy-host', '127.0.0.1',
    '--proxy-port', '1080',
    '--proxy-pid', '1234',
    '--label', 'endpoint-a'
)
```

For a second endpoint, run the same command again with its loopback address, port, PID, and label. Keep stream count, per-stream byte count, chunk size, and timeout equal. Alternate the order across repeated manual comparisons to reduce order effects. No comparison run is started automatically.

## Workload and bounds

Defaults are 4 concurrent streams, 64 KiB per stream in each direction (256 KiB aggregate per direction), 16 KiB chunks, and a 500 ms process-memory sample interval. `--bytes-per-stream` sets the application payload sent and echoed on every stream, from 16 bytes through 2 MiB. The 16 byte minimum holds the integrity header. At 1024 streams and 2 MiB per stream, the aggregate is 2 GiB per direction and 4 GiB across both directions. The script does not automatically select maximum values. Numeric options are bounded, and aggregate totals are checked with integer arithmetic before the workload starts. No package installation or external Node dependency is required.

The preparation phase creates one deterministic pseudo-random pattern pool shared by every stream and both directions. The pool contains a power-of-two number of 16 KiB blocks, enough for the selected payload size, and is capped at 2 MiB. Each stream uses an odd-stride permutation of those blocks, so no block repeats within that stream's configured payload; each record still carries a magic value, stream ID, and increasing block index. This avoids repeating a short body across blocks and reduces bias in compression-enabled comparisons. Each output chunk is assembled with native `Buffer.copy`, so arbitrary write and read boundaries preserve the byte sequence. Every echoed byte is compared in order, and the client waits for EOF after exactly `--bytes-per-stream` verified bytes. Writes pause on socket backpressure. The script never stores a full per-stream payload or the 2 GiB aggregate: payload buffers stay bounded by `--chunk-bytes`, while the shared pattern is at most 2 MiB and each stream retains only small header/generator state; socket buffers add bounded per-connection memory. Pattern creation and generator setup are reported as `payloadPreparationMs`; `transferMs` covers the data phase. Successful completion requires the configured byte count on every stream in both directions.

## Reported measurements

- `clientBytesSubmitted` counts application payload bytes accepted by the local Node socket write calls. It does not prove that all bytes reached the proxy or target.
- `echoBytesVerified` counts returned application bytes that matched the expected payload. Successful completion requires the configured byte total in both directions and all streams to finish.
- `payloadCompleteMs` and `eofCompleteMs` measure, from the start of the transfer phase, when the final verified payload and final EOF are observed. Both include Node event-loop scheduling and are not wire-level timings.
- `payloadToEofMs` reports per-stream percentiles and the maximum time between observing the final verified payload and EOF. These observations include Node event-loop scheduling; compare the sample count with the completed stream count.
- `configuration.bytesPerStream` is the per-stream count. The reported expected aggregate is `streams * bytesPerStream` for each direction; `aggregateDuplexBytes` sums submitted and verified bytes. The maximum values are exactly representable by the checked counters.
- The two directional rates divide those byte counts by the data phase elapsed time. `aggregateDuplexMiBPerSecond` is their byte sum divided by that same interval. Protocol negotiation, the VLESS warmup byte, TCP setup, and protocol framing bytes are excluded.
- First-echo-byte RTT records one sample per stream. Timing starts immediately before the first client socket write and stops when Node delivers the first echo chunk; the sample is kept only if that chunk passes integrity verification. This includes event-loop scheduling and guard CPU contention, while excluding the verifier's comparison work. Percentiles use nearest rank. With the default four samples, high percentiles have low resolution; these are stream-level first-byte measurements, not per-chunk or wire-level latency distributions.
- On Windows, the exact supplied PID is sampled through `Get-Process` and `Process.PrivateMemorySize64`. The output includes the process start-time identity, baseline, highest sampled value, latest value, sample count, response span, and maximum gap between sample responses. Byte values are decimal strings to preserve integer precision. This is private committed memory, not working set/RSS. Interval sampling can miss brief peaks, and the helper does not establish that the PID belongs to a particular proxy executable.
- SOCKS5 credentials are read only from `PRISM_SOCKS5_BENCH_USERNAME` and `PRISM_SOCKS5_BENCH_PASSWORD`. The tool does not emit credential values in its report or error messages; the sampler child receives an environment with those variables removed.
- `errorCount`, `errors`, and the final `status` report setup, transfer, sampler, signal, and cleanup failures. At most 32 error details are retained.

The output is a single JSON object on stdout. These measurements compare this bounded local workload under the selected conditions; they do not establish unconstrained proxy throughput, proxy CPU cost, memory peaks between samples, Internet performance, or protocol interoperability with a remote target. Because the guarded Node process also generates and verifies bytes, echoes them, and samples memory under a one-core-equivalent limit, CPU work in the harness can be the bottleneck and perturb latency. Results should be described as applying to this guarded setup.
