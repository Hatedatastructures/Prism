<#
.SYNOPSIS
运行受本机资源保护的 Prism 构建或诊断命令。
.DESCRIPTION
所有命令及其子进程进入同一个 Windows Job。控制器先确认 Job 限制和端口余量，
再允许子进程执行；限制无法建立、系统资源不足或超时均只终止该 Job。
CMake 构建与 CTest 分别使用 BuildParallelism 和 TestParallelism，默认均为 16；
非性能模式按选定并行数设置逻辑核配额，不根据时间改变并发。
此工具不更改网络配置，也不使调用者的既有进程进入 Job。
编译并发和完整进程链仍未验证，不应将其作为构建或压测放行依据。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath,

    [string[]]$CommandArgument = @(),

    [ValidateRange(0.125, 64.0)]
    [double]$CpuCores = 1,

    [ValidateRange(1, 64)]
    [int]$BuildParallelism = 16,

    [ValidateRange(1, 64)]
    [int]$TestParallelism = 16,

    [switch]$PerformanceMode,

    [ValidateScript({ $_ -eq 0 -or ($_ -ge 128 -and $_ -le 16384) })]
    [int]$JobMemoryMiB = 2048,

    [ValidateRange(1, 1800)]
    [int]$TimeoutSeconds = 120,

    [ValidateRange(64, 4096)]
    [int]$MaxDynamicPortGrowth = 4096,

    [switch]$AllowBusyEphemeralRange,

    [ValidateRange(256, 65536)]
    [int]$MemoryFloorMiB = 8192,

    [ValidateRange(8, 1024)]
    [int]$SafetyPhysicalFloorGiB = 8,

    [ValidateRange(8, 1024)]
    [int]$SafetyCommitFloorGiB = 8,

    [ValidateRange(4, 128)]
    [int]$SafetyDiskQueueLimit = 4,

    [UInt64]$AffinityMask = 0,

    [string]$TelemetryName = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) { throw 'Prism resource guard requires Windows.' }
if ($AffinityMask -gt [UInt64]::MaxValue) {
    throw 'AffinityMask exceeds the 64-logical-processor Windows limit.'
}

function Resolve-CMakeBuildArguments {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [int]$Parallelism
    )

    $leaf = [IO.Path]::GetFileName($Executable)
    $isCMake = $leaf -in @('cmake', 'cmake.exe')
    $isBuild = @($Arguments | Where-Object {
        $_ -eq '--build' -or $_ -like '--build=*'
    }).Count -gt 0
    if (-not $isCMake -or -not $isBuild) {
        return [pscustomobject]@{
            IsBuild = $false
            Arguments = @($Arguments)
        }
    }

    $normalized = [Collections.Generic.List[string]]::new()
    $hasParallel = $false
    for ($index = 0; $index -lt $Arguments.Count; ++$index) {
        $argument = $Arguments[$index]
        if ($argument -in @('--parallel', '-j')) {
            $normalized.Add($argument)
            $normalized.Add("$Parallelism")
            $hasParallel = $true
            if ($index + 1 -lt $Arguments.Count -and $Arguments[$index + 1] -match '^\d+$') {
                ++$index
            }
            continue
        }
        if ($argument -like '--parallel=*') {
            $normalized.Add("--parallel=$Parallelism")
            $hasParallel = $true
            continue
        }
        if ($argument -match '^-j\d+$') {
            $normalized.Add("-j$Parallelism")
            $hasParallel = $true
            continue
        }
        $normalized.Add($argument)
    }
    if (-not $hasParallel) {
        $normalized.Add('--parallel')
        $normalized.Add("$Parallelism")
    }
    return [pscustomobject]@{
        IsBuild = $true
        Arguments = $normalized.ToArray()
    }
}

function Resolve-CTestArguments {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [int]$Parallelism
    )

    $leaf = [IO.Path]::GetFileName($Executable)
    if ($leaf -notin @('ctest', 'ctest.exe')) {
        return [pscustomobject]@{
            IsTest = $false
            Arguments = @($Arguments)
        }
    }

    $normalized = [Collections.Generic.List[string]]::new()
    $hasParallel = $false
    for ($index = 0; $index -lt $Arguments.Count; ++$index) {
        $argument = $Arguments[$index]
        if ($argument -in @('--parallel', '-j')) {
            $normalized.Add($argument)
            $normalized.Add("$Parallelism")
            $hasParallel = $true
            if ($index + 1 -lt $Arguments.Count -and $Arguments[$index + 1] -match '^\d+$') {
                ++$index
            }
            continue
        }
        if ($argument -like '--parallel=*') {
            $normalized.Add("--parallel=$Parallelism")
            $hasParallel = $true
            continue
        }
        if ($argument -match '^-j\d+$') {
            $normalized.Add("-j$Parallelism")
            $hasParallel = $true
            continue
        }
        $normalized.Add($argument)
    }
    if (-not $hasParallel) {
        $normalized.Add('--parallel')
        $normalized.Add("$Parallelism")
    }
    return [pscustomobject]@{
        IsTest = $true
        Arguments = $normalized.ToArray()
    }
}

$buildArguments = Resolve-CMakeBuildArguments -Executable $FilePath -Arguments $CommandArgument `
    -Parallelism $BuildParallelism
$CommandArgument = @($buildArguments.Arguments)
if ($buildArguments.IsBuild) {
    $CpuCores = [double]$BuildParallelism
}
$testArguments = Resolve-CTestArguments -Executable $FilePath -Arguments $CommandArgument `
    -Parallelism $TestParallelism
$CommandArgument = @($testArguments.Arguments)
if ($testArguments.IsTest) {
    $CpuCores = [double]$TestParallelism
}

$nativeSource = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace PrismGuard
{
    [StructLayout(LayoutKind.Sequential)]
    public struct BasicLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IoCounters
    {
        public ulong ReadOperations, WriteOperations, OtherOperations;
        public ulong ReadBytes, WriteBytes, OtherBytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ExtendedLimits
    {
        public BasicLimits Basic;
        public IoCounters Io;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CpuLimits { public uint Flags, Rate; }

    [StructLayout(LayoutKind.Sequential)]
    public struct MemoryStatus
    {
        public uint Length, Load;
        public ulong TotalPhysical, AvailablePhysical, TotalPageFile, AvailablePageFile;
        public ulong TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileTime { public uint Low, High; public ulong Value => ((ulong)High << 32) | Low; }

    public static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedLimits value, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetInformationJobObject(IntPtr job, int kind, ref CpuLimits value, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool QueryInformationJobObject(IntPtr job, int kind, out ExtendedLimits value, uint size, IntPtr returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool QueryInformationJobObject(IntPtr job, int kind, out CpuLimits value, uint size, IntPtr returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GlobalMemoryStatusEx(ref MemoryStatus value);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

        public static async Task<string> ReadBounded(StreamReader reader, int limit)
        {
            var result = new StringBuilder();
            var buffer = new char[4096];
            bool truncated = false;
            int count;
            while ((count = await reader.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) > 0)
            {
                int take = Math.Min(count, Math.Max(0, limit - result.Length));
                if (take > 0) result.Append(buffer, 0, take);
                if (take < count) truncated = true;
            }
            if (truncated) result.AppendLine("[output truncated by Prism guard]");
            return result.ToString();
        }
    }
}
'@
if (-not ('PrismGuard.Native' -as [type])) { Add-Type -TypeDefinition $nativeSource -ErrorAction Stop }

function Get-DynamicRanges {
    $ranges = @{}
    foreach ($family in @('ipv4', 'ipv6')) {
        foreach ($protocol in @('tcp', 'udp')) {
            $output = & netsh.exe interface $family show dynamicport $protocol
            if ($LASTEXITCODE -ne 0) { throw "Unable to query $family/$protocol dynamic port range." }
            $numbers = @($output | ForEach-Object {
                if ($_ -match ':\s*(\d+)\s*$') { [int]$Matches[1] }
            })
            if ($numbers.Count -ne 2 -or $numbers[0] -lt 1 -or $numbers[1] -lt 1 -or
                ($numbers[0] + $numbers[1] - 1) -gt 65535) {
                throw "Invalid $family/$protocol dynamic port range."
            }
            $ranges["$family/$protocol"] = @{ Start = $numbers[0]; Count = $numbers[1] }
        }
    }
    return $ranges
}

function Get-PortUsage([hashtable]$Ranges) {
    $sets = @{}
    foreach ($name in $Ranges.Keys) { $sets[$name] = [System.Collections.Generic.HashSet[int]]::new() }
    $network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $connections = @($network.GetActiveTcpConnections())
    $tcp = @($connections | ForEach-Object { $_.LocalEndPoint }) +
           @($connections | Where-Object {
               [System.Net.IPAddress]::IsLoopback($_.LocalEndPoint.Address) -and
               [System.Net.IPAddress]::IsLoopback($_.RemoteEndPoint.Address)
           } | ForEach-Object { $_.RemoteEndPoint }) +
           @($network.GetActiveTcpListeners())
    $udp = @($network.GetActiveUdpListeners())
    foreach ($protocol in @('tcp', 'udp')) {
        $endpoints = if ($protocol -eq 'tcp') { $tcp } else { $udp }
        foreach ($endpoint in $endpoints) {
            $family = if ($endpoint.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                'ipv4'
            } elseif ($endpoint.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                'ipv6'
            } else { continue }
            $name = "$family/$protocol"
            $range = $Ranges[$name]
            if ($endpoint.Port -ge $range.Start -and $endpoint.Port -lt ($range.Start + $range.Count)) {
                [void]$sets[$name].Add($endpoint.Port)
            }
        }
    }
    $result = @{}
    foreach ($name in $sets.Keys) { $result[$name] = $sets[$name].Count }
    return $result
}

function Assert-PortBudget([hashtable]$Ranges, [hashtable]$Usage, [hashtable]$Initial) {
    foreach ($name in $Ranges.Keys) {
        $count = $Ranges[$name].Count
        if ($AllowBusyEphemeralRange) {
            if ($Usage[$name] -ge $count) {
                throw "Dynamic port range exhausted for $name (used=$($Usage[$name]), range=$count)."
            }
            continue
        }
        $growthLimit = [math]::Min($MaxDynamicPortGrowth, [math]::Floor($count / 4))
        if ($Usage[$name] -gt [math]::Floor($count / 2) -or
            ($Usage[$name] - $Initial[$name]) -gt $growthLimit) {
            throw "Dynamic port protection triggered for $name (used=$($Usage[$name]), range=$count)."
        }
    }
}

function Get-FreePhysicalMiB {
    $status = [PrismGuard.MemoryStatus]::new()
    $status.Length = [uint32][Runtime.InteropServices.Marshal]::SizeOf($status)
    if (-not [PrismGuard.Native]::GlobalMemoryStatusEx([ref]$status)) {
        throw "GlobalMemoryStatusEx failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    return [math]::Floor($status.AvailablePhysical / 1MB)
}

function Get-SystemTicks {
    $idle = [PrismGuard.FileTime]::new()
    $kernel = [PrismGuard.FileTime]::new()
    $user = [PrismGuard.FileTime]::new()
    if (-not [PrismGuard.Native]::GetSystemTimes([ref]$idle, [ref]$kernel, [ref]$user)) {
        throw "GetSystemTimes failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    return @{ Idle = $idle.Value; Total = $kernel.Value + $user.Value }
}

$ranges = Get-DynamicRanges
$initialPorts = Get-PortUsage $ranges
Assert-PortBudget $ranges $initialPorts $initialPorts
if ((Get-FreePhysicalMiB) -lt $MemoryFloorMiB) { throw 'Insufficient available physical memory.' }

$sessionId = [Guid]::NewGuid().ToString('N')
$jobName = "Local\PrismGuard-$sessionId"
$readyName = "Local\PrismGuardReady-$sessionId"
$heartbeatName = "Local\PrismGuardHeartbeat-$sessionId"
$stopName = "Local\PrismGuardStop-$sessionId"
if (-not $TelemetryName) { $TelemetryName = "PrismGuardTelemetry-$sessionId.jsonl" }
if ($TelemetryName -notmatch '^PrismGuardTelemetry-[A-Za-z0-9-]+\.jsonl$') {
    throw 'Invalid telemetry file name.'
}
$telemetryPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "../build/$TelemetryName"))
$job = [PrismGuard.Native]::CreateJobObject([IntPtr]::Zero, $jobName)
if ($job -eq [IntPtr]::Zero) { throw "CreateJobObject failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
if ([Runtime.InteropServices.Marshal]::GetLastWin32Error() -eq 183) {
    [void][PrismGuard.Native]::CloseHandle($job)
    throw 'Protected job already exists.'
}
$child = $null
$assigned = $false
$watchdog = $null
$watchdogStarted = $false
$watchdogStdout = $null
$watchdogStderr = $null
$ready = $null
$heartbeat = $null
$stop = $null
$exitCode = 125
$stopReason = $null
try {
    $limits = [PrismGuard.ExtendedLimits]::new()
    # 性能模式仅保留进程树与资源监测，不改变基准进程的 CPU 或优先级。
    $basic = [PrismGuard.BasicLimits]::new()
    $basic.Flags = 0x00002000
    if (-not $PerformanceMode) { $basic.Flags = $basic.Flags -bor 0x00000020 }
    if ($JobMemoryMiB -gt 0) { $basic.Flags = $basic.Flags -bor 0x00000200 }
    if (-not $PerformanceMode) { $basic.PriorityClass = 0x00004000 }
    $limits.Basic = $basic
    $limits.JobMemoryLimit = [UIntPtr]([uint64]$JobMemoryMiB * 1MB)
    $limitSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf($limits)
    if (-not [PrismGuard.Native]::SetInformationJobObject($job, 9, [ref]$limits, $limitSize)) {
        throw "Unable to enforce job memory/priority limits: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    $cpu = [PrismGuard.CpuLimits]::new()
    $cpuSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf($cpu)
    if (-not $PerformanceMode) {
        $cpu.Flags = 0x1 -bor 0x4
        $cpu.Rate = [uint32][math]::Max(1, [math]::Floor(10000 * $CpuCores / [Environment]::ProcessorCount))
        if (-not [PrismGuard.Native]::SetInformationJobObject($job, 15, [ref]$cpu, $cpuSize)) {
            throw "Unable to enforce job CPU limit: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }
    }
    $actualLimits = [PrismGuard.ExtendedLimits]::new()
    $actualCpu = [PrismGuard.CpuLimits]::new()
    if (-not [PrismGuard.Native]::QueryInformationJobObject($job, 9, [ref]$actualLimits, $limitSize, [IntPtr]::Zero) -or
        -not [PrismGuard.Native]::QueryInformationJobObject($job, 15, [ref]$actualCpu, $cpuSize, [IntPtr]::Zero) -or
        $actualLimits.Basic.Flags -ne $limits.Basic.Flags -or
        $actualLimits.JobMemoryLimit -ne $limits.JobMemoryLimit -or
        $actualCpu.Flags -ne $cpu.Flags -or $actualCpu.Rate -ne $cpu.Rate) {
        throw "Job protection could not be verified (limits=$($actualLimits.Basic.Flags)/$($limits.Basic.Flags), memory=$($actualLimits.JobMemoryLimit)/$($limits.JobMemoryLimit), CPU=$($actualCpu.Flags):$($actualCpu.Rate)/$($cpu.Flags):$($cpu.Rate))."
    }

    $created = $false
    $ready = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, $readyName, [ref]$created)
    if (-not $created) { throw 'Ready signal already exists.' }
    $heartbeat = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::AutoReset, $heartbeatName, [ref]$created)
    if (-not $created) { throw 'Heartbeat signal already exists.' }
    $stop = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, $stopName, [ref]$created)
    if (-not $created) { throw 'Stop signal already exists.' }
    $watchdogStart = [Diagnostics.ProcessStartInfo]::new()
    $watchdogStart.FileName = (Get-Process -Id $PID).Path
    $watchdogStart.UseShellExecute = $false
    $watchdogStart.CreateNoWindow = $true
    $watchdogStart.RedirectStandardOutput = $true
    $watchdogStart.RedirectStandardError = $true
    foreach ($item in @('-NoProfile', '-NonInteractive', '-File', (Join-Path $PSScriptRoot 'GuardWatch.ps1'),
        '-JobName', $jobName, '-ControllerPid', "$PID", '-ReadyName', $readyName,
        '-HeartbeatName', $heartbeatName, '-StopName', $stopName, '-TelemetryPath', $telemetryPath,
        '-TimeoutSeconds', "$TimeoutSeconds", '-PhysicalFloorGiB', "$SafetyPhysicalFloorGiB",
        '-CommitFloorGiB', "$SafetyCommitFloorGiB", '-DiskQueueLimit', "$SafetyDiskQueueLimit")) {
        $watchdogStart.ArgumentList.Add($item)
    }
    $watchdog = [Diagnostics.Process]::new()
    $watchdog.StartInfo = $watchdogStart
    if (-not $watchdog.Start()) { throw 'Unable to start the watchdog.' }
    $watchdogStarted = $true
    $watchdogStdout = [PrismGuard.Native]::ReadBounded($watchdog.StandardOutput, 4096)
    $watchdogStderr = [PrismGuard.Native]::ReadBounded($watchdog.StandardError, 4096)
    $readiness = [Diagnostics.Stopwatch]::StartNew()
    while (-not $ready.WaitOne(250)) {
        if ($watchdog.HasExited) { throw 'Watchdog exited before a healthy sample.' }
        if ($readiness.Elapsed.TotalSeconds -ge 15) { throw 'Watchdog readiness timeout.' }
    }
    if ($watchdog.HasExited) { throw 'Watchdog exited after readiness.' }
    [void]$heartbeat.WaitOne(0)
    Write-Host "Prism guard telemetry: build/$TelemetryName"
    Write-Host "Prism guard disk queue limit: $SafetyDiskQueueLimit"

    $payload = @{ Executable = $FilePath; Arguments = @($CommandArgument) } | ConvertTo-Json -Compress
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
    $bootstrap = @'
$gate = [Console]::In.ReadLine()
if ($gate -cne 'PRISM_GUARD_GO') { exit 125 }
$prioritySource = 'using System; using System.Runtime.InteropServices; public static class PrismGuardBackground { [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess(); [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetPriorityClass(IntPtr process, uint priority); [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GetProcessAffinityMask(IntPtr process, out UIntPtr processMask, out UIntPtr systemMask); [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetProcessAffinityMask(IntPtr process, UIntPtr processMask); [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr process, int info, out int value, int size, out int returned); }'
try {
    Add-Type -TypeDefinition $prioritySource -ErrorAction Stop
    $ownHandle = [PrismGuardBackground]::GetCurrentProcess()
    $affinityText = $env:PRISM_GUARD_AFFINITY_MASK
    Remove-Item Env:PRISM_GUARD_AFFINITY_MASK
    $requestedMask = [uint64]::Parse($affinityText, [Globalization.CultureInfo]::InvariantCulture)
    if ($requestedMask -ne 0) {
        $maskValue = [UIntPtr]::new($requestedMask)
        if (-not [PrismGuardBackground]::SetProcessAffinityMask($ownHandle, $maskValue)) {
            throw "Unable to set process affinity: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }
        [UIntPtr]$actualMask = [UIntPtr]::Zero
        [UIntPtr]$systemMask = [UIntPtr]::Zero
        if (-not [PrismGuardBackground]::GetProcessAffinityMask($ownHandle, [ref]$actualMask, [ref]$systemMask) -or
            $actualMask.ToUInt64() -ne $requestedMask) {
            throw "Process affinity verification failed: requested=0x$($requestedMask.ToString('X')) actual=0x$($actualMask.ToUInt64().ToString('X'))"
        }
    }
    if ($env:PRISM_GUARD_PERFORMANCE -ne '1') {
        if (-not [PrismGuardBackground]::SetPriorityClass($ownHandle, 0x00100000)) {
            throw 'Unable to enter background mode.'
        }
        $ioPriority = -1
        $returned = 0
        $status = [PrismGuardBackground]::NtQueryInformationProcess($ownHandle, 33, [ref]$ioPriority, 4, [ref]$returned)
        if ($status -ne 0 -or $returned -ne 4 -or $ioPriority -ne 0) {
            throw 'Low I/O priority could not be verified.'
        }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 125
}
Remove-Item Env:PRISM_GUARD_PERFORMANCE
$payload = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:PRISM_GUARD_SPEC)) | ConvertFrom-Json
Remove-Item Env:PRISM_GUARD_SPEC
$env:PRISM_GUARD_ACTIVE = '1'
$guardArguments = [string[]]$payload.Arguments
& $payload.Executable @guardArguments
if ($null -eq $LASTEXITCODE) { exit 0 } else { exit $LASTEXITCODE }
'@
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Process -Id $PID).Path
    $start.WorkingDirectory = (Get-Location).Path
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($item in @('-NoProfile', '-NonInteractive', '-Command', $bootstrap)) { $start.ArgumentList.Add($item) }
    $start.Environment['PRISM_GUARD_SPEC'] = $encoded
    $start.Environment['PRISM_GUARD_PERFORMANCE'] = if ($PerformanceMode) { '1' } else { '0' }
    $start.Environment['PRISM_GUARD_AFFINITY_MASK'] = $AffinityMask.ToString([Globalization.CultureInfo]::InvariantCulture)
    $child = [Diagnostics.Process]::new()
    $child.StartInfo = $start
    if (-not $child.Start()) { throw 'Unable to start the gated child.' }
    $stdout = [PrismGuard.Native]::ReadBounded($child.StandardOutput, 1048576)
    $stderr = [PrismGuard.Native]::ReadBounded($child.StandardError, 1048576)
    if (-not [PrismGuard.Native]::AssignProcessToJobObject($job, $child.Handle)) {
        throw "Unable to place the child in the protected job: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    $assigned = $true
    $inJob = $false
    if (-not [PrismGuard.Native]::IsProcessInJob($child.Handle, $job, [ref]$inJob) -or -not $inJob) {
        throw 'Protected child membership could not be verified.'
    }
    $child.StandardInput.WriteLine('PRISM_GUARD_GO')
    $child.StandardInput.Close()
    $memoryDescription = if ($JobMemoryMiB -eq 0) { 'unlimited' } else { "$JobMemoryMiB MiB" }
    $cpuDescription = if ($PerformanceMode) { 'uncapped; normal inherited priority' } else { "$CpuCores logical-core equivalent" }
    $affinityDescription = if ($AffinityMask -eq 0) { 'unbound' } else { "0x$($AffinityMask.ToString('X'))" }
    Write-Host "Prism guard: CPU=$cpuDescription; affinity=$affinityDescription; job memory=$memoryDescription; timeout=$TimeoutSeconds s; initial ports=$($initialPorts | ConvertTo-Json -Compress)"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $lastHeartbeat = [Diagnostics.Stopwatch]::StartNew()
    $lastTicks = Get-SystemTicks
    $busyIntervals = 0
    while (-not $child.WaitForExit(1000)) {
        if ($watchdog.HasExited) { $stopReason = 'watchdog exited'; break }
        if ($heartbeat.WaitOne(0)) { $lastHeartbeat.Restart() }
        if ($lastHeartbeat.Elapsed.TotalSeconds -ge 5) { $stopReason = 'watchdog heartbeat lost'; break }
        if ($watch.Elapsed.TotalSeconds -ge $TimeoutSeconds) { $stopReason = 'timeout'; break }
        if ((Get-FreePhysicalMiB) -lt $MemoryFloorMiB) { $stopReason = 'physical memory floor'; break }
        try { Assert-PortBudget $ranges (Get-PortUsage $ranges) $initialPorts }
        catch { $stopReason = $_.Exception.Message; break }
        $ticks = Get-SystemTicks
        $total = $ticks.Total - $lastTicks.Total
        if ($total -gt 0) {
            $busy = 1.0 - (($ticks.Idle - $lastTicks.Idle) / $total)
            if ($busy -ge 0.90) { $busyIntervals++ } else { $busyIntervals = 0 }
            if ($busyIntervals -ge 3) { $stopReason = 'sustained high system CPU'; break }
        }
        $lastTicks = $ticks
    }
    if ($stopReason) {
        Write-Warning "Prism guard stopped the protected process tree: $stopReason"
        if (-not [PrismGuard.Native]::TerminateJobObject($job, 125)) {
            throw "TerminateJobObject failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }
        [void]$child.WaitForExit(5000)
    } else {
        $exitCode = $child.ExitCode
    }
} finally {
    if (-not [PrismGuard.Native]::TerminateJobObject($job, 125)) {
        Write-Warning 'Unable to terminate the protected job during cleanup.'
    }
    if ($stop) { [void]$stop.Set() }
    if ($watchdogStarted) {
        if (-not $watchdog.WaitForExit(5000)) {
            $watchdog.Kill()
            [void]$watchdog.WaitForExit(3000)
        }
        $watchdogOutText = $watchdogStdout.GetAwaiter().GetResult()
        $watchdogErrText = $watchdogStderr.GetAwaiter().GetResult()
        if ($watchdogOutText) { [Console]::Out.Write($watchdogOutText) }
        if ($watchdogErrText) { [Console]::Error.Write($watchdogErrText) }
        $watchdog.Dispose()
    }
    if ($child -and -not $assigned -and -not $child.HasExited) {
        $child.Kill()
        [void]$child.WaitForExit(5000)
    }
    if ($ready) { $ready.Dispose() }
    if ($heartbeat) { $heartbeat.Dispose() }
    if ($stop) { $stop.Dispose() }
    [void][PrismGuard.Native]::CloseHandle($job)
}

if ($child) {
    $outText = $stdout.GetAwaiter().GetResult()
    $errText = $stderr.GetAwaiter().GetResult()
    if ($outText) { [Console]::Out.Write($outText) }
    if ($errText) { [Console]::Error.Write($errText) }
    $child.Dispose()
}
exit $exitCode
