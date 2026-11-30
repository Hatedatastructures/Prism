[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$JobName,
    [Parameter(Mandatory = $true)] [int]$ControllerPid,
    [Parameter(Mandatory = $true)] [string]$ReadyName,
    [Parameter(Mandatory = $true)] [string]$HeartbeatName,
    [Parameter(Mandatory = $true)] [string]$StopName,
    [Parameter(Mandatory = $true)] [string]$TelemetryPath,
    [ValidateRange(1, 1800)] [int]$TimeoutSeconds,
    [ValidateRange(8, 1024)] [int]$PhysicalFloorGiB = 8,
    [ValidateRange(8, 1024)] [int]$CommitFloorGiB = 8,
    [ValidateRange(4, 128)] [int]$DiskQueueLimit = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$nativeSource = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace PrismWatchdog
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

    public static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenJobObject(uint access, bool inherit, string name);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedLimits value, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        public static async Task<string> ReadBounded(StreamReader reader, int limit)
        {
            var result = new StringBuilder();
            var buffer = new char[1024];
            int count;
            while ((count = await reader.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) > 0)
            {
                int take = Math.Min(count, Math.Max(0, limit - result.Length));
                if (take > 0) result.Append(buffer, 0, take);
            }
            return result.ToString();
        }
    }
}
'@
Add-Type -TypeDefinition $nativeSource

$job = [PrismWatchdog.Native]::OpenJobObject(0x00000008, $false, $JobName)
if ($job -eq [IntPtr]::Zero) { throw 'Unable to open the protected job.' }
$controller = [IntPtr]::Zero
$sensorJob = [IntPtr]::Zero
$ready = $null
$heartbeat = $null
$stop = $null
$sensor = $null
$writer = $null
$reason = 'watchdog initialization failed'
$exitCode = 125
try {
    $controller = [PrismWatchdog.Native]::OpenProcess(0x00100000, $false, [uint32]$ControllerPid)
    if ($controller -eq [IntPtr]::Zero) { throw 'Unable to observe the controller.' }
    $ready = [Threading.EventWaitHandle]::OpenExisting($ReadyName)
    $heartbeat = [Threading.EventWaitHandle]::OpenExisting($HeartbeatName)
    $stop = [Threading.EventWaitHandle]::OpenExisting($StopName)
    $stream = [IO.FileStream]::new($TelemetryPath, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true

    $sensorJob = [PrismWatchdog.Native]::CreateJobObject([IntPtr]::Zero, $null)
    if ($sensorJob -eq [IntPtr]::Zero) { throw 'Unable to create the sampler job.' }
    $limits = [PrismWatchdog.ExtendedLimits]::new()
    $basic = [PrismWatchdog.BasicLimits]::new()
    $basic.Flags = 0x00002000
    $limits.Basic = $basic
    if (-not [PrismWatchdog.Native]::SetInformationJobObject($sensorJob, 9, [ref]$limits,
        [uint32][Runtime.InteropServices.Marshal]::SizeOf($limits))) {
        throw 'Unable to protect the sampler process.'
    }
    $sensorBootstrap = @'
$gate = [Console]::In.ReadLine()
if ($gate -cne 'PRISM_SENSOR_GO') { exit 125 }
$settings = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:PRISM_SENSOR_SPEC)) | ConvertFrom-Json
Remove-Item Env:PRISM_SENSOR_SPEC
& $settings.Script -Samples 1800 -PhysicalFloorGiB $settings.Physical -CommitFloorGiB $settings.Commit -DiskQueueLimit $settings.Queue
'@
    $settings = @{
        Script = Join-Path $PSScriptRoot 'MeasurePrismSystemSafety.ps1'
        Physical = $PhysicalFloorGiB
        Commit = $CommitFloorGiB
        Queue = $DiskQueueLimit
    } | ConvertTo-Json -Compress
    $sensorStart = [Diagnostics.ProcessStartInfo]::new()
    $sensorStart.FileName = (Get-Process -Id $PID).Path
    $sensorStart.UseShellExecute = $false
    $sensorStart.CreateNoWindow = $true
    $sensorStart.RedirectStandardInput = $true
    $sensorStart.RedirectStandardOutput = $true
    $sensorStart.RedirectStandardError = $true
    foreach ($item in @('-NoProfile', '-NonInteractive', '-Command', $sensorBootstrap)) {
        $sensorStart.ArgumentList.Add($item)
    }
    $sensorStart.Environment['PRISM_SENSOR_SPEC'] = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($settings))
    $sensor = [Diagnostics.Process]::new()
    $sensor.StartInfo = $sensorStart
    if (-not $sensor.Start()) { throw 'Unable to start the sampler.' }
    $sensorError = [PrismWatchdog.Native]::ReadBounded($sensor.StandardError, 4096)
    if (-not [PrismWatchdog.Native]::AssignProcessToJobObject($sensorJob, $sensor.Handle)) {
        throw 'Unable to assign the sampler to its job.'
    }
    $sensor.StandardInput.WriteLine('PRISM_SENSOR_GO')
    $sensor.StandardInput.Close()
    $writer.WriteLine((@{ Event = 'sampler-started'; WatchdogPid = $PID; SamplerPid = $sensor.Id;
        PhysicalFloorGiB = $PhysicalFloorGiB; CommitFloorGiB = $CommitFloorGiB; DiskQueueLimit = $DiskQueueLimit;
        TimeUtc = [DateTime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress))

    $clock = [Diagnostics.Stopwatch]::StartNew()
    $lastSample = 0.0
    $isReady = $false
    $nextLine = $sensor.StandardOutput.ReadLineAsync()
    $reason = 'watchdog stopped unexpectedly'
    while ($true) {
        if ($stop.WaitOne(100)) { $reason = $null; $exitCode = 0; break }
        $parentStatus = [PrismWatchdog.Native]::WaitForSingleObject($controller, 0)
        if ($parentStatus -ne 0x102) { $reason = 'controller unavailable'; break }
        if ($clock.Elapsed.TotalSeconds -ge ($TimeoutSeconds + 15)) { $reason = 'watchdog timeout'; break }
        if ($nextLine.IsCompleted) {
            $line = $nextLine.GetAwaiter().GetResult()
            if ([string]::IsNullOrWhiteSpace($line)) { $reason = 'sampler exited'; break }
            try {
                $sample = $line | ConvertFrom-Json -ErrorAction Stop
                if ($null -eq $sample.TimeUtc -or $sample.Sample -lt 1 -or
                    @($sample.Disks).Count -lt 1 -or $null -eq $sample.Reasons) { throw 'invalid sample' }
                $writer.WriteLine($line)
                if (@($sample.Reasons).Count -gt 0) { $reason = 'system protection threshold'; break }
            } catch { $reason = 'sampler output invalid'; break }
            $lastSample = $clock.Elapsed.TotalMilliseconds
            [void]$heartbeat.Set()
            if (-not $isReady) { $isReady = $true; [void]$ready.Set() }
            $nextLine = $sensor.StandardOutput.ReadLineAsync()
        }
        $elapsedSinceSample = $clock.Elapsed.TotalMilliseconds - $lastSample
        if ((-not $isReady -and $clock.Elapsed.TotalSeconds -ge 12) -or
            ($isReady -and $elapsedSinceSample -ge 4000)) {
            $reason = 'sampler heartbeat lost'
            break
        }
    }
} catch {
    $reason = "watchdog error: $($_.Exception.Message)"
} finally {
    if ($reason) {
        if ($writer) {
            try { $writer.WriteLine((@{ Event = 'stop'; Reason = $reason;
                TimeUtc = [DateTime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress)) } catch {}
        }
        if (-not [PrismWatchdog.Native]::TerminateJobObject($job, 125)) {
            [Console]::Error.WriteLine('Watchdog could not terminate the protected job.')
        }
        [Console]::Error.WriteLine("Prism watchdog stopped the protected job: $reason")
    }
    if ($sensorJob -ne [IntPtr]::Zero) {
        [void][PrismWatchdog.Native]::TerminateJobObject($sensorJob, 125)
        [void][PrismWatchdog.Native]::CloseHandle($sensorJob)
    }
    if ($sensor) {
        if (-not $sensor.HasExited) { $sensor.Kill() }
        [void]$sensor.WaitForExit(3000)
        $sensor.Dispose()
    }
    if ($writer) { $writer.Dispose() }
    if ($ready) { $ready.Dispose() }
    if ($heartbeat) { $heartbeat.Dispose() }
    if ($stop) { $stop.Dispose() }
    if ($controller -ne [IntPtr]::Zero) { [void][PrismWatchdog.Native]::CloseHandle($controller) }
    [void][PrismWatchdog.Native]::CloseHandle($job)
}
exit $exitCode
