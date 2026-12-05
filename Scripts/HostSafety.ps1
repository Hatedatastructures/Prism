<#
.SYNOPSIS
只读采集系统内存与逐盘负载，不启动或停止任何进程。
.DESCRIPTION
每秒向标准输出写入一行 JSON；采样失败或触及阈值时返回非零。
本脚本不是看门狗，必须由独立控制器监督采样超时和停止受保护进程。
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 1800)]
    [int]$Samples = 3,

    [ValidateRange(1, 1024)]
    [int]$PhysicalFloorGiB = 8,

    [ValidateRange(1, 1024)]
    [int]$CommitFloorGiB = 8,

    [ValidateRange(1, 1000)]
    [int]$DiskLatencyLimitMs = 50,

    [ValidateRange(1, 128)]
    [int]$DiskQueueLimit = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) { throw 'Prism system sampling requires Windows.' }

$nativeSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace PrismSystemSafety
{
    [StructLayout(LayoutKind.Sequential)]
    public struct PerformanceInformation
    {
        public uint Size;
        public UIntPtr CommitTotal, CommitLimit, CommitPeak;
        public UIntPtr PhysicalTotal, PhysicalAvailable, SystemCache;
        public UIntPtr KernelTotal, KernelPaged, KernelNonpaged, PageSize;
        public uint HandleCount, ProcessCount, ThreadCount;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct CounterValue
    {
        [FieldOffset(0)] public uint Status;
        [FieldOffset(8)] public double Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CounterItem
    {
        public IntPtr Name;
        public CounterValue Value;
    }

    public sealed class DiskReading
    {
        public string Name { get; set; }
        public double LatencyMilliseconds { get; set; }
        public double QueueLength { get; set; }
    }

    public static class Native
    {
        [DllImport("psapi.dll", SetLastError = true)]
        private static extern bool GetPerformanceInfo(ref PerformanceInformation value, uint size);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhOpenQuery(string source, UIntPtr userData, out IntPtr query);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhAddEnglishCounter(IntPtr query, string path, UIntPtr userData, out IntPtr counter);
        [DllImport("pdh.dll")]
        private static extern uint PdhCollectQueryData(IntPtr query);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhGetFormattedCounterArray(IntPtr counter, uint format,
            ref uint bufferSize, out uint itemCount, IntPtr buffer);
        [DllImport("pdh.dll")]
        private static extern uint PdhCloseQuery(IntPtr query);

        public static PerformanceInformation Memory()
        {
            var value = new PerformanceInformation();
            value.Size = (uint)Marshal.SizeOf(value);
            if (!GetPerformanceInfo(ref value, value.Size)) throw new Win32Exception();
            return value;
        }

        public static IntPtr Open(out IntPtr latency, out IntPtr queue)
        {
            IntPtr query;
            Check(PdhOpenQuery(null, UIntPtr.Zero, out query), "open query");
            try
            {
                Check(PdhAddEnglishCounter(query, @"\PhysicalDisk(*)\Avg. Disk sec/Transfer",
                    UIntPtr.Zero, out latency), "add disk latency");
                Check(PdhAddEnglishCounter(query, @"\PhysicalDisk(*)\Current Disk Queue Length",
                    UIntPtr.Zero, out queue), "add disk queue");
                return query;
            }
            catch
            {
                PdhCloseQuery(query);
                throw;
            }
        }

        public static void Collect(IntPtr query)
        {
            Check(PdhCollectQueryData(query), "collect counters");
        }

        public static void Close(IntPtr query)
        {
            Check(PdhCloseQuery(query), "close query");
        }

        public static DiskReading[] Read(IntPtr latency, IntPtr queue)
        {
            var delays = ReadCounter(latency);
            var queues = ReadCounter(queue);
            var result = new List<DiskReading>();
            foreach (var entry in delays)
            {
                if (entry.Key == "_Total") continue;
                double depth;
                if (!queues.TryGetValue(entry.Key, out depth))
                    throw new InvalidOperationException("Disk queue instance missing.");
                result.Add(new DiskReading { Name = entry.Key,
                    LatencyMilliseconds = entry.Value * 1000, QueueLength = depth });
            }
            if (result.Count == 0 || queues.Count != delays.Count)
                throw new InvalidOperationException("Physical disk instances are incomplete.");
            return result.ToArray();
        }

        private static Dictionary<string, double> ReadCounter(IntPtr counter)
        {
            uint size = 0, count;
            uint status = PdhGetFormattedCounterArray(counter, 0x00000200, ref size, out count, IntPtr.Zero);
            if (status != 0x800007D2 || size == 0)
                throw new InvalidOperationException("Disk counter size unavailable: 0x" + status.ToString("X8"));
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                Check(PdhGetFormattedCounterArray(counter, 0x00000200, ref size, out count, buffer),
                    "read disk counter");
                var result = new Dictionary<string, double>();
                int itemSize = Marshal.SizeOf(typeof(CounterItem));
                for (int index = 0; index < count; ++index)
                {
                    var item = Marshal.PtrToStructure<CounterItem>(IntPtr.Add(buffer, index * itemSize));
                    if (item.Value.Status > 1 || double.IsNaN(item.Value.Value) ||
                        double.IsInfinity(item.Value.Value) || item.Value.Value < 0)
                        throw new InvalidOperationException("Disk counter data invalid.");
                    result.Add(Marshal.PtrToStringUni(item.Name), item.Value.Value);
                }
                return result;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        private static void Check(uint status, string operation)
        {
            if (status != 0)
                throw new InvalidOperationException(operation + " failed: 0x" + status.ToString("X8"));
        }
    }
}
'@
if (-not ('PrismSystemSafety.Native' -as [type])) { Add-Type -TypeDefinition $nativeSource }

function Get-LatencyStreaks([object[]] $Disks, [hashtable] $Previous, [double] $LimitMs) {
    $Next = @{}
    foreach ($Disk in $Disks) {
        if ($Disk.LatencyMilliseconds -lt $LimitMs) { continue }
        $Name = [string]$Disk.Name
        $Count = if ($Previous.ContainsKey($Name)) { [int]$Previous[$Name] } else { 0 }
        $Next[$Name] = $Count + 1
    }
    return $Next
}

$latency = [IntPtr]::Zero
$queue = [IntPtr]::Zero
$query = [PrismSystemSafety.Native]::Open([ref]$latency, [ref]$queue)
try {
    [PrismSystemSafety.Native]::Collect($query)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $previous = $clock.Elapsed.TotalMilliseconds
    $highQueueSamples = 0
    $latencyStreaks = @{}
    for ($index = 0; $index -lt $Samples; $index++) {
        Start-Sleep -Milliseconds 1000
        [PrismSystemSafety.Native]::Collect($query)
        $memory = [PrismSystemSafety.Native]::Memory()
        $pageSize = $memory.PageSize.ToUInt64()
        $physicalGiB = $memory.PhysicalAvailable.ToUInt64() * $pageSize / 1GB
        $commitGiB = ($memory.CommitLimit.ToUInt64() - $memory.CommitTotal.ToUInt64()) * $pageSize / 1GB
        $disks = @([PrismSystemSafety.Native]::Read($latency, $queue))
        $now = $clock.Elapsed.TotalMilliseconds
        $reasons = [Collections.Generic.List[string]]::new()
        $sampleDelayed = ($now - $previous) -gt 2500
        if ($physicalGiB -lt $PhysicalFloorGiB) { $reasons.Add('physical memory floor') }
        if ($commitGiB -lt $CommitFloorGiB) { $reasons.Add('commit headroom floor') }
        $hasHighQueue = $false
        $latencyStreaks = Get-LatencyStreaks $disks $latencyStreaks $DiskLatencyLimitMs
        if (@($latencyStreaks.Values | Where-Object { $_ -ge 3 }).Count -gt 0) {
            $reasons.Add('sustained disk latency')
        }
        foreach ($disk in $disks) {
            if ($disk.QueueLength -ge $DiskQueueLimit) { $hasHighQueue = $true }
        }
        if ($hasHighQueue) { $highQueueSamples++ } else { $highQueueSamples = 0 }
        if ($highQueueSamples -ge 3) { $reasons.Add('sustained disk queue') }
        $event = [ordered]@{
            TimeUtc = [DateTime]::UtcNow.ToString('o')
            Sample = $index + 1
            GapMs = [math]::Round($now - $previous, 1)
            SampleDelayed = $sampleDelayed
            AvailablePhysicalGiB = [math]::Round($physicalGiB, 2)
            CommitHeadroomGiB = [math]::Round($commitGiB, 2)
            Disks = $disks
            HighLatencySamples = $latencyStreaks
            HighQueueSamples = $highQueueSamples
            Reasons = @($reasons)
        }
        [Console]::Out.WriteLine(($event | ConvertTo-Json -Depth 4 -Compress))
        if ($reasons.Count -gt 0) { exit 1 }
        $previous = $now
    }
} finally {
    [PrismSystemSafety.Native]::Close($query)
}
