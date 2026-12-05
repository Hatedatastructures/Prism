Set-StrictMode -Version Latest

if (-not $IsWindows) { throw 'The measurement telemetry requires Windows.' }
if ([IntPtr]::Size -ne 8) { throw 'The telemetry topology parser requires a 64-bit process.' }
if (-not ('PrismHarness.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace PrismHarness {
    public sealed class Core {
        public int Id; public byte EfficiencyClass; public ushort Group; public ulong Mask;
    }
    public sealed class CounterReading {
        public int Status; public uint RawStatus; public long FirstValue; public long SecondValue;
        public uint MultiCount; public long Timestamp; public double Value;
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct FileTime { public uint Low; public uint High; }
    [StructLayout(LayoutKind.Sequential)]
    internal struct RawCounter {
        public uint Status; public FileTime TimeStamp; public long FirstValue;
        public long SecondValue; public uint MultiCount;
    }
    [StructLayout(LayoutKind.Explicit)]
    internal struct FormattedCounter {
        [FieldOffset(0)] public uint Status;
        [FieldOffset(8)] public double Value;
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessMemoryCountersEx {
        public uint Size; public uint PageFaultCount; public UIntPtr PeakWorkingSetSize;
        public UIntPtr WorkingSetSize; public UIntPtr QuotaPeakPagedPoolUsage;
        public UIntPtr QuotaPagedPoolUsage; public UIntPtr QuotaPeakNonPagedPoolUsage;
        public UIntPtr QuotaNonPagedPoolUsage; public UIntPtr PagefileUsage;
        public UIntPtr PeakPagefileUsage; public UIntPtr PrivateUsage;
    }
    public sealed class MemoryReading {
        public ulong PeakPrivateBytes; public ulong PeakWorkingSetBytes;
        public ulong PrivateBytes; public ulong WorkingSetBytes;
    }
    public static class Native {
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetLogicalProcessorInformationEx(int relation, IntPtr data, ref uint length);
        [DllImport("kernel32.dll")] static extern bool QueryPerformanceCounter(out long value);
        [DllImport("kernel32.dll")] static extern bool QueryPerformanceFrequency(out long value);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job, int infoClass, ref CpuRateControl info, uint length, IntPtr returned);
        [DllImport("psapi.dll", SetLastError=true)] static extern bool GetProcessMemoryInfo(IntPtr handle, ref ProcessMemoryCountersEx counters, uint size);
        [DllImport("pdh.dll", CharSet=CharSet.Unicode)] static extern int PdhOpenQuery(string source, IntPtr user, out IntPtr query);
        [DllImport("pdh.dll", CharSet=CharSet.Unicode)] static extern int PdhAddEnglishCounter(IntPtr query, string path, IntPtr user, out IntPtr counter);
        [DllImport("pdh.dll")] static extern int PdhCollectQueryData(IntPtr query);
        [DllImport("pdh.dll")] static extern int PdhGetRawCounterValue(IntPtr counter, out uint type, out RawCounter value);
        [DllImport("pdh.dll")] static extern int PdhGetFormattedCounterValue(IntPtr counter, uint format, out uint type, out FormattedCounter value);
        [DllImport("pdh.dll")] static extern int PdhCloseQuery(IntPtr query);
        [StructLayout(LayoutKind.Sequential)] struct CpuRateControl { public uint Flags; public uint Rate; }
        public static long Now() { long x; if (!QueryPerformanceCounter(out x)) throw new Win32Exception(); return x; }
        public static long Frequency() { long x; if (!QueryPerformanceFrequency(out x)) throw new Win32Exception(); return x; }
        public static uint JobCpuFlags() {
            bool inJob; if (!IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out inJob) || !inJob) throw new InvalidOperationException("The runner is not in a guarded job");
            var info = new CpuRateControl();
            if (!QueryInformationJobObject(IntPtr.Zero, 15, ref info, (uint)Marshal.SizeOf(info), IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return info.Flags;
        }
        public static Core[] Topology() {
            uint bytes = 0; GetLogicalProcessorInformationEx(0, IntPtr.Zero, ref bytes);
            if (bytes == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr p = Marshal.AllocHGlobal((int)bytes);
            try {
                if (!GetLogicalProcessorInformationEx(0, p, ref bytes)) throw new Win32Exception(Marshal.GetLastWin32Error());
                var result = new List<Core>(); int offset = 0, id = 0;
                while (offset < bytes) {
                    int size = Marshal.ReadInt32(p, offset + 4);
                    if (size < 32 || offset + size > bytes) throw new InvalidOperationException("Invalid topology record");
                    byte efficiency = Marshal.ReadByte(p, offset + 9);
                    ushort count = (ushort)Marshal.ReadInt16(p, offset + 30);
                    if (32 + count * 16 > size) throw new InvalidOperationException("Invalid group affinity record");
                    for (int i = 0; i < count; ++i) {
                        int at = offset + 32 + 16 * i;
                        ulong mask = unchecked((ulong)Marshal.ReadInt64(p, at));
                        ushort group = (ushort)Marshal.ReadInt16(p, at + 8);
                        result.Add(new Core { Id=id, EfficiencyClass=efficiency, Group=group, Mask=mask });
                    }
                    ++id; offset += size;
                }
                return result.ToArray();
            } finally { Marshal.FreeHGlobal(p); }
        }
        public static MemoryReading Memory(Process process) {
            var c = new ProcessMemoryCountersEx(); c.Size = (uint)Marshal.SizeOf(c);
            if (!GetProcessMemoryInfo(process.Handle, ref c, c.Size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return new MemoryReading { PeakPrivateBytes=c.PeakPagefileUsage.ToUInt64(), PeakWorkingSetBytes=c.PeakWorkingSetSize.ToUInt64(), PrivateBytes=c.PrivateUsage.ToUInt64(), WorkingSetBytes=c.WorkingSetSize.ToUInt64() };
        }
        public static IntPtr Open() { IntPtr q; int s=PdhOpenQuery(null,IntPtr.Zero,out q); if(s!=0) throw new InvalidOperationException("PdhOpenQuery: "+s); return q; }
        public static IntPtr Add(IntPtr q, int group, int cpu, bool frequency) {
            string name=frequency ? "% Processor Performance" : "% Processor Time";
            return AddNamed(q, group, cpu, name);
        }
        public static IntPtr AddNamed(IntPtr q, int group, int cpu, string name) {
            string path="\\Processor Information("+group+","+cpu+")\\"+name;
            IntPtr c; int s=PdhAddEnglishCounter(q,path,IntPtr.Zero,out c);
            if(s!=0) throw new InvalidOperationException("PdhAddEnglishCounter: "+path+" status="+s); return c;
        }
        public static void Collect(IntPtr q) { int s=PdhCollectQueryData(q); if(s!=0) throw new InvalidOperationException("PdhCollectQueryData: "+s); }
        public static CounterReading Read(IntPtr c) {
            uint type; RawCounter raw; FormattedCounter fmt;
            int a=PdhGetRawCounterValue(c,out type,out raw); int b=PdhGetFormattedCounterValue(c,0x200,out type,out fmt);
            return new CounterReading { Status=a!=0?a:(b!=0?b:(fmt.Status>1?unchecked((int)fmt.Status):0)), RawStatus=raw.Status, FirstValue=raw.FirstValue,
                SecondValue=raw.SecondValue, MultiCount=raw.MultiCount,
                Timestamp=unchecked((long)(((ulong)raw.TimeStamp.High << 32) | raw.TimeStamp.Low)), Value=fmt.Value };
        }
        public static void Close(IntPtr q) { if(q!=IntPtr.Zero) PdhCloseQuery(q); }
    }
}
'@
}

function Get-HarnessTopology {
    $Result = [Collections.Generic.List[object]]::new()
    foreach ($Core in [PrismHarness.Native]::Topology()) {
        $Logical = [Collections.Generic.List[int]]::new()
        for ($Index = 0; $Index -lt 64; ++$Index) {
            if (($Core.Mask -band ([uint64]1 -shl $Index)) -ne 0) { $Logical.Add($Index) }
        }
        $Result.Add([pscustomobject]@{
            physicalCore = $Core.Id; efficiencyClass = $Core.EfficiencyClass
            group = $Core.Group; mask = ('0x{0:X}' -f $Core.Mask); logical = @($Logical)
        })
    }
    return @($Result)
}

function New-HarnessRoleAssignment {
    param([Parameter(Mandatory)]$Topology, [string[]]$RoleNames = @('controller','target','ingress','front','client'), [hashtable]$RoleCores = @{})
    # Process.ProcessorAffinity is group-relative; refuse ambiguous multi-group assignments.
    $Cores = @($Topology | Where-Object { $_.group -eq 0 -and $_.logical.Count -gt 0 } |
        Sort-Object @{Expression='efficiencyClass';Descending=$true}, physicalCore)
    $Required=0
    foreach ($Name in $RoleNames) {
        $Count=if($RoleCores.ContainsKey($Name)){[int]$RoleCores[$Name]}else{1}
        if($Count -lt 1){throw "Invalid core budget for $Name."}
        $Required+=$Count
    }
    if ($Cores.Count -lt $Required) { throw 'Not enough disjoint physical cores in processor group 0.' }
    $Roles = [Collections.Generic.List[object]]::new()
    $Index=0
    foreach ($Name in $RoleNames) {
        $Count=if($RoleCores.ContainsKey($Name)){[int]$RoleCores[$Name]}else{1}
        $Logical=[Collections.Generic.List[object]]::new()
        for($N=0;$N -lt $Count;++$N){
            $Core=$Cores[$Index]; ++$Index
            $Logical.Add([pscustomobject]@{
                physicalCore = $Core.physicalCore; efficiencyClass = $Core.efficiencyClass
                group = $Core.group; logical = [int]$Core.logical[0]; siblings = @($Core.logical)
            })
        }
        $Roles.Add([pscustomobject]@{
            role = $Name; budgetLogicalCpus = $Count; logicalProcessors = @($Logical)
        })
    }
    return @($Roles)
}

function New-HarnessCounterQuery {
    param([Parameter(Mandatory)]$Roles)
    $Query = [PrismHarness.Native]::Open()
    $Counters = [Collections.Generic.List[object]]::new()
    try {
        foreach ($Role in $Roles) {
            foreach ($Core in $Role.logicalProcessors) {
                foreach ($Type in @('frequency','cpu')) {
                    $Counters.Add([pscustomobject]@{
                        role=$Role.role; group=$Core.group; logical=$Core.logical; counter=$Type
                        handle=[PrismHarness.Native]::Add($Query, $Core.group, $Core.logical, ($Type -eq 'frequency'))
                    })
                }
                $Counters.Add([pscustomobject]@{
                    role=$Role.role; group=$Core.group; logical=$Core.logical; counter='frequencyBaseMHz'
                    handle=[PrismHarness.Native]::AddNamed($Query, $Core.group, $Core.logical, 'Processor Frequency')
                })
                foreach ($Sibling in @($Core.siblings | Where-Object { [int]$_ -ne [int]$Core.logical })) {
                    $Counters.Add([pscustomobject]@{
                        role=$Role.role; group=$Core.group; logical=[int]$Sibling; counter='siblingCpu'
                        handle=[PrismHarness.Native]::Add($Query, $Core.group, [int]$Sibling, $false)
                    })
                }
            }
        }
        $FirstBefore = [PrismHarness.Native]::Now()
        [PrismHarness.Native]::Collect($Query)
        return [pscustomobject]@{ handle=$Query; counters=@($Counters); previousQpc=$FirstBefore; collection=0 }
    } catch { [PrismHarness.Native]::Close($Query); throw }
}

function Get-HarnessCounterSamples {
    param([Parameter(Mandatory)]$Query)
    $Before = $Query.previousQpc
    $CurrentBefore = [PrismHarness.Native]::Now()
    [PrismHarness.Native]::Collect($Query.handle)
    $After = [PrismHarness.Native]::Now()
    ++$Query.collection
    $Result = [Collections.Generic.List[object]]::new()
    foreach ($Counter in $Query.counters) {
        $Raw = [PrismHarness.Native]::Read($Counter.handle)
        $Result.Add([pscustomobject]@{
            role=$Counter.role; group=$Counter.group; logical=$Counter.logical; counter=$Counter.counter
            collectionId=$Query.collection; qpcBefore=$Before; qpcAfter=$After
            status=if ($Raw.Status -eq 0 -and $Raw.RawStatus -in @(0,1)) { 'ok' } else { 'counter_error' }
            rawStatus=$Raw.RawStatus; apiStatus=$Raw.Status; firstValue=$Raw.FirstValue
            secondValue=$Raw.SecondValue; multiCount=$Raw.MultiCount; counterTimestamp=$Raw.Timestamp
            value=if ($Counter.counter -in @('cpu','siblingCpu')) { $Raw.Value / 100.0 } else { $Raw.Value }
        })
    }
    foreach ($Sample in @($Result | Where-Object counter -eq 'frequency')) {
        $Base=@($Result | Where-Object { $_.counter -eq 'frequencyBaseMHz' -and $_.role -eq $Sample.role -and $_.group -eq $Sample.group -and $_.logical -eq $Sample.logical })
        $Sample | Add-Member -NotePropertyName performancePercent -NotePropertyValue $Sample.value
        $Sample | Add-Member -NotePropertyName unit -NotePropertyValue 'MHz'
        if ($Base.Count -ne 1 -or $Base[0].status -ne 'ok' -or [double]$Base[0].value -le 0) {
            $Sample.status='counter_error'
        } else {
            $Sample | Add-Member -NotePropertyName baseFrequencyMHz -NotePropertyValue ([double]$Base[0].value)
            $Sample.value=[double]$Sample.value * [double]$Base[0].value / 100.0
        }
    }
    $Query.previousQpc = $CurrentBefore
    return @($Result)
}

function Get-HarnessProcessSample {
    param([Parameter(Mandatory)]$Owned, [Parameter(Mandatory)][string]$Role)
    $Before = [PrismHarness.Native]::Now()
    $Owned.Refresh()
    $Cpu = $Owned.TotalProcessorTime.TotalSeconds
    $Memory = [PrismHarness.Native]::Memory($Owned)
    $After = [PrismHarness.Native]::Now()
    return [pscustomobject]@{
        role=$Role; pid=$Owned.Id; qpcBefore=$Before; qpcAfter=$After; status='ok'; cpuSeconds=$Cpu
        peakPrivateBytes=$Memory.PeakPrivateBytes; peakWorkingSetBytes=$Memory.PeakWorkingSetBytes
        privateBytes=$Memory.PrivateBytes; workingSetBytes=$Memory.WorkingSetBytes
    }
}

function Get-HarnessNetworkAdapters {
    Get-NetAdapter -IncludeHidden -ErrorAction Stop |
        Sort-Object ifIndex, InterfaceDescription |
        ForEach-Object {
            [pscustomobject][ordered]@{
                ifIndex = $_.ifIndex
                interfaceType = $_.InterfaceType
                virtual = [bool]$_.Virtual
                hardware = [bool]$_.HardwareInterface
                status = [string]$_.Status
                linkSpeed = [string]$_.LinkSpeed
            }
        }
}

Export-ModuleMember -Function Get-HarnessTopology, New-HarnessRoleAssignment, New-HarnessCounterQuery, Get-HarnessCounterSamples, Get-HarnessProcessSample, Get-HarnessNetworkAdapters
