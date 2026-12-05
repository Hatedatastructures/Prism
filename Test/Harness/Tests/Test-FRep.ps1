# 用合成记录检查未测、实测零值及成对汇总的区别。
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../Reporting/FrozenRpt.psm1') -Force -DisableNameChecking

function Assert-FrozenTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$Row = ConvertTo-HarnessFrozenRow 'Mbps' 12 8 '1 对'
Assert-FrozenTest ($Row -eq '| Mbps | 12.0000 | 8.0000 | 4.0000 | 1.5000 | 1 对 |') 'Difference or ratio row differs.'
$Missing = ConvertTo-HarnessFrozenRow '延迟' $null 0 '0 对'
Assert-FrozenTest ($Missing -match '\| 未测 \| 0\.0000 \| 未测 \| 未测 \|') 'Missing must remain missing.'
$Zero = ConvertTo-HarnessFrozenRow '失败率' 0 0 '1 对'
Assert-FrozenTest ($Zero -match '不可计算（分母为零）') 'Zero denominator must not produce a ratio.'

$Udp = @{
    window=@{t0=1000;t1=3000;qpcFrequency=1000}
    workload=@{client=@{
        associations=1;payloadBytes=512;status='complete'
        results=@(@{accepted=10;verified=8;lost=2;sendErrors=1;rttQpc=@(1,2,3,4,5,6,7,8)})
    }}
}
$Actual = Get-HarnessFrozenMetrics $Udp 'xudp-8x8'
Assert-FrozenTest ([Math]::Abs($Actual.Mbps - 0.016384) -lt 1e-10) 'UDP goodput is not recomputed from verified packets.'
Assert-FrozenTest ($Actual.PacketRate -eq 4 -and $Actual.P50 -eq 4 -and $Actual.P95 -eq 8 -and $Actual.P99 -eq 8) 'UDP rate or raw RTT percentiles differ.'
Assert-FrozenTest ($Actual.LatencySamples -eq 8 -and $Actual.FailurePercent -eq 20 -and $Actual.FailureEvidence -match '^2/10') 'UDP loss denominator differs.'
Assert-FrozenTest ($null -eq $Actual.PeakPerConnection -and $null -eq $Actual.CpuPerGiB -and $null -eq $Actual.Recovery) 'Unmeasured values were fabricated.'
$Udp.workload.client.results[0].accepted=0
$Udp.workload.client.results[0].verified=0
$Udp.workload.client.results[0].lost=0
$Udp.workload.client.results[0].rttQpc=@()
$Empty = Get-HarnessFrozenMetrics $Udp 'xudp-8x8'
Assert-FrozenTest ($null -eq $Empty.FailurePercent -and $null -eq $Empty.PacketRate -and $null -eq $Empty.P50) 'No samples were represented as zero.'
$Udp.workload.client.results[0].accepted=10
$Udp.workload.client.results[0].lost=10
$MeasuredZero = Get-HarnessFrozenMetrics $Udp 'xudp-8x8'
Assert-FrozenTest ($MeasuredZero.PacketRate -eq 0 -and $MeasuredZero.FailurePercent -eq 100) 'Measured zero was lost.'

$Equal = @{
    window=@{t0=1000;t1=3000;qpcFrequency=1000}
    processes=@(@{role='ingress';pid=2})
    processSamples=@(
        @{role='ingress';pid=2;status='ok';qpcBefore=1050;qpcAfter=1100;cpuSeconds=12;peakPrivateBytes=104857600}
        @{role='ingress';pid=2;status='ok';qpcBefore=2900;qpcAfter=2950;cpuSeconds=12.5;peakPrivateBytes=104857600}
    )
    workload=@{client=@{
        status='complete';verifiedBytes=8192;connections=8
        requests=@(
            @{startQpc=1200;completeQpc=1210;payloadBytes=4096}
            @{startQpc=2200;completeQpc=2220;payloadBytes=4096}
        )
    }}
}
$Cost = Get-HarnessFrozenMetrics $Equal 'trojan-equal'
Assert-FrozenTest ($Cost.CpuPerGiB -eq 65536 -and $Cost.PeakMiB -eq 100 -and $Cost.PeakPerConnection -eq 12.5) 'Aligned CPU or peak cost differs.'
Assert-FrozenTest ($Cost.FailurePercent -eq 0 -and $Cost.FailureEvidence -eq '0/2 请求') 'Request failure samples differ.'
$Slow = @{
    window=@{t0=1000;t1=3000;qpcFrequency=1000}
    workload=@{client=@{status='complete';verifiedBytes=2000000;connections=1;failures=0}}
}
$SlowMetrics = Get-HarnessFrozenMetrics $Slow 'trojan-slow'
Assert-FrozenTest ($SlowMetrics.Mbps -eq 8 -and $null -eq $SlowMetrics.CpuPerGiB) 'Slow verified-byte window or CPU limitation differs.'
$Summary = Get-HarnessFrozenSummaryRow '测试' 'Mbps' @(
    @{eligible=$true;prism=@{Mbps=12};mihomo=@{Mbps=8}}
    @{eligible=$false;prism=@{Mbps=900};mihomo=@{Mbps=1}}
    @{eligible=$true;prism=@{Mbps=$null};mihomo=@{Mbps=9}}
)
Assert-FrozenTest ($Summary -eq '| 测试 | 12.0000 | 8.0000 | 4.0000 | 1.5000 | 1 对 |') 'Invalid or unpaired values entered the summary.'
Write-Host 'Frozen absolute report row self-check passed (synthetic records only).'
