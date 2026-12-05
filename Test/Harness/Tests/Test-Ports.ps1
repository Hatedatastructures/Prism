# 检查真实端口预留，以及合成记录的预算和源端口证据。
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/PortBudget.psm1') -Force -DisableNameChecking
$Used=[Collections.Generic.HashSet[int]]::new()
$A=@(); $B=@(); $Sources=$null
try {
    $A=@(New-HarnessPortReservations -Used $Used)
    $B=@(New-HarnessPortReservations -Used $Used)
    $First=@($A|ForEach-Object port); $Second=@($B|ForEach-Object port)
    if ($First.Count -ne 3 -or $Second.Count -ne 3 -or @($First|Where-Object { $Second -contains $_ }).Count -ne 0) { throw 'Port blocks overlap or are incomplete.' }
    if ($First[2]-$First[0] -ne 2 -or $Second[2]-$Second[0] -ne 2) { throw 'Port blocks are not contiguous.' }
    $Sources=New-HarnessSourcePortReservation -Count 16 -Used $Used
    if ($Sources.count -ne 16 -or $Sources.end-$Sources.start -ne 15) { throw 'Source range is not contiguous.' }
    $Budget=Get-HarnessPortBudget -Rate 100 -DurationSeconds 30 -DynamicLegs 3
    if ($Budget.plannedRequests -ne 3000 -or $Budget.conservativeNewPorts -ne 9000 -or $Budget.admissible) { throw 'Three-leg churn budget was not rejected.' }
    $PhasedBudget=Get-HarnessPortBudget -Rate 5 -DurationSeconds 600 -DynamicLegs 3 -PlannedRequests 720
    if($PhasedBudget.plannedRequests -ne 720 -or $PhasedBudget.conservativeNewPorts -ne 2160) { throw 'Phased churn did not use the exact predeclared count.' }
    $DirectBudget=Get-HarnessPortBudget -Rate 100 -DurationSeconds 30 -DynamicLegs 1
    if ($DirectBudget.plannedRequests -ne 3000 -or $DirectBudget.conservativeNewPorts -ne 3000) { throw 'Direct churn budget calculation is wrong.' }
    $MixedBudget=Get-HarnessPortBudget -Rate 100 -DurationSeconds 30 -DynamicLegs 1 -PlannedRequests 3008
    if ($MixedBudget.plannedRequests -ne 3008 -or $MixedBudget.conservativeNewPorts -ne 3008) { throw 'Mixed budget omitted long-lived connections.' }
    if ($Sources.start -le $DirectBudget.tcpRange.end -and $Sources.end -ge $DirectBudget.tcpRange.start) { throw 'Explicit source range overlaps the dynamic TCP range.' }
    $Address=[Net.IPAddress]::Loopback
    $Target=25000; $Dynamic=[pscustomobject]@{start=49152;end=65535}
    $Connections=@(
        [pscustomobject]@{LocalEndPoint=[Net.IPEndPoint]::new($Address,50001);RemoteEndPoint=[Net.IPEndPoint]::new($Address,$Target);State='TimeWait'}
        [pscustomobject]@{LocalEndPoint=[Net.IPEndPoint]::new($Address,$Target);RemoteEndPoint=[Net.IPEndPoint]::new($Address,50001);State='Established'}
        [pscustomobject]@{LocalEndPoint=[Net.IPEndPoint]::new($Address,50002);RemoteEndPoint=[Net.IPEndPoint]::new($Address,25001);State='TimeWait'}
    )
    $Snapshot=Get-HarnessTargetPortSnapshot -Connections $Connections -TargetPort $Target -Range $Dynamic
    if ($Snapshot.dynamicPortCount -ne 1 -or $Snapshot.ports[0] -ne 50001 -or $Snapshot.stateRows.TimeWait -ne 1) { throw 'Target-specific TIME_WAIT accounting failed.' }
    $Events=[Collections.Generic.List[object]]::new(); $Requests=[Collections.Generic.List[object]]::new(); $Base=22000
    for ($i=0; $i -lt 3000; ++$i) {
        $User=$i%8; $Events.Add([pscustomobject]@{kind='churn';user=$User})
        $Requests.Add([pscustomobject]@{index=2*$i;kind='churn';user=$User;sourcePort=$Base+8+$i;sourceVerified=$true})
        $Events.Add([pscustomobject]@{kind='persistent';user=$User})
        $Requests.Add([pscustomobject]@{index=2*$i+1;kind='persistent';user=$User;sourcePort=$Base+$User;sourceVerified=$true})
    }
    $Ready=@(0..7 | ForEach-Object { $Base+$_ })
    $Evidence=Test-HarnessTrojanMixedSourceEvidence -Events @($Events) -Requests @($Requests) -ReadyPorts $Ready -SourceStart $Base
    if (-not $Evidence.valid -or $Evidence.plannedShort -ne 3000 -or $Evidence.sourceEnd -ne $Base+3007) { throw 'Valid mixed source plan was rejected.' }
    $Requests[2].sourcePort=$Base+8
    $Bad=Test-HarnessTrojanMixedSourceEvidence -Events @($Events) -Requests @($Requests) -ReadyPorts $Ready -SourceStart $Base
    if ($Bad.valid -or $Bad.mismatched -ne 1) { throw 'Duplicated short source port was not rejected.' }
    $Requests[2].sourcePort=$Base+9; $Requests[2].sourceVerified=$false
    $Unverified=Test-HarnessTrojanMixedSourceEvidence -Events @($Events) -Requests @($Requests) -ReadyPorts $Ready -SourceStart $Base
    if ($Unverified.valid -or $Unverified.unverified -ne 1) { throw 'Unverified source endpoint was accepted.' }
    $Missing=Test-HarnessTrojanMixedSourceEvidence -Events @($Events) -Requests @() -ReadyPorts $Ready -SourceStart $Base
    if ($Missing.valid -or $Missing.missing -ne 6000) { throw 'Missing request evidence was accepted.' }
    $Window=[pscustomobject]@{t0=100;t1=200;qpcFrequency=1000}
    $Releases=@(0..7 | ForEach-Object {[pscustomobject]@{user=$_;sourcePort=$Base+$_;releaseQpc=200+$_;closeQpc=210+$_}})
    $Ends=@(0..7 | ForEach-Object {[pscustomobject]@{user=$_;startQpc=90;endQpc=220+$_;earlyEof=$false}})
    $Client=[pscustomobject]@{qpcFrequency=1000;window=$Window;persistentReleases=$Releases}
    $TargetResult=[pscustomobject]@{qpcFrequency=1000;window=$Window;mixedTargetReceipts=$Ends}
    $Retention=Test-HarnessTrojanMixedRetention -Client $Client -Target $TargetResult -Window $Window -SourceStart $Base
    if(-not $Retention.valid -or $Retention.clientReleases -ne 8 -or $Retention.targetReceipts -ne 8){throw 'Valid mixed retention was rejected.'}
    $Ends[0].endQpc=199; $Ends[0].earlyEof=$true
    $EarlyTarget=Test-HarnessTrojanMixedRetention -Client $Client -Target $TargetResult -Window $Window -SourceStart $Base
    if($EarlyTarget.valid -or 'invalid_target_eof' -notin $EarlyTarget.issues){throw 'Early target EOF was accepted.'}
    $Ends[0].endQpc=220; $Ends[0].earlyEof=$false; $Releases[0].releaseQpc=199
    $EarlyRelease=Test-HarnessTrojanMixedRetention -Client $Client -Target $TargetResult -Window $Window -SourceStart $Base
    if($EarlyRelease.valid -or 'invalid_release' -notin $EarlyRelease.issues){throw 'Early client release was accepted.'}
    $Releases[0].releaseQpc=200; $TargetResult.mixedTargetReceipts=@($Ends | Select-Object -Skip 1)
    $MissingEnd=Test-HarnessTrojanMixedRetention -Client $Client -Target $TargetResult -Window $Window -SourceStart $Base
    if($MissingEnd.valid -or 'target_receipt_count' -notin $MissingEnd.issues){throw 'Missing target receipt was accepted.'}
    [pscustomobject]@{status='PASS';checks=@('disjoint-contiguous-tcp-udp-blocks','exclusive-source-range','three-leg-budget','direct-churn-budget','target-time-wait','mixed-source-evidence','mixed-retention')}|ConvertTo-Json -Compress
} finally {
    foreach ($Reservation in @($A)+@($B)) { Release-HarnessPortReservation $Reservation }
    if ($null -ne $Sources) { Release-HarnessSourcePortReservation $Sources }
}
