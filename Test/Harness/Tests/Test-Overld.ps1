[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/Overload.psm1') -Force
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json') | ConvertFrom-Json
$Plan=New-HarnessOverloadReplay $Matrix 8 16 6 1 6
$Window=[pscustomobject]@{t0=100000L;t1=116000L;qpcFrequency=1000L}
$Requests=[Collections.Generic.List[object]]::new()
for($Index=0;$Index -lt $Plan.events.Count;++$Index) {
    $Event=$Plan.events[$Index];$Scheduled=$Window.t0+[long][Math]::Floor([decimal]$Event.offsetMicros*$Window.qpcFrequency/1000000)
    $Entry=@{index=$Index;user=$Event.user;kind=$Event.kind;scheduledQpc=$Scheduled;startQpc=$Scheduled;completeQpc=$Scheduled+1}
    if($Event.offsetMicros -eq 6000000 -and $Event.user -eq 0 -and $Event.kind -eq 'churn') { $Entry.error='controlled failure' }
    $Requests.Add([pscustomobject]$Entry)
}


$Slow=@(foreach($Spec in $Plan.slowGroups) {
    $Written=if($Spec.kind -eq 'write'){1024}else{0}
    $Ops=@(foreach($Phase in @('steady','recovery')) {
        $Start=if($Phase -eq 'steady'){100000L}else{107000L}
        for($Second=0;$Second -lt 6;++$Second) {
            $Scheduled=$Start+1000L*$Second
            [pscustomobject]@{phase=$Phase;scheduledQpc=$Scheduled;startQpc=$Scheduled+10L;writeStartQpc=$Scheduled+10L;
                writeEndQpc=if($Written){$Scheduled+11L}else{0L};readStartQpc=$Scheduled+12L;endQpc=$Scheduled+13L;
                writtenBytes=$Written;readBytes=1024;verifiedBytes=1024}
        }
    })
    [pscustomobject]@{kind=$Spec.kind;index=0;bytesPerTick=1024;pauseEnteredQpc=106000L;
        pauseExitedQpc=107000L;completedQpc=116000L;operations=$Ops;missedTicks=@()}
})
$Client=[pscustomobject]@{requests=$Requests.ToArray();slowGroups=$Slow}
$Samples=@([pscustomobject]@{role='ingress';status='ok';qpcBefore=105500L;qpcAfter=105501L;privateBytes=100L;workingSetBytes=80L},
    [pscustomobject]@{role='ingress';status='ok';qpcBefore=106500L;qpcAfter=106501L;privateBytes=200L;workingSetBytes=150L},
    [pscustomobject]@{role='ingress';status='ok';qpcBefore=112500L;qpcAfter=112501L;privateBytes=125L;workingSetBytes=90L})
$Result=Get-HarnessOverloadMetrics $Plan $Client $Window $Samples 0.5
if($Result.status -ne 'MEASURED' -or $Result.recovery.status -ne 'OBSERVED_QUIET_WINDOW' -or
   $Result.recovery.elapsedMs -ne 5000 -or $Result.phases[1].users[0].failedChurn -ne 1 -or
   $Result.phases[1].users[0].errors[0].error -ne 'controlled failure' -or
   $Result.phases[0].users[0].persistentVerifiedBytes -ne 6*4096 -or
   $Result.phases[0].users[0].persistentProgressBytes -ne 6*4096 -or

   $Result.phases[0].resourceSampleIndices[0] -ne 0 -or $Result.phases[1].resourceSampleIndices[0] -ne 1 -or
   $Result.slowGroups[0].status -ne 'OBSERVED' -or $Result.slowGroups[1].status -ne 'OBSERVED' -or
   $Result.slowGroups[0].connections[0].phases[0].verifiedBytes -ne 6144 -or
   $Result.slowGroups[1].connections[0].phases[2].verifiedBytes -ne 6144 -or
   $Result.resourceReturn.status -ne 'MEASURED' -or $Result.resourceReturn.privateDeltaFromBurstPeak -ne -75 -or
   $Result.resourceReturn.workingSetDeltaFromBurstPeak -ne -60) { throw 'Overload evidence summary differs from controlled results.' }

$SlowMissing=[pscustomobject]@{requests=$Requests.ToArray();slowGroups=@($Slow[0])}
$MissingSlowResult=Get-HarnessOverloadMetrics $Plan $SlowMissing $Window $Samples 0.5
if($MissingSlowResult.slowGroups[1].status -ne 'INCOMPLETE') { throw 'Missing slow connection was reported complete.' }
$CrossedOp=$Slow[0].operations[0].PSObject.Copy()
$CrossedOp.endQpc=106001L
$CrossedRead=$Slow[0].PSObject.Copy()
$CrossedRead.operations=@($CrossedOp)+@($Slow[0].operations | Select-Object -Skip 1)
$Crossed=Get-HarnessOverloadMetrics $Plan ([pscustomobject]@{requests=$Requests.ToArray();slowGroups=@($CrossedRead,$Slow[1])}) $Window $Samples 0.5
if($Crossed.slowGroups[0].status -ne 'DEGRADED' -or $Crossed.slowGroups[0].connections[0].crossedPhaseOperations -ne 1 -or
   $Crossed.slowGroups[0].connections[0].phases[1].verifiedBytes -ne 1024) {
    throw 'Cross-boundary slow bytes or pause status were hidden.'
}

$SkippedRead=$Slow[0].PSObject.Copy()
$SkippedRead.operations=@($Slow[0].operations | Select-Object -Skip 1)
$SkippedRead.missedTicks=@([pscustomobject]@{phase='steady';scheduledQpc=100000L;reason='scheduled tick missed'})
$Skipped=Get-HarnessOverloadMetrics $Plan ([pscustomobject]@{requests=$Requests.ToArray();slowGroups=@($SkippedRead,$Slow[1])}) $Window $Samples 0.5
if($Skipped.slowGroups[0].status -ne 'DEGRADED' -or $Skipped.slowGroups[0].connections[0].missedTicks -ne 1) {
    throw 'Missed slow tick was hidden.'
}
$NoSamples=Get-HarnessOverloadMetrics $Plan $Client $Window @() 0.5
if($NoSamples.resourceReturn.status -ne 'INCOMPLETE'){throw 'Missing samples must not claim resource recovery.'}
$Missing=[pscustomobject]@{requests=@($Requests | Select-Object -Skip 1)}
$Incomplete=Get-HarnessOverloadMetrics $Plan $Missing $Window $Samples 0.5
if($Incomplete.status -ne 'INCOMPLETE' -or $null -ne $Incomplete.recovery.elapsedMs) { throw 'Missing events must not report recovery.' }
$NoLoss=@($Requests | ForEach-Object { $Copy=$_.psobject.Copy(); $Copy.PSObject.Properties.Remove('error'); $Copy })
$NoDegradation=Get-HarnessOverloadMetrics $Plan ([pscustomobject]@{requests=$NoLoss}) $Window $Samples 0.5
if($NoDegradation.recovery.status -ne 'NO_OBSERVED_DEGRADATION' -or $null -ne $NoDegradation.recovery.elapsedMs) { throw 'No burst degradation must not be called recovery.' }
$Small=New-HarnessOverloadReplay $Matrix 1 2 8 1 8
$SmallWindow=[pscustomobject]@{t0=100000L;t1=120000L;qpcFrequency=1000L}
$SmallRequests=[Collections.Generic.List[object]]::new()
for($Index=0;$Index -lt $Small.events.Count;++$Index) {
    $Event=$Small.events[$Index];$Scheduled=$SmallWindow.t0+[long][Math]::Floor([decimal]$Event.offsetMicros*$SmallWindow.qpcFrequency/1000000)
    $Entry=@{index=$Index;user=$Event.user;kind=$Event.kind;scheduledQpc=$Scheduled;startQpc=$Scheduled;completeQpc=$Scheduled+1}
    if($Event.offsetMicros -eq 8000000 -and $Event.user -eq 0 -and $Event.kind -eq 'churn') { $Entry.error='burst loss' }
    $SmallRequests.Add([pscustomobject]$Entry)
}
$SmallOutcome=Get-HarnessOverloadMetrics $Small ([pscustomobject]@{requests=$SmallRequests.ToArray()}) $SmallWindow $Samples 0.5
if($SmallOutcome.recovery.status -ne 'OBSERVED_QUIET_WINDOW' -or $SmallOutcome.recovery.elapsedMs -ne 8000) { throw 'Recovery must include all users, not just five seconds.' }
[pscustomobject]@{status='PASS';checks=@('phase-users','recovery-not-invented','all-users-recovery','missing-events','persistent-progress','resource-indices')}|ConvertTo-Json -Compress
