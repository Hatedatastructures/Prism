[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force
$Matrix = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json') -Raw | ConvertFrom-Json
$Limits = $Matrix.defaults.validity
$Roles = @([pscustomobject]@{
    role='target'; budgetLogicalCpus=1
    logicalProcessors=@([pscustomobject]@{ group=0; logical=4; physicalCore=2; siblings=@(4,5) })
})

function New-TestArm([double]$Frequency = 100, [double]$Cpu = 0.2, [double]$Hot = 0.2) {
    $Samples = [Collections.Generic.List[object]]::new()
    for ($Index = 0; $Index -lt 12; ++$Index) {
        foreach ($Counter in @('frequency','cpu','siblingCpu')) {
            $Samples.Add([pscustomobject]@{
                role='target'; group=0; logical=if ($Counter -eq 'siblingCpu') { 5 } else { 4 }; counter=$Counter; collectionId=$Index
                counterTimestamp=1000+$Index; qpcBefore=1+$Index*8; qpcAfter=9+$Index*8
                status='ok'; value=if ($Counter -eq 'frequency') { $Frequency } else { $Hot }
            })
        }
    }
    return [pscustomobject]@{
        window=[pscustomobject]@{ t0=0; t1=100; qpcFrequency=100 }
        samples=@($Samples)
        processSamples=@(
            [pscustomobject]@{ role='target'; qpcBefore=2; qpcAfter=3; status='ok'; cpuSeconds=0; peakPrivateBytes=100; peakWorkingSetBytes=200 },
            [pscustomobject]@{ role='target'; qpcBefore=98; qpcAfter=99; status='ok'; cpuSeconds=$Cpu*0.95; peakPrivateBytes=100; peakWorkingSetBytes=200 }
        )
        binarySha256='same'; configFingerprint='same'; error=''
        workload=[pscustomobject]@{status='verified';goodputBytesPerSecond=100}
    }
}
function Assert-Test([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$A = New-TestArm
$B = New-TestArm
$Good = Test-HarnessPair $A $B $Roles $Limits -AA
Assert-Test ($Good.status -eq 'VALID' -and $Good.symmetricRatio -eq 1) 'A/A baseline should be valid'
Assert-Test ($Good.first.measurements[0].frequencyCpuMatchedSamples -eq 12 -and $Good.first.measurements[0].frequencyCpuBelow10Percent -eq 0) 'frequency/cpu diagnostic matching failed'
$Drift = Test-HarnessPair $A (New-TestArm -Frequency 106) $Roles $Limits -AA
Assert-Test ($Drift.status -eq 'VALID' -and $Drift.frequencySpans[0].percent -gt 5) 'frequency drift must remain observational'
$IdleA=New-TestArm -Frequency 100 -Hot 0.05; $IdleB=New-TestArm -Frequency 300 -Hot 0.05
$IdleResult=Test-HarnessPair $IdleA $IdleB $Roles $Limits
Assert-Test (-not $IdleResult.frequencySpans[0].loadBearing -and $IdleResult.status -eq 'VALID') 'frequency activity must remain observational'
$MixedRoles=@([pscustomobject]@{role='target';budgetLogicalCpus=2;logicalProcessors=@([pscustomobject]@{group=0;logical=4;siblings=@(4,5)},[pscustomobject]@{group=0;logical=6;siblings=@(6)})})
foreach($Arm in @($IdleA,$IdleB)) {
    $Extra=@(foreach($Sample in @($Arm.samples | Where-Object { $_.counter -in @('frequency','cpu') })) {
        [pscustomobject]@{role='target';group=0;logical=6;counter=$Sample.counter;collectionId=$Sample.collectionId;counterTimestamp=$Sample.counterTimestamp;qpcBefore=$Sample.qpcBefore;qpcAfter=$Sample.qpcAfter;status='ok';value=if($Sample.counter -eq 'frequency'){100}else{0.2}}
    })
    $Arm.samples+=@($Extra)
}
$Mixed=Test-HarnessPair $IdleA $IdleB $MixedRoles $Limits
Assert-Test ($Mixed.status -eq 'VALID' -and -not @($Mixed.frequencySpans|Where-Object logical -eq 4)[0].loadBearing) 'idle-core span must not invalidate a pair with a stable load-bearing core'
$Asymmetric=Test-HarnessPair $IdleA $A $Roles $Limits
Assert-Test ($Asymmetric.status -eq 'VALID') 'frequency activity asymmetry must remain observational'
$Boundary=Test-HarnessPair (New-TestArm -Hot 0.15) (New-TestArm -Hot 0.15 -Frequency 106) $Roles $Limits
Assert-Test ($Boundary.status -eq 'VALID' -and $Boundary.frequencySpans[0].loadBearing) 'load-bearing frequency is observational'
$Artifact=Test-HarnessPair $A (New-TestArm -Frequency 400) $Roles $Limits
Assert-Test ($Artifact.status -eq 'VALID' -and $Artifact.frequencySpans[0].classification -eq 'ARTIFACT_SUSPECT') 'extreme span must be recorded as suspect'
$ClientA=New-TestArm; $ClientB=New-TestArm -Frequency 106
foreach($Arm in @($ClientA,$ClientB)) { foreach($Sample in $Arm.samples){$Sample.role='client'}; foreach($Sample in $Arm.processSamples){$Sample.role='client'} }
$ClientRole=@([pscustomobject]@{role='client';budgetLogicalCpus=1;logicalProcessors=@([pscustomobject]@{group=0;logical=4;siblings=@(4,5)})})
$ClientResult=Test-HarnessPair $ClientA $ClientB ($Roles+$ClientRole) $Limits
Assert-Test (($ClientResult.reasons -join ',') -notmatch 'client/0/4:frequency_span') 'client frequency span must not gate'
$Busy = Test-HarnessPair $A (New-TestArm -Cpu 0.71) $Roles $Limits -AA
Assert-Test (($Busy.reasons -join ',') -match 'cpu_budget_exhausted') 'role budget must disqualify'
$Hot = Test-HarnessPair $A (New-TestArm -Hot 0.86) $Roles $Limits -AA
Assert-Test (($Hot.reasons -join ',') -match 'hot_core_p95') 'hot core must disqualify'
$SiblingBusy = New-TestArm
foreach ($Sample in @($SiblingBusy.samples | Where-Object counter -eq 'siblingCpu')) { $Sample.value = 0.86 }
$SiblingResult = Test-HarnessPair $A $SiblingBusy $Roles $Limits -AA
Assert-Test (($SiblingResult.reasons -join ',') -match 'sibling_hot_core_p95') 'busy SMT sibling must disqualify'
$Late = New-TestArm
$Late | Add-Member -NotePropertyName schedule -NotePropertyValue ([pscustomobject]@{samples=100;outsideWindow=0;p99LagPeriods=0.51})
$LateResult = Test-HarnessPair $A $Late $Roles $Limits -AA
Assert-Test (($LateResult.reasons -join ',') -match 'open_loop_schedule_lag_p99') 'open-loop schedule delay must disqualify'
$Build = New-TestArm
$Build | Add-Member -NotePropertyName buildObservations -NotePropertyValue @([pscustomobject]@{qpcBefore=30;qpcAfter=31;processes=@([pscustomobject]@{name='g++';pid=123})})
$BuildResult = Test-HarnessPair $A $Build $Roles $Limits -AA
Assert-Test (($BuildResult.reasons -join ',') -match 'build_process_overlap') 'build overlap must disqualify'
$EqualA=New-TestArm; $EqualB=New-TestArm
foreach($Arm in @($EqualA,$EqualB)) {
    $Arm | Add-Member -NotePropertyName schedule -NotePropertyValue ([pscustomobject]@{samples=200;outsideWindow=0;p99LagPeriods=0.1;sha256='same'})
    $Arm.workload | Add-Member -NotePropertyName verifiedBytes -NotePropertyValue 819200
}
$EqualB.schedule.sha256='different'
$EqualResult=Test-HarnessPair $EqualA $EqualB $Roles $Limits
Assert-Test (($EqualResult.reasons -join ',') -match 'equal_load_work_mismatch') 'different replay plans must disqualify'
$DifferentConfig=New-TestArm
$DifferentConfig.configFingerprint='different'
$DifferentConfigResult=Test-HarnessPair $A $DifferentConfig $Roles $Limits
Assert-Test (($DifferentConfigResult.reasons -join ',') -match 'feature_contract_mismatch') 'different feature contracts must disqualify'
$Outside = New-TestArm
foreach ($Sample in $Outside.samples) { $Sample.qpcBefore = -10; $Sample.qpcAfter = 10 }
$OutsideResult = Test-HarnessPair $A $Outside $Roles $Limits -AA
Assert-Test (($OutsideResult.reasons -join ',') -match 'cpu_sample_count') 'partial-window CPU samples must not pass'
$Duplicate = New-TestArm
foreach ($Sample in $Duplicate.samples) { $Sample.counterTimestamp = 10 }
$DuplicateResult = Test-HarnessPair $A $Duplicate $Roles $Limits -AA
Assert-Test (($DuplicateResult.reasons -join ',') -match 'cpu_sample_count') 'duplicate CPU readings must not satisfy the sample minimum'
$Conflict = New-TestArm
$FirstFrequency=@($Conflict.samples | Where-Object counter -eq 'frequency')[0]
$Conflict.samples += @([pscustomobject]@{role='target';group=0;logical=4;counter='frequency';collectionId=99;counterTimestamp=$FirstFrequency.counterTimestamp;qpcBefore=50;qpcAfter=51;status='ok';value=106})
$ConflictResult=Test-HarnessPair $A $Conflict $Roles $Limits -AA
Assert-Test ($ConflictResult.status -eq 'VALID') 'inconsistent frequency duplicates must remain observational'
$Far = New-TestArm
$Far.workload.goodputBytesPerSecond = 106
$FarResult = Test-HarnessPair $A $Far $Roles $Limits -AA
Assert-Test ($FarResult.status -eq 'AA_INCONCLUSIVE' -and ($FarResult.reasons -join ',') -match 'aa_drift') 'throughput drift must be inconclusive'
$Batch = Test-HarnessAaBatch @($Good,$Good,$Good) $Limits
Assert-Test ($Batch.status -eq 'AA_VALID') 'three valid pairs should make a valid A/A batch'
Assert-Test ((Test-HarnessAaBatch @($Good,$Good) $Limits).status -eq 'AA_INCONCLUSIVE') 'missing pair must be inconclusive'
[pscustomobject]@{status='PASS'; checks=@('valid-aa','frequency-observational','idle-frequency-observational','activity-observational','role-budget','hot-core-p95','sibling-hot-core','open-loop-lag','build-overlap','equal-load-mismatch','feature-contract-mismatch','partial-window-cpu','duplicate-cpu-samples','frequency-duplicate-observational','aa-throughput-drift','three-pair-count')} | ConvertTo-Json -Compress
