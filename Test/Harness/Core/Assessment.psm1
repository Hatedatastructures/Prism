Set-StrictMode -Version Latest

function Get-HarnessPercentile {
    param([double[]]$Values, [double]$Quantile)
    if ($Values.Count -eq 0) { return $null }
    $Sorted = @($Values | Sort-Object)
    $Index = [int][Math]::Ceiling($Quantile * $Sorted.Count) - 1
    return [double]$Sorted[[Math]::Max(0, $Index)]
}

function Get-HarnessWindowSamples {
    param($Arm, [string]$Role, $Core, [string]$Counter)
    $T0 = [long]$Arm.window.t0
    $T1 = [long]$Arm.window.t1
    return @($Arm.samples | Where-Object {
        $_.role -eq $Role -and $_.counter -eq $Counter -and
        [int]$_.group -eq [int]$Core.group -and [int]$_.logical -eq [int]$Core.logical -and
        [long]$_.qpcBefore -ge $T0 -and [long]$_.qpcAfter -le $T1 -and
        [long]$_.qpcAfter -ge [long]$_.qpcBefore -and $_.status -eq 'ok'
    })
}

function Test-HarnessArm {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Arm, [Parameter(Mandatory)]$Roles, [Parameter(Mandatory)]$Limits)
    $Reasons = [Collections.Generic.List[string]]::new()
    $Measurements = [Collections.Generic.List[object]]::new()
    $T0 = [long]$Arm.window.t0
    $T1 = [long]$Arm.window.t1
    $Hz = [long]$Arm.window.qpcFrequency
    if ($Hz -le 0 -or $T1 -le $T0) {
        return [pscustomobject]@{ valid = $false; reasons = @('invalid_qpc_window'); measurements = @() }
    }
    if ($Arm.error -or $Arm.workload.status -ne 'verified') { $Reasons.Add('workload_failed_or_unverified') }
    if ($Arm.PSObject.Properties.Name -contains 'buildObservations' -and @($Arm.buildObservations).Count -gt 0) { $Reasons.Add('build_process_overlap') }
    if ($Arm.PSObject.Properties.Name -contains 'schedule' -and $null -ne $Arm.schedule) {
        if ($Arm.schedule.samples -lt 100 -or $Arm.schedule.outsideWindow -gt 0 -or
            -not [double]::IsFinite([double]$Arm.schedule.p99LagPeriods) -or $Arm.schedule.p99LagPeriods -lt 0) {
            $Reasons.Add('open_loop_schedule_incomplete')
        } elseif ($Arm.schedule.p99LagPeriods -gt [double]$Limits.maximumScheduleLagP99Periods) {
            $Reasons.Add('open_loop_schedule_lag_p99')
        }
    }
    foreach ($Role in $Roles) {
        $Name = [string]$Role.role
        $CpuSamples = @($Arm.processSamples | Where-Object {
            $_.role -eq $Name -and $_.status -eq 'ok' -and
            [long]$_.qpcBefore -ge $T0 -and [long]$_.qpcAfter -le $T1 -and
            [long]$_.qpcAfter -ge [long]$_.qpcBefore
        } | Sort-Object qpcBefore)
        $CpuFraction = $null
        if ($CpuSamples.Count -lt 2 -or [int]$Role.budgetLogicalCpus -le 0) {
            $Reasons.Add("$Name`:missing_process_cpu_samples")
        } else {
            $First = $CpuSamples[0]
            $Last = $CpuSamples[-1]
            $Span = [long]$Last.qpcBefore - [long]$First.qpcAfter
            $Seconds = ([double]$Last.cpuSeconds - [double]$First.cpuSeconds)
            if ($Span -le 0 -or $Seconds -lt 0 -or $Span -lt 0.8 * ($T1 - $T0)) {
                $Reasons.Add("$Name`:invalid_process_cpu_coverage")
            } else {
                $CpuFraction = $Seconds / ($Span / [double]$Hz) / [int]$Role.budgetLogicalCpus
                if ($Name -in @('client','front','target') -and $CpuFraction -ge [double]$Limits.maximumRoleCpuFraction) {
                    $Reasons.Add("$Name`:cpu_budget_exhausted")
                }
            }
        }
        $Memory = @($Arm.processSamples | Where-Object {
            $_.role -eq $Name -and $_.status -eq 'ok' -and
            $null -ne $_.peakPrivateBytes -and $null -ne $_.peakWorkingSetBytes
        })
        if ($Memory.Count -eq 0) { $Reasons.Add("$Name`:missing_lifetime_peak_memory") }
        foreach ($Core in $Role.logicalProcessors) {
            $Key = "$Name/$($Core.group)/$($Core.logical)"
            $FrequencyByTime = @(Get-HarnessWindowSamples $Arm $Name $Core 'frequency' | Group-Object collectionId | ForEach-Object { $_.Group[0] } | Group-Object counterTimestamp)
            $Frequency = @($FrequencyByTime | ForEach-Object { $_.Group[0] })
            $Busy = @(Get-HarnessWindowSamples $Arm $Name $Core 'cpu' | Group-Object collectionId | ForEach-Object { $_.Group[0] } | Group-Object counterTimestamp | ForEach-Object { $_.Group[0] })
            $BusyValues = @($Busy | ForEach-Object { [double]$_.value })
            $BusyDuration=0.0; $BusyWeighted=0.0
            foreach($Sample in $Busy) {
                $Duration=[double]([long]$Sample.qpcAfter-[long]$Sample.qpcBefore)
                if($Duration -gt 0) { $BusyDuration+=$Duration; $BusyWeighted+=$Duration*[double]$Sample.value }
            }
            $BusyMean=if($BusyDuration -gt 0){$BusyWeighted/$BusyDuration}else{$null}
            $BusyCoverage=$BusyDuration/[double]($T1-$T0)
            $ActivityKnown=$null -ne $BusyMean -and $BusyCoverage -ge [double]$Limits.minimumActivityCoverageFraction -and $Busy.Count -ge [int]$Limits.minimumFrequencySamplesPerCorePerArm
            $LoadBearing=$ActivityKnown -and $BusyMean -ge ([double]$Limits.minimumLoadBearingCpuFraction - 1e-12)
            $CpuByCollection=@{}
            foreach($Sample in $Busy) { $CpuByCollection[[string]$Sample.collectionId]=[double]$Sample.value }
            $MatchedCpu=@($Frequency | Where-Object { $CpuByCollection.ContainsKey([string]$_.collectionId) } | ForEach-Object { $CpuByCollection[[string]$_.collectionId] })
            $HotP95 = Get-HarnessPercentile $BusyValues 0.95
            if ($Busy.Count -lt [int]$Limits.minimumFrequencySamplesPerCorePerArm) {
                $Reasons.Add("$Key`:cpu_sample_count=$($Busy.Count)")
            } elseif ($Name -in @('client','front','target') -and $HotP95 -ge [double]$Limits.maximumHotCoreP95Fraction) {
                $Reasons.Add("$Key`:hot_core_p95")
            }
            if (@($Busy | Where-Object { -not [double]::IsFinite([double]$_.value) -or [double]$_.value -lt 0 -or [double]$_.value -gt 1 }).Count -gt 0) {
                $Reasons.Add("$Key`:invalid_cpu_counter")
            }
            $Measurements.Add([pscustomobject]@{
                role = $Name; group = [int]$Core.group; logical = [int]$Core.logical
                frequencySamples = $Frequency.Count; cpuSamples = $Busy.Count
                processCpuFraction = $CpuFraction; hotCoreP95Fraction = $HotP95
                meanCoreCpuFraction=$BusyMean; cpuIntervalCoverage=$BusyCoverage; activityKnown=$ActivityKnown; loadBearing=$LoadBearing
                frequencyCpuMatchedSamples=$MatchedCpu.Count
                frequencyCpuBelow10Percent=@($MatchedCpu | Where-Object { $_ -lt 0.1 }).Count
                frequencyCpuAtLeast50Percent=@($MatchedCpu | Where-Object { $_ -ge 0.5 }).Count
            })
            if ($Core.PSObject.Properties.Name -contains 'siblings') {
                foreach ($Sibling in @($Core.siblings | Where-Object { [int]$_ -ne [int]$Core.logical })) {
                    $SiblingCore = [pscustomobject]@{group=$Core.group;logical=[int]$Sibling}
                    $SiblingSamples = @(Get-HarnessWindowSamples $Arm $Name $SiblingCore 'siblingCpu' | Group-Object collectionId | ForEach-Object { $_.Group[0] } | Group-Object counterTimestamp | ForEach-Object { $_.Group[0] })
                    $SiblingP95 = Get-HarnessPercentile @($SiblingSamples | ForEach-Object { [double]$_.value }) 0.95
                    if ($SiblingSamples.Count -lt [int]$Limits.minimumFrequencySamplesPerCorePerArm) {
                        $Reasons.Add("$Name/$($Core.group)/$Sibling`:sibling_cpu_sample_count=$($SiblingSamples.Count)")
                    } elseif ($SiblingP95 -ge [double]$Limits.maximumHotCoreP95Fraction) {
                        $Reasons.Add("$Name/$($Core.group)/$Sibling`:sibling_hot_core_p95")
                    }
                    if (@($SiblingSamples | Where-Object { -not [double]::IsFinite([double]$_.value) -or [double]$_.value -lt 0 -or [double]$_.value -gt 1 }).Count -gt 0) {
                        $Reasons.Add("$Name/$($Core.group)/$Sibling`:invalid_sibling_cpu_counter")
                    }
                    $Measurements.Add([pscustomobject]@{role=$Name;group=[int]$Core.group;logical=[int]$Sibling;sibling=$true;cpuSamples=$SiblingSamples.Count;hotCoreP95Fraction=$SiblingP95})
                }
            }
        }
    }
    return [pscustomobject]@{ valid = ($Reasons.Count -eq 0); reasons = @($Reasons); measurements = @($Measurements) }
}

function Test-HarnessPair {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$First, [Parameter(Mandatory)]$Second,
          [Parameter(Mandatory)]$Roles, [Parameter(Mandatory)]$Limits, [switch]$AA)
    $A = Test-HarnessArm $First $Roles $Limits
    $B = Test-HarnessArm $Second $Roles $Limits
    $Reasons = [Collections.Generic.List[string]]::new()
    foreach ($Reason in $A.reasons) { $Reasons.Add("first:$Reason") }
    foreach ($Reason in $B.reasons) { $Reasons.Add("second:$Reason") }
    if (-not $First.configFingerprint -or -not $Second.configFingerprint -or $First.configFingerprint -ne $Second.configFingerprint) {
        $Reasons.Add('feature_contract_mismatch')
    }
    if ($First.PSObject.Properties.Name -contains 'schedule' -and $Second.PSObject.Properties.Name -contains 'schedule' -and
        $null -ne $First.schedule -and $null -ne $Second.schedule -and
        $First.schedule.PSObject.Properties.Name -contains 'sha256' -and $First.schedule.sha256) {
        if ($First.schedule.sha256 -ne $Second.schedule.sha256 -or $First.schedule.samples -ne $Second.schedule.samples -or
            $First.workload.verifiedBytes -ne $Second.workload.verifiedBytes) { $Reasons.Add('equal_load_work_mismatch') }
    }
    $Spans = [Collections.Generic.List[object]]::new()
    foreach ($Role in $Roles) {
        foreach ($Core in $Role.logicalProcessors) {
            # Each arm must deduplicate independently: collection IDs and counter
            # timestamps can overlap between otherwise separate query lifetimes.
            $MA=@($A.measurements | Where-Object { $_.role -eq $Role.role -and $_.group -eq $Core.group -and $_.logical -eq $Core.logical -and $_.PSObject.Properties.Name -contains 'loadBearing' })
            $MB=@($B.measurements | Where-Object { $_.role -eq $Role.role -and $_.group -eq $Core.group -and $_.logical -eq $Core.logical -and $_.PSObject.Properties.Name -contains 'loadBearing' })
            if($MA.Count -ne 1 -or $MB.Count -ne 1 -or -not $MA[0].activityKnown -or -not $MB[0].activityKnown){continue}
            $ActiveA=[bool]$MA[0].loadBearing;$ActiveB=[bool]$MB[0].loadBearing
            $Samples = @((Get-HarnessWindowSamples $First $Role.role $Core 'frequency') | Group-Object collectionId | ForEach-Object { $_.Group[0] } | Group-Object counterTimestamp | ForEach-Object { $_.Group[0] }) +
                       @((Get-HarnessWindowSamples $Second $Role.role $Core 'frequency') | Group-Object collectionId | ForEach-Object { $_.Group[0] } | Group-Object counterTimestamp | ForEach-Object { $_.Group[0] })
            $Values = @($Samples | ForEach-Object { [double]$_.value })
            if ($Values.Count -eq 0 -or ($Values | Measure-Object -Minimum).Minimum -le 0) { continue }
            $Min = [double]($Values | Measure-Object -Minimum).Minimum
            $Max = [double]($Values | Measure-Object -Maximum).Maximum
            $Span = 100 * ($Max - $Min) / $Min
            $Suspect=$Span -gt [double]$Limits.artifactSuspectSpanPercent
            $Spans.Add([pscustomobject]@{ role=$Role.role; group=$Core.group; logical=$Core.logical; percent=$Span; classification=if($Suspect){'ARTIFACT_SUSPECT'}else{'OBSERVED'}; frequencyGate=$false; loadBearing=($ActiveA -and $ActiveB); firstLoadBearing=$ActiveA; secondLoadBearing=$ActiveB;firstMeanCpu=$MA[0].meanCoreCpuFraction;secondMeanCpu=$MB[0].meanCoreCpuFraction })
        }
    }
    $Ratio = $null
    if ($AA) {
        if ($First.binarySha256 -ne $Second.binarySha256) { $Reasons.Add('aa_binary_mismatch') }
        if ($First.configFingerprint -ne $Second.configFingerprint) { $Reasons.Add('aa_config_mismatch') }
        if ($First.workload.status -ne 'verified' -or $Second.workload.status -ne 'verified' -or
            [double]$First.workload.goodputBytesPerSecond -le 0 -or [double]$Second.workload.goodputBytesPerSecond -le 0) {
            $Reasons.Add('aa_missing_verified_goodput')
        } else {
            $X = [double]$First.workload.goodputBytesPerSecond
            $Y = [double]$Second.workload.goodputBytesPerSecond
            $Ratio = [Math]::Max($X, $Y) / [Math]::Min($X, $Y)
            if ($Ratio -gt [double]$Limits.maximumAaSymmetricRatio) { $Reasons.Add('aa_drift') }
        }
    }
    return [pscustomobject]@{
        valid = ($Reasons.Count -eq 0)
        status = if ($Reasons.Count -eq 0) { 'VALID' } elseif ($AA) { 'AA_INCONCLUSIVE' } else { 'INVALID' }
        reasons = @($Reasons); symmetricRatio = $Ratio; frequencySpans = @($Spans)
        first = $A; second = $B
    }
}

function Test-HarnessAaBatch {
    param([Parameter(Mandatory)]$Pairs, [Parameter(Mandatory)]$Limits)
    $Reasons = [Collections.Generic.List[string]]::new()
    if (@($Pairs).Count -ne [int]$Limits.aaPairs) { $Reasons.Add('wrong_aa_pair_count') }
    if (@($Pairs | Where-Object { $_.status -ne 'VALID' }).Count -gt 0) { $Reasons.Add('one_or_more_pairs_inconclusive') }
    return [pscustomobject]@{
        status = if ($Reasons.Count -eq 0) { 'AA_VALID' } else { 'AA_INCONCLUSIVE' }
        reasons = @($Reasons); pairs = @($Pairs)
    }
}

Export-ModuleMember -Function Get-HarnessWindowSamples, Test-HarnessArm, Test-HarnessPair, Test-HarnessAaBatch
