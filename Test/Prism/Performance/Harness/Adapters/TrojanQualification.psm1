Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force

function Get-HarnessTrojanIdentityPaths {
    param([Parameter(Mandatory)][string]$Repository)
    $Harness=(Get-HarnessRoot)
    return @{
        prism=(Join-Path $Repository 'build/src/Prism.exe')
        mihomo=(Join-Path $Repository 'build/Mihomo-v1.19.32-mihomo.exe')
        matrix=(Join-Path $Harness 'Scenarios/Matrix.v1.json')
        runner=(Join-Path $Harness 'Scenarios/Invoke-VmessSelfTest.ps1')
        assessment=(Join-Path $Harness 'Core/Assessment.psm1')
        telemetry=(Join-Path $Harness 'Platform/WindowsTelemetry.psm1')
        adapter=(Join-Path $Harness 'Adapters/VmessAdapter.psm1')
        protocolAdapter=(Join-Path $Harness 'Adapters/ProtocolAdapters.psm1')
        guard=(Join-Path $Repository 'Scripts/InvokePrismGuarded.ps1')
        fixtureGoMod=(Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/go.mod')
        fixtureGoSum=(Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/go.sum')
        paths=(Join-Path $Harness 'Core/Paths.psm1')
        fixtureSource=(Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/MatrixLoad/Main.go')
        fixtureReplay=(Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/MatrixLoad/Replay.go')
        fixtureXhttp=(Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/MatrixLoad/Xhttp.go')
        fixtureClock=(Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/MatrixLoad/Clock_windows.go')
        windowPlan=(Join-Path $Harness 'Core/WindowPlan.psm1')
        xhttpShards=(Join-Path $Harness 'Core/XhttpShards.psm1')
        harnessLauncher=(Join-Path $Harness 'Runner/Invoke-Harness.ps1')
        harnessRun=(Join-Path $Harness 'Runner/Invoke-HarnessRun.ps1')
        hostProcessObservation=(Join-Path $Harness 'Platform/HostProcessObservation.psm1')
    }
}

function Test-HarnessTrojanIdentity {
    param([Parameter(Mandatory)]$Identity, [Parameter(Mandatory)][string]$Repository)
    foreach($Entry in (Get-HarnessTrojanIdentityPaths $Repository).GetEnumerator()) {
        if($Identity.PSObject.Properties.Name -notcontains $Entry.Key -or
           -not (Test-Path -LiteralPath $Entry.Value -PathType Leaf) -or
           (Get-FileHash -LiteralPath $Entry.Value -Algorithm SHA256).Hash -ne $Identity.($Entry.Key)) {
            throw "Trojan qualification identity changed: $($Entry.Key)"
        }
    }
    $Head=(& git -C $Repository rev-parse HEAD).Trim()
    if($LASTEXITCODE -ne 0 -or $Identity.gitHead -ne $Head -or $Identity.fixture -notmatch '^[a-fA-F0-9]{64}$') {
        throw 'Trojan qualification source or fixture identity changed.'
    }
}

function Get-HarnessTrojanArmMetric {
    param([Parameter(Mandatory)]$Arm, [Parameter(Mandatory)][ValidateSet('trojan-equal','trojan-slow')][string]$Scenario)
    $Ingress=@($Arm.processes | Where-Object role -eq 'ingress')
    if($Ingress.Count -ne 1){throw 'Expected one ingress process.'}
    $Samples=@($Arm.processSamples | Where-Object {
        $_.role -eq 'ingress' -and $_.status -eq 'ok' -and [int]$_.pid -eq [int]$Ingress[0].pid
    })
    $Memory=@($Samples | Where-Object { $null -ne $_.peakPrivateBytes -and [long]$_.peakPrivateBytes -gt 0 })
    if($Memory.Count -eq 0){throw 'Missing ingress peak private memory.'}
    $Peak=[long](($Memory.peakPrivateBytes | Measure-Object -Maximum).Maximum)
    if($Scenario -eq 'trojan-slow') {
        return [pscustomobject]@{name='ingressPeakPrivateBytes';unit='bytes';value=[double]$Peak;peakPrivateBytes=$Peak}
    }
    $Window=$Arm.window
    $Cpu=@($Samples | Where-Object { [long]$_.qpcBefore -ge [long]$Window.t0 -and [long]$_.qpcAfter -le [long]$Window.t1 } | Sort-Object qpcBefore)
    if($Cpu.Count -lt 2){throw 'Missing inner ingress CPU samples.'}
    $First=$Cpu[0];$Last=$Cpu[-1]
    $Span=[long]$Last.qpcBefore-[long]$First.qpcAfter
    $Seconds=[double]$Last.cpuSeconds-[double]$First.cpuSeconds
    if($Span -lt 0.8*([long]$Window.t1-[long]$Window.t0) -or $Seconds -le 0 -or -not [double]::IsFinite($Seconds)){throw 'Invalid ingress CPU coverage or cost.'}
    $Completed=@($Arm.workload.client.requests | Where-Object {
        ($_.PSObject.Properties.Name -notcontains 'error' -or -not $_.error) -and
        [long]$_.startQpc -ge [long]$First.qpcAfter -and [long]$_.completeQpc -le [long]$Last.qpcBefore
    })
    $Bytes=[long](($Completed | Measure-Object -Property payloadBytes -Sum).Sum)
    if($Completed.Count -eq 0 -or $Bytes -ne 4096*$Completed.Count){throw 'No matching fully completed response bytes.'}
    $Value=$Seconds/($Bytes/[double]1GB)
    if(-not [double]::IsFinite($Value) -or $Value -le 0){throw 'Invalid equal-load CPU cost.'}
    return [pscustomobject]@{
        name='ingressCpuSecondsPerGiB';unit='CPU seconds per GiB';value=$Value
        cpuSeconds=$Seconds;cpuSampleStartQpc=[long]$First.qpcAfter;cpuSampleEndQpc=[long]$Last.qpcBefore
        completedRequests=$Completed.Count;verifiedResponseBytes=$Bytes;peakPrivateBytes=$Peak
    }
}

function Test-HarnessTrojanPair {
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)][ValidateSet('trojan-equal','trojan-slow')][string]$Scenario,
          [Parameter(Mandatory)]$Matrix)
    $Reasons=[Collections.Generic.List[string]]::new()
    $Metrics=@{}
    try {
        $Phase=if($Scenario -eq 'trojan-equal'){'EqualLoad'}else{'Slow'}
        $Seconds=if($Scenario -eq 'trojan-equal'){3}else{30}
        $Connections=if($Scenario -eq 'trojan-equal'){8}else{256}
        if($Result.schema -ne 'PrismMeasurementHarnessSelfTest/1' -or $Result.protocol -ne 'trojan' -or
           $Result.phase -ne $Phase -or $Result.matrixVersion -ne $Matrix.version -or
           $Result.purpose -ne 'frozen-window-candidate' -or -not $Result.windowPlan.formalWindow -or
           [double]$Result.windowPlan.warmupSeconds -ne 1 -or [double]$Result.windowPlan.measureSeconds -ne $Seconds) {
            $Reasons.Add('scenario_or_window_mismatch')
        }
        if($Result.assessment.status -ne 'VALID' -or -not $Result.assessment.valid -or @($Result.assessment.reasons).Count -ne 0){$Reasons.Add('recorded_assessment_invalid')}
        $Arms=@($Result.arms)
        if($Arms.Count -ne 2 -or @($Arms | Where-Object implementation -eq 'prism').Count -ne 1 -or @($Arms | Where-Object implementation -eq 'mihomo').Count -ne 1){throw 'Expected one Prism and one mihomo arm.'}
        $ExpectedRoles=@{controller=1;target=2;ingress=1;front=2;client=2}
        foreach($Role in $ExpectedRoles.Keys) {
            $Found=@($Result.roles | Where-Object role -eq $Role)
            if($Found.Count -ne 1 -or [int]$Found[0].budgetLogicalCpus -ne $ExpectedRoles[$Role] -or @($Found[0].logicalProcessors).Count -ne $ExpectedRoles[$Role]){throw "Unexpected role assignment: $Role"}
        }
        $Physical=@($Result.roles | ForEach-Object { $_.logicalProcessors } | ForEach-Object {"$($_.group)/$($_.physicalCore)"})
        if($Physical.Count -ne 8 -or @($Physical | Select-Object -Unique).Count -ne 8){throw 'Roles must occupy eight distinct physical cores.'}
        Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force
        $Reassessed=Test-HarnessPair $Arms[0] $Arms[1] $Result.roles $Matrix.defaults.validity
        if($Reassessed.status -ne 'VALID'){$Reasons.Add('reassessment_invalid:'+($Reassessed.reasons -join ','))}
        if($Scenario -eq 'trojan-equal') {
            if($Result.replaySchedule.schema -ne 'PrismEqualLoadSchedule/1' -or [int]$Result.replaySchedule.users -ne 8 -or @($Result.replaySchedule.events).Count -ne 200 -or $Result.replaySha256 -notmatch '^[a-fA-F0-9]{64}$'){throw 'Invalid equal-load replay plan.'}
            for($Index=0;$Index -lt 200;$Index++) {
                $Event=$Result.replaySchedule.events[$Index]
                $Kind=if($Index%2 -eq 0){'persistent'}else{'churn'}
                $Close=if($Kind -eq 'persistent'){'end-of-window'}else{'after-response'}
                if([long]$Event.offsetMicros -ne 10000*$Index -or [int]$Event.user -ne ([int][Math]::Floor($Index/2)%8) -or $Event.kind -ne $Kind -or $Event.close -ne $Close -or [int]$Event.payloadBytes -ne 4096){throw 'Equal-load replay event differs from the fixed plan.'}
            }
        }
        foreach($Arm in $Arms) {
            $Client=$Arm.workload.client;$Target=$Arm.workload.target
            $ExpectedMode=if($Scenario -eq 'trojan-equal'){'equal'}else{'slow'}
            if($Arm.error -or $Arm.workload.status -ne 'verified' -or $Client.status -ne 'complete' -or
               $Client.mode -ne $ExpectedMode -or $Target.status -ne 'complete' -or
               [long]$Arm.window.qpcFrequency -le 0 -or [long]$Arm.window.t1-[long]$Arm.window.t0 -ne $Seconds*[long]$Arm.window.qpcFrequency -or
               [int]$Client.connections -ne $Connections -or [int]$Client.failures -ne 0 -or [int]$Target.failures -ne 0 -or
               [long]$Arm.workload.verifiedBytes -le 0 -or [long]$Arm.workload.verifiedBytes -ne [long]$Client.verifiedBytes){throw 'Incomplete or unverified Trojan workload.'}
            if($Scenario -eq 'trojan-equal') {
                if([long]$Client.verifiedBytes -ne 819200 -or @($Client.requests).Count -ne 200 -or
                   $Client.scheduleSha256 -ne $Result.replaySha256 -or $Arm.schedule.sha256 -ne $Result.replaySha256 -or
                   [int]$Arm.schedule.samples -ne 200){throw 'Equal-load replay completion mismatch.'}
                $Indices=[Collections.Generic.HashSet[int]]::new()
                foreach($Request in $Client.requests) {
                    $Index=[int]$Request.index
                    if($Index -lt 0 -or $Index -ge 200 -or -not $Indices.Add($Index)){throw 'Duplicate or invalid replay request index.'}
                    $Event=$Result.replaySchedule.events[$Index]
                    $ExpectedQpc=[long]$Arm.window.t0+[long]([double]$Event.offsetMicros*[double]$Arm.window.qpcFrequency/1000000.0)
                    if(($Request.PSObject.Properties.Name -contains 'error' -and $Request.error) -or
                       [int]$Request.user -ne [int]$Event.user -or $Request.kind -ne $Event.kind -or
                       $Request.close -ne $Event.close -or [int]$Request.payloadBytes -ne 4096 -or
                       [Math]::Abs([long]$Request.scheduledQpc-$ExpectedQpc) -gt 1 -or
                       [long]$Request.startQpc -lt [long]$Arm.window.t0 -or [long]$Request.completeQpc -gt [long]$Arm.window.t1 -or
                       [long]$Request.completeQpc -lt [long]$Request.startQpc){throw 'Replay request differs from its fixed plan.'}
                }
            }
            $Metrics[$Arm.implementation]=Get-HarnessTrojanArmMetric $Arm $Scenario
        }
    } catch { $Reasons.Add('invalid_trojan_evidence:'+ $_.Exception.Message) }
    [pscustomobject]@{valid=($Reasons.Count -eq 0);reasons=@($Reasons);metrics=$Metrics}
}

function Get-HarnessTrojanEstimate {
    param([Parameter(Mandatory)]$Pairs, [Parameter(Mandatory)][string]$Metric)
    $Entries=@($Pairs)
    if($Entries.Count -ne 6){return $null}
    $Logs=[Collections.Generic.List[double]]::new()
    foreach($Entry in $Entries){
        if($Entry.status -ne 'VALID' -or $Entry.metricName -ne $Metric -or
           $null -eq $Entry.prismMetric -or $null -eq $Entry.mihomoMetric){return $null}
        $Prism=[double]$Entry.prismMetric;$Reference=[double]$Entry.mihomoMetric
        if(-not [double]::IsFinite($Prism) -or -not [double]::IsFinite($Reference) -or $Prism -le 0 -or $Reference -le 0){return $null}
        $Logs.Add([Math]::Log($Prism/$Reference))
    }
    $Mean=($Logs|Measure-Object -Average).Average;$SumSquares=0.0
    foreach($Value in $Logs){$SumSquares+=($Value-$Mean)*($Value-$Mean)}
    $Margin=2.57058183661474*[Math]::Sqrt($SumSquares/5.0/6.0)
    $Lower=[Math]::Exp($Mean-$Margin);$Upper=[Math]::Exp($Mean+$Margin)
    return [ordered]@{geometricRatio=[Math]::Exp($Mean);ci95Lower=$Lower;ci95Upper=$Upper;interpretation=if($Lower -gt 1){'above'}elseif($Upper -lt 1){'below'}else{'uncertain'};metric=$Metric;lowerIsBetter=$true}
}

Export-ModuleMember -Function Get-HarnessTrojanIdentityPaths, Test-HarnessTrojanIdentity, Get-HarnessTrojanArmMetric, Test-HarnessTrojanPair, Get-HarnessTrojanEstimate
