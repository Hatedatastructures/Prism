$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
$Root=(Get-PrismRepositoryRoot)
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json') | ConvertFrom-Json
Import-Module (Join-Path $PSScriptRoot '../Adapters/TrojanQual.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force

function New-SyntheticTrojanPair([string]$Scenario) {
    $Equal=$Scenario -eq 'trojan-equal';$Duration=if($Equal){3000}else{30000};$T0=1000;$T1=$T0+$Duration;$Hz=1000
    $Roles=[Collections.Generic.List[object]]::new();$Core=0
    foreach($Spec in @(@('controller',1),@('target',2),@('ingress',1),@('front',2),@('client',2))) {
        $Cores=[Collections.Generic.List[object]]::new()
        for($j=0;$j -lt $Spec[1];$j++){$Logical=2*$Core;$Cores.Add([pscustomobject]@{group=0;physicalCore=$Core;logical=$Logical;siblings=@($Logical,($Logical+1))});$Core++}
        $Roles.Add([pscustomobject]@{role=$Spec[0];budgetLogicalCpus=$Spec[1];logicalProcessors=@($Cores)})
    }
    $Events=@(for($i=0;$i -lt 200;$i++){
        $Kind=if($i%2 -eq 0){'persistent'}else{'churn'}
        [pscustomobject]@{offsetMicros=10000*$i;user=([int][Math]::Floor($i/2)%8);kind=$Kind;payloadBytes=4096;close=if($Kind -eq 'persistent'){'end-of-window'}else{'after-response'}}
    })
    $Arms=@(foreach($Implementation in @('prism','mihomo')){
        $Samples=[Collections.Generic.List[object]]::new();$Processes=[Collections.Generic.List[object]]::new();$Owned=[Collections.Generic.List[object]]::new();$ProcessId=2000
        foreach($Role in $Roles) {
            $ProcessId++
            $Owned.Add([pscustomobject]@{role=$Role.role;pid=$ProcessId})
            $Processes.Add([pscustomobject]@{role=$Role.role;pid=$ProcessId;status='ok';qpcBefore=$T0+1;qpcAfter=$T0+2;cpuSeconds=0;peakPrivateBytes=1000000;peakWorkingSetBytes=500000})
            $Processes.Add([pscustomobject]@{role=$Role.role;pid=$ProcessId;status='ok';qpcBefore=$T1-2;qpcAfter=$T1-1;cpuSeconds=0.1;peakPrivateBytes=2000000;peakWorkingSetBytes=600000})
            foreach($LogicalCore in $Role.logicalProcessors) {
                for($i=0;$i -lt 12;$i++) {
                    foreach($Counter in @('frequency','cpu','siblingCpu')) {
                        $Before=$T0+[long]($Duration*$i/12);$After=$T0+[long]($Duration*($i+1)/12)
                        $Samples.Add([pscustomobject]@{role=$Role.role;group=0;logical=if($Counter -eq 'siblingCpu'){$LogicalCore.logical+1}else{$LogicalCore.logical};counter=$Counter;collectionId=$i;counterTimestamp=100+$i;qpcBefore=$Before;qpcAfter=$After;status='ok';value=if($Counter -eq 'frequency'){3000}else{0.2}})
                    }
                }
            }
        }
        $Requests=@(if($Equal){for($i=0;$i -lt 200;$i++){$Event=$Events[$i];$Scheduled=$T0+10*$i;[pscustomobject]@{index=$i;user=$Event.user;kind=$Event.kind;close=$Event.close;payloadBytes=4096;scheduledQpc=$Scheduled;startQpc=$Scheduled+1;completeQpc=$Scheduled+2}}})
        $Client=[pscustomobject]@{status='complete';mode=if($Equal){'equal'}else{'slow'};connections=if($Equal){8}else{256};failures=0;verifiedBytes=if($Equal){819200}else{7864320};requests=$Requests;scheduleSha256=('A'*64)}
        [pscustomobject]@{
            implementation=$Implementation;binarySha256=$Implementation;configFingerprint='same';error='';window=[pscustomobject]@{t0=$T0;t1=$T1;qpcFrequency=$Hz}
            workload=[pscustomobject]@{status='verified';verifiedBytes=$Client.verifiedBytes;goodputBytesPerSecond=if($Equal){819200/3}else{0};client=$Client;target=[pscustomobject]@{status='complete';failures=0}}
            schedule=if($Equal){[pscustomobject]@{samples=200;outsideWindow=0;p99LagPeriods=0.1;sha256=('A'*64)}}else{$null}
            samples=@($Samples);processSamples=@($Processes);processes=@($Owned);buildObservations=@()
        }
    })
    $Identity=@{};foreach($Entry in (Get-HarnessTrojanIdentityPaths $Root).GetEnumerator()){$Identity[$Entry.Key]=(Get-FileHash -LiteralPath $Entry.Value -Algorithm SHA256).Hash}
    $Source=Get-HarnessSourceIdentity $Root
    $Identity.fixture=('A'*64);$Identity.gitHead=$Source.gitHead;$Identity.sourceSha256=$Source.sourceSha256
    $Assessment=Test-HarnessPair $Arms[0] $Arms[1] @($Roles) $Matrix.defaults.validity
    [pscustomobject]@{schema='PrismMeasurementHarnessSelfTest/1';protocol='trojan';phase=if($Equal){'EqualLoad'}else{'Slow'};matrixVersion=$Matrix.version;purpose='frozen-window-candidate';windowPlan=[pscustomobject]@{formalWindow=$true;warmupSeconds=1;measureSeconds=if($Equal){3}else{30}};identity=[pscustomobject]$Identity;roles=@($Roles);arms=$Arms;assessment=$Assessment;replaySha256=('A'*64);replaySchedule=if($Equal){[pscustomobject]@{schema='PrismEqualLoadSchedule/1';users=8;events=$Events}}else{$null}}
}

function Copy-Synthetic($Value){$Value | ConvertTo-Json -Depth 30 -Compress | ConvertFrom-Json}
function Assert-Test([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
$Equal=New-SyntheticTrojanPair 'trojan-equal';$Slow=New-SyntheticTrojanPair 'trojan-slow'
$EqualCheck=Test-HarnessTrojanPair $Equal 'trojan-equal' $Matrix
$SlowCheck=Test-HarnessTrojanPair $Slow 'trojan-slow' $Matrix
Assert-Test $EqualCheck.valid ('Equal qualification rejected: '+($EqualCheck.reasons -join ';'))
Assert-Test $SlowCheck.valid ('Slow qualification rejected: '+($SlowCheck.reasons -join ';'))
Assert-Test ($EqualCheck.metrics.prism.value -gt 0 -and $EqualCheck.metrics.prism.completedRequests -eq 199) 'Equal CPU/GiB did not use inner completed responses.'
Assert-Test ($SlowCheck.metrics.prism.value -eq 2000000) 'Slow metric must be ingress peak private bytes.'
$Pairs=@(1..6|ForEach-Object {[pscustomobject]@{status='VALID';metricName='ingressPeakPrivateBytes';prismMetric=80;mihomoMetric=100}})
$Estimate=Get-HarnessTrojanEstimate $Pairs 'ingressPeakPrivateBytes'
Assert-Test ([Math]::Abs($Estimate.geometricRatio-0.8) -lt 1e-12 -and [Math]::Abs($Estimate.ci95Lower-0.8) -lt 1e-12 -and $Estimate.lowerIsBetter) 'Equal six-pair cost ratios must produce the expected interval.'
$Pairs[2].status='INVALID';Assert-Test ($null -eq (Get-HarnessTrojanEstimate $Pairs 'ingressPeakPrivateBytes')) 'An invalid pair must suppress the interval.'
$Bad=Copy-Synthetic $Equal;$Bad.arms[1].workload.client.requests[2].payloadBytes=1
Assert-Test (-not (Test-HarnessTrojanPair $Bad 'trojan-equal' $Matrix).valid) 'Altered replay request must fail.'
$Bad=Copy-Synthetic $Equal;$Bad.arms[0].processSamples | Where-Object role -eq 'ingress' | ForEach-Object {$_.cpuSeconds=0}
Assert-Test (-not (Test-HarnessTrojanPair $Bad 'trojan-equal' $Matrix).valid) 'Zero CPU cost must not produce a valid ratio.'
$Bad=Copy-Synthetic $Slow;$Bad.arms[0].workload.client.connections=255
Assert-Test (-not (Test-HarnessTrojanPair $Bad 'trojan-slow' $Matrix).valid) '255 connections must not qualify slow memory.'
$Bad=Copy-Synthetic $Slow;$Bad.arms[1].workload.target.failures=1
Assert-Test (-not (Test-HarnessTrojanPair $Bad 'trojan-slow' $Matrix).valid) 'Target errors must invalidate slow memory.'
$Bad=Copy-Synthetic $Slow;$Bad.arms[0].buildObservations=@([pscustomobject]@{qpcBefore=1100;qpcAfter=1101;processes=@([pscustomobject]@{name='cmake';pid=123})})
Assert-Test (-not (Test-HarnessTrojanPair $Bad 'trojan-slow' $Matrix).valid) 'Build overlap must invalidate qualification.'
$Bad=Copy-Synthetic $Slow;$Bad.arms[0].samples | Where-Object {$_.role -eq 'client' -and $_.counter -eq 'cpu'} | ForEach-Object {$_.value=0.9}
Assert-Test (-not (Test-HarnessTrojanPair $Bad 'trojan-slow' $Matrix).valid) 'Client hotspot must invalidate qualification.'

$Tag=[guid]::NewGuid().ToString('N');$Scratch=Join-Path (Join-Path $Root 'build') ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),$Tag)
[void](New-Item -ItemType Directory -Path $Scratch)
$PriorScratch=$env:PRISM_HARNESS_BATCH_SCRATCH;$PriorPrism=$env:PRISM_HARNESS_EXPECT_PRISM_SHA256
$PriorSource=$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256
$env:PRISM_HARNESS_BATCH_SCRATCH=$Scratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$Equal.identity.prism
$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$Equal.identity.sourceSha256
try {
    $QualificationRunner=Join-Path $PSScriptRoot '../Scenarios/Invoke-TQua.ps1'
    $BatchRunner=Join-Path $PSScriptRoot '../Runner/Invoke-36P.ps1'
    $Archives=@{}
    foreach($Pair in @(@('trojan-equal',$Equal),@('trojan-slow',$Slow))) {
        $Scenario=$Pair[0];$Record=$Pair[1]
        $Plan=& $QualificationRunner -Scenario $Scenario -OutputDirectory $Scratch -PlanOnly | ConvertFrom-Json
        Assert-Test ($Plan.scenario -eq $Scenario -and $Plan.prismSha256 -eq $Equal.identity.prism) 'Qualification plan is incorrect.'
        $Dir=Join-Path $Scratch ($Scenario+'-synthetic');[void](New-Item -ItemType Directory -Path $Dir)
        [IO.File]::WriteAllText((Join-Path $Dir 'pair.json'),($Record|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $Dir 'qualification-plan.json'),($Plan|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
        $Archives[$Scenario]=Join-Path $Scratch ($Scenario+'-synthetic.zip');Compress-Archive -LiteralPath $Dir -DestinationPath $Archives[$Scenario]
    }
    $Out=Join-Path $Scratch 'out';[void](New-Item -ItemType Directory -Path $Out)
    $Rejected=$false;try{$null=& $BatchRunner -OutputDirectory $Out -Scenario trojan-both -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'requires a valid qualification archive'}
    Assert-Test $Rejected 'Missing Trojan qualification must be rejected.'
    $null=& $BatchRunner -OutputDirectory $Out -Scenario trojan-both -TrojanEqualQualificationArchive $Archives['trojan-equal'] -TrojanSlowQualificationArchive $Archives['trojan-slow'] -PlanOnly
    $Manifest=Get-Content -Raw -LiteralPath (Join-Path $Out 'batch.json')|ConvertFrom-Json
    Assert-Test ($Manifest.state -eq 'PLANNED' -and @($Manifest.plan).Count -eq 2 -and ($Manifest.plan.id -join ',') -eq 'trojan-equal,trojan-slow' -and ($Manifest.firstArmOrder -join ',') -eq 'prism,mihomo,mihomo,prism,prism,mihomo') 'Trojan six-pair plan is incorrect.'
    $ManifestPath=Join-Path $Out 'batch.json';$ResumeManifest=Get-Content -Raw -LiteralPath $ManifestPath|ConvertFrom-Json -AsHashtable
    $ResumeManifest.state='WINDOW_ENDING';[IO.File]::WriteAllText($ManifestPath,($ResumeManifest|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    $Before=(Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash
    $Resumed=& $BatchRunner -OutputDirectory $Out -Scenario trojan-both -TrojanEqualQualificationArchive $Archives['trojan-equal'] -TrojanSlowQualificationArchive $Archives['trojan-slow'] -PlanOnly -Resume | ConvertFrom-Json
    Assert-Test ($Resumed.status -eq 'RESUME_READY' -and (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash -eq $Before) 'Trojan resume preflight must preserve an unchanged manifest.'
    $ResumeManifest.trojanQualificationSha256['trojan-slow']=('F'*64)
    [IO.File]::WriteAllText($ManifestPath,($ResumeManifest|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    $Rejected=$false;try{$null=& $BatchRunner -OutputDirectory $Out -Scenario trojan-both -TrojanEqualQualificationArchive $Archives['trojan-equal'] -TrojanSlowQualificationArchive $Archives['trojan-slow'] -PlanOnly -Resume}catch{$Rejected=$_.Exception.Message -match 'qualification identity'}
    Assert-Test $Rejected 'A changed Trojan qualification must reject resume.'
    $Short=Join-Path $Scratch 'short';[void](New-Item -ItemType Directory -Path $Short)
    $null=& $BatchRunner -OutputDirectory $Short -Scenario trojan-both -TrojanEqualQualificationArchive $Archives['trojan-equal'] -TrojanSlowQualificationArchive $Archives['trojan-slow'] -WindowDeadlineUtc ([datetime]::UtcNow.AddSeconds(10))
    $ShortManifest=Get-Content -Raw -LiteralPath (Join-Path $Short 'batch.json')|ConvertFrom-Json
    Assert-Test ($ShortManifest.state -eq 'WINDOW_ENDING' -and @($ShortManifest.scenarios[0].pairs).Count -eq 0) 'Short window must stop before the first pair.'
    $BadDir=Join-Path $Scratch 'bad';[void](New-Item -ItemType Directory -Path $BadDir)
    $Bad=Copy-Synthetic $Slow;$Bad.arms[0].workload.client.connections=255
    $BadPlan=& $QualificationRunner -Scenario trojan-slow -OutputDirectory $Scratch -PlanOnly | ConvertFrom-Json
    [IO.File]::WriteAllText((Join-Path $BadDir 'pair.json'),($Bad|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $BadDir 'qualification-plan.json'),($BadPlan|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
    $BadArchive=Join-Path $Scratch 'bad.zip';Compress-Archive -LiteralPath $BadDir -DestinationPath $BadArchive
    $BadOut=Join-Path $Scratch 'badout';[void](New-Item -ItemType Directory -Path $BadOut)
    $Rejected=$false;try{$null=& $BatchRunner -OutputDirectory $BadOut -Scenario trojan-slow -TrojanSlowQualificationArchive $BadArchive -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'qualification is invalid'}
    Assert-Test $Rejected 'A real invalid slow qualification must be rejected by the batch gate.'
    'Trojan qualification, metric, replay, hotspot, build, batch and short-window gates PASS'
} finally {
    $env:PRISM_HARNESS_BATCH_SCRATCH=$PriorScratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$PriorPrism
    $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$PriorSource
    $Cleaner=Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1';$Dry=& $Cleaner -Path $Scratch -DryRun|Out-String
    if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw "Trojan test cleanup refused: $Dry"}; & $Cleaner -Path $Scratch | Out-Null
}
