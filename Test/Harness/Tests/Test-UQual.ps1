Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/UdpQual.psm1') -Force
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')|ConvertFrom-Json
$Roles=[Collections.Generic.List[object]]::new();$Core=0
foreach($Spec in @(@('controller',1),@('target',2),@('ingress',1),@('client',4))){
    $Processors=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $Spec[1];$i++){$Processors.Add([pscustomobject]@{group=0;physicalCore=$Core;logical=$Core;siblings=@($Core)});$Core++}
    $Roles.Add([pscustomobject]@{role=$Spec[0];budgetLogicalCpus=$Spec[1];logicalProcessors=@($Processors)})
}
$Arms=@(foreach($Implementation in @('prism','mihomo')){
    $Samples=[Collections.Generic.List[object]]::new();$Processes=[Collections.Generic.List[object]]::new()
    foreach($Role in $Roles){
        $Processes.Add([pscustomobject]@{role=$Role.role;status='ok';qpcBefore=1;qpcAfter=2;cpuSeconds=0;peakPrivateBytes=100;peakWorkingSetBytes=100})
        $Processes.Add([pscustomobject]@{role=$Role.role;status='ok';qpcBefore=2998;qpcAfter=2999;cpuSeconds=0.1;peakPrivateBytes=100;peakWorkingSetBytes=100})
        foreach($Logical in $Role.logicalProcessors){
            for($i=0;$i -lt 12;$i++){
                foreach($Counter in @('frequency','cpu')){
                    $Samples.Add([pscustomobject]@{role=$Role.role;group=0;logical=$Logical.logical;counter=$Counter;collectionId=$i;counterTimestamp=100+$i;qpcBefore=$i*250;qpcAfter=($i+1)*250;status='ok';value=if($Counter -eq 'frequency'){3000}else{0.2}})
                }
            }
        }
    }
    [pscustomobject]@{implementation=$Implementation;configFingerprint='same';error='';window=[pscustomobject]@{t0=0;t1=3000;qpcFrequency=100};samples=@($Samples);processSamples=@($Processes);buildObservations=@();workload=[pscustomobject]@{status='verified';verifiedBytes=4096;client=[pscustomobject]@{schema='PrismUdpLadderShards/1';status='complete';clientShards=4;associations=8;inFlightPerAssociation=8;payloadBytes=512;results=@(0..7|ForEach-Object {[pscustomobject]@{id=$_}});shards=@(0..3|ForEach-Object {[pscustomobject]@{status='complete'}})}}}
})
$Result=[pscustomobject]@{schema='PrismMeasurementHarnessSelfTest/1';phase='UdpLadder';protocol='ss2022-udp';purpose='frozen-window-candidate';matrixVersion=$Matrix.version;windowPlan=[pscustomobject]@{formalWindow=$true;warmupSeconds=15;measureSeconds=30};assessment=[pscustomobject]@{status='VALID';valid=$true;reasons=@()};roles=@($Roles);arms=$Arms}
function Assert-Test([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Copy-Result($Value){$Value|ConvertTo-Json -Depth 20 -Compress|ConvertFrom-Json}
Assert-Test (Test-HarnessUdpQualification $Result 'ss2022-udp' $Matrix).valid 'Matching UDP qualification rejected.'
Assert-Test (-not (Test-HarnessUdpQualification $Result 'xudp' $Matrix).valid) 'Wrong UDP protocol accepted.'
$Bad=Copy-Result $Result;$Bad.windowPlan.formalWindow=$false
Assert-Test (-not (Test-HarnessUdpQualification $Bad 'ss2022-udp' $Matrix).valid) 'Nonformal window accepted.'
$Bad=Copy-Result $Result;$Bad.arms[0].workload.client.results[0].id=1
Assert-Test (-not (Test-HarnessUdpQualification $Bad 'ss2022-udp' $Matrix).valid) 'Duplicated associations accepted.'
$Bad=Copy-Result $Result;$Bad.arms[0].buildObservations=@([pscustomobject]@{qpcBefore=5;qpcAfter=6;processes=@([pscustomobject]@{name='cmake';pid=1})})
Assert-Test (-not (Test-HarnessUdpQualification $Bad 'ss2022-udp' $Matrix).valid) 'Recorded VALID must not mask build overlap.'
$Bad=Copy-Result $Result;$Bad.arms[0].window.t1=2999
Assert-Test (-not (Test-HarnessUdpQualification $Bad 'ss2022-udp' $Matrix).valid) 'Short measurement window accepted.'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/UdpFix.psm1') -Force
$Root=Get-PrismRepositoryRoot
$Scratch=Join-Path (Join-Path $Root 'build') ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $Scratch)
$SavedScratch=$env:PRISM_HARNESS_BATCH_SCRATCH;$SavedPrism=$env:PRISM_HARNESS_EXPECT_PRISM_SHA256;$SavedFixture=$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST
$SavedSource=$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
try {
    $Fixture=Join-Path $Scratch 'UdpLadder.exe';[IO.File]::WriteAllText($Fixture,'synthetic fixture: never execute',[Text.UTF8Encoding]::new($false))
    $FixtureManifest=Join-Path $Scratch 'prepared-udp.json'
    [ordered]@{schema='PrismPreparedUdpFixture/1';executable='UdpLadder.exe';executableSha256=(Get-FileHash -LiteralPath $Fixture).Hash;sources=(Get-PreparedUdpSources $Root)} |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $FixtureManifest -Encoding utf8NoBOM
    $Paths=@{prism=(Join-Path $Root 'build/src/Prism.exe');mihomo=(Join-Path $Root 'build/Mihomo-v1.19.32-mihomo.exe');client=$Fixture;target=(Join-Path $Root 'build/Test/Prism/Integration/InteropUdpEchoTarget.exe');matrix=(Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json');runner=(Join-Path $PSScriptRoot '../Scenarios/Invoke-ULad.ps1');adapter=(Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1');telemetry=(Join-Path $PSScriptRoot '../Platform/WinTrace.psm1');assessment=(Join-Path $PSScriptRoot '../Core/Assessment.psm1');fixtureGoMod=(Join-Path $PSScriptRoot '../Fixtures/Go/go.mod');fixtureGoSum=(Join-Path $PSScriptRoot '../Fixtures/Go/go.sum');paths=(Join-Path $PSScriptRoot '../Core/Paths.psm1');fixtureSource=(Join-Path $PSScriptRoot '../Fixtures/Go/UdpLadder/Main.go');fixtureClock=(Join-Path $PSScriptRoot '../Fixtures/Go/UdpLadder/WinClk.go');windowPlan=(Join-Path $PSScriptRoot '../Core/WindowPlan.psm1');udpShards=(Join-Path $PSScriptRoot '../Core/UdpShards.psm1')}
    $Identity=@{};foreach($Key in $Paths.Keys){$Identity[$Key]=(Get-FileHash -LiteralPath $Paths[$Key] -Algorithm SHA256).Hash}
    $Source=Get-HarnessSourceIdentity $Root
    $Identity.gitHead=$Source.gitHead
    $Identity.sourceSha256=$Source.sourceSha256
    $Result|Add-Member -NotePropertyName identity -NotePropertyValue ([pscustomobject]$Identity)
    $Json=Join-Path $Scratch 'ss2022.json';$Archive=Join-Path $Scratch 'qualification.zip'
    [IO.File]::WriteAllText($Json,($Result|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    Compress-Archive -LiteralPath $Json -DestinationPath $Archive
    $env:PRISM_HARNESS_BATCH_SCRATCH=$Scratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$Identity.prism;$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST=$FixtureManifest
    $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$Identity.sourceSha256
    $Runner=Join-Path $PSScriptRoot '../Runner/Invoke-36P.ps1'
    $Out=Join-Path $Scratch 'out';[void](New-Item -ItemType Directory -Path $Out)
    $null=& $Runner -Scenario ss2022-8x8 -OutputDirectory $Out -UdpQualificationArchive $Archive -PlanOnly
    $Manifest=Get-Content -Raw -LiteralPath (Join-Path $Out 'batch.json')|ConvertFrom-Json
    Assert-Test ($Manifest.state -eq 'PLANNED' -and $Manifest.plan[0].id -eq 'ss2022-8x8') 'Valid synthetic UDP archive did not pass the batch gate.'
    $Bad=Copy-Result $Result;$Bad.identity.gitHead=('0'*40)
    [IO.File]::WriteAllText($Json,($Bad|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    $BadArchive=Join-Path $Scratch 'wrong-head.zip';Compress-Archive -LiteralPath $Json -DestinationPath $BadArchive
    $BadOut=Join-Path $Scratch 'bad';[void](New-Item -ItemType Directory -Path $BadOut)
    $Rejected=$false;try{$null=& $Runner -Scenario ss2022-8x8 -OutputDirectory $BadOut -UdpQualificationArchive $BadArchive -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'source identity changed'}
    Assert-Test $Rejected 'A UDP qualification from a different commit was accepted.'
    'UDP qualification metadata, shape, reassessment and batch identity checks PASS'
} finally {
    $env:PRISM_HARNESS_BATCH_SCRATCH=$SavedScratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$SavedPrism;$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST=$SavedFixture
    $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$SavedSource
    $Cleaner=Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1';$Dry=& $Cleaner -Path $Scratch -DryRun|Out-String
    if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw "UDP qualification test cleanup refused: $Scratch"}; & $Cleaner -Path $Scratch | Out-Null
}
