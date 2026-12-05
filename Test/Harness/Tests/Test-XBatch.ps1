$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../Tests/Test-XShard.ps1')
$Result.assessment.status='VALID';$Result.assessment.valid=$true
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
$root=(Get-PrismRepositoryRoot)
$paths=@{prism=(Join-Path $root 'build/src/Prism.exe');mihomo=(Join-Path $root 'build/Mihomo-v1.19.32-mihomo.exe');matrix=(Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json');runner=(Join-Path $PSScriptRoot '../Scenarios/Invoke-VmSt.ps1');assessment=(Join-Path $PSScriptRoot '../Core/Assessment.psm1');telemetry=(Join-Path $PSScriptRoot '../Platform/WinTrace.psm1');adapter=(Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1');protocolAdapter=(Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1');guard=(Join-Path $root 'Scripts/Guard.ps1');fixtureGoMod=(Join-Path $root 'Test/Harness/Fixtures/Go/go.mod');fixtureGoSum=(Join-Path $root 'Test/Harness/Fixtures/Go/go.sum');paths=(Join-Path $PSScriptRoot '../Core/Paths.psm1');fixtureSource=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/Main.go');fixtureReplay=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/Replay.go');fixtureXhttp=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/Xhttp.go');fixtureClock=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/WinClk.go');windowPlan=(Join-Path $PSScriptRoot '../Core/WindowPlan.psm1');xhttpShards=(Join-Path $PSScriptRoot '../Core/XShards.psm1');harnessLauncher=(Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1');harnessRun=(Join-Path $PSScriptRoot '../Runner/Invoke-HRun.ps1');hostProcessObservation=(Join-Path $PSScriptRoot '../Platform/HostProc.psm1')}
$identity=@{};foreach($key in $paths.Keys){$identity[$key]=(Get-FileHash -LiteralPath $paths[$key] -Algorithm SHA256).Hash}
$source=Get-HarnessSourceIdentity $root
$identity.fixture=('A'*64);$identity.gitHead=$source.gitHead;$identity.sourceSha256=$source.sourceSha256
$Result|Add-Member -NotePropertyName identity -NotePropertyValue ([pscustomobject]$identity)
if(-not (Test-HarnessXhttpShardTrend $Result).valid){throw 'Synthetic valid qualification is invalid.'}
$tag=[guid]::NewGuid().ToString('N');$scratch=Join-Path (Join-Path $root 'build') ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),$tag)
[void](New-Item -ItemType Directory -Path $scratch)
$priorScratch=$env:PRISM_HARNESS_BATCH_SCRATCH;$priorPrism=$env:PRISM_HARNESS_EXPECT_PRISM_SHA256
$priorSource=$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256
$env:PRISM_HARNESS_BATCH_SCRATCH=$scratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$identity.prism
$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$identity.sourceSha256
$runner=Join-Path $PSScriptRoot '../Runner/Invoke-36P.ps1'
try {
    $out=Join-Path $scratch 'out';[void](New-Item -ItemType Directory -Path $out)
    $Rejected=$false;try{$null=& $runner -OutputDirectory $out -Scenario xhttp-64 -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'requires a valid eight-shard'}
    if(-not $Rejected){throw 'Missing XHTTP qualification was accepted.'}
    $q=Join-Path $scratch 'xhttp-qualification.json';[IO.File]::WriteAllText($q,($Result|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
    $archive=Join-Path $scratch 'qualification.zip';Compress-Archive -LiteralPath $q -DestinationPath $archive
    $null=& $runner -OutputDirectory $out -Scenario xhttp-64 -XhttpQualificationArchive $archive -PlanOnly
    $manifestPath=Join-Path $out 'batch.json';$m=Get-Content -Raw $manifestPath|ConvertFrom-Json -AsHashtable
    if($m.state -ne 'PLANNED' -or $m.plan.Count -ne 1 -or $m.plan[0].id -ne 'xhttp-64' -or '-XhttpClientShards' -notin $m.plan[0].arguments -or $m.xhttpQualificationSha256 -ne (Get-FileHash $archive).Hash -or ($m.firstArmOrder -join ',') -ne 'prism,mihomo,mihomo,prism,prism,mihomo'){throw 'Qualified XHTTP plan mismatch.'}
    $short=Join-Path $scratch 'short';[void](New-Item -ItemType Directory -Path $short)
    $null=& $runner -OutputDirectory $short -Scenario xhttp-64 -XhttpQualificationArchive $archive -WindowDeadlineUtc ([datetime]::UtcNow.AddSeconds(10))
    $shortManifest=Get-Content -Raw (Join-Path $short 'batch.json')|ConvertFrom-Json
    if($shortManifest.state -ne 'WINDOW_ENDING' -or @($shortManifest.scenarios).Count -ne 1 -or @($shortManifest.scenarios[0].pairs).Count -ne 0){throw 'Short window did not stop before the first pair.'}
    $m.state='WINDOW_ENDING';[IO.File]::WriteAllText($manifestPath,($m|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false));$hash=(Get-FileHash $manifestPath).Hash
    $resume=& $runner -OutputDirectory $out -Scenario xhttp-64 -XhttpQualificationArchive $archive -PlanOnly -Resume|ConvertFrom-Json
    if($resume.status -ne 'RESUME_READY' -or (Get-FileHash $manifestPath).Hash -ne $hash){throw 'Resume plan modified or rejected the manifest.'}
    $m.plan[0].id='ss2022-8x8';[IO.File]::WriteAllText($manifestPath,($m|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    $Rejected=$false;try{$null=& $runner -OutputDirectory $out -Scenario xhttp-64 -XhttpQualificationArchive $archive -PlanOnly -Resume}catch{$Rejected=$_.Exception.Message -match 'identity or plan'}
    if(-not $Rejected){throw 'Changed resume plan was accepted.'}
    $bad=Join-Path $scratch 'bad';[void](New-Item -ItemType Directory -Path $bad)
    $Result.identity.fixtureSource=('F'*64);[IO.File]::WriteAllText($q,($Result|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
    $badArchive=Join-Path $scratch 'bad.zip';Compress-Archive -LiteralPath $q -DestinationPath $badArchive
    $Rejected=$false;try{$null=& $runner -OutputDirectory $bad -Scenario xhttp-64 -XhttpQualificationArchive $badArchive -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'qualification identity changed'}
    if(-not $Rejected){throw 'Changed XHTTP fixture source was accepted.'}
    foreach($field in @('paths','fixtureGoMod','fixtureGoSum')) {
        $Result.identity.fixtureSource=$identity.fixtureSource
        $Original=$Result.identity.$field
        $Result.identity.$field=('F'*64)
        [IO.File]::WriteAllText($q,($Result|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
        $changedArchive=Join-Path $scratch ('bad-'+$field+'.zip')
        Compress-Archive -LiteralPath $q -DestinationPath $changedArchive
        $Rejected=$false;try{$null=& $runner -OutputDirectory $bad -Scenario xhttp-64 -XhttpQualificationArchive $changedArchive -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'qualification identity changed'}
        if(-not $Rejected){throw "Changed XHTTP $field was accepted."}
        $Result.identity.$field=$Original
    }
    $Rejected=$false;try{$null=& $runner -OutputDirectory $bad -Scenario xudp-8x8 -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'UDP scenarios require'}
    if(-not $Rejected){throw 'Missing UDP qualification was accepted.'}
    'XHTTP six-pair qualification and resume gates PASS'
} finally {
    $env:PRISM_HARNESS_BATCH_SCRATCH=$priorScratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$priorPrism
    $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$priorSource
    $cleaner=Join-Path $root '.codex/scripts/CleanupPrismArtifacts.ps1';$dry=& $cleaner -Path $scratch -DryRun|Out-String
    if($dry -notmatch 'DRY_RUN_ELIGIBLE'){throw "Gate test cleanup refused: $dry"}; & $cleaner -Path $scratch | Out-Null
}
