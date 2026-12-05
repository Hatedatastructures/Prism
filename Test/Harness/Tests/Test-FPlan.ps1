# 核对冻结计划的身份校验、环境恢复和过短时间窗口的拒绝行为。
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
Import-Module (Join-Path $PSScriptRoot '../Core/UdpFix.psm1') -Force
$Root=Get-PrismRepositoryRoot
$Build=Join-Path $Root 'build'
$Directories=@(1..3|ForEach-Object {Join-Path $Build ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),[guid]::NewGuid().ToString('N'))})
foreach($Directory in $Directories){[void](New-Item -ItemType Directory -Path $Directory)}
$Out=$Directories[0];$Scratch=$Directories[1];$Fixture=$Directories[2]
$OriginalScratch=$env:PRISM_HARNESS_BATCH_SCRATCH
$OriginalPrism=$env:PRISM_HARNESS_EXPECT_PRISM_SHA256
$OriginalFixture=$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST
$OriginalSource=$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256
try {
    $Exe=Join-Path $Fixture 'UdpLadder.exe';[IO.File]::WriteAllText($Exe,'synthetic fixture: never execute',[Text.UTF8Encoding]::new($false))
    $FixtureManifest=Join-Path $Fixture 'prepared-udp.json'
    [ordered]@{schema='PrismPreparedUdpFixture/1';executable='UdpLadder.exe';executableSha256=(Get-FileHash -LiteralPath $Exe).Hash;sources=(Get-PreparedUdpSources $Root)} |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $FixtureManifest -Encoding utf8NoBOM
    $env:PRISM_HARNESS_BATCH_SCRATCH=$Scratch
    $Source=Get-HarnessSourceIdentity $Root
    $Prism=(Get-FileHash -LiteralPath (Join-Path $Root 'build/src/Prism.exe')).Hash
    $Runner=Join-Path $PSScriptRoot '../Runner/Invoke-FRet.ps1'
    $Arguments=@{OutputDirectory=$Out;ExpectedHead=$Source.gitHead;ExpectedSourceSha256=$Source.sourceSha256;ExpectedPrismSha256=$Prism;UdpFixtureManifest=$FixtureManifest}
    $Plan=& $Runner @Arguments -PlanOnly | ConvertFrom-Json
    if(($Plan.scenarioOrder -join ',') -ne 'trojan-equal,ss2022-8x8,xudp-8x8,xhttp-64,trojan-slow' -or
       ($Plan.firstArmOrder -join ',') -ne 'prism,mihomo,mihomo,prism,prism,mihomo' -or
       @($Plan.scenarios).Count -ne 5 -or $Plan.sourceSha256 -ne $Source.sourceSha256 -or
       $Plan.udpFixtureSha256 -ne (Get-FileHash -LiteralPath $Exe).Hash){throw 'Frozen retest plan is incorrect.'}
    if(@(Get-ChildItem -LiteralPath $Out -Force).Count -or @(Get-ChildItem -LiteralPath $Scratch -Force).Count){throw 'PlanOnly created a result or batch scratch file.'}
    if($env:PRISM_HARNESS_EXPECT_PRISM_SHA256 -ne $OriginalPrism -or $env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST -ne $OriginalFixture -or
       $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256 -ne $OriginalSource){throw 'PlanOnly did not restore the environment.'}
    $Rejected=$false;try{$null=& $Runner @Arguments -ExpectedHead ('0'*40) -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'HEAD changed'}
    if(-not $Rejected){throw 'Wrong HEAD was accepted.'}
    $Rejected=$false;try{$null=& $Runner @Arguments -ExpectedSourceSha256 ('0'*64) -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'production source changed'}
    if(-not $Rejected){throw 'Wrong production source identity was accepted.'}
    $Rejected=$false;try{$null=& $Runner @Arguments -ExpectedPrismSha256 ('0'*64) -PlanOnly}catch{$Rejected=$_.Exception.Message -match 'Prism binary changed'}
    if(-not $Rejected){throw 'Wrong Prism identity was accepted.'}
    $Rejected=$false;try{$null=& $Runner @Arguments -WindowDeadlineUtc ([datetime]::UtcNow.AddSeconds(10))}catch{$Rejected=$_.Exception.Message -match 'scheduled window'}
    if(-not $Rejected -or @(Get-ChildItem -LiteralPath $Out -Force).Count -or @(Get-ChildItem -LiteralPath $Scratch -Force).Count){throw 'Short window was not refused before producing work.'}
    'Frozen retest plan, frozen identities, short-window and no-load checks PASS'
} finally {
    $env:PRISM_HARNESS_BATCH_SCRATCH=$OriginalScratch;$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$OriginalPrism;$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST=$OriginalFixture
    $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$OriginalSource
    $Cleaner=Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1'
    foreach($Directory in $Directories){
        $Dry=& $Cleaner -Path $Directory -DryRun | Out-String
        if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw "Retest plan cleanup refused: $Directory"}
        & $Cleaner -Path $Directory | Out-Null
    }
}
