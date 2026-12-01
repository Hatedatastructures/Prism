[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$Execute,
    [switch]$DevelopmentSelfTest,
    [string]$ExistingXudpResult = '',
    [string]$MigrationCommit = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository = (Get-PrismRepositoryRoot)
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
$Prefix = $Repository.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if (-not $OutputDirectory.StartsWith($Prefix,[StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) { throw 'Output directory must exist within the workspace.' }
$ManifestPath = Join-Path $OutputDirectory 'migration-six-manifest.json'
if (Test-Path -LiteralPath $ManifestPath) { throw 'Manifest already exists; use a new output directory.' }
$Runner = Join-Path $PSScriptRoot '../Runner/Invoke-Harness.ps1'
Import-Module (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1') -Force
$MatrixPath=Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json'
$Matrix=Get-Content -Raw -LiteralPath $MatrixPath | ConvertFrom-Json
$Scenarios = @(
    @{id='vmess-short'; arguments=@('-Phase','Latency','-Protocol','vmess')},
    @{id='trojan-equal'; arguments=@('-Phase','EqualLoad','-Protocol','trojan')},
    @{id='xhttp-down-h2-c64-s1'; arguments=@('-Phase','CapacityDown','-Protocol','xhttp','-XhttpDirect','-XhttpConnections','64','-XhttpStreamsPerConnection','1','-XhttpTotalStreams','64')},
    @{id='ss2022-udp-p512-a8-i8'; arguments=@('-Phase','UdpLadder','-Protocol','ss2022-udp','-Associations','8','-InFlight','8','-PayloadBytes','512')},
    @{id='xudp-p512-a8-i8'; arguments=@('-Phase','UdpLadder','-Protocol','xudp','-Associations','8','-InFlight','8','-PayloadBytes','512')},
    @{id='trojan-slow-c256'; arguments=@('-Phase','Slow','-Protocol','trojan')}
)
$Head = (& git -C $Repository rev-parse HEAD).Trim()
if ($Execute -and $DevelopmentSelfTest) { throw 'Choose one execution mode.' }
if ($Execute) { throw 'Matrix 1.6.0 requires six pre-registered alternating pairs; this legacy executor does not implement that plan.' }
if ($ExistingXudpResult -and -not $DevelopmentSelfTest) { throw 'Prior diagnostic results can only be attached to a development self-test.' }
if ($Execute -and ($MigrationCommit -notmatch '^[a-fA-F0-9]{40}$' -or $Head -ne $MigrationCommit)) {
    throw 'Execution requires the current full HEAD as MigrationCommit after migration is delivered.'
}
function Get-FormalInputIdentity {
    & git -C $Repository diff --quiet HEAD -- Src/Prism Include/Prism
    if($LASTEXITCODE -ne 0) { throw 'Production sources have uncommitted changes; frozen execution refused.' }
    $Untracked=@(& git -C $Repository ls-files --others --exclude-standard -- Src/Prism Include/Prism)
    if($Untracked.Count -gt 0) { throw 'Untracked production sources prevent frozen execution.' }
    $Paths=@(Get-ChildItem -LiteralPath (Get-HarnessRoot) -File -Recurse | Sort-Object Name | ForEach-Object FullName)
    foreach($Dir in @('Test/Prism/Performance/Harness/Fixtures/Go/MatrixLoad','Test/Prism/Performance/Harness/Fixtures/Go/UdpLadder')) {
        $Paths+=@(Get-ChildItem -LiteralPath (Join-Path $Repository $Dir) -File | Sort-Object Name | ForEach-Object FullName)
    }
    $Paths+=@((Join-Path $Repository 'build/src/Prism.exe'),(Join-Path $Repository 'build/Mihomo-v1.19.32-mihomo.exe'),(Join-Path $Repository 'build/Test/Prism/Integration/InteropUdpEchoTarget.exe'))
    if($env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST) {
        Import-Module (Join-Path $PSScriptRoot '../Core/PreparedUdpFixture.psm1') -Force
        $Prepared=Test-PreparedUdpFixture $Repository $env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST
        $Paths+=@($Prepared.path,[IO.Path]::GetFullPath($env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST))
    }
    $Items=@(foreach($Path in $Paths) { if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw 'A frozen input is missing.'}; (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash })
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($Items -join '|'))))
}
$InputIdentity=if($Execute){Get-FormalInputIdentity}else{''}
$Entries = @(foreach ($Scenario in $Scenarios) {
    $Reused = $Scenario.id -eq 'xudp-p512-a8-i8' -and $ExistingXudpResult
    $Result = if($Reused){[IO.Path]::GetFullPath($ExistingXudpResult)}else{Join-Path $OutputDirectory ($Scenario.id + '.json')}
    if ($Reused) {
        if (-not [IO.Path]::GetDirectoryName($Result).Equals($OutputDirectory,[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $Result -PathType Leaf)) { throw 'Prior XUDP result must exist in the output directory.' }
        $Prior=Get-Content -Raw -LiteralPath $Result|ConvertFrom-Json
        if ($Prior.protocol -ne 'xudp' -or $Prior.scenarioId -ne 'vless-xudp-none-duplex-p512-a8-i8-w1-capacity' -or @($Prior.arms).Count -ne 2) { throw 'Prior XUDP result does not match the requested scenario.' }
    } elseif (Test-Path -LiteralPath $Result) { throw "Result already exists: $($Scenario.id)" }
    $Formal=-not $DevelopmentSelfTest
    $WindowPlan=Get-HarnessWindowPlan $Matrix $Scenario.arguments[1] -FormalWindow:$Formal
    $Arguments=@('-Action','SelfTest') + $Scenario.arguments
    if($Formal){$Arguments+=@('-FormalWindow')}
    [ordered]@{ id=$Scenario.id; arguments=$Arguments; windowPlan=$WindowPlan; result=[IO.Path]::GetFileName($Result); state=if($Reused){'PREVIOUSLY_RECORDED'}else{'PLANNED'}; exitCode=$null; priorSha256=if($Reused){(Get-FileHash -LiteralPath $Result).Hash}else{''} }
})
$Manifest = [ordered]@{schema='PrismMigrationSix/1';purpose=if($DevelopmentSelfTest){'development-self-test-not-G1'}else{'frozen-window-candidate-not-G1'};mode=if($Execute){'POST_MIGRATION_FROZEN_WINDOWS'}elseif($DevelopmentSelfTest){'DEVELOPMENT_SELF_TEST'}else{'DRY_RUN'};gitHead=$Head;migrationCommit=$MigrationCommit;matrixVersion=$Matrix.version;matrixSha256=(Get-FileHash -LiteralPath $MatrixPath -Algorithm SHA256).Hash;runnerSha256=(Get-FileHash -LiteralPath $Runner -Algorithm SHA256).Hash;inputIdentity=$InputIdentity;sourceState='source and binary provenance must be verified independently';scenarios=$Entries}
function Write-Manifest { [IO.File]::WriteAllText($ManifestPath,($Manifest|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false)) }
Write-Manifest
if (-not ($Execute -or $DevelopmentSelfTest)) { $Manifest | ConvertTo-Json -Depth 12; return }
$Shell = (Get-Process -Id $PID).Path
foreach ($Entry in $Entries) {
    if ($Entry.state -eq 'PREVIOUSLY_RECORDED') { continue }
    if ((& git -C $Repository rev-parse HEAD).Trim() -ne $Head) { throw 'HEAD changed during batch; remaining scenarios were not run.' }
    if ($Execute -and (Get-FormalInputIdentity) -ne $InputIdentity) { throw 'Frozen input changed before scenario.' }
    $Entry.state='RUNNING'; Write-Manifest
    & $Shell -NoProfile -NonInteractive -File $Runner @($Entry.arguments) -ResultPath (Join-Path $OutputDirectory $Entry.result)
    $Entry.exitCode=$LASTEXITCODE
    $Entry.state=if(Test-Path -LiteralPath (Join-Path $OutputDirectory $Entry.result)){'RECORDED'}else{'MISSING_RESULT'}
    Write-Manifest
    if ($Execute) {
        try {
            if ((Get-FormalInputIdentity) -ne $InputIdentity) { throw 'Frozen input identity changed.' }
        } catch {
            $Entry.state='INVALID_INPUT_CHANGED'; Write-Manifest
            throw 'Frozen input changed during scenario; the batch requires review.'
        }
    }
}
$Manifest | ConvertTo-Json -Depth 12
