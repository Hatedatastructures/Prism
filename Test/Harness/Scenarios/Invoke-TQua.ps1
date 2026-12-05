[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('trojan-equal','trojan-slow')][string]$Scenario,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [datetime]$WindowDeadlineUtc=[datetime]::MaxValue,
    [switch]$PlanOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
$Root=(Get-PrismRepositoryRoot)
$Out=[IO.Path]::GetFullPath($OutputDirectory)
if(-not $Out.StartsWith($Root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $Out -PathType Container)){throw 'Output directory must exist in the workspace.'}
$Archive=Join-Path $Out ($Scenario+'-qualification.zip')
if(Test-Path -LiteralPath $Archive){throw 'Qualification archive already exists; failed pairs are not replaced.'}
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json') | ConvertFrom-Json
if($Matrix.version -ne '1.7.0'){throw 'Wrong matrix version.'}
$Prism=(Get-FileHash -LiteralPath (Join-Path $Root 'build/src/Prism.exe') -Algorithm SHA256).Hash
if(-not $env:PRISM_HARNESS_EXPECT_PRISM_SHA256 -or $env:PRISM_HARNESS_EXPECT_PRISM_SHA256 -ne $Prism){throw 'Frozen Prism identity missing or incorrect.'}
$Source=Get-HarnessSourceIdentity $Root
if(-not $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256 -or $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256 -ne $Source.sourceSha256){
    throw 'Frozen source identity missing or incorrect.'
}
Import-Module (Join-Path $PSScriptRoot '../Adapters/TrojanQual.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Force
foreach($Entry in (Get-HarnessTrojanIdentityPaths $Root).GetEnumerator()) {
    if(-not (Test-Path -LiteralPath $Entry.Value -PathType Leaf)){throw "Missing qualification input: $($Entry.Key)"}
}
$Reference=(Get-FileHash -LiteralPath (Join-Path $Root 'build/Mihomo-v1.19.32-mihomo.exe') -Algorithm SHA256).Hash
if($Reference -ne $Matrix.reference.sha256){throw 'Mihomo reference identity differs from the matrix.'}
[void](Get-Command go -ErrorAction Stop)
$Drive=Get-PSDrive -Name ([IO.Path]::GetPathRoot($Root).TrimEnd(':','\'))
if($Drive.Free -lt 2GB){throw 'At least 2 GiB free space is required for the isolated Go fixture.'}
$Topology=@(Get-HarnessTopology)
$Roles=@(New-HarnessRoleAssignment -Topology $Topology -RoleNames @('controller','target','ingress','front','client') -RoleCores @{target=2;front=2;client=2})
if(@($Roles | ForEach-Object {$_.logicalProcessors} | ForEach-Object {"$($_.group)/$($_.physicalCore)"} | Select-Object -Unique).Count -ne 8){throw 'Eight disjoint physical cores are required.'}
$Phase=if($Scenario -eq 'trojan-equal'){'EqualLoad'}else{'Slow'}
$Args=@('-Phase',$Phase,'-Protocol','trojan')
$Plan=[ordered]@{
    schema='PrismTrojanQualificationPlan/2';scenario=$Scenario;matrixVersion=$Matrix.version;prismSha256=$Prism
    gitHead=$Source.gitHead;sourceSha256=$Source.sourceSha256
    arguments=$Args;first='prism';window=if($Scenario -eq 'trojan-equal'){'1s warmup, 3s measurement'}else{'1s warmup, 30s measurement'}
    metric=if($Scenario -eq 'trojan-equal'){'ingressCpuSecondsPerGiB'}else{'ingressPeakPrivateBytes'}
    qualificationGateSha256=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Adapters/TrojanQual.psm1') -Algorithm SHA256).Hash
    qualificationRunnerSha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    batchRunnerSha256=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Runner/Invoke-36P.ps1') -Algorithm SHA256).Hash
    policy='one pair; retain invalid; no replacement';roles=$Roles
}
if($PlanOnly){$Plan | ConvertTo-Json -Depth 15;return}
if($WindowDeadlineUtc -eq [datetime]::MaxValue -or ($WindowDeadlineUtc-[datetime]::UtcNow).TotalSeconds -lt 180){throw 'A scheduled window with at least 180 seconds remaining is required.'}
$Scratch=[IO.Path]::GetFullPath($env:PRISM_HARNESS_BATCH_SCRATCH)
$Build=[IO.Path]::GetFullPath((Join-Path $Root 'build'))
if(-not [IO.Path]::GetDirectoryName($Scratch).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
   [IO.Path]::GetFileName($Scratch) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
   -not (Test-Path -LiteralPath $Scratch -PathType Container)){throw 'Qualification scratch must be an existing task-owned MeasurementHarness directory.'}
$Dir=Join-Path $Scratch ($Scenario+'-qualification')
if(Test-Path -LiteralPath $Dir){throw 'Qualification scratch already exists.'}
[void](New-Item -ItemType Directory -Path $Dir)
$Result=Join-Path $Dir 'pair.json'
[IO.File]::WriteAllText((Join-Path $Dir 'qualification-plan.json'),($Plan|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
$Shell=(Get-Process -Id $PID).Path
$Runner=Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1'
& $Shell -NoProfile -NonInteractive -File $Runner -Action SelfTest @Args -FormalWindow -ResultPath $Result
$Exit=$LASTEXITCODE
$Reasons=[Collections.Generic.List[string]]::new()
if($Exit -ne 0){$Reasons.Add("runner_exit=$Exit")}
$Check=$null
if(Test-Path -LiteralPath $Result -PathType Leaf) {
    try {
        $Record=Get-Content -Raw -LiteralPath $Result | ConvertFrom-Json
        Test-HarnessTrojanIdentity $Record.identity $Root
        $Check=Test-HarnessTrojanPair $Record $Scenario $Matrix
        foreach($Reason in $Check.reasons){$Reasons.Add([string]$Reason)}
    } catch {$Reasons.Add('qualification_error:'+ $_.Exception.Message)}
} else {$Reasons.Add('missing_result')}
$Summary=[ordered]@{scenario=$Scenario;status=if($Reasons.Count){'INVALID'}else{'VALID'};exitCode=$Exit;reasons=@($Reasons);metrics=if($Check){$Check.metrics}else{$null}}
[IO.File]::WriteAllText((Join-Path $Dir 'qualification-summary.json'),($Summary|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
Compress-Archive -LiteralPath $Dir -DestinationPath $Archive -CompressionLevel Optimal
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Zip=[IO.Compression.ZipFile]::OpenRead($Archive)
try {
    $Files=@(Get-ChildItem -LiteralPath $Dir -File -Recurse)
    if($Zip.Entries.Count -ne $Files.Count){throw 'Qualification archive file count mismatch.'}
    foreach($File in $Files) {
        $Relative=$File.FullName.Substring($Dir.Length+1).Replace('\','/')
        $Entry=@($Zip.Entries|Where-Object {$_.FullName.Replace('\','/').EndsWith('/'+$Relative)})
        if($Entry.Count -ne 1){throw 'Qualification archive entry mismatch.'}
        $Stream=$Entry[0].Open();try{$Hash=(Get-FileHash -InputStream $Stream -Algorithm SHA256).Hash}finally{$Stream.Dispose()}
        if($Hash -ne (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash){throw 'Qualification archive hash mismatch.'}
    }
} finally {$Zip.Dispose()}
$ArchiveHash=(Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash
$Cleaner=Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1'
$Dry=& $Cleaner -Path $Dir -AnyBuildPath -DryRun | Out-String
if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw 'Qualification scratch cleanup refused after archive verification.'}
& $Cleaner -Path $Dir -AnyBuildPath | Out-Null
[pscustomobject]@{scenario=$Scenario;status=$Summary.status;archive=$Archive;archiveSha256=$ArchiveHash;reasons=$Summary.reasons;metrics=$Summary.metrics} | ConvertTo-Json -Depth 15
if($Reasons.Count){exit 2}
