[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$ExpectedHead,
    [Parameter(Mandatory)][string]$ExpectedSourceSha256,
    [Parameter(Mandatory)][string]$ExpectedPrismSha256,
    [Parameter(Mandatory)][string]$UdpFixtureManifest,
    [datetime]$WindowDeadlineUtc=[datetime]::MaxValue,
    [switch]$PlanOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
Import-Module (Join-Path $PSScriptRoot '../Core/UdpFix.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/XShards.psm1') -Force
$Root=Get-PrismRepositoryRoot
$Build=[IO.Path]::GetFullPath((Join-Path $Root 'build'))
$Out=[IO.Path]::GetFullPath($OutputDirectory)
$Scratch=[IO.Path]::GetFullPath($env:PRISM_HARNESS_BATCH_SCRATCH)
$BatchRunner=Join-Path $PSScriptRoot 'Invoke-36P.ps1'
$Harness=Join-Path $PSScriptRoot 'Invoke-Run.ps1'
$TrojanRunner=Join-Path $PSScriptRoot '../Scenarios/Invoke-TQua.ps1'
$Cleaner=Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1'
$Shell=(Get-Process -Id $PID).Path
if(-not $Out.StartsWith($Root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or
   -not (Test-Path -LiteralPath $Out -PathType Container) -or
   ((Get-Item -LiteralPath $Out).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
   @(Get-ChildItem -LiteralPath $Out -Force).Count){throw 'Output must be an existing empty workspace directory.'}
if(-not [IO.Path]::GetDirectoryName($Scratch).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
   [IO.Path]::GetFileName($Scratch) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
   -not (Test-Path -LiteralPath $Scratch -PathType Container) -or
   ((Get-Item -LiteralPath $Scratch).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
   @(Get-ChildItem -LiteralPath $Scratch -Force).Count){throw 'Batch scratch must be a new, empty owned MeasurementHarness directory.'}
if($ExpectedHead -notmatch '^[a-fA-F0-9]{40}$' -or $ExpectedSourceSha256 -notmatch '^[a-fA-F0-9]{64}$' -or
   $ExpectedPrismSha256 -notmatch '^[a-fA-F0-9]{64}$'){throw 'A full base commit, production source SHA-256 and Prism SHA-256 are required.'}

function Assert-FrozenInputs {
    $Source=Get-HarnessSourceIdentity $Root
    if($Source.gitHead -ne $ExpectedHead){throw 'Frozen Git HEAD changed.'}
    if($Source.sourceSha256 -ne $ExpectedSourceSha256){throw 'Frozen production source changed.'}
    if((Get-FileHash -LiteralPath (Join-Path $Root 'build/src/Prism.exe') -Algorithm SHA256).Hash -ne $ExpectedPrismSha256){throw 'Frozen Prism binary changed.'}
    if($script:PreparedHash){
        $FixtureNow=Test-PreparedUdpFixture $Root $UdpFixtureManifest
        if($FixtureNow.sha256 -ne $script:PreparedHash -or $FixtureNow.manifestSha256 -ne $script:PreparedManifestHash){throw 'Frozen UDP fixture changed.'}
    }
    $Current=Get-InputHashes
    if($script:InputHashes -and ($Current|ConvertTo-Json -Compress) -ne ($script:InputHashes|ConvertTo-Json -Compress)){throw 'Frozen harness or reference input changed.'}
    if ($null -ne $script:NetworkAdapters) {
        $script:ObservedNetworkAdapters = @(Get-HarnessNetworkAdapters)
        if ((ConvertTo-Json -InputObject $script:ObservedNetworkAdapters -Compress) -ne
            (ConvertTo-Json -InputObject $script:NetworkAdapters -Compress)) {
            throw 'Network adapters changed during the frozen comparison window.'
        }
    }
}
function Get-InputHashes {
    $Paths=@(Get-ChildItem -LiteralPath (Join-Path $Root 'Test/Harness') -File -Recurse |
        Where-Object {$_.Extension -in @('.ps1','.psm1','.json','.go','.mjs') -or $_.Name -in @('go.mod','go.sum')} |
        ForEach-Object FullName)
    $Paths+=@(Join-Path $Root 'Scripts/Guard.ps1'; Join-Path $Root 'build/Mihomo-v1.19.32-mihomo.exe'; Join-Path $Root 'build/Test/Prism/Integration/InteropUdpEchoTarget.exe')
    $Hashes=[ordered]@{}
    foreach($Path in @($Paths|Sort-Object)){ $Hashes[$Path.Substring($Root.Length+1).Replace('\','/')]=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
    return $Hashes
}
function Remove-VerifiedScratch([string]$Path) {
    $Dry=& $Cleaner -Path $Path -AnyBuildPath -DryRun | Out-String
    if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw "Scratch cleanup refused: $Path"}
    & $Cleaner -Path $Path -AnyBuildPath | Out-Null
    if(Test-Path -LiteralPath $Path){throw "Scratch cleanup incomplete: $Path"}
}
function Save-Manifest {
    [IO.File]::WriteAllText((Join-Path $Out 'retest-manifest.json'),($Manifest|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
}
function Save-QualificationArchive([string]$Directory,[string]$Archive) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($Directory,$Archive,[IO.Compression.CompressionLevel]::Optimal,$false)
    $Zip=[IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $Files=@(Get-ChildItem -LiteralPath $Directory -File -Recurse)
        if($Zip.Entries.Count -ne $Files.Count){throw 'Qualification archive file count mismatch.'}
        foreach($File in $Files){
            $Name=$File.FullName.Substring($Directory.Length+1).Replace('\','/')
            $Entry=@($Zip.Entries|Where-Object {$_.FullName.Replace('\','/') -ceq $Name})
            if($Entry.Count -ne 1){throw 'Qualification archive member mismatch.'}
            $Stream=$Entry[0].Open();try{$Hash=(Get-FileHash -InputStream $Stream -Algorithm SHA256).Hash}finally{$Stream.Dispose()}
            if($Hash -ne (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash){throw 'Qualification archive hash mismatch.'}
        }
    } finally {$Zip.Dispose()}
    Remove-VerifiedScratch $Directory
}

$script:InputHashes=$null;$script:PreparedHash=$null;$script:PreparedManifestHash=$null
$script:NetworkAdapters=$null
$script:ObservedNetworkAdapters=$null
Assert-FrozenInputs
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')|ConvertFrom-Json
if($Matrix.version -ne '1.7.0'){throw 'Wrong matrix version.'}
if((Get-FileHash -LiteralPath (Join-Path $Root 'build/Mihomo-v1.19.32-mihomo.exe')).Hash -ne $Matrix.reference.sha256){throw 'Reference binary differs from the matrix.'}
$Prepared=Test-PreparedUdpFixture $Root $UdpFixtureManifest
$script:PreparedHash=$Prepared.sha256;$script:PreparedManifestHash=$Prepared.manifestSha256
[void](Get-Command go -ErrorAction Stop)
if((Get-PSDrive -Name ([IO.Path]::GetPathRoot($Root).TrimEnd(':','\'))).Free -lt 2GB){throw 'At least 2 GiB free space is required.'}
$Topology=@(Get-HarnessTopology)
$UdpRoles=@(New-HarnessRoleAssignment -Topology $Topology -RoleNames @('controller','target','ingress','client') -RoleCores @{target=2;client=4})
if(@($UdpRoles|ForEach-Object {$_.logicalProcessors|ForEach-Object efficiencyClass}|Select-Object -Unique).Count -ne 1){throw 'UDP requires same-class cores.'}
[void](New-HarnessXhttpEightShardRoles $Topology)
$script:InputHashes=Get-InputHashes
$script:NetworkAdapters=@(Get-HarnessNetworkAdapters)
$Specifications=@(
    @{id='trojan-equal';args=@('-Phase','EqualLoad','-Protocol','trojan');result='pair.json';kind='trojan'},
    @{id='ss2022-8x8';args=@('-Phase','UdpLadder','-Protocol','ss2022-udp','-Associations','8','-InFlight','8','-PayloadBytes','512','-ClientShards','4');result='ss2022.json';kind='udp'},
    @{id='xudp-8x8';args=@('-Phase','UdpLadder','-Protocol','xudp','-Associations','8','-InFlight','8','-PayloadBytes','512','-ClientShards','4');result='xudp.json';kind='udp'},
    @{id='xhttp-64';args=@('-Phase','CapacityDown','-Protocol','xhttp','-XhttpDirect','-XhttpConnections','64','-XhttpStreamsPerConnection','1','-XhttpTotalStreams','64','-XhttpClientShards','8');result='xhttp-qualification.json';kind='xhttp'},
    @{id='trojan-slow';args=@('-Phase','Slow','-Protocol','trojan');result='pair.json';kind='trojan'}
)
$SavedPrism=$env:PRISM_HARNESS_EXPECT_PRISM_SHA256;$SavedFixture=$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST
$SavedSource=$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256
$env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$ExpectedPrismSha256;$env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST=$UdpFixtureManifest
$env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$ExpectedSourceSha256
try {
    foreach($Scenario in @('trojan-equal','trojan-slow')){[void](& $TrojanRunner -Scenario $Scenario -OutputDirectory $Out -PlanOnly)}
    $Plan=[ordered]@{schema='PrismFrozenRetest/2';matrixVersion=$Matrix.version;gitHead=$ExpectedHead;sourceSha256=$ExpectedSourceSha256;prismSha256=$ExpectedPrismSha256;referenceSha256=$Matrix.reference.sha256;udpFixtureSha256=$Prepared.sha256;udpFixtureManifestSha256=$Prepared.manifestSha256;inputHashes=$script:InputHashes;scenarioOrder=@($Specifications|ForEach-Object id);scenarios=@($Specifications);firstArmOrder=@('prism','mihomo','mihomo','prism','prism','mihomo');policy='one qualification per scenario; retain invalid, do not replace; six valid pairs required for interval';buildProvenance='must be independently established before the scheduled window'}
    $Plan['networkAdapters']=$script:NetworkAdapters
    if($PlanOnly){$Plan|ConvertTo-Json -Depth 20;return}
    if($WindowDeadlineUtc -eq [datetime]::MaxValue -or ($WindowDeadlineUtc.ToUniversalTime()-[datetime]::UtcNow).TotalSeconds -lt 180){throw 'A scheduled window with at least 180 seconds remaining is required.'}
    $Manifest=[ordered]@{plan=$Plan;windowDeadlineUtc=$WindowDeadlineUtc.ToUniversalTime().ToString('o');state='RUNNING';scenarios=@()}
    Save-Manifest
    foreach($Spec in $Specifications){
        Assert-FrozenInputs
        if(($WindowDeadlineUtc.ToUniversalTime()-[datetime]::UtcNow).TotalSeconds -lt 180){$Manifest.state='WINDOW_ENDING';Save-Manifest;break}
        $Id=$Spec.id;$Archive=Join-Path $Out ($Id+'-qualification.zip')
        $Item=[ordered]@{id=$Id;qualification='RUNNING';qualificationArchive=[IO.Path]::GetFileName($Archive);qualificationSha256=$null;qualificationReason=$null;batch='NOT_STARTED'}
        $Manifest.scenarios+=@($Item);Save-Manifest
        Write-Host "QUALIFICATION_START $Id"
        if($Spec.kind -eq 'trojan'){
            & $Shell -NoProfile -NonInteractive -File $TrojanRunner -Scenario $Id -OutputDirectory $Out -WindowDeadlineUtc $WindowDeadlineUtc.ToUniversalTime().ToString('o')
            $QualificationExit=$LASTEXITCODE
        } else {
            $Dir=Join-Path $Scratch ($Id+'-qualification');[void](New-Item -ItemType Directory -Path $Dir)
            & $Shell -NoProfile -NonInteractive -File $Harness -Action SelfTest @($Spec.args) -FormalWindow -ResultPath (Join-Path $Dir $Spec.result)
            $QualificationExit=$LASTEXITCODE
            [IO.File]::WriteAllText((Join-Path $Dir 'qualification-exit.json'),(@{exitCode=$QualificationExit}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
            Save-QualificationArchive $Dir $Archive
        }
        if(Test-Path -LiteralPath $Archive){$Item.qualificationSha256=(Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash}
        Assert-FrozenInputs
        if($QualificationExit -ne 0 -or -not $Item.qualificationSha256){$Item.qualification='INVALID';$Item.qualificationReason="qualification_exit=$QualificationExit";Save-Manifest;continue}
        $BatchArgs=@{Scenario=$Id}
        switch($Spec.kind){'trojan' {if($Id -eq 'trojan-equal'){$BatchArgs.TrojanEqualQualificationArchive=$Archive}else{$BatchArgs.TrojanSlowQualificationArchive=$Archive}} 'udp' {$BatchArgs.UdpQualificationArchive=$Archive} 'xhttp' {$BatchArgs.XhttpQualificationArchive=$Archive}}
        $Gate=Join-Path $Scratch ($Id+'-gate');[void](New-Item -ItemType Directory -Path $Gate)
        try { $null=& $BatchRunner -OutputDirectory $Gate @BatchArgs -PlanOnly; $Item.qualification='VALID' }
        catch { $Item.qualification='INVALID';$Item.qualificationReason=$_.Exception.Message }
        finally {Remove-VerifiedScratch $Gate}
        Save-Manifest
        if($Item.qualification -ne 'VALID'){continue}
        if(($WindowDeadlineUtc.ToUniversalTime()-[datetime]::UtcNow).TotalSeconds -lt 180){$Manifest.state='WINDOW_ENDING';Save-Manifest;break}
        $BatchOut=Join-Path $Out ($Id+'-six');[void](New-Item -ItemType Directory -Path $BatchOut)
        $Item.batch='RUNNING';Save-Manifest
        Write-Host "BATCH_START $Id"
        try {
            $null=& $BatchRunner -OutputDirectory $BatchOut @BatchArgs -WindowDeadlineUtc $WindowDeadlineUtc.ToUniversalTime()
            $Batch=Get-Content -Raw -LiteralPath (Join-Path $BatchOut 'batch.json')|ConvertFrom-Json
            $Item.batch=$Batch.state
        } catch { $Item.batch='ERROR';$Item['batchReason']=$_.Exception.Message;Save-Manifest;throw }
        Assert-FrozenInputs
        Save-Manifest
        if($Item.batch -eq 'WINDOW_ENDING'){$Manifest.state='WINDOW_ENDING';Save-Manifest;break}
    }
    if($Manifest.state -eq 'RUNNING'){
        $Manifest.state=if(@($Manifest.scenarios|Where-Object qualification -ne 'VALID').Count){'COMPLETE_WITH_SKIPS'}else{'COMPLETE'}
        Save-Manifest
    }
    try {
        Import-Module (Join-Path $PSScriptRoot '../Reporting/FrozenRpt.psm1') -Force -DisableNameChecking
        Export-HarnessFrozenAbsoluteReport -OutputDirectory $Out
    } catch {
        Write-Warning -WarningAction Continue ('Frozen absolute report unavailable: ' + $_.Exception.Message.Replace($Root,'<workspace>'))
    }
    $Manifest|ConvertTo-Json -Depth 30
} catch {
    if(Get-Variable -Name Manifest -ErrorAction SilentlyContinue){
        $Manifest.state='ERROR'
        $Manifest['error']=$_.Exception.Message
        $Manifest['observedNetworkAdapters']=$script:ObservedNetworkAdapters
        Save-Manifest
    }
    throw
} finally {
    $env:PRISM_HARNESS_EXPECT_PRISM_SHA256=$SavedPrism
    $env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST=$SavedFixture
    $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256=$SavedSource
}
