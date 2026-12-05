# 在任务目录准备 UDP 夹具，并核对构建前后的源码身份。
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Directory,
    [ValidateRange(1,16)][int]$BuildParallelism=8
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository=(Get-PrismRepositoryRoot)
$Build=[IO.Path]::GetFullPath((Join-Path $Repository 'build'))
$Directory=[IO.Path]::GetFullPath($Directory)
if(-not [IO.Path]::GetDirectoryName($Directory).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
   [IO.Path]::GetFileName($Directory) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
   -not(Test-Path -LiteralPath $Directory -PathType Container) -or
   ((Get-Item -LiteralPath $Directory).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected an existing task-owned build scratch directory.' }
$Exe=Join-Path $Directory 'UdpLadder.exe';$Manifest=Join-Path $Directory 'prepared-udp.json'
if((Test-Path -LiteralPath $Exe) -or (Test-Path -LiteralPath $Manifest)){throw 'Prepared fixture output already exists.'}
Import-Module (Join-Path $PSScriptRoot '../Core/BuildAct.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/UdpFix.psm1') -Force
$Sources=Get-PreparedUdpSources $Repository
$Go=(Get-Command go -ErrorAction Stop).Source
$ExistingMod=& $Go env GOMODCACHE; $FallbackProxy=& $Go env GOPROXY
$DownloadCache=Join-Path $ExistingMod 'cache/download'
$TelemetryName='PrismGuardTelemetry-PreparedUdp-'+[guid]::NewGuid().ToString('N')+'.jsonl'
$Telemetry=Join-Path $Build $TelemetryName
$Saved=@{};foreach($Name in @('TEMP','TMP','GOTMPDIR','GOCACHE','GOMODCACHE','GOPATH','GOTOOLCHAIN','GOTELEMETRY','GOENV','GOFLAGS','GOPROXY')){$Saved[$Name]=[Environment]::GetEnvironmentVariable($Name,'Process')}
try {
    foreach($Name in @('go-cache','go-mod','tmp','go-path')){[void](New-Item -ItemType Directory -Path (Join-Path $Directory $Name) -Force)}
    foreach($Name in @('TEMP','TMP','GOTMPDIR')){[Environment]::SetEnvironmentVariable($Name,(Join-Path $Directory 'tmp'),'Process')}
    [Environment]::SetEnvironmentVariable('GOCACHE',(Join-Path $Directory 'go-cache'),'Process')
    [Environment]::SetEnvironmentVariable('GOMODCACHE',(Join-Path $Directory 'go-mod'),'Process')
    [Environment]::SetEnvironmentVariable('GOPATH',(Join-Path $Directory 'go-path'),'Process')
    [Environment]::SetEnvironmentVariable('GOTOOLCHAIN','local','Process');[Environment]::SetEnvironmentVariable('GOTELEMETRY','off','Process');[Environment]::SetEnvironmentVariable('GOENV','off','Process');[Environment]::SetEnvironmentVariable('GOFLAGS','-modcacherw','Process')
    if(Test-Path -LiteralPath $DownloadCache -PathType Container){[Environment]::SetEnvironmentVariable('GOPROXY',([uri]::new(($DownloadCache.TrimEnd('\')+'\'))).AbsoluteUri+','+$FallbackProxy,'Process')}
    Wait-HarnessBuildIdle
    Push-Location (Join-Path $Repository 'Test/Harness/Fixtures/Go')
    try {
        & (Join-Path $Repository 'Scripts/Guard.ps1') -FilePath $Go -CommandArgument @('build','-p',[string]$BuildParallelism,'-o',$Exe,(Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/Main.go'),(Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/WinClk.go')) -CpuCores $BuildParallelism -TimeoutSeconds 120 -TelemetryName $TelemetryName
        $ExitCode=$LASTEXITCODE
    } finally { Pop-Location }
    if(Test-Path -LiteralPath $Telemetry){
        Copy-Item -LiteralPath $Telemetry -Destination (Join-Path $Directory 'prepared-udp.guard.jsonl')
        $Cleaner=Join-Path $Repository '.codex/scripts/CleanupPrismArtifacts.ps1';$Dry=& $Cleaner -Path $Telemetry -AnyBuildPath -DryRun|Out-String
        if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw 'Prepared fixture telemetry cleanup refused.'}
        & $Cleaner -Path $Telemetry -AnyBuildPath | Out-Null
    }
    if($ExitCode -ne 0 -or -not(Test-Path -LiteralPath $Exe)){throw "Guarded UDP fixture build failed: $ExitCode"}
    $After=Get-PreparedUdpSources $Repository
    if(($Sources|ConvertTo-Json -Compress) -ne ($After|ConvertTo-Json -Compress)){throw 'UDP fixture source changed during preparation.'}
    [ordered]@{schema='PrismPreparedUdpFixture/1';executable='UdpLadder.exe';executableSha256=(Get-FileHash -LiteralPath $Exe).Hash;goVersion=(& $Go version);sources=$Sources} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Manifest -Encoding utf8NoBOM
    Test-PreparedUdpFixture $Repository $Manifest | ConvertTo-Json -Compress
} finally {foreach($Name in $Saved.Keys){[Environment]::SetEnvironmentVariable($Name,$Saved[$Name],'Process')}}
