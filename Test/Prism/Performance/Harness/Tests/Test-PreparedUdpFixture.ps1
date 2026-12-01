Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository=(Get-PrismRepositoryRoot)
$Directory=Join-Path (Join-Path $Repository 'build') ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),[guid]::NewGuid().ToString('N'))
Import-Module (Join-Path $PSScriptRoot '../Core/PreparedUdpFixture.psm1') -Force
[void](New-Item -ItemType Directory -Path $Directory)
try {
    $Exe=Join-Path $Directory 'UdpLadder.exe';$Manifest=Join-Path $Directory 'prepared-udp.json'
    [IO.File]::WriteAllText($Exe,'test fixture identity',[Text.UTF8Encoding]::new($false))
    $Record=[ordered]@{schema='PrismPreparedUdpFixture/1';executable='UdpLadder.exe';executableSha256=(Get-FileHash -LiteralPath $Exe).Hash;sources=(Get-PreparedUdpSources $Repository)}
    $Record|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $Manifest -Encoding utf8NoBOM
    [void](Test-PreparedUdpFixture $Repository $Manifest)
    $Record.executableSha256='wrong';$Record|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $Manifest -Encoding utf8NoBOM
    $Rejected=$false;try{Test-PreparedUdpFixture $Repository $Manifest|Out-Null}catch{$Rejected=$true}
    if(-not $Rejected){throw 'Changed fixture binary identity was accepted.'}
    $Record.executableSha256=(Get-FileHash -LiteralPath $Exe).Hash;$Record.sources['Test/Prism/Performance/Harness/Fixtures/Go/UdpLadder/Main.go']='wrong'
    $Record|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $Manifest -Encoding utf8NoBOM
    $Rejected=$false;try{Test-PreparedUdpFixture $Repository $Manifest|Out-Null}catch{$Rejected=$true}
    if(-not $Rejected){throw 'Changed source identity was accepted.'}
    [pscustomobject]@{status='PASS';checks=@('matching-identity','binary-mismatch','source-mismatch')}|ConvertTo-Json -Compress
} finally {
    $Cleaner=Join-Path $Repository '.codex/scripts/CleanupPrismArtifacts.ps1';$Dry=& $Cleaner -Path $Directory -DryRun|Out-String
    if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw 'Fixture test cleanup refused.'}
    & $Cleaner -Path $Directory | Out-Null
}
