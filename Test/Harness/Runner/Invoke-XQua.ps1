# 旧资格判定入口已停用；保留原流程供对照，调用时先报告替代入口。
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
throw 'This legacy A/A-gated entry is retired for matrix 1.6.0; use Invoke-36P.ps1.'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository=(Get-PrismRepositoryRoot)
$OutputDirectory=[IO.Path]::GetFullPath($OutputDirectory)
if (-not $OutputDirectory.StartsWith($Repository.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) { throw 'Output directory must exist in workspace.' }
$AaPath=Join-Path $OutputDirectory 'xhttp-aa.json'
$PairPath=Join-Path $OutputDirectory 'xhttp-pair.json'
$ManifestPath=Join-Path $OutputDirectory 'xhttp-qualified.json'
foreach($Path in @($AaPath,$PairPath,$ManifestPath)){if(Test-Path -LiteralPath $Path){throw 'Use a new result directory.'}}
$Runner=Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1'
$Shell=(Get-Process -Id $PID).Path
$Shape=@('-Protocol','xhttp','-XhttpDirect','-XhttpConnections','64','-XhttpStreamsPerConnection','1','-XhttpTotalStreams','64')
& $Shell -NoProfile -NonInteractive -File $Runner -Action SelfTest -Phase AA @Shape -ResultPath $AaPath
$AaExit=$LASTEXITCODE
$Aa=if(Test-Path -LiteralPath $AaPath){Get-Content -LiteralPath $AaPath -Raw|ConvertFrom-Json}else{$null}
$Status='AA_INCONCLUSIVE';$Reasons=@('aa_not_valid');$Pair=$null
if($AaExit -eq 0 -and $null -ne $Aa -and $Aa.matrixVersion -eq '1.5.0' -and $Aa.assessment.status -eq 'AA_VALID') {
    & $Shell -NoProfile -NonInteractive -File $Runner -Action SelfTest -Phase CapacityDown @Shape -FormalWindow -ResultPath $PairPath
    $PairExit=$LASTEXITCODE
    if(Test-Path -LiteralPath $PairPath){$Pair=Get-Content -LiteralPath $PairPath -Raw|ConvertFrom-Json}
    $Mismatch=@()
    if($null -eq $Pair){$Mismatch+=@('missing_comparison')}else{
        foreach($key in @('prism','mihomo','fixture','matrix','runner','assessment','telemetry','adapter','protocolAdapter','guard','fixtureSource','fixtureReplay','fixtureXhttp','fixtureClock','windowPlan','gitHead','sourceSha256')) {
            if($Aa.identity.$key -ne $Pair.identity.$key){$Mismatch+=@("identity_changed:$key")}
        }
    }
    if($Mismatch.Count -gt 0){$Status='INVALID';$Reasons=$Mismatch}
    elseif($PairExit -ne 0 -or $Pair.assessment.status -ne 'VALID'){$Status='INVALID';$Reasons=@($Pair.assessment.reasons)}
    else{$Status='VALID';$Reasons=@()}
}
$Manifest=[ordered]@{schema='PrismXhttpQualified/1';matrixVersion='1.5.0';status=$Status;reasons=$Reasons;aaResult=[IO.Path]::GetFileName($AaPath);aaSha256=if($Aa){(Get-FileHash -LiteralPath $AaPath -Algorithm SHA256).Hash}else{''};pairResult=if($Pair){[IO.Path]::GetFileName($PairPath)}else{''};pairSha256=if($Pair){(Get-FileHash -LiteralPath $PairPath -Algorithm SHA256).Hash}else{''}}
[IO.File]::WriteAllText($ManifestPath,($Manifest|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
$Manifest|ConvertTo-Json -Compress
if($Status -ne 'VALID'){exit 1}
