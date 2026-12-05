# 从已有 A/A 日志恢复诊断汇总，不重新执行测量。
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$JournalPath,
    [Parameter(Mandatory)][string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$JournalPath=[IO.Path]::GetFullPath($JournalPath)
$OutputPath=[IO.Path]::GetFullPath($OutputPath)
if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf) -or (Test-Path -LiteralPath $OutputPath)) {
    throw 'The journal must exist and the recovery output must be new.'
}
Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force
$Events=@(Get-Content -LiteralPath $JournalPath | ForEach-Object { $_ | ConvertFrom-Json })
$Begin=@($Events | Where-Object kind -eq 'begin')
if ($Begin.Count -ne 1 -or $Begin[0].phase -ne 'AA') { throw 'Expected one A/A journal begin event.' }
$Begin=$Begin[0]
$MatrixPath=Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json'
$AssessmentPath=Join-Path $PSScriptRoot '../Core/Assessment.psm1'
if ((Get-FileHash -LiteralPath $MatrixPath).Hash -ne $Begin.identity.matrix -or
    (Get-FileHash -LiteralPath $AssessmentPath).Hash -ne $Begin.identity.assessment) {
    throw 'Matrix or assessment identity differs from the recorded run.'
}
$Matrix=Get-Content -Raw -LiteralPath $MatrixPath | ConvertFrom-Json
function Read-CompletedArm([string]$Label) {
    $End=@($Events | Where-Object { $_.kind -eq 'arm_end' -and $_.label -eq $Label })
    $Window=@($Events | Where-Object { $_.kind -eq 'window' -and $_.label -eq $Label })
    if ($End.Count -ne 1 -or $Window.Count -ne 1) { return $null }
    $End=$End[0]; $Window=$Window[0]
    $Samples=@($Events | Where-Object { $_.kind -eq 'sample' -and $_.label -eq $Label })
    return [pscustomobject]@{
        label=$Label;window=$End.window;binarySha256=$Begin.identity.prism;configFingerprint=$Window.configFingerprint;error=$End.error
        samples=@($Samples | ForEach-Object { $_.counters });processSamples=@($Samples | ForEach-Object { $_.processes })
        buildObservations=@($Samples | Where-Object { @($_.buildScan.processes).Count -gt 0 });schedule=$End.schedule
        workload=[pscustomobject]@{status=$End.status;verifiedBytes=$End.verifiedBytes;goodputBytesPerSecond=$End.goodputBytesPerSecond}
    }
}
$Pairs=[Collections.Generic.List[object]]::new()
for($Index=1;$Index -le [int]$Matrix.defaults.validity.aaPairs;++$Index) {
    $First=Read-CompletedArm "aa-$Index-first"; $Second=Read-CompletedArm "aa-$Index-second"
    if ($null -eq $First -or $null -eq $Second) {
        $Pairs.Add([pscustomobject]@{status='AA_INCONCLUSIVE';valid=$false;reasons=@('missing_completed_arm');symmetricRatio=$null})
    } else { $Pairs.Add((Test-HarnessPair $First $Second $Begin.roles $Matrix.defaults.validity -AA)) }
}
$Result=[pscustomobject]@{
    schema='PrismAaJournalRecovery/1';purpose='diagnostic-recovery-not-a-new-run';journal=[IO.Path]::GetFileName($JournalPath)
    journalSha256=(Get-FileHash -LiteralPath $JournalPath).Hash;matrixVersion=$Matrix.version;identity=$Begin.identity
    assessment=(Test-HarnessAaBatch @($Pairs) $Matrix.defaults.validity)
}
$Result | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
