Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1') -Force
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json') | ConvertFrom-Json
foreach($Phase in @('CapacityDown','CapacityUp','UdpLadder')) {
    $Plan=Get-HarnessWindowPlan $Matrix $Phase -FormalWindow
    $Window=New-HarnessWindow 1000 100 $Plan
    if($Window.warmupQpc -ne 1100 -or $Window.t0 -ne 2600 -or $Window.t1 -ne 5600) { throw "Incorrect formal QPC window: $Phase" }
}
$Slow=Get-HarnessWindowPlan $Matrix 'Slow' -FormalWindow
$Window=New-HarnessWindow 1000 100 $Slow
if($Window.t0 -ne 1200 -or $Window.t1 -ne 4200) { throw 'Incorrect formal slow window.' }
$Short=Get-HarnessWindowPlan $Matrix 'Latency' -FormalWindow
$Window=New-HarnessWindow 1000 100 $Short
if($Window.t0 -ne 1100 -or $Window.t1 -ne 1325) { throw 'Incorrect latency window.' }
$Dev=Get-HarnessWindowPlan $Matrix 'UdpLadder'
if($Dev.warmupSeconds -ne 1 -or $Dev.measureSeconds -ne 3) { throw 'Development window changed.' }
$Matrix.version='unknown';$Rejected=$false
try { Get-HarnessWindowPlan $Matrix 'CapacityDown' -FormalWindow | Out-Null } catch { $Rejected=$true }
if(-not $Rejected) { throw 'Unknown matrix version was accepted.' }
[pscustomobject]@{status='PASS';checks=@('capacity-qpc','udp-qpc','slow-qpc','latency-qpc','development-window','matrix-version')}|ConvertTo-Json -Compress
