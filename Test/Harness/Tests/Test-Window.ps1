# 校验正式和开发窗口、混合回放及过载回放计划。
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
$Mixed=Get-HarnessWindowPlan $Matrix 'Mixed' -FormalWindow
$Window=New-HarnessWindow 1000 100 $Mixed
if($Window.t0 -ne 1200 -or $Window.t1 -ne 4500) { throw 'Incorrect mixed replay window.' }
$Replay=New-HarnessMixedReplay $Matrix
if($Replay.users -ne 8 -or $Replay.events.Count -ne 6000) { throw 'Mixed replay has the wrong user or event count.' }
for($Index=0;$Index -lt 3000;++$Index) {
    $Short,$Long=$Replay.events[(2*$Index)..(2*$Index+1)]
    if($Short.kind -ne 'churn' -or $Long.kind -ne 'persistent' -or
       $Short.offsetMicros -ne 10000*$Index -or $Long.offsetMicros -ne $Short.offsetMicros -or
       $Short.payloadBytes -ne 4096 -or $Long.payloadBytes -ne 4096 -or
       $Short.user -ne $Index%8 -or $Long.user -ne $Short.user) { throw "Mixed replay differs at tick $Index." }
}
$Overload=New-HarnessOverloadReplay $Matrix 8 16 2 1 3
if($Overload.schema -ne 'PrismOverloadReplay/1' -or $Overload.events.Count -ne 112 -or
   $Overload.phases[1].startMicros -ne 2000000 -or $Overload.phases[2].startMicros -ne 3000000 -or
   @($Overload.slowGroups).Count -ne 2 -or $Overload.slowGroups[0].kind -ne 'read' -or
   $Overload.slowGroups[1].kind -ne 'write' -or $Overload.slowGroups[0].connections -ne 1 -or
   $Overload.slowGroups[1].bytesPerTick -ne 1024) { throw 'Overload phase boundaries or event count differ.' }
for($User=0;$User -lt 8;++$User) {
    $Short,$Long=$Overload.events[(2*$User)..(2*$User+1)]
    if($Short.offsetMicros -ne 0 -or $Long.offsetMicros -ne 0 -or $Short.user -ne $User -or
       $Long.user -ne $User -or $Short.kind -ne 'churn' -or $Long.kind -ne 'persistent') { throw 'Overload did not schedule the users together.' }
}
$OverloadWindow=Get-HarnessWindowPlan $Matrix 'Overload' -FormalWindow -OverloadOfferedSeconds 6
if($OverloadWindow.measureSeconds -ne 9) { throw 'Overload grace or offered window changed.' }

$Custom=New-HarnessOverloadReplay $Matrix 8 16 2 1 3 2 3 512
if($Custom.slowGroups[0].connections -ne 2 -or $Custom.slowGroups[1].connections -ne 3 -or
   $Custom.slowGroups[0].bytesPerTick -ne 512) { throw 'Custom slow-group plan was not retained.' }
$Bad=$false;try { New-HarnessOverloadReplay $Matrix 100 200 240 120 240 | Out-Null } catch { $Bad=$true }
if(-not $Bad) { throw 'Oversized replay was accepted.' }
$Dev=Get-HarnessWindowPlan $Matrix 'UdpLadder'
if($Dev.warmupSeconds -ne 1 -or $Dev.measureSeconds -ne 3) { throw 'Development window changed.' }
$Matrix.version='unknown';$Rejected=$false
try { Get-HarnessWindowPlan $Matrix 'CapacityDown' -FormalWindow | Out-Null } catch { $Rejected=$true }
if(-not $Rejected) { throw 'Unknown matrix version was accepted.' }
[pscustomobject]@{status='PASS';checks=@('capacity-qpc','udp-qpc','slow-qpc','latency-qpc','mixed-qpc','mixed-replay','development-window','matrix-version')}|ConvertTo-Json -Compress
