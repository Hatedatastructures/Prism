Set-StrictMode -Version Latest

function Get-HarnessWindowPlan {
    param([Parameter(Mandatory)]$Matrix, [Parameter(Mandatory)][string]$Phase, [switch]$FormalWindow)
    if ($FormalWindow -and $Matrix.version -ne '1.7.0') { throw 'Formal windows require the frozen matrix version 1.7.0.' }
    $Warmup=1.0; $Measure=3.0
    if ($Phase -in @('Latency','Smoke','DirectSmoke')) { $Warmup=0.0; $Measure=2.25 }
    if ($Phase -eq 'Churn30') { $Warmup=0.0; $Measure=30.25 }
    if ($FormalWindow -and $Phase -in @('CapacityDown','CapacityUp','UdpLadder')) {
        $Warmup=[double]$Matrix.defaults.capacity.warmupSeconds
        $Measure=[double]$Matrix.defaults.capacity.measureSeconds
    }
    if ($FormalWindow -and $Phase -eq 'Slow') { $Measure=[double]$Matrix.defaults.slowMemory.measureSeconds }
    if ($Warmup -lt 0 -or $Measure -le 0) { throw 'Invalid measurement window.' }
    [pscustomobject]@{warmupSeconds=$Warmup;measureSeconds=$Measure;formalWindow=[bool]$FormalWindow;matrixVersion=$Matrix.version}
}
function New-HarnessWindow {
    param([long]$Now, [long]$Frequency, [Parameter(Mandatory)]$Plan)
    if ($Frequency -le 0 -or $Plan.warmupSeconds -lt 0 -or $Plan.measureSeconds -le 0) { throw 'Invalid QPC window inputs.' }
    $WarmupQpc=$Now+$Frequency
    $T0=$WarmupQpc+[long]($Plan.warmupSeconds*$Frequency)
    $T1=$T0+[long]($Plan.measureSeconds*$Frequency)
    [pscustomobject]@{warmupQpc=$WarmupQpc;t0=$T0;t1=$T1;qpcFrequency=$Frequency}
}
Export-ModuleMember -Function Get-HarnessWindowPlan, New-HarnessWindow
