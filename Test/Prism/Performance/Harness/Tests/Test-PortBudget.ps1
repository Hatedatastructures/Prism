[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/PortBudget.psm1') -Force -DisableNameChecking
$Used=[Collections.Generic.HashSet[int]]::new()
$A=@(); $B=@(); $Sources=$null
try {
    $A=@(New-HarnessPortReservations -Used $Used)
    $B=@(New-HarnessPortReservations -Used $Used)
    $First=@($A|ForEach-Object port); $Second=@($B|ForEach-Object port)
    if ($First.Count -ne 3 -or $Second.Count -ne 3 -or @($First|Where-Object { $Second -contains $_ }).Count -ne 0) { throw 'Port blocks overlap or are incomplete.' }
    if ($First[2]-$First[0] -ne 2 -or $Second[2]-$Second[0] -ne 2) { throw 'Port blocks are not contiguous.' }
    $Sources=New-HarnessSourcePortReservation -Count 16 -Used $Used
    if ($Sources.count -ne 16 -or $Sources.end-$Sources.start -ne 15) { throw 'Source range is not contiguous.' }
    $Budget=Get-HarnessPortBudget -Rate 100 -DurationSeconds 30 -DynamicLegs 3
    if ($Budget.plannedRequests -ne 3000 -or $Budget.conservativeNewPorts -ne 9000 -or $Budget.admissible) { throw 'Three-leg churn budget was not rejected.' }
    $DirectBudget=Get-HarnessPortBudget -Rate 100 -DurationSeconds 30 -DynamicLegs 1
    if ($DirectBudget.plannedRequests -ne 3000 -or $DirectBudget.conservativeNewPorts -ne 3000) { throw 'Direct churn budget calculation is wrong.' }
    if ($Sources.start -le $DirectBudget.tcpRange.end -and $Sources.end -ge $DirectBudget.tcpRange.start) { throw 'Explicit source range overlaps the dynamic TCP range.' }
    [pscustomobject]@{status='PASS';checks=@('disjoint-contiguous-tcp-udp-blocks','exclusive-source-range','three-leg-budget','direct-churn-budget')}|ConvertTo-Json -Compress
} finally {
    foreach ($Reservation in @($A)+@($B)) { Release-HarnessPortReservation $Reservation }
    if ($null -ne $Sources) { Release-HarnessSourcePortReservation $Sources }
}
