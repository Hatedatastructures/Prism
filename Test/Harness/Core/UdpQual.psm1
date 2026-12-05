Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Assessment.psm1') -Force

# 核对冻结候选的矩阵、拓扑和两臂数据，并重新执行配对有效性判断。
function Test-HarnessUdpQualification {
    param([Parameter(Mandatory)]$Result,[Parameter(Mandatory)][string]$Protocol,[Parameter(Mandatory)]$Matrix)
    $Reasons=[Collections.Generic.List[string]]::new()
    try {
        if($Protocol -notin @('ss2022-udp','xudp') -or $Result.schema -ne 'PrismMeasurementHarnessSelfTest/1' -or
           $Result.phase -ne 'UdpLadder' -or $Result.protocol -ne $Protocol -or $Result.purpose -ne 'frozen-window-candidate' -or
           $Result.matrixVersion -ne $Matrix.version -or -not $Result.windowPlan.formalWindow -or
           [double]$Result.windowPlan.warmupSeconds -ne [double]$Matrix.defaults.capacity.warmupSeconds -or
           [double]$Result.windowPlan.measureSeconds -ne [double]$Matrix.defaults.capacity.measureSeconds -or
           $Result.assessment.status -ne 'VALID' -or -not $Result.assessment.valid -or @($Result.assessment.reasons).Count -ne 0 -or
           @($Result.arms).Count -ne 2 -or @($Result.arms|Where-Object implementation -eq 'prism').Count -ne 1 -or
           @($Result.arms|Where-Object implementation -eq 'mihomo').Count -ne 1){throw 'pair metadata'}
        $ExpectedRoles=@{controller=1;target=2;ingress=1;client=4}
        foreach($Name in $ExpectedRoles.Keys){
            $Role=@($Result.roles|Where-Object role -eq $Name)
            if($Role.Count -ne 1 -or [int]$Role[0].budgetLogicalCpus -ne $ExpectedRoles[$Name] -or @($Role[0].logicalProcessors).Count -ne $ExpectedRoles[$Name]){throw 'role budget'}
        }
        $Cores=@($Result.roles|ForEach-Object {$_.logicalProcessors}|ForEach-Object {"$($_.group)/$($_.physicalCore)"})
        if($Cores.Count -ne 8 -or @($Cores|Select-Object -Unique).Count -ne 8){throw 'physical cores'}
        foreach($Arm in @($Result.arms)){
            $Client=$Arm.workload.client
            if($Arm.error -or $Arm.workload.status -ne 'verified' -or [long]$Arm.workload.verifiedBytes -le 0 -or
               $Client.schema -ne 'PrismUdpLadderShards/1' -or $Client.status -ne 'complete' -or
               $Client.clientShards -ne 4 -or $Client.associations -ne 8 -or $Client.inFlightPerAssociation -ne 8 -or $Client.payloadBytes -ne 512 -or
               @($Client.results).Count -ne 8 -or @($Client.shards).Count -ne 4 -or
               @($Client.results|ForEach-Object id|Select-Object -Unique).Count -ne 8 -or
               @($Client.shards|Where-Object status -ne 'complete').Count -gt 0 -or
               [long]$Arm.window.qpcFrequency -le 0 -or
               ([long]$Arm.window.t1-[long]$Arm.window.t0) -ne [long]([double]$Matrix.defaults.capacity.measureSeconds*[long]$Arm.window.qpcFrequency)) {throw 'arm shape'}
        }
        $Reassessed=Test-HarnessPair $Result.arms[0] $Result.arms[1] @($Result.roles) $Matrix.defaults.validity
        if($Reassessed.status -ne 'VALID'){throw ('reassessment:'+($Reassessed.reasons -join ','))}
    } catch {$Reasons.Add($_.Exception.Message)}
    [pscustomobject]@{valid=($Reasons.Count -eq 0);reasons=@($Reasons)}
}
Export-ModuleMember -Function Test-HarnessUdpQualification
