# 用合成分片记录检查资源统计、趋势门槛和固定工作量匹配。
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../Core/XShards.psm1') -Force

function Assert-Rejected([string]$Name,[scriptblock]$Action){
    $Rejected=$false
    try {& $Action | Out-Null} catch {$Rejected=$true}
    if(-not $Rejected){throw "Expected rejection: $Name"}
}

$Samples=@(0..7|ForEach-Object {[pscustomobject]@{pid=100+$_;status='ok';qpcBefore=10+$_;qpcAfter=14+$_;cpuSeconds=1.0+$_;peakPrivateBytes=10;peakWorkingSetBytes=20}})
$Joined=Join-HarnessXhttpClientSamples $Samples 8
if($Joined.cpuSeconds -ne 36 -or $Joined.peakPrivateBytes -ne 80 -or $Joined.qpcBefore -ne 10 -or $Joined.qpcAfter -ne 21){throw 'Client process accounting failed.'}
$Samples[1].status='exited';if((Join-HarnessXhttpClientSamples $Samples 8).status -ne 'exited'){throw 'Exited shard was hidden.'};$Samples[1].status='ok'
Assert-Rejected 'missing sample' {Join-HarnessXhttpClientSamples $Samples[0..6] 8}
$Samples[1].pid=$Samples[0].pid;Assert-Rejected 'duplicate sample PID' {Join-HarnessXhttpClientSamples $Samples 8};$Samples[1].pid=101

$Window=[pscustomobject]@{warmupQpc=10;t0=20;t1=50;qpcFrequency=1}
$Parts=@(0..7|ForEach-Object {
    $Shard=$_;$Start=$Shard*8
    $Connections=@(0..7|ForEach-Object {[pscustomobject]@{index=$Start+$_;local="127.0.0.1:$($Start+$_+10000)";remote='127.0.0.1:30000';alpn='h2';tlsVerified=$true;dialAttempts=1;readyStreams=1}})
    $X=[pscustomobject]@{connectionStart=$Start;physicalConnections=8;streamsPerConnection=1;totalStreams=8;writeBatchDelayMicros=1000;writeBatchLimitBytes=16384;connections=$Connections}
    [pscustomobject]@{role='client';mode='down';pid=100+$Shard;connections=8;xhttp=$X;status='complete';failures=0;validationMode='full';verifiedBytes=60;checkedBytes=60;qpcFrequency=1;window=$Window;completedQpc=51;windowBucketBytes=@(10,20,30)}
})
$Joined=Join-HarnessXhttpShardResults $Parts $Window 64 1 8
if($Joined.connections -ne 64 -or $Joined.verifiedBytes -ne 480 -or $Joined.checkedBytes -ne 480 -or ($Joined.windowBucketBytes -join ',') -ne '80,160,240' -or @($Joined.xhttp.shards).Count -ne 8){throw 'XHTTP shard results were not combined.'}
$Parts[1].xhttp.connections[0].local=$Parts[0].xhttp.connections[0].local;Assert-Rejected 'duplicate physical connection' {Join-HarnessXhttpShardResults $Parts $Window 64 1 8};$Parts[1].xhttp.connections[0].local='127.0.0.1:10008'
$Parts[1].xhttp.connections[0].index=0;Assert-Rejected 'cross-shard connection index' {Join-HarnessXhttpShardResults $Parts $Window 64 1 8};$Parts[1].xhttp.connections[0].index=8
$Parts[2].checkedBytes=59;Assert-Rejected 'partial byte validation' {Join-HarnessXhttpShardResults $Parts $Window 64 1 8};$Parts[2].checkedBytes=60
$Parts[3].completedQpc=49;Assert-Rejected 'early completion' {Join-HarnessXhttpShardResults $Parts $Window 64 1 8};$Parts[3].completedQpc=51
$Parts[0].windowBucketBytes=@(10,20,29);Assert-Rejected 'bucket count mismatch' {Join-HarnessXhttpShardResults $Parts $Window 64 1 8};$Parts[0].windowBucketBytes=@(10,20,30)
$Parts[2].failures=1;Assert-Rejected 'failed shard' {Join-HarnessXhttpShardResults $Parts $Window 64 1 8};$Parts[2].failures=0

$Cores=@(0..7|ForEach-Object {[pscustomobject]@{physicalCore=$_;efficiencyClass=1;group=0;logical=2*$_}})
$Processes=@(0..7|ForEach-Object {[pscustomobject]@{role='client';shard=$_;pid=100+$_;exitCode=0;startTicks=1;affinity=('0x{0:X}' -f ([uint64]1 -shl (2*$_)))}})
$Arm=[pscustomobject]@{implementation='prism';error='';window=$Window;processes=$Processes;workload=[pscustomobject]@{status='verified';verifiedBytes=480;client=$Joined}}
$Ref=[pscustomobject]@{implementation='mihomo';error='';window=$Window;processes=$Processes;workload=[pscustomobject]@{status='verified';verifiedBytes=480;client=$Joined}}
$Other=@(0..3|ForEach-Object {[pscustomobject]@{physicalCore=8+$_;efficiencyClass=0;group=0;logical=16+$_}})
$Result=[pscustomobject]@{schema='PrismMeasurementHarnessSelfTest/1';matrixVersion='1.7.0';phase='CapacityDown';protocol='xhttp';assessment=[pscustomobject]@{status='VALID';valid=$true};windowPlan=[pscustomobject]@{formalWindow=$true;warmupSeconds=15;measureSeconds=30};roles=@([pscustomobject]@{role='controller';budgetLogicalCpus=1;logicalProcessors=@($Other[0])},[pscustomobject]@{role='target';budgetLogicalCpus=2;logicalProcessors=@($Other[1],$Other[2])},[pscustomobject]@{role='ingress';budgetLogicalCpus=1;logicalProcessors=@($Other[3])},[pscustomobject]@{role='client';budgetLogicalCpus=8;logicalProcessors=$Cores});arms=@($Arm,$Ref)}
if(-not (Test-HarnessXhttpShardTrend $Result).valid){throw 'Valid qualification trend rejected.'}
$Ref.workload.client=($Joined|ConvertTo-Json -Depth 20|ConvertFrom-Json);$Ref.workload.client.windowBucketBytes=@(240,160,80);foreach($Shard in $Ref.workload.client.shards){$Shard.windowBucketBytes=@(30,20,10)}
$Trend=Test-HarnessXhttpShardTrend $Result
if($Trend.valid -or 'mihomo:last_third_below_first_third' -notin $Trend.reasons){throw 'Declining qualification trend accepted or misclassified.'}
$Ref.workload.client=$Joined;$Processes[0].affinity='0x2';if((Test-HarnessXhttpShardTrend $Result).valid){throw 'Incorrect affinity accepted.'};$Processes[0].affinity='0x1'
$Result.assessment.status='INVALID';if((Test-HarnessXhttpShardTrend $Result).valid){throw 'Invalid qualification pair accepted.'}
$NoPlan=Test-HarnessXhttpLoadFidelity $Result $null
if($NoPlan.workloadMatch -or $NoPlan.capacityValid -or $NoPlan.status -ne 'FIDELITY_INELIGIBLE'){throw 'Unplanned saturated workload accepted as fixed work.'}
$Arm.workload|Add-Member -NotePropertyName planSha256 -NotePropertyValue 'planned';$Ref.workload|Add-Member -NotePropertyName planSha256 -NotePropertyValue 'planned'
$Plan=[pscustomobject]@{schema='PrismXhttpFixedWorkPlan/1';sha256='planned';requests=64;durationSeconds=30;bucketBytes=@(80,160,240)}
$Fidelity=Test-HarnessXhttpLoadFidelity $Result $Plan
if(-not $Fidelity.workloadMatch -or $Fidelity.capacityValid -or $Fidelity.status -ne 'FIDELITY_MATCH_ONLY'){throw 'Fixed-work parity was incorrectly classified.'}
$Ref.workload.client=($Joined|ConvertTo-Json -Depth 20|ConvertFrom-Json);$Ref.workload.client.windowBucketBytes=@(84,160,240);$Ref.workload.client.verifiedBytes=484;$Ref.workload.client.checkedBytes=484
if((Test-HarnessXhttpLoadFidelity $Result $Plan).workloadMatch){throw 'Work difference above 2% was accepted.'}
$Ref.workload.client=$Joined
'XHTTP shard accounting and qualification tests PASS'
