Set-StrictMode -Version Latest

function New-HarnessXhttpEightShardRoles {
    param([Parameter(Mandatory)]$Topology)
    $Cores=@($Topology|Where-Object {$_.group -eq 0 -and @($_.logical).Count -gt 0})
    if($Cores.Count -lt 12){throw 'Eight-shard XHTTP requires 12 disjoint physical cores.'}
    $High=($Cores.efficiencyClass|Measure-Object -Maximum).Maximum
    $Performance=@($Cores|Where-Object efficiencyClass -eq $High|Sort-Object physicalCore)
    $Efficiency=@($Cores|Where-Object efficiencyClass -lt $High|Sort-Object @{Expression='efficiencyClass';Descending=$true},physicalCore)
    if($Performance.Count -lt 8 -or $Efficiency.Count -lt 4){throw 'Eight-shard XHTTP requires eight performance and four efficiency cores.'}
    $Roles=[Collections.Generic.List[object]]::new()
    foreach($spec in @(@{name='controller';cores=@($Efficiency[0])},@{name='target';cores=@($Efficiency[1],$Efficiency[2])},@{name='ingress';cores=@($Efficiency[3])},@{name='client';cores=@($Performance[0..7])})){
        $Logical=@(foreach($c in $spec.cores){[pscustomobject]@{physicalCore=$c.physicalCore;efficiencyClass=$c.efficiencyClass;group=$c.group;logical=[int]$c.logical[0];siblings=@($c.logical)}})
        $Roles.Add([pscustomobject]@{role=$spec.name;budgetLogicalCpus=$Logical.Count;logicalProcessors=$Logical})
    }
    return @($Roles)
}

function Join-HarnessXhttpClientSamples {
    param([Parameter(Mandatory)]$Samples, [int]$ExpectedShards)
    $Items=@($Samples)
    if($ExpectedShards -lt 1 -or $Items.Count -ne $ExpectedShards){throw 'Missing XHTTP client shard samples.'}
    if(@($Items|Where-Object status -ne 'ok').Count -gt 0){
        return [pscustomobject]@{role='client';pid=0;status='exited';qpcBefore=($Items.qpcBefore|Measure-Object -Minimum).Minimum;qpcAfter=($Items.qpcAfter|Measure-Object -Maximum).Maximum;cpuSeconds=0;peakPrivateBytes=$null;peakWorkingSetBytes=$null}
    }
    if(@($Items.pid|Select-Object -Unique).Count -ne $ExpectedShards){throw 'Duplicate XHTTP client sample PID.'}
    [pscustomobject]@{role='client';pid=0;status='ok';qpcBefore=($Items.qpcBefore|Measure-Object -Minimum).Minimum;qpcAfter=($Items.qpcAfter|Measure-Object -Maximum).Maximum;cpuSeconds=($Items.cpuSeconds|Measure-Object -Sum).Sum;peakPrivateBytes=($Items.peakPrivateBytes|Measure-Object -Sum).Sum;peakWorkingSetBytes=($Items.peakWorkingSetBytes|Measure-Object -Sum).Sum;aggregation='sum-of-process-cpu-and-lifetime-peaks'}
}

function Join-HarnessXhttpShardEvidence {
    param([Parameter(Mandatory)]$States,[int]$ConnectionCount,[int]$StreamsPerConnection,[int]$ShardCount)
    $Parts=@($States)
    if($ShardCount -lt 1 -or $ConnectionCount -lt 1 -or $ConnectionCount % $ShardCount -ne 0 -or $Parts.Count -ne $ShardCount){throw 'Wrong XHTTP shard count.'}
    $Per=[int]($ConnectionCount/$ShardCount)
    $Connections=[Collections.Generic.List[object]]::new()
    $Shards=[Collections.Generic.List[object]]::new()
    $Locals=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $Pids=[Collections.Generic.HashSet[int]]::new()
    $BatchDelay=$null;$BatchLimit=$null;$Remote=$null
    for($i=0;$i -lt $Parts.Count;$i++){
        $p=$Parts[$i];$Start=$i*$Per;$X=$p.xhttp
        if($p.role -ne 'client' -or [int]$p.pid -le 0 -or -not $Pids.Add([int]$p.pid) -or [int]$p.connections -ne $Per*$StreamsPerConnection -or $null -eq $X -or [int]$X.connectionStart -ne $Start -or [int]$X.physicalConnections -ne $Per -or [int]$X.streamsPerConnection -ne $StreamsPerConnection -or [int]$X.totalStreams -ne $Per*$StreamsPerConnection -or @($X.connections).Count -ne $Per){throw 'XHTTP shard readiness shape mismatch.'}
        if($null -eq $BatchDelay){$BatchDelay=[int]$X.writeBatchDelayMicros;$BatchLimit=[int]$X.writeBatchLimitBytes}
        if([int]$X.writeBatchDelayMicros -ne $BatchDelay -or [int]$X.writeBatchLimitBytes -ne $BatchLimit){throw 'XHTTP shard batch settings differ.'}
        for($j=0;$j -lt $Per;$j++){
            $c=$X.connections[$j]
            if([int]$c.index -ne $Start+$j -or [int]$c.dialAttempts -ne 1 -or [int]$c.readyStreams -ne $StreamsPerConnection -or $c.alpn -ne 'h2' -or -not $c.tlsVerified -or -not $c.local -or -not $c.remote -or -not $Locals.Add([string]$c.local)){throw 'Invalid or duplicate XHTTP physical connection.'}
            if($null -eq $Remote){$Remote=[string]$c.remote}elseif($Remote -ne [string]$c.remote){throw 'XHTTP shards used different ingress endpoints.'}
            $Connections.Add($c)
        }
        $Shards.Add([pscustomobject]@{pid=[int]$p.pid;connectionStart=$Start;physicalConnections=$Per;totalStreams=$Per*$StreamsPerConnection})
    }
    [pscustomobject]@{physicalConnections=$ConnectionCount;connectionStart=0;streamsPerConnection=$StreamsPerConnection;totalStreams=$ConnectionCount*$StreamsPerConnection;clientShards=$ShardCount;writeBatchDelayMicros=$BatchDelay;writeBatchLimitBytes=$BatchLimit;connections=@($Connections);shards=@($Shards)}
}

function Join-HarnessXhttpShardResults {
    param([Parameter(Mandatory)]$Results,[Parameter(Mandatory)]$Window,[int]$ConnectionCount,[int]$StreamsPerConnection,[int]$ShardCount)
    $Parts=@($Results)
    $Evidence=Join-HarnessXhttpShardEvidence $Parts $ConnectionCount $StreamsPerConnection $ShardCount
    $Verified=[long]0;$Checked=[long]0;$Buckets=@([long]0,[long]0,[long]0)
    $ShardRecords=[Collections.Generic.List[object]]::new()
    foreach($p in $Parts){
        if($p.mode -ne 'down' -or $p.status -ne 'complete' -or [long]$p.failures -ne 0 -or $p.validationMode -ne 'full' -or [long]$p.verifiedBytes -le 0 -or [long]$p.checkedBytes -ne [long]$p.verifiedBytes -or [long]$p.completedQpc -lt [long]$Window.t1 -or [long]$p.qpcFrequency -ne [long]$Window.qpcFrequency){throw 'XHTTP shard did not complete full byte validation.'}
        foreach($field in @('warmupQpc','t0','t1','qpcFrequency')){if([long]$p.window.$field -ne [long]$Window.$field){throw 'XHTTP shard used a different window.'}}
        $B=@($p.windowBucketBytes)
        if($B.Count -ne 3 -or @($B|Where-Object {[long]$_ -le 0}).Count -ne 0 -or ([long]$B[0]+[long]$B[1]+[long]$B[2]) -ne [long]$p.verifiedBytes){throw 'XHTTP shard window accounting mismatch.'}
        for($i=0;$i -lt 3;$i++){$Buckets[$i]+=[long]$B[$i]}
        $Verified+=[long]$p.verifiedBytes;$Checked+=[long]$p.checkedBytes
        $ShardRecords.Add([pscustomobject]@{pid=[int]$p.pid;connectionStart=[int]$p.xhttp.connectionStart;verifiedBytes=[long]$p.verifiedBytes;checkedBytes=[long]$p.checkedBytes;completedQpc=[long]$p.completedQpc;windowBucketBytes=$B})
    }
    [pscustomobject]@{role='client';mode='down';pid=0;qpcFrequency=[long]$Window.qpcFrequency;window=$Window;connections=$Evidence.totalStreams;xhttp=$Evidence;verifiedBytes=$Verified;checkedBytes=$Checked;validationMode='full';failures=0;status='complete';windowBucketBytes=$Buckets;shards=@($ShardRecords)}
}

function Test-HarnessXhttpRecordedArm {
    param($Result,$Arm)
    $Client=$Arm.workload.client;$X=$Client.xhttp;$Window=$Arm.window
    if($Arm.workload.status -ne 'verified' -or $Arm.error -or $Client.status -ne 'complete' -or $Client.validationMode -ne 'full' -or [long]$Client.failures -ne 0 -or [long]$Client.checkedBytes -ne [long]$Client.verifiedBytes -or [long]$Client.verifiedBytes -le 0 -or [long]$Arm.workload.verifiedBytes -ne [long]$Client.verifiedBytes -or [int]$Client.connections -ne 64){throw 'Client result is incomplete.'}
    if([long]$Window.qpcFrequency -le 0 -or ([long]$Window.t1-[long]$Window.t0) -ne 30*[long]$Window.qpcFrequency){throw 'Qualification window is not 30 seconds.'}
    foreach($field in @('warmupQpc','t0','t1','qpcFrequency')){if([long]$Client.window.$field -ne [long]$Window.$field){throw 'Client window differs from arm window.'}}
    if([int]$X.clientShards -ne 8 -or [int]$X.connectionStart -ne 0 -or [int]$X.physicalConnections -ne 64 -or [int]$X.streamsPerConnection -ne 1 -or [int]$X.totalStreams -ne 64 -or @($X.connections).Count -ne 64 -or @($X.shards).Count -ne 8 -or @($Client.shards).Count -ne 8){throw 'XHTTP 8x8 topology is missing.'}
    $Locals=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$Remote=$null
    for($i=0;$i -lt 64;$i++){
        $c=$X.connections[$i]
        if([int]$c.index -ne $i -or [int]$c.dialAttempts -ne 1 -or [int]$c.readyStreams -ne 1 -or $c.alpn -ne 'h2' -or -not $c.tlsVerified -or -not $c.local -or -not $c.remote -or -not $Locals.Add([string]$c.local)){throw 'XHTTP connection evidence is invalid.'}
        if($null -eq $Remote){$Remote=[string]$c.remote}elseif($Remote -ne [string]$c.remote){throw 'Ingress endpoint differs across shards.'}
    }
    $Roles=@($Result.roles|Where-Object role -eq 'client')
    $AllCores=@($Result.roles|ForEach-Object {$_.logicalProcessors})
    if(@($Result.roles).Count -ne 4 -or $AllCores.Count -ne 12 -or $Roles.Count -ne 1 -or [int]$Roles[0].budgetLogicalCpus -ne 8 -or @($Roles[0].logicalProcessors).Count -ne 8 -or @($AllCores|ForEach-Object physicalCore|Select-Object -Unique).Count -ne $AllCores.Count -or @($Roles[0].logicalProcessors|ForEach-Object efficiencyClass|Select-Object -Unique).Count -ne 1 -or @($AllCores|Where-Object group -ne 0).Count -gt 0){throw 'Roles do not use disjoint physical cores or equivalent client cores.'}
    foreach($spec in @(@{name='controller';count=1},@{name='target';count=2},@{name='ingress';count=1})){$role=@($Result.roles|Where-Object role -eq $spec.name);if($role.Count -ne 1 -or [int]$role[0].budgetLogicalCpus -ne $spec.count -or @($role[0].logicalProcessors).Count -ne $spec.count){throw 'Service core budget is invalid.'}}
    $Class=[int]$Roles[0].logicalProcessors[0].efficiencyClass
    if(@($Result.roles|Where-Object role -ne 'client'|ForEach-Object {$_.logicalProcessors}|Where-Object {[int]$_.efficiencyClass -ge $Class}).Count -gt 0){throw 'Non-client roles must use efficiency cores.'}
    $Processes=@($Arm.processes|Where-Object role -eq 'client')
    if($Processes.Count -ne 8 -or @($Processes.pid|Select-Object -Unique).Count -ne 8){throw 'Client process records are missing.'}
    $Buckets=@([long]0,[long]0,[long]0);$Total=[long]0
    for($i=0;$i -lt 8;$i++){
        $s=$Client.shards[$i];$e=$X.shards[$i];$p=@($Processes|Where-Object shard -eq $i);$start=8*$i
        if($p.Count -ne 1 -or [int]$s.pid -le 0 -or [int]$s.pid -ne [int]$e.pid -or [int]$s.pid -ne [int]$p[0].pid -or [int]$s.connectionStart -ne $start -or [int]$e.connectionStart -ne $start -or [int]$e.physicalConnections -ne 8 -or [int]$e.totalStreams -ne 8 -or [int]$p[0].exitCode -ne 0 -or [long]$p[0].startTicks -le 0 -or [long]$s.completedQpc -lt [long]$Window.t1){throw 'Client shard identity or exit status is invalid.'}
        $Expected=('0x{0:X}' -f ([uint64]1 -shl [int]$Roles[0].logicalProcessors[$i].logical))
        if($p[0].affinity -ne $Expected){throw 'Client shard affinity differs from its assigned core.'}
        $part=@($s.windowBucketBytes)
        if($part.Count -ne 3 -or @($part|Where-Object {[long]$_ -le 0}).Count -ne 0 -or ([long]$part[0]+[long]$part[1]+[long]$part[2]) -ne [long]$s.verifiedBytes -or [long]$s.checkedBytes -ne [long]$s.verifiedBytes){throw 'Client shard byte accounting is invalid.'}
        for($j=0;$j -lt 3;$j++){$Buckets[$j]+=[long]$part[$j]};$Total+=[long]$s.verifiedBytes
    }
    $B=@($Client.windowBucketBytes)
    if($B.Count -ne 3 -or $Total -ne [long]$Client.verifiedBytes -or @($B|Where-Object {[long]$_ -le 0}).Count -ne 0){throw 'Combined XHTTP bytes are incomplete.'}
    for($i=0;$i -lt 3;$i++){if([long]$B[$i] -ne $Buckets[$i]){throw 'Combined XHTTP buckets differ from shards.'}}
    [pscustomobject]@{implementation=$Arm.implementation;windowBucketBytes=$B;lastAtLeastFirst=([long]$B[2] -ge [long]$B[0])}
}

function Test-HarnessXhttpShardTrend {
    param([Parameter(Mandatory)]$Result)
    $Reasons=[Collections.Generic.List[string]]::new();$Trends=[Collections.Generic.List[object]]::new()
    if($Result.schema -ne 'PrismMeasurementHarnessSelfTest/1' -or $Result.matrixVersion -ne '1.7.0' -or $Result.phase -ne 'CapacityDown' -or $Result.protocol -ne 'xhttp' -or $Result.assessment.status -ne 'VALID' -or -not $Result.assessment.valid -or -not $Result.windowPlan.formalWindow -or [double]$Result.windowPlan.warmupSeconds -ne 15 -or [double]$Result.windowPlan.measureSeconds -ne 30 -or @($Result.arms).Count -ne 2 -or @($Result.arms|Where-Object implementation -eq 'prism').Count -ne 1 -or @($Result.arms|Where-Object implementation -eq 'mihomo').Count -ne 1){$Reasons.Add('qualification_pair_invalid')}
    foreach($Arm in @($Result.arms)){
        try {$Trend=Test-HarnessXhttpRecordedArm $Result $Arm;$Trends.Add($Trend);if(-not $Trend.lastAtLeastFirst){$Reasons.Add("$($Arm.implementation):last_third_below_first_third")}}
        catch {$Reasons.Add("$($Arm.implementation):invalid_shard_or_bucket_evidence")}
    }
    [pscustomobject]@{valid=($Reasons.Count -eq 0);reasons=@($Reasons);trend=@($Trends);rule='last equal-duration third must not be below first; no tolerance'}
}

function Test-HarnessXhttpLoadFidelity {
    param($Result,$Plan,[double]$MaximumRelativeError=0.02)
    $Reasons=[Collections.Generic.List[string]]::new()
    if($null -eq $Plan -or $Plan.schema -ne 'PrismXhttpFixedWorkPlan/1' -or -not $Plan.sha256 -or [int]$Plan.requests -ne 64 -or [int]$Plan.durationSeconds -ne 30 -or @($Plan.bucketBytes).Count -ne 3 -or @($Plan.bucketBytes|Where-Object {[long]$_ -le 0}).Count -gt 0){return [pscustomobject]@{status='FIDELITY_INELIGIBLE';workloadMatch=$false;capacityValid=$false;reasons=@('missing_pre_registered_fixed_work_plan')}}
    if($MaximumRelativeError -le 0 -or $MaximumRelativeError -gt 0.02 -or @($Result.arms).Count -ne 2 -or @($Result.arms|Where-Object implementation -eq 'prism').Count -ne 1 -or @($Result.arms|Where-Object implementation -eq 'mihomo').Count -ne 1){$Reasons.Add('invalid_pair_or_tolerance')}
    $Observed=[Collections.Generic.List[object]]::new()
    foreach($Arm in @($Result.arms)){
        try {
            $Client=$Arm.workload.client;$B=@($Client.windowBucketBytes)
            if($Arm.workload.status -ne 'verified' -or $Arm.workload.planSha256 -ne $Plan.sha256 -or $Client.validationMode -ne 'full' -or [long]$Client.failures -ne 0 -or [long]$Client.checkedBytes -ne [long]$Client.verifiedBytes -or [int]$Client.xhttp.totalStreams -ne 64 -or $B.Count -ne 3 -or ([long]$B[0]+[long]$B[1]+[long]$B[2]) -ne [long]$Client.verifiedBytes){throw 'incomplete'}
            $W=$Arm.window;if([long]$W.qpcFrequency -le 0 -or ([long]$W.t1-[long]$W.t0) -ne 30*[long]$W.qpcFrequency){throw 'window'}
            for($i=0;$i -lt 3;$i++){if([math]::Abs(([double]$B[$i]-[double]$Plan.bucketBytes[$i])/[double]$Plan.bucketBytes[$i]) -ge $MaximumRelativeError){$Reasons.Add("$($Arm.implementation):planned_bucket_$i")}}
            $Observed.Add($B)
        }catch{$Reasons.Add("$($Arm.implementation):missing_or_unverified_work")}
    }
    if($Observed.Count -eq 2){for($i=0;$i -lt 3;$i++){if([math]::Abs(([double]$Observed[0][$i]-[double]$Observed[1][$i])/[double]$Plan.bucketBytes[$i]) -ge $MaximumRelativeError){$Reasons.Add("pair:bucket_$i")}}}
    [pscustomobject]@{status=if($Reasons.Count){'FIDELITY_INELIGIBLE'}else{'FIDELITY_MATCH_ONLY'};workloadMatch=($Reasons.Count -eq 0);capacityValid=$false;reasons=@($Reasons);limitation='matching fixed work cannot establish that saturated capacity is uncensored'}
}
Export-ModuleMember -Function New-HarnessXhttpEightShardRoles,Join-HarnessXhttpClientSamples,Join-HarnessXhttpShardEvidence,Join-HarnessXhttpShardResults,Test-HarnessXhttpShardTrend,Test-HarnessXhttpLoadFidelity
