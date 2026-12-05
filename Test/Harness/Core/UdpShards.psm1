Set-StrictMode -Version Latest

# 汇总分片进程的 CPU 与生命周期峰值；任一分片状态异常时标记退出。
function Join-HarnessUdpClientSamples {
    param([Parameter(Mandatory)]$Samples)

    $Items = @($Samples)
    if ($Items.Count -eq 0) {
        throw 'Missing client shard samples.'
    }
    if (@($Items | Where-Object status -ne 'ok').Count -gt 0) {
        return [pscustomobject]@{
            role = 'client'; pid = 0; status = 'exited';
            qpcBefore = ($Items.qpcBefore | Measure-Object -Minimum).Minimum;
            qpcAfter = ($Items.qpcAfter | Measure-Object -Maximum).Maximum;
            cpuSeconds = 0; peakPrivateBytes = $null; peakWorkingSetBytes = $null
        }
    }
    [pscustomobject]@{
        role = 'client'; pid = 0; status = 'ok';
        qpcBefore = ($Items.qpcBefore | Measure-Object -Minimum).Minimum;
        qpcAfter = ($Items.qpcAfter | Measure-Object -Maximum).Maximum;
        cpuSeconds = ($Items.cpuSeconds | Measure-Object -Sum).Sum;
        peakPrivateBytes = ($Items.peakPrivateBytes | Measure-Object -Sum).Sum;
        peakWorkingSetBytes = ($Items.peakWorkingSetBytes | Measure-Object -Sum).Sum;
        aggregation = 'sum-of-process-cpu-and-lifetime-peaks'
    }
}

# 校验分片数量、关联范围和标识后合并结果。
function Join-HarnessUdpShardResults {
    param([Parameter(Mandatory)]$ShardResults, [int]$Associations, [int]$ClientShards, [int]$InFlight, [int]$PayloadBytes)

    $Parts = @($ShardResults)
    if ($ClientShards -lt 1 -or $Associations % $ClientShards -ne 0 -or $Parts.Count -ne $ClientShards) {
        throw 'Wrong shard count.'
    }
    $Per = [int]($Associations / $ClientShards); $All = [Collections.Generic.List[object]]::new(); $Info = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Parts.Count; $i++) {
        $p = $Parts[$i]; $Start = $i * $Per
        if ($p.associationStart -ne $Start -or $p.associations -ne $Per -or
            $p.inFlightPerAssociation -ne $InFlight -or $p.payloadBytes -ne $PayloadBytes -or
            @($p.results).Count -ne $Per) {
            throw 'Shard shape mismatch.'
        }
        foreach ($item in $p.results) {
            if ($item.id -lt $Start -or $item.id -ge $Start + $Per) {
                throw 'Association outside its shard.'
            }; $All.Add($item)
        }
        $Info.Add([pscustomobject]@{
            pid = $p.pid; associationStart = $p.associationStart;
            associations = $p.associations; status = $p.status
        })
    }
    if (@($All | ForEach-Object id | Select-Object -Unique).Count -ne $Associations) {
        throw 'Association IDs duplicated.'
    }
    [pscustomobject]@{
        schema = 'PrismUdpLadderShards/1'; associations = $Associations; clientShards = $ClientShards;
        inFlightPerAssociation = $InFlight; payloadBytes = $PayloadBytes;
        status = if (@($Parts | Where-Object status -ne 'complete').Count) { 'failed' } else { 'complete' };
        results = @($All); shards = @($Info)
    }
}

Export-ModuleMember -Function Join-HarnessUdpClientSamples, Join-HarnessUdpShardResults
