[CmdletBinding()]
param([Parameter(Mandatory)][string]$ResultPath, [Parameter(Mandatory)][string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputPath) { throw 'Report output already exists.' }
$Result = Get-Content -LiteralPath $ResultPath -Raw | ConvertFrom-Json
if ($Result.schema -ne 'PrismMeasurementHarnessSelfTest/1') { throw 'Unsupported result schema.' }

function Measure-RequestDelay {
    param($Requests, [double]$Frequency, [string[]]$Fields)
    if ($Frequency -le 0) { return $null }
    $Values = @($Requests | ForEach-Object {
        $Start = $_.PSObject.Properties[$Fields[0]]
        $End = $_.PSObject.Properties[$Fields[1]]
        if ($Start -and $End -and $Start.Value -gt 0 -and $End.Value -ge $Start.Value) {
            1000.0 * ($End.Value - $Start.Value) / $Frequency
        }
    } | Sort-Object)
    if ($Values.Count -eq 0) {
        return $null
    }
    return [pscustomobject]@{
        count = $Values.Count
        p50 = $Values[[Math]::Ceiling(0.50 * $Values.Count) - 1]
        p95 = $Values[[Math]::Ceiling(0.95 * $Values.Count) - 1]
        p99 = $Values[[Math]::Ceiling(0.99 * $Values.Count) - 1]
    }
}

function Get-MixedField {
    param($Value, [string]$Name)
    if($null -ne $Value -and $Value.PSObject.Properties[$Name]) { return $Value.$Name }
    return $null
}

function Format-MixedNumber {
    param($Value, [double]$Divisor=1, [string]$Format='F3')
    if($null -eq $Value) { return '未测' }
    return ([double]$Value/$Divisor).ToString($Format, [Globalization.CultureInfo]::InvariantCulture)
}

function Get-MixedVerifiedRequests {
    param($Arm, [string]$Kind)
    $Client=Get-MixedField $Arm.workload 'client'
    $Requests=Get-MixedField $Client 'requests'
    $Plan=Get-MixedField $Result 'replaySchedule'
    $Events=Get-MixedField $Plan 'events'
    $Mixed=Get-MixedField $Arm 'directMixed'
    $SourceStart=Get-MixedField $Mixed 'sourceStart'
    if($null -eq $Requests -or $null -eq $Events -or $null -eq $Arm.window -or $null -eq $SourceStart) { return @() }
    $Events=@($Events); $Requests=@($Requests); $Ports=[Collections.Generic.List[int]]::new();$Short=0
    foreach($Event in $Events) {
        if(-not $Event.PSObject.Properties['kind'] -or -not $Event.PSObject.Properties['user'] -or
           -not $Event.PSObject.Properties['payloadBytes'] -or -not $Event.PSObject.Properties['close'] -or
           -not $Event.PSObject.Properties['offsetMicros']) { return @() }
        if($Event.kind -eq 'churn'){$Ports.Add([int]$SourceStart+8+$Short);$Short++}
        elseif($Event.kind -eq 'persistent'){$Ports.Add([int]$SourceStart+[int]$Event.user)}
        else{return @()}
    }
    $Occurrences=@{}
    foreach($Request in $Requests) {
        if(-not $Request.PSObject.Properties['index']) { continue }
        $Index=[int]$Request.index
        if(-not $Occurrences.ContainsKey($Index)){$Occurrences[$Index]=0}
        $Occurrences[$Index]++
    }
    $Verified=[Collections.Generic.List[object]]::new()
    foreach($Request in $Requests) {
        if(-not $Request.PSObject.Properties['index']) { continue }
        $Index=[int]$Request.index
        if($Index -lt 0 -or $Index -ge $Events.Count -or $Occurrences[$Index] -ne 1) { continue }
        $Event=$Events[$Index]
        if($Event.kind -ne $Kind -or -not $Request.PSObject.Properties['kind'] -or $Request.kind -ne $Kind -or
           -not $Request.PSObject.Properties['user'] -or [int]$Request.user -ne [int]$Event.user -or
           -not $Request.PSObject.Properties['sourcePort'] -or [int]$Request.sourcePort -ne $Ports[$Index] -or
           -not $Request.PSObject.Properties['sourceVerified'] -or -not $Request.sourceVerified -or
           -not $Request.PSObject.Properties['close'] -or $Request.close -ne $Event.close -or
           -not $Request.PSObject.Properties['payloadBytes'] -or [int]$Request.payloadBytes -ne [int]$Event.payloadBytes -or
           -not $Request.PSObject.Properties['scheduledQpc'] -or -not $Request.PSObject.Properties['startQpc'] -or
           -not $Request.PSObject.Properties['firstByteQpc'] -or -not $Request.PSObject.Properties['completeQpc'] -or
           ($Request.PSObject.Properties['error'] -and $Request.error)) { continue }
        $Scheduled=[long]$Arm.window.t0+[long][decimal]::Truncate(([decimal]$Event.offsetMicros*[decimal]$Arm.window.qpcFrequency)/[decimal]1000000)
        if([long]$Request.scheduledQpc -ne $Scheduled -or [long]$Request.startQpc -lt $Scheduled -or
           [long]$Request.firstByteQpc -lt [long]$Request.startQpc -or
           [long]$Request.completeQpc -lt [long]$Request.firstByteQpc -or [long]$Request.completeQpc -gt [long]$Arm.window.t1) { continue }
        if($Kind -eq 'churn' -and (-not $Request.PSObject.Properties['dialQpc'] -or
           -not $Request.PSObject.Properties['tlsReadyQpc'] -or -not $Request.PSObject.Properties['proxyReadyQpc'] -or
           -not $Request.PSObject.Properties['readyQpc'] -or [long]$Request.dialQpc -lt [long]$Request.startQpc -or
           [long]$Request.tlsReadyQpc -lt [long]$Request.dialQpc -or [long]$Request.proxyReadyQpc -lt [long]$Request.tlsReadyQpc -or
           [long]$Request.readyQpc -lt [long]$Request.proxyReadyQpc -or [long]$Request.firstByteQpc -lt [long]$Request.readyQpc)) { continue }
        $Verified.Add($Request)
    }
    return @($Verified)
}

$MixedTrojan=$Result.phase -eq 'Mixed' -and $Result.PSObject.Properties['protocol'] -and $Result.protocol -eq 'trojan'
$MixedValid=$MixedTrojan -and $Result.assessment.PSObject.Properties['valid'] -and [bool]$Result.assessment.valid -and (-not $Result.assessment.PSObject.Properties['status'] -or $Result.assessment.status -eq 'VALID')
$Lines = [Collections.Generic.List[string]]::new()
$Lines.Add('# Prism 测量 harness 自验')
$Lines.Add('')
$Lines.Add($(if($MixedTrojan){if($MixedValid){'- 阶段：Trojan Mixed；本次结果为候选，批次签收需另行验证。'}else{'- 阶段：Trojan Mixed；本次失格，仅保留诊断绝对值。'}}elseif($Result.phase -eq 'Overload'){"- 阶段：$($Result.phase)；用途：独立过载诊断，不能用于冻结场景签收。"}else{"- 阶段：$($Result.phase)；用途：短时功能自验，不能用于正式性能结论。"}))
$Status = if ($Result.assessment.PSObject.Properties.Name -contains 'status') { $Result.assessment.status } elseif ($Result.assessment.valid) { 'VALID' } else { 'INVALID' }
$Lines.Add("- 有效性：$Status")
foreach ($Reason in $Result.assessment.reasons) { $Lines.Add("- 原因：$Reason") }
$Lines.Add("- QPC 频率：$($Result.qpcFrequency) Hz；矩阵：$($Result.matrixVersion)。")
$Lines.Add('')
if ($Result.phase -eq 'AA') {
    $Lines.Add('| 对 | 判定 | 吞吐对称比 | 原因 |')
    $Lines.Add('|---:|---|---:|---|')
    $Number = 0
    foreach ($Pair in $Result.assessment.pairs) {
        ++$Number
        $Ratio = if ($null -eq $Pair.symmetricRatio) { '不可计算' } else { '{0:F4}' -f [double]$Pair.symmetricRatio }
        $Lines.Add("| $Number | $($Pair.status) | $Ratio | $($Pair.reasons -join '; ') |")
    }
    $Lines.Add('')
}
$Lines.Add('| 实现 | 负载状态 | 已校验字节 | 有效吞吐 (Mbps) | 运行错误 |')
$Lines.Add('|---|---|---:|---:|---|')
foreach ($Arm in $Result.arms) {
    $Throughput = $Arm.workload.PSObject.Properties['goodputBytesPerSecond']
    $MissingMixed=$MixedTrojan -and $null -eq (Get-MixedField $Arm.workload 'client')
    $Mbps = if ($MissingMixed) { '未测' } elseif ($Throughput) { '{0:F3}' -f ([double]$Throughput.Value * 8 / 1e6) } else { '—' }
    $Bytes = if ($MissingMixed) { '未测' } else { $Arm.workload.verifiedBytes }
    $Lines.Add("| $($Arm.label) | $($Arm.workload.status) | $Bytes | $Mbps | $($Arm.error) |")
}
$Lines.Add('')
if ($Result.phase -in @('Latency','Smoke','DirectSmoke','Churn30','EqualLoad','Mixed','Overload')) {
    $Stages = [ordered]@{
        '计划至开始' = @('scheduledQpc','startQpc')
        '开始至 TCP 建连' = @('startQpc','dialQpc')
        '开始至代理握手结束' = @('startQpc','proxyReadyQpc')
        '开始至目标会话就绪' = @('startQpc','readyQpc')
        '开始至首个校验通过的响应字节' = @('startQpc','firstByteQpc')
        '开始至请求完成' = @('startQpc','completeQpc')
    }
    if($MixedTrojan){$Stages.Insert(2,'TCP 建连至 TLS 握手结束',@('dialQpc','tlsReadyQpc'))}
    $Lines.Add('| 实现 | 新建连接请求成功/失败 | 延迟阶段 | 样本数 | p50 / p95 / p99 (ms) |')
    $Lines.Add('|---|---:|---|---:|---:|')
    $ArmStages = @{}
    foreach ($Arm in $Result.arms) {
        if ($null -eq $Arm.workload.client -or $Arm.workload.client.PSObject.Properties.Name -notcontains 'requests') { continue }
        $Short = @($Arm.workload.client.requests | Where-Object { -not $_.PSObject.Properties['kind'] -or $_.kind -ne 'persistent' })
        $Requests = if($MixedTrojan){@(Get-MixedVerifiedRequests $Arm 'churn')}else{@($Short | Where-Object { -not $_.PSObject.Properties['error'] -or -not $_.error })}
        $Requests = @($Requests)
        $Failures = $Short.Count - $Requests.Count
        $Measurements = @{}
        foreach ($Stage in $Stages.Keys) {
            $Frequency=if($MixedTrojan -and $null -eq $Arm.window){0}else{$Arm.window.qpcFrequency}
            $Delay = Measure-RequestDelay $Requests $Frequency $Stages[$Stage]
            $Measurements[$Stage] = $Delay
            $Values = if ($Delay) { '{0:F3} / {1:F3} / {2:F3}' -f $Delay.p50,$Delay.p95,$Delay.p99 } else { '—' }
            $Samples = if ($Delay) { $Delay.count } else { 0 }
            $Lines.Add("| $($Arm.implementation) | $($Requests.Count)/$Failures | $Stage | $Samples | $Values |")
        }
        $ArmStages[$Arm.implementation] = $Measurements
    }
    $Lines.Add('')
    if ((-not $MixedTrojan -or $MixedValid) -and $ArmStages.ContainsKey('prism') -and $ArmStages.ContainsKey('mihomo')) {
        $Lines.Add('| 延迟阶段 | Prism − mihomo p50 / p95 / p99 (ms) | Prism / mihomo p50 / p95 / p99 |')
        $Lines.Add('|---|---:|---:|')
        foreach ($Stage in $Stages.Keys) {
            $Prism = $ArmStages.prism[$Stage]
            $Reference = $ArmStages.mihomo[$Stage]
            if (-not $Prism -or -not $Reference) { continue }
            $Delta = @('p50','p95','p99' | ForEach-Object { '{0:F3}' -f ($Prism.$_ - $Reference.$_) }) -join ' / '
            $Ratio = @('p50','p95','p99' | ForEach-Object {
                if ($Reference.$_ -gt 0) { '{0:F3}' -f ($Prism.$_ / $Reference.$_) } else { '—' }
            }) -join ' / '
            $Lines.Add("| $Stage | $Delta | $Ratio |")
        }
        $Lines.Add('')
    }
    if($MixedTrojan -and -not $MixedValid){$Lines.Add('本次失格，不计算两臂差值或比值；下列绝对值仅供诊断。')}
    $Lines.Add('TCP 建连测到负载端的直接对端。有前置 SOCKS 时，该阶段测的是前置，代理握手结束是 SOCKS CONNECT 回执。首字节分位数只纳入随后完整通过字节校验的请求。')
}
if ($MixedTrojan) {
    $Lines.Add('')
    $Lines.Add('Trojan Mixed 使用 8 条常驻连接与 3000 条短连接；验证请求须在窗口内完成且字节校验通过。')
    $Plan=Get-MixedField $Result 'replaySchedule'
    $Events=Get-MixedField $Plan 'events'
    $Lines.Add('| 实现 | 请求组 | 计划数 | 已验证 | 未验证 | 计划响应字节 | 已验证响应字节 |')
    $Lines.Add('|---|---|---:|---:|---:|---:|---:|')
    foreach($Arm in $Result.arms) {
        $Client=Get-MixedField $Arm.workload 'client'
        $All=Get-MixedField $Client 'requests'
        foreach($Kind in @('persistent','churn')) {
            $Name=if($Kind -eq 'persistent'){'长连接请求'}else{'短连接请求'}
            $Planned=@(if($null -ne $Events){$Events | Where-Object kind -eq $Kind})
            $Count=if($null -eq $Events){'未测'}else{$Planned.Count}
            $PlanBytes=if($null -eq $Events){'未测'}else{[long](($Planned | Measure-Object payloadBytes -Sum).Sum)}
            if($null -eq $All -or $null -eq $Arm.window) { $Done='未测';$Unverified='未测';$Bytes='未测' }
            else {
                $Verified=@(Get-MixedVerifiedRequests $Arm $Kind)
                $Done=$Verified.Count; $Unverified=if($null -eq $Events){'未测'}else{[Math]::Max(0,$Planned.Count-$Done)}
                $Bytes=[long](($Verified | Measure-Object payloadBytes -Sum).Sum)
            }
            $Lines.Add("| $($Arm.implementation) | $Name | $Count | $Done | $Unverified | $PlanBytes | $Bytes |")
        }
    }
    $Lines.Add('')
    $Lines.Add('| 实现 | 请求组 | 延迟阶段 | 验证样本 | p50 / p95 / p99 (ms) |')
    $Lines.Add('|---|---|---|---:|---:|')
    foreach($Arm in $Result.arms) {
        $Frequency=if($null -eq $Arm.window){0}else{[double]$Arm.window.qpcFrequency}
        foreach($Kind in @('persistent','churn')) {
            $Name=if($Kind -eq 'persistent'){'长连接请求'}else{'短连接请求'}
            $Requests=@(Get-MixedVerifiedRequests $Arm $Kind)
            $Parts=[ordered]@{'计划至开始'=@('scheduledQpc','startQpc')}
            if($Kind -eq 'churn') {
                $Parts['开始至 TCP 建连']=@('startQpc','dialQpc')
                $Parts['TCP 建连至 TLS 握手结束']=@('dialQpc','tlsReadyQpc')
            }
            $Parts['开始至首字节']=@('startQpc','firstByteQpc')
            $Parts['开始至完整响应']=@('startQpc','completeQpc')
            foreach($Part in $Parts.Keys) {
                $Delay=Measure-RequestDelay $Requests $Frequency $Parts[$Part]
                $Count=if($null -eq $Delay){0}else{$Delay.count}
                $Values=if($null -eq $Delay){'未测'}else{'{0:F3} / {1:F3} / {2:F3}' -f $Delay.p50,$Delay.p95,$Delay.p99}
                $Lines.Add("| $($Arm.implementation) | $Name | $Part | $Count | $Values |")
            }
        }
    }
    $Lines.Add('')
    $Lines.Add('| 实现 | 常驻释放回执 / 目标回执 | T1 生命周期判定 | CPU 秒 | CPU 秒/GiB | CPU 秒/万请求 | 峰值私有 MiB | 峰值驻留 MiB | 混合峰值私有 / 8 MiB |')
    $Lines.Add('|---|---:|---|---:|---:|---:|---:|---:|---:|')
    foreach($Arm in $Result.arms) {
        $Mixed=Get-MixedField $Arm 'directMixed';$Retention=Get-MixedField $Mixed 'retentionValidation'
        $Life=if($null -eq $Retention){'未测'}elseif($Retention.valid){'通过'}else{'失格'}
        $Release=Get-MixedField $Retention 'clientReleases';$Target=Get-MixedField $Retention 'targetReceipts'
        $ReleaseText=if($null -eq $Release -or $null -eq $Target){'未测'}else{"$Release / $Target"}
        $Cost=Get-MixedField $Arm 'equalLoadCost'
        $Cpu=Format-MixedNumber (Get-MixedField $Cost 'cpuSeconds')
        $CpuGiB=Format-MixedNumber (Get-MixedField $Cost 'cpuSecondsPerGiB') 1 'F4'
        $CpuRequests=Format-MixedNumber (Get-MixedField $Cost 'cpuSecondsPer10000Requests') 1 'F4'
        $Samples=@($Arm.processSamples | Where-Object { $_.role -eq 'ingress' -and $_.status -eq 'ok' })
        $Private=@($Samples | Where-Object { $_.PSObject.Properties['peakPrivateBytes'] -and $null -ne $_.peakPrivateBytes } | ForEach-Object peakPrivateBytes)
        $Resident=@($Samples | Where-Object { $_.PSObject.Properties['peakWorkingSetBytes'] -and $null -ne $_.peakWorkingSetBytes } | ForEach-Object peakWorkingSetBytes)
        $PrivatePeak=if($Private.Count){($Private | Measure-Object -Maximum).Maximum}else{$null}
        $ResidentPeak=if($Resident.Count){($Resident | Measure-Object -Maximum).Maximum}else{$null}
        $PrivateMiB=Format-MixedNumber $PrivatePeak 1MB
        $ResidentMiB=Format-MixedNumber $ResidentPeak 1MB
        $PerEight=Format-MixedNumber $PrivatePeak (8*1MB) 'F4'
        $Lines.Add("| $($Arm.implementation) | $ReleaseText | $Life | $Cpu | $CpuGiB | $CpuRequests | $PrivateMiB | $ResidentMiB | $PerEight |")
    }
    $Lines.Add('混合峰值私有 / 8 是含短连接与进程基线的整体峰值除以计划的 8 条常驻连接，不代表单条常驻连接的独立内存。CPU 分母使用采样区间内完整响应。')
    $Lines.Add('')
}
if ($Result.phase -eq 'Overload') {
    $Lines.Add('过载阶段为诊断数据；失败和未完成事件保留在原始结果中，不用于冻结场景签收。')
    $Lines.Add('')
    $Lines.Add('| 实现 | 位相 | 计划短/长请求 | 完成短/长请求 | 失败短/长请求 | 持续连接校验字节 |')
    $Lines.Add('|---|---|---:|---:|---:|---:|')
    foreach($Arm in $Result.arms) {
        if(-not $Arm.PSObject.Properties['overload'] -or $null -eq $Arm.overload -or -not $Arm.overload.PSObject.Properties['phases']) { continue }
        foreach($Part in $Arm.overload.phases) {
            $PlannedChurn=($Part.users | Measure-Object -Property plannedChurn -Sum).Sum
            $PlannedLong=($Part.users | Measure-Object -Property plannedPersistent -Sum).Sum
            $DoneChurn=($Part.users | Measure-Object -Property completedChurn -Sum).Sum
            $DoneLong=($Part.users | Measure-Object -Property completedPersistent -Sum).Sum
            $FailChurn=($Part.users | Measure-Object -Property failedChurn -Sum).Sum
            $FailLong=($Part.users | Measure-Object -Property failedPersistent -Sum).Sum
            $Bytes=($Part.users | Measure-Object -Property persistentProgressBytes -Sum).Sum
            $Lines.Add("| $($Arm.implementation) | $($Part.name) | $PlannedChurn/$PlannedLong | $DoneChurn/$DoneLong | $FailChurn/$FailLong | $Bytes |")
        }
        $Lines.Add("| $($Arm.implementation) | 恢复：$($Arm.overload.recovery.status) | 毫秒：$($Arm.overload.recovery.elapsedMs) | — | — | — |")
    }

    $Lines.Add('逐用户错误、逐秒长流进展和每位相资源采样索引见 JSON。慢组字节独立于上述长流。')
    $Lines.Add('')
    $Lines.Add('| 实现 | 慢组 | 状态 | 已记录/计划连接 | 稳态/恢复校验字节 | 跨界/错过时隙 |')
    $Lines.Add('|---|---|---|---:|---:|---:|')
    foreach($Arm in $Result.arms) {
        if(-not $Arm.PSObject.Properties['overload'] -or $null -eq $Arm.overload -or
           -not $Arm.overload.PSObject.Properties['slowGroups']) { continue }
        foreach($Group in $Arm.overload.slowGroups) {
            if(-not $Group.PSObject.Properties['connections']){continue}
            $Steady=[long](($Group.connections | ForEach-Object {$_.phases[0].verifiedBytes} | Measure-Object -Sum).Sum)
            $Recovery=[long](($Group.connections | ForEach-Object {$_.phases[2].verifiedBytes} | Measure-Object -Sum).Sum)

            $Crossings=[int](($Group.connections | Measure-Object crossedPhaseOperations -Sum).Sum)
            $Missed=[int](($Group.connections | Measure-Object missedTicks -Sum).Sum)
            $Lines.Add("| $($Arm.implementation) | $($Group.kind) | $($Group.status) | $($Group.observedConnections)/$($Group.plannedConnections) | $Steady/$Recovery | $Crossings/$Missed |")
        }
    }
    $Lines.Add('资源采样及突发峰值至恢复末的有符号变化见 JSON；采样不足不推断资源回落。')
    $Lines.Add('')
}
if ($Result.phase -eq 'Slow') {
    $Lines.Add('| 实现 | 已建连接 | 峰值私有提交 (MiB) | 私有提交/连接 (MiB) | 峰值驻留 (MiB) |')
    $Lines.Add('|---|---:|---:|---:|---:|')
    foreach ($Arm in $Result.arms) {
        $Memory = @($Arm.processSamples | Where-Object { $_.role -eq 'ingress' -and $_.status -eq 'ok' })
        if ($Memory.Count -eq 0 -or $null -eq $Arm.workload.client) { continue }
        $Private = ($Memory.peakPrivateBytes | Measure-Object -Maximum).Maximum
        $Resident = ($Memory.peakWorkingSetBytes | Measure-Object -Maximum).Maximum
        $Connections = [int]$Arm.workload.client.connections
        $PerConnection = if ($Connections -gt 0) { '{0:F4}' -f ($Private / 1MB / $Connections) } else { '—' }
        $Lines.Add(('| {0} | {1} | {2:F3} | {3} | {4:F3} |' -f
            $Arm.implementation,$Connections,($Private / 1MB),$PerConnection,($Resident / 1MB)))
    }
    $Lines.Add('')
}
if ($Result.phase -eq 'UdpLadder') {
    $Lines.Add('| 实现 | 校验包/秒 | 窗口内未完成 | 超时 | 重复 / 乱序 | RTT p50 / p95 / p99 (µs) |')
    $Lines.Add('|---|---:|---:|---:|---:|---:|')
    foreach ($Arm in $Result.arms) {
        $Rtt=if($null -eq $Arm.workload.rtt){'不可计算'}else{'{0:F1} / {1:F1} / {2:F1}' -f $Arm.workload.rtt.p50Microseconds,$Arm.workload.rtt.p95Microseconds,$Arm.workload.rtt.p99Microseconds}
        $Totals=$Arm.workload.totals
        $Lines.Add("| $($Arm.implementation) | $($Arm.workload.verifiedPacketsPerSecond) | $($Totals.lost) | $($Totals.timedOut) | $($Totals.duplicates) / $($Totals.reordered) | $Rtt |")
    }
    $Lines.Add('')
    $Lines.Add('窗口内未完成包括截止 T1 后才收到的回复，并非全部可归因于网络丢包；逐关联 QPC RTT 和队列序列保存在 JSON。')
    $Lines.Add('')
}
if ($Result.phase -in @('EqualLoad','Mixed') -and -not $MixedTrojan) {
    $Lines.Add('| 实现 | 样本内完成数 | CPU 秒/GiB | CPU 秒/万请求 | 峰值私有提交 (MiB) | 私有提交/连接 (MiB) |')
    $Lines.Add('|---|---:|---:|---:|---:|---:|')
    foreach ($Arm in $Result.arms) {
        $Cost=$Arm.equalLoadCost
        if ($null -ne $Cost) {
            $Lines.Add(('| {0} | {1} | {2:F4} | {3:F4} | {4:F3} | {5:F4} |' -f
                $Arm.implementation,$Cost.completedRequests,$Cost.cpuSecondsPerGiB,
                $Cost.cpuSecondsPer10000Requests,($Cost.peakPrivateBytes / 1MB),
                ($Cost.peakPrivateBytesPerEstablishedConnection / 1MB)))
        }
    }
    $Lines.Add('')
    $Lines.Add('CPU 使用窗口内的进程采样区间，分母仅含同区间内完整请求；区间边界的部分工作仍计入 CPU。')
    $Lines.Add('')
}
$Lines.Add('')
$Lines.Add('原始 JSON 保留逐请求、逐核计数器及 QPC；中途终止时另查增量 journal 和守护器记录。')
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutputPath), ($Lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
