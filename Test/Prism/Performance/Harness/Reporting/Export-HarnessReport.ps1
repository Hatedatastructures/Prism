[CmdletBinding()]
param([Parameter(Mandatory)][string]$ResultPath, [Parameter(Mandatory)][string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputPath) { throw 'Report output already exists.' }
$Result = Get-Content -LiteralPath $ResultPath -Raw | ConvertFrom-Json
if ($Result.schema -ne 'PrismMeasurementHarnessSelfTest/1') { throw 'Unsupported result schema.' }
$Lines = [Collections.Generic.List[string]]::new()
$Lines.Add('# Prism 测量 harness 自验')
$Lines.Add('')
$Lines.Add("- 阶段：$($Result.phase)；用途：短时功能自验，不能用于正式性能结论。")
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
$Lines.Add('| 实现 | 负载状态 | 已校验字节 | 运行错误 |')
$Lines.Add('|---|---|---:|---|')
foreach ($Arm in $Result.arms) {
    $Lines.Add("| $($Arm.label) | $($Arm.workload.status) | $($Arm.workload.verifiedBytes) | $($Arm.error) |")
}
$Lines.Add('')
if ($Result.phase -in @('Latency','Smoke','DirectSmoke','Churn30')) {
    $Lines.Add('| 实现 | 成功/失败 | 开始至完成 p50 / p95 / p99 (ms) | 计划至开始 p99 (ms) |')
    $Lines.Add('|---|---:|---:|---:|')
    foreach ($Arm in $Result.arms) {
        if ($null -eq $Arm.workload.client -or $Arm.workload.client.PSObject.Properties.Name -notcontains 'requests') { continue }
        $Requests = @($Arm.workload.client.requests | Where-Object { $_.PSObject.Properties.Name -notcontains 'error' -or -not $_.error })
        if ($Requests.Count -eq 0) { continue }
        $Hz = [double]$Arm.window.qpcFrequency
        $Latency = @($Requests | ForEach-Object { 1000.0 * ($_.completeQpc - $_.startQpc) / $Hz } | Sort-Object)
        $Lag = @($Requests | ForEach-Object { 1000.0 * ($_.startQpc - $_.scheduledQpc) / $Hz } | Sort-Object)
        $Values = @(0.50,0.95,0.99 | ForEach-Object { $Latency[[Math]::Ceiling($_*$Latency.Count)-1] })
        $LagP99 = $Lag[[Math]::Ceiling(0.99*$Lag.Count)-1]
        $Lines.Add(('| {0} | {1}/{2} | {3:F3} / {4:F3} / {5:F3} | {6:F3} |' -f $Arm.implementation,$Requests.Count,$Arm.workload.client.failures,$Values[0],$Values[1],$Values[2],$LagP99))
    }
    $Lines.Add('')
    $Lines.Add('延迟按请求起始和完成的 QPC 计算；原始记录还包含拨号、协议就绪、首字节及计划到达时间。')
}
if ($Result.phase -eq 'Slow') {
    $Lines.Add('| 实现 | 已建连接 | 进程峰值私有提交 (字节) | 峰值驻留 (字节) |')
    $Lines.Add('|---|---:|---:|---:|')
    foreach ($Arm in $Result.arms) {
        $Memory = @($Arm.processSamples | Where-Object { $_.role -eq 'ingress' -and $_.status -eq 'ok' })
        if ($Memory.Count -eq 0 -or $null -eq $Arm.workload.client) { continue }
        $Private = ($Memory.peakPrivateBytes | Measure-Object -Maximum).Maximum
        $Resident = ($Memory.peakWorkingSetBytes | Measure-Object -Maximum).Maximum
        $Lines.Add("| $($Arm.implementation) | $($Arm.workload.client.connections) | $Private | $Resident |")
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
if ($Result.phase -eq 'EqualLoad') {
    $Lines.Add('| 实现 | 样本内完成数 | CPU 秒/GiB | CPU 秒/万请求 | 峰值私有提交/已建连接 (字节) |')
    $Lines.Add('|---|---:|---:|---:|---:|')
    foreach ($Arm in $Result.arms) {
        $Cost=$Arm.equalLoadCost
        if($null -ne $Cost){$Lines.Add("| $($Arm.implementation) | $($Cost.completedRequests) | $($Cost.cpuSecondsPerGiB) | $($Cost.cpuSecondsPer10000Requests) | $($Cost.peakPrivateBytesPerEstablishedConnection) |")}
    }
    $Lines.Add('')
    $Lines.Add('CPU 使用窗口内的进程采样区间，分母仅含同区间内完整请求；区间边界的部分工作仍计入 CPU。')
    $Lines.Add('')
}
$Lines.Add('')
$Lines.Add('原始 JSON 保留逐请求、逐核计数器及 QPC；中途终止时另查增量 journal 和守护器记录。')
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutputPath), ($Lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
